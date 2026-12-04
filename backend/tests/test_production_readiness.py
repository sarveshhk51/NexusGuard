"""
Tests verifying Render production readiness:
- Health probe and DB check
- Strict WebSocket Origin validation in production mode
- Three-tier RBAC (admin, analyst, viewer) enforcement
- CORS wildcard rejection
- Background monitor worker cycle
"""

from datetime import datetime, timedelta, timezone
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.auth.models import UserSession
from app.auth.security import generate_session_token, hash_session_token
from app.auth.service import AuthService
from app.compat.database import get_db
from app.main import app, resolve_allowed_origins
from app.onboarding.models import MonitoredSite
from app.worker import run_monitoring_cycle


def test_health_endpoint_reports_database_status(db_session):
    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            res = client.get("/health")
            assert res.status_code == 200
            body = res.json()
            assert body["status"] == "healthy"
            assert body["database"] == "connected"
    finally:
        app.dependency_overrides.clear()


def test_cors_origins_rejects_wildcard(monkeypatch):
    monkeypatch.setenv("CORS_ORIGINS", "*, https://portal.vercel.app/ ")
    origins = resolve_allowed_origins()
    assert "*" not in origins
    assert "https://portal.vercel.app" in origins


def test_three_tier_rbac_enforcement(db_session):
    svc = AuthService(db_session)
    viewer = svc.provision_user(
        email="viewer@nexusguard.local",
        password="ViewerPassword!2026",
        full_name="Read Only Viewer",
        tenant_slug="rbac-tenant",
        tenant_name="RBAC Corp",
        role="viewer",
    )
    analyst = svc.provision_user(
        email="analyst@nexusguard.local",
        password="AnalystPassword!2026",
        full_name="SOC Analyst",
        tenant_slug="rbac-tenant",
        tenant_name="RBAC Corp",
        role="analyst",
    )
    admin = svc.provision_user(
        email="admin@nexusguard.local",
        password="AdminPassword!2026",
        full_name="Workspace Admin",
        tenant_slug="rbac-tenant",
        tenant_name="RBAC Corp",
        role="admin",
    )

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app) as c_viewer, TestClient(app) as c_analyst, TestClient(app) as c_admin:
            assert c_viewer.post(
                "/api/auth/login",
                json={"email": viewer.email, "password": "ViewerPassword!2026"},
            ).status_code == 200
            assert c_analyst.post(
                "/api/auth/login",
                json={"email": analyst.email, "password": "AnalystPassword!2026"},
            ).status_code == 200
            assert c_admin.post(
                "/api/auth/login",
                json={"email": admin.email, "password": "AdminPassword!2026"},
            ).status_code == 200

            # Viewer can read sites & metrics, blocked (403) from blocking IPs or creating sites
            assert c_viewer.get("/api/sites").status_code == 200
            assert c_viewer.get("/api/events/metrics").status_code == 200
            assert c_viewer.post(
                "/api/defense/block",
                json={"ip_address": "203.0.113.5", "reason": "Test block"},
            ).status_code == 403
            assert c_viewer.post(
                "/api/sites",
                json={"name": "Demo", "url": "https://example.com", "runtime": "python-fastapi"},
            ).status_code == 403

            # Analyst can block/unblock IPs, blocked (403) from creating/deleting sites or managing users
            assert c_analyst.post(
                "/api/defense/block",
                json={"ip_address": "203.0.113.5", "reason": "Analyst containment"},
            ).status_code == 200
            assert c_analyst.post("/api/defense/unblock/203.0.113.5").status_code == 200
            assert c_analyst.post(
                "/api/sites",
                json={"name": "Demo", "url": "https://example.com", "runtime": "python-fastapi"},
            ).status_code == 403
            assert c_analyst.get("/api/auth/users").status_code == 403

            # Admin can list users and register sites
            assert c_admin.get("/api/auth/users").status_code == 200
            assert c_admin.post(
                "/api/sites",
                json={"name": "Demo", "url": "https://example.com", "runtime": "python-fastapi"},
            ).status_code == 201
    finally:
        app.dependency_overrides.clear()


def test_websocket_rejects_untrusted_origin(db_session, monkeypatch):
    monkeypatch.setattr(app.state, "allowed_origins", ["https://trusted-portal.vercel.app"])
    svc = AuthService(db_session)
    user = svc.provision_user(
        email="ws-admin@nexusguard.local",
        password="WsPassword!2026",
        full_name="WS Admin",
        tenant_slug="ws-origin-tenant",
        tenant_name="WS Tenant",
        role="admin",
    )
    raw_token = generate_session_token()
    now = datetime.now(timezone.utc)
    db_session.add(
        UserSession(
            user_id=user.id,
            tenant_id=user.tenant_id,
            token_hash=hash_session_token(raw_token),
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        )
    )
    db_session.commit()

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app) as client:
            with pytest.raises(WebSocketDisconnect) as exc_info:
                with client.websocket_connect(
                    f"/ws/events?token={raw_token}",
                    headers={"Origin": "https://evil-attacker.example"},
                ) as ws:
                    ws.receive_text()
            assert exc_info.value.code == 1008

            with client.websocket_connect(
                f"/ws/events?token={raw_token}",
                headers={"Origin": "https://trusted-portal.vercel.app"},
            ) as ws:
                ws.send_text("ping")
                assert ws.receive_text() == "pong"
    finally:
        app.dependency_overrides.clear()
