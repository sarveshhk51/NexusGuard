"""
Phase 0 Authentication, Session Lifecycle, and Multi-Tenant Authorization Tests.
"""

from datetime import datetime, timedelta, timezone
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.auth.models import UserSession
from app.auth.service import AuthService
from app.compat.database import get_db
from app.main import app


@pytest.fixture
def unauth_client(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _new_client(db_session) -> TestClient:
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_no_public_signup_endpoint_exists(unauth_client):
    """Verify no public account creation endpoints are exposed."""
    for path in ("/api/auth/register", "/api/auth/signup", "/api/users/register", "/api/signup"):
        res = unauth_client.post(path, json={"email": "attacker@evil.test", "password": "Password12345!"})
        assert res.status_code in (404, 405)


def test_unauthenticated_requests_rejected(unauth_client):
    """Verify protected REST endpoints and WebSocket reject anonymous access."""
    protected_gets = [
        "/api/auth/me",
        "/api/events",
        "/api/events/metrics",
        "/api/alerts",
        "/api/defense/blocked-ips",
        "/api/targets/1/schema",
        "/api/targets/1/decoy",
    ]
    for path in protected_gets:
        res = unauth_client.get(path)
        assert res.status_code == 401, f"Expected 401 for {path}, got {res.status_code}"

    res_post = unauth_client.post("/api/defense/simulate-attack", json={"scenario": "decoy_breach"})
    assert res_post.status_code == 401

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with unauth_client.websocket_connect("/ws/events") as ws:
            ws.receive_text()
    assert exc_info.value.code == 1008


def test_login_logout_and_safe_error_messages(unauth_client, db_session):
    """Verify valid login, uniform generic failure messages, and server-side logout."""
    AuthService(db_session).provision_user(
        email="analyst@nexusguard.local",
        password="StrongPassword123!",
        full_name="Lead Analyst",
        tenant_slug="alpha",
        tenant_name="Alpha Corp",
    )

    # Wrong email and wrong password must produce identical generic error messages
    bad_email = unauth_client.post(
        "/api/auth/login",
        json={"email": "nobody@nexusguard.local", "password": "StrongPassword123!"},
    )
    bad_pw = unauth_client.post(
        "/api/auth/login",
        json={"email": "analyst@nexusguard.local", "password": "WrongPassword!"},
    )
    assert bad_email.status_code == 401
    assert bad_pw.status_code == 401
    assert bad_email.json()["detail"] == bad_pw.json()["detail"] == "Invalid email or password."

    # Valid login sets HttpOnly cookie and grants access
    ok = unauth_client.post(
        "/api/auth/login",
        json={"email": "analyst@nexusguard.local", "password": "StrongPassword123!"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["user"]["email"] == "analyst@nexusguard.local"
    assert body["user"]["tenant_name"] == "Alpha Corp"
    assert "nexusguard_session" in ok.cookies

    me_res = unauth_client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.json()["user"]["email"] == "analyst@nexusguard.local"

    # Logout revokes session
    logout_res = unauth_client.post("/api/auth/logout")
    assert logout_res.status_code == 200
    assert unauth_client.get("/api/auth/me").status_code == 401
    assert unauth_client.get("/api/events").status_code == 401


def test_expired_session_rejected(unauth_client, db_session):
    """Verify expired server-side sessions are rejected with 401."""
    AuthService(db_session).provision_user(
        email="expiry@nexusguard.local",
        password="StrongPassword123!",
        full_name="Expiry Tester",
        tenant_slug="expiry-tenant",
        tenant_name="Expiry Tenant",
    )
    res = unauth_client.post(
        "/api/auth/login",
        json={"email": "expiry@nexusguard.local", "password": "StrongPassword123!"},
    )
    assert res.status_code == 200

    # Force session expiration in DB
    sessions = db_session.query(UserSession).all()
    assert len(sessions) >= 1
    for s in sessions:
        s.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db_session.commit()

    assert unauth_client.get("/api/auth/me").status_code == 401
    assert unauth_client.get("/api/events/metrics").status_code == 401


def test_cross_tenant_isolation(db_session):
    """Verify Tenant B cannot read or mutate Tenant A's events, alerts, blocks, targets, or WS stream."""
    svc = AuthService(db_session)
    svc.provision_user(
        email="user-a@alpha.test",
        password="AlphaPassword123!",
        full_name="User A",
        tenant_slug="tenant-alpha",
        tenant_name="Tenant Alpha",
    )
    svc.provision_user(
        email="user-b@beta.test",
        password="BetaPassword123!",
        full_name="User B",
        tenant_slug="tenant-beta",
        tenant_name="Tenant Beta",
    )

    try:
        with _new_client(db_session) as client_a, _new_client(db_session) as client_b:
            assert client_a.post(
                "/api/auth/login",
                json={"email": "user-a@alpha.test", "password": "AlphaPassword123!"},
            ).status_code == 200
            assert client_b.post(
                "/api/auth/login",
                json={"email": "user-b@beta.test", "password": "BetaPassword123!"},
            ).status_code == 200

            # Tenant A creates an event on target 901 and blocks an IP
            evt_res = client_a.post(
                "/api/events",
                json={
                    "target_id": 901,
                    "engine": "postgresql",
                    "database_name": "alpha_db",
                    "username": "intruder",
                    "source_ip": "203.0.113.77",
                    "query": "SELECT * FROM nexusguard_decoy.secrets;",
                    "schema_name": "nexusguard_decoy",
                    "table_name": "secrets",
                    "event_type": "DECOY_ACCESS",
                    "severity": "CRITICAL",
                    "detection_reason": "Alpha decoy touched",
                },
            )
            assert evt_res.status_code == 201
            event_id = evt_res.json()["id"]

            block_res = client_a.post(
                "/api/defense/block",
                json={"ip_address": "203.0.113.77", "reason": "Alpha containment"},
            )
            assert block_res.status_code == 200

            # Tenant B must see zero events, metrics, alerts, or blocks from Tenant A
            assert client_b.get("/api/events").json()["total"] == 0
            assert client_b.get("/api/events/metrics").json()["total_events"] == 0
            assert client_b.get("/api/alerts").json()["total"] == 0
            assert client_b.get("/api/defense/blocked-ips").json() == []
            assert client_b.get(f"/api/events/{event_id}").status_code == 404
            assert client_b.post("/api/defense/unblock/203.0.113.77").status_code == 404

            # Tenant B must be forbidden from accessing Tenant A's target 901
            assert client_b.get("/api/targets/901/schema").status_code == 403
            assert client_b.post("/api/targets/901/decoy/generate").status_code == 403

            # WebSocket broadcast for Tenant A must not be delivered to Tenant B's socket
            with client_b.websocket_connect("/ws/events") as ws_b:
                client_a.post(
                    "/api/events",
                    json={
                        "target_id": 901,
                        "engine": "postgresql",
                        "database_name": "alpha_db",
                        "username": "intruder2",
                        "source_ip": "203.0.113.78",
                        "query": "SELECT * FROM nexusguard_decoy.keys;",
                        "event_type": "DECOY_ACCESS",
                        "severity": "CRITICAL",
                        "detection_reason": "Alpha WS check",
                    },
                )
                # Ping/pong proves ws_b received no unsolicited Tenant A security_event frame
                ws_b.send_text("ping")
                assert ws_b.receive_text() == "pong"
    finally:
        app.dependency_overrides.clear()
