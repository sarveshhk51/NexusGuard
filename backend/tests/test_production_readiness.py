"""
Tests verifying Render production readiness and strict database configuration:
- Health probe distinguishing process health vs database availability (zero secret leaks)
- Driver normalization onto single psycopg 3 dialect (postgresql+psycopg://)
- Placeholder/malformed/missing DB URL rejection in production (no SQLite fallback)
- URL-encoded password validation & credential redaction
- Lazy engine initialization (no import-time connection) & clean lifespan shutdown disposal
- Strict WebSocket Origin validation & CORS wildcard rejection
- Three-tier RBAC (admin, analyst, viewer) enforcement
"""

from datetime import datetime, timedelta, timezone
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.auth.models import UserSession
from app.auth.security import generate_session_token, hash_session_token
from app.auth.service import AuthService
from app.compat import database_adapter
from app.compat.database import get_db
from app.compat.database_adapter import (
    DatabaseConfigError,
    redact_database_url,
    resolve_metadata_db_url,
    validate_database_url,
)
from app.main import app, resolve_allowed_origins


def test_health_endpoint_reports_process_and_database_status(db_session):
    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            res = client.get("/health")
            assert res.status_code == 200
            body = res.json()
            assert body["status"] == "healthy"
            assert body["process"] == "ok"
            assert body["database"] == "connected"
            assert body["subsystems"]["auth"] == "available"
    finally:
        app.dependency_overrides.clear()


def test_health_endpoint_distinguishes_db_outage_without_leaking_secrets(monkeypatch):
    class _BrokenEngine:
        url = "postgresql+psycopg://secretuser:TopSecretPass99@dpg-internal:5432/prod"

        def connect(self):
            raise RuntimeError("psycopg.OperationalError: password TopSecretPass99 failed on dpg-internal")

    monkeypatch.setattr("app.main.get_metadata_engine", lambda: _BrokenEngine())
    with TestClient(app) as client:
        res = client.get("/health")
        assert res.status_code == 503
        body = res.json()
        assert body["status"] == "unhealthy"
        assert body["process"] == "ok"
        assert body["database"] == "disconnected"
        serialized = str(body)
        assert "TopSecretPass99" not in serialized
        assert "dpg-internal" not in serialized


def test_database_url_validation_rejects_placeholders_and_malformed_urls(monkeypatch):
    bad_urls = [
        "",
        "not-a-url",
        "postgresql://USER:PASSWORD@HOST:5432/DATABASE",
        "postgresql://user:password@host:5432/nexusguard",
        "postgresql+psycopg://<RENDER_DB_USER>:<RENDER_DB_PASSWORD>@<RENDER_DB_HOST>:5432/<RENDER_DB_NAME>",
        "postgresql://realuser:realpass@your-host.render.com:5432/mydb",
        "postgresql://realuser:realpass@dpg-123.oregon-postgres.render.com:5432/",
        "http://dpg-123.render.com:5432/db",
    ]
    for bad in bad_urls:
        with pytest.raises(DatabaseConfigError):
            validate_database_url(bad, allow_sqlite=False)

    # Localhost DB must be rejected in production mode
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("ALLOW_LOCAL_DB_IN_PROD", raising=False)
    with pytest.raises(DatabaseConfigError):
        validate_database_url("postgresql://postgres:secret@localhost:5432/nexusguard", allow_sqlite=False)

    # Missing env vars in production must fail fast without falling back to SQLite
    monkeypatch.delenv("METADATA_DB_URL", raising=False)
    monkeypatch.delenv("METADATA_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(DatabaseConfigError) as exc_info:
        resolve_metadata_db_url()
    assert "SQLite fallback is disabled in production" in str(exc_info.value)


def test_database_url_normalizes_to_psycopg3_handles_encoded_passwords_and_redacts(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgres://ng_user:p%40ss%23word%2F123@dpg-abc123-a.oregon-postgres.render.com:5432/nexusguard_db",
    )
    monkeypatch.delenv("METADATA_DB_URL", raising=False)
    monkeypatch.delenv("METADATA_DATABASE_URL", raising=False)

    resolved = resolve_metadata_db_url()
    assert resolved.startswith("postgresql+psycopg://")
    assert "p%40ss%23word%2F123" in resolved

    redacted = redact_database_url(resolved)
    assert "p%40ss%23word%2F123" not in redacted
    assert "ng_user:***@" in redacted
    assert "dpg-abc123-a.oregon-postgres.render.com:5432/nexusguard_db" in redacted

    # Also normalizes explicit postgresql+psycopg2:// to single psycopg 3 driver
    assert validate_database_url(
        "postgresql+psycopg2://ng:pw@dpg-host.render.com:5432/db",
        allow_sqlite=False,
    ).startswith("postgresql+psycopg://")


def test_lifespan_disposes_engine_on_shutdown(monkeypatch):
    disposed = {"called": False}
    orig_dispose = database_adapter.dispose_metadata_engines

    def _spy_dispose():
        disposed["called"] = True
        orig_dispose()

    monkeypatch.setattr("app.main.dispose_metadata_engines", _spy_dispose)
    with TestClient(app):
        assert disposed["called"] is False
    assert disposed["called"] is True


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


def test_simulate_attack_resolves_tenant_target_when_omitted_and_rejects_cross_tenant(db_session):
    from fastapi import FastAPI
    from app.auth.dependencies import get_current_user
    from app.auth.models import TenantTarget
    from app.defense.router import router as defense_router

    svc = AuthService(db_session)
    u1 = svc.provision_user(
        email="sim-t1@nexusguard.local",
        password="SimPassword!2026",
        full_name="Sim Tenant 1",
        tenant_slug="sim-tenant-1",
        tenant_name="Sim Tenant 1",
        role="admin",
    )
    u2 = svc.provision_user(
        email="sim-t2@nexusguard.local",
        password="SimPassword!2026",
        full_name="Sim Tenant 2",
        tenant_slug="sim-tenant-2",
        tenant_name="Sim Tenant 2",
        role="admin",
    )
    db_session.add(TenantTarget(target_id=1, tenant_id=u1.tenant_id, name="t1-target"))
    db_session.commit()

    mini = FastAPI()
    mini.include_router(defense_router)
    mini.dependency_overrides[get_db] = lambda: (yield db_session)
    mini.dependency_overrides[get_current_user] = lambda: u2
    with TestClient(mini) as c_u2:
        res_forbidden = c_u2.post(
            "/api/defense/simulate-attack",
            json={"scenario": "decoy_breach", "attacker_ip": "203.0.113.71", "target_id": 1},
        )
        assert res_forbidden.status_code == 403

        res_ok = c_u2.post(
            "/api/defense/simulate-attack",
            json={"scenario": "decoy_breach", "attacker_ip": "203.0.113.72"},
        )
        assert res_ok.status_code == 200
        assert res_ok.json()["detection_engine"]["triggered"] is True


def test_blocklist_cache_invalidation_and_openapi_flag(monkeypatch, db_session):
    import os
    import subprocess
    import sys
    from app.defense.service import DefenseService, get_cached_active_blocked_ips, invalidate_blocked_ip_cache

    monkeypatch.setenv("BLOCKLIST_CACHE_TTL_SECONDS", "30")
    invalidate_blocked_ip_cache()

    class _NoCloseSessionProxy:
        def __init__(self, sess):
            self._sess = sess
        def query(self, *args, **kwargs):
            return self._sess.query(*args, **kwargs)
        def close(self):
            pass

    svc = DefenseService(db_session)
    assert "203.0.113.90" not in get_cached_active_blocked_ips(lambda: _NoCloseSessionProxy(db_session))

    svc.block_ip(ip_address="203.0.113.90", reason="Cache check", tenant_id=1)
    assert "203.0.113.90" in get_cached_active_blocked_ips(lambda: _NoCloseSessionProxy(db_session))

    assert svc.unblock_ip("203.0.113.90", tenant_id=1) is True
    assert "203.0.113.90" not in get_cached_active_blocked_ips(lambda: _NoCloseSessionProxy(db_session))
    invalidate_blocked_ip_cache()

    # Subprocess verifies real production startup disables /docs, /redoc, and /openapi.json
    env = os.environ.copy()
    env["ENVIRONMENT"] = "production"
    env["ENABLE_API_DOCS"] = "false"
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from app.main import app; assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_infrastructure_cidr_validation_and_env_resolution(monkeypatch):
    from app.compat.infrastructure import (
        InfrastructureConfigError,
        detect_database_provider,
        load_infrastructure_settings,
        parse_and_validate_cidrs,
    )

    # Valid Render Singapore outbound CIDRs
    nets = parse_and_validate_cidrs("74.220.52.0/24, 74.220.60.0/24")
    assert [str(n) for n in nets] == ["74.220.52.0/24", "74.220.60.0/24"]

    # Reject malformed, host-bit-set, unmasked IP, and wildcard 0.0.0.0/0 CIDRs
    for bad in ("74.220.52.1", "74.220.52.5/24", "not-a-cidr", "0.0.0.0/0", "::/0"):
        with pytest.raises(InfrastructureConfigError):
            parse_and_validate_cidrs(bad)

    # Local dev preserves localhost URL cleanly
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("NEXUSGUARD_BASE_URL", raising=False)
    monkeypatch.delenv("NEXUSGUARD_API_BASE_URL", raising=False)
    monkeypatch.delenv("RENDER_SERVICE_ID", raising=False)
    monkeypatch.delenv("RENDER_NETWORK_CIDRS", raising=False)
    dev_cfg = load_infrastructure_settings()
    assert dev_cfg.is_production is False
    assert dev_cfg.base_url == "http://127.0.0.1:8000"
    assert dev_cfg.health_check_url == "http://127.0.0.1:8000/health"

    # Production config validates service ID, HTTPS URLs, CIDRs, and CORS origins
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("RENDER_SERVICE_ID", "srv-dce2fonavr4c738lsb40")
    monkeypatch.setenv("NEXUSGUARD_BASE_URL", "https://nexusguard-1.onrender.com")
    monkeypatch.setenv("NEXUSGUARD_API_BASE_URL", "https://nexusguard-1.onrender.com")
    monkeypatch.setenv("RENDER_NETWORK_CIDRS", "74.220.52.0/24,74.220.60.0/24")
    monkeypatch.setenv("RENDER_API_KEY", "rnd_secret_never_leak_token")
    prod_cfg = load_infrastructure_settings()
    assert prod_cfg.is_production is True
    assert prod_cfg.render_service_id == "srv-dce2fonavr4c738lsb40"
    assert prod_cfg.health_check_url == "https://nexusguard-1.onrender.com/health"
    assert len(prod_cfg.network_cidrs) == 2
    assert prod_cfg.render_api_configured is True
    summary = prod_cfg.sanitized_summary()
    assert "rnd_secret_never_leak_token" not in str(summary)
    assert summary["network_egress_cidrs"][0]["direction"] == "outbound_egress"

    # Reject invalid Render service ID & non-HTTPS prod URL
    monkeypatch.setenv("RENDER_SERVICE_ID", "invalid-id")
    with pytest.raises(InfrastructureConfigError):
        load_infrastructure_settings()

    monkeypatch.setenv("RENDER_SERVICE_ID", "srv-dce2fonavr4c738lsb40")
    monkeypatch.setenv("NEXUSGUARD_BASE_URL", "http://nexusguard-1.onrender.com")
    with pytest.raises(InfrastructureConfigError):
        load_infrastructure_settings()

    # CORS picks up NEXUSGUARD_BASE_URL automatically
    monkeypatch.setenv("NEXUSGUARD_BASE_URL", "https://nexusguard-1.onrender.com")
    monkeypatch.setenv("CORS_ORIGINS", "https://portal.vercel.app")
    origins = resolve_allowed_origins()
    assert "https://nexusguard-1.onrender.com" in origins
    assert "https://portal.vercel.app" in origins

    # Provider detection stays host-safe
    assert detect_database_provider("postgresql+psycopg://u:p@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres") == "supabase"
    assert detect_database_provider("postgresql+psycopg://u:p@db.ref.supabase.co:5432/postgres") == "supabase"
    assert detect_database_provider("sqlite:///nexusguard_metadata.db") == "sqlite"


def test_admin_system_infrastructure_endpoint_rbac_and_secret_safety(db_session, monkeypatch):
    from fastapi import FastAPI
    from app.auth.dependencies import get_current_user
    from app.main import get_system_infrastructure

    svc = AuthService(db_session)
    viewer = svc.provision_user(
        email="infra-viewer@nexusguard.local",
        password="InfraPassword!2026",
        full_name="Infra Viewer",
        tenant_slug="infra-tenant",
        tenant_name="Infra Corp",
        role="viewer",
    )
    admin = svc.provision_user(
        email="infra-admin@nexusguard.local",
        password="InfraPassword!2026",
        full_name="Infra Admin",
        tenant_slug="infra-tenant",
        tenant_name="Infra Corp",
        role="admin",
    )

    monkeypatch.setenv("RENDER_SERVICE_ID", "srv-dce2fonavr4c738lsb40")
    monkeypatch.setenv("NEXUSGUARD_BASE_URL", "https://nexusguard-1.onrender.com")
    monkeypatch.setenv("RENDER_NETWORK_CIDRS", "74.220.52.0/24,74.220.60.0/24")
    monkeypatch.setenv("RENDER_API_KEY", "rnd_secret_token_must_not_expose")

    mini = FastAPI()
    mini.get("/api/system/infrastructure")(get_system_infrastructure)
    mini.dependency_overrides[get_db] = lambda: (yield db_session)

    # Viewer forbidden
    mini.dependency_overrides[get_current_user] = lambda: viewer
    with TestClient(mini) as c_viewer:
        assert c_viewer.get("/api/system/infrastructure").status_code == 403

    # Admin permitted and never leaks RENDER_API_KEY
    mini.dependency_overrides[get_current_user] = lambda: admin
    with TestClient(mini) as c_admin:
        res = c_admin.get("/api/system/infrastructure")
        assert res.status_code == 200
        body = res.json()
        assert body["render_service_id"] == "srv-dce2fonavr4c738lsb40"
        assert body["base_url"] == "https://nexusguard-1.onrender.com"
        assert body["render_api_configured"] is True
        assert "rnd_secret_token_must_not_expose" not in str(body)


def test_cors_and_ws_scoped_origin_regex_rejects_broad_wildcards(monkeypatch):
    from types import SimpleNamespace
    from app.main import resolve_allowed_origin_regex
    from app.websocket.router import _is_valid_ws_origin

    for bad in (".*", "^.*$", "https://.*", "[unclosed"):
        monkeypatch.setenv("CORS_ORIGIN_REGEX", bad)
        assert resolve_allowed_origin_regex() is None

    scoped = r"^https://nexusguard-[a-z0-9-]+\.vercel\.app$"
    monkeypatch.setenv("CORS_ORIGIN_REGEX", scoped)
    assert resolve_allowed_origin_regex() == scoped

    state = SimpleNamespace(allowed_origins=[], allowed_origin_regex=scoped)
    fake_app = SimpleNamespace(state=state)
    ws_ok = SimpleNamespace(headers={"origin": "https://nexusguard-preview-123.vercel.app"}, app=fake_app)
    ws_bad = SimpleNamespace(headers={"origin": "https://evil-site.vercel.app"}, app=fake_app)
    assert _is_valid_ws_origin(ws_ok) is True
    assert _is_valid_ws_origin(ws_bad) is False


def test_bearer_fallback_login_logout_and_bootstrap_admin(db_session, monkeypatch):
    from app.auth import provision as provision_mod
    from app.auth.models import User

    # Placeholder origins are filtered out cleanly
    monkeypatch.setenv(
        "CORS_ORIGINS",
        "https://your-main-portal.vercel.app, https://real-app.vercel.app",
    )
    origins = resolve_allowed_origins()
    assert "https://your-main-portal.vercel.app" not in origins
    assert "https://real-app.vercel.app" in origins

    # bootstrap_admin_from_env provisions missing configured admin even if another user exists
    AuthService(db_session).provision_user(
        email="other@nexusguard.local",
        password="OtherPassword!2026",
        full_name="Other User",
        tenant_slug="other-tenant",
        tenant_name="Other Tenant",
        role="analyst",
    )

    class _NoCloseProxy:
        def __init__(self, s):
            self._s = s
        def __getattr__(self, name):
            return getattr(self._s, name)
        def close(self):
            pass

    monkeypatch.setattr(provision_mod, "MetadataSessionLocal", lambda: _NoCloseProxy(db_session))
    monkeypatch.setenv("NEXUSGUARD_BOOTSTRAP_ADMIN_EMAIL", "boot-admin@nexusguard.local")
    monkeypatch.setenv("NEXUSGUARD_BOOTSTRAP_ADMIN_PASSWORD", "BootAdmin!2026")
    provision_mod.bootstrap_admin_from_env()
    created = db_session.query(User).filter(User.email == "boot-admin@nexusguard.local").first()
    assert created is not None and created.role == "admin"

    # Login returns access_token and supports Bearer protected route + logout revocation
    app.dependency_overrides[get_db] = lambda: (yield db_session)
    try:
        with TestClient(app) as client:
            login_res = client.post(
                "/api/auth/login",
                json={"email": "boot-admin@nexusguard.local", "password": "BootAdmin!2026"},
            )
            assert login_res.status_code == 200
            token = login_res.json().get("access_token")
            assert token

            client.cookies.clear()
            me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
            assert me_res.status_code == 200
            assert me_res.json()["user"]["email"] == "boot-admin@nexusguard.local"

            sites_res = client.get("/api/sites", headers={"Authorization": f"Bearer {token}"})
            assert sites_res.status_code == 200

            logout_res = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
            assert logout_res.status_code == 200
            assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    finally:
        app.dependency_overrides.clear()
