"""Tests for independent BLACKSHELL Attack Console, NexusGuard /api/lab/* routing, decoy isolation, and instant blocking."""

import importlib.util
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

CONSOLE_DIR = Path(__file__).resolve().parent
ROOT_DIR = CONSOLE_DIR.parent
PORTAL_DIR = ROOT_DIR / "employee-portal"
BACKEND_DIR = ROOT_DIR / "backend"
for p in (CONSOLE_DIR, PORTAL_DIR, BACKEND_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

_spec = importlib.util.spec_from_file_location("attack_console_app", CONSOLE_DIR / "app.py")
console_mod = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(console_mod)


def test_attack_console_hacker_ui_no_db_scope_and_prompt_on_refresh(monkeypatch):
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "ng_live_secret_must_never_leak")
    monkeypatch.setenv("NEXUSGUARD_BACKEND_URL", "http://127.0.0.1:49998")
    monkeypatch.setenv("TARGET_PORTAL_URL", "http://127.0.0.1:4000")
    monkeypatch.setenv("TARGET_SITE_DOMAIN", "127.0.0.1")
    console_mod.console_state.active_target_url = None
    console_mod.console_state.active_device_session_id = None

    class _DownClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            raise httpx.ConnectError("refused")

        async def post(self, *args, **kwargs):
            raise httpx.ConnectError("refused")

    monkeypatch.setattr(console_mod.httpx, "AsyncClient", _DownClient)

    with TestClient(console_mod.app) as client:
        html = client.get("/").text
        assert "BLACKSHELL // EXPLOIT TERMINAL" in html
        assert "SET TARGET WEBSITE LINK" in html
        assert "bootConsoleOnRefresh();" in html
        # Must NOT disclose DB scope, decoy database, or NexusGuard authorization banners to the attacker UI
        lower_html = html.lower()
        assert "nexusguard" not in lower_html
        assert "decoy" not in lower_html
        assert "db scope" not in lower_html
        assert "authorized demo" not in lower_html
        assert "ng_live_secret_must_never_leak" not in html

        status = client.get("/api/console/target-status").json()
        assert status["requires_target_prompt"] is True
        assert "ng_live_secret_must_never_leak" not in str(status)

        assert client.post("/api/console/connect", json={"target_url": "http://127.0.0.1:4000"}).status_code == 503
        assert client.post("/api/console/scenarios/critical_decoy_salary_access/run").status_code == 503
        assert client.post("/api/console/scenarios/rm_rf_shell/run").status_code == 400


def test_end_to_end_stealth_decoy_only_queries_and_immediate_block(tmp_path, monkeypatch):
    from app.auth.models import AuthBase
    from app.auth.service import AuthService
    from app.compat.database import get_db
    from app.deception.models import DecoyDeployment as DeceptionBase
    from app.main import app as ng_app
    from app.onboarding.service import OnboardingService, ingest_rate_limiter
    from app.schema_intelligence.models import Base as SchemaBase
    from app.security_events.models import Base as SecurityBase
    from decoy_engine import build_isolated_decoy_database, scan_real_database_metadata
    from portal_db import init_portal_state_db, init_real_employee_database

    p_spec = importlib.util.spec_from_file_location("emp_portal_lab_test", PORTAL_DIR / "app.py")
    portal_mod = importlib.util.module_from_spec(p_spec)
    assert p_spec and p_spec.loader
    p_spec.loader.exec_module(portal_mod)

    ingest_rate_limiter.reset()
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AuthBase.metadata.create_all(bind=eng)
    SecurityBase.metadata.create_all(bind=eng)
    SchemaBase.metadata.create_all(bind=eng)
    DeceptionBase.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    ng_app.dependency_overrides[get_db] = lambda: db

    try:
        user = AuthService(db).provision_user(
            email="lab-e2e@nexusguard.local",
            password="LabPassword!2026",
            full_name="SOC Admin",
            tenant_slug="lab-e2e-tenant",
            tenant_name="Lab E2E Tenant",
        )
        onb = OnboardingService(db)
        site = onb.create_site(
            tenant_id=user.tenant_id,
            user_id=user.id,
            name="employee",
            url="http://127.0.0.1:4000",
            runtime="python-fastapi",
        )
        _, api_key = onb.issue_api_key(site, user_id=user.id)
        onb.authorize_schema_scan(site, user_id=user.id, authorized=True, scan_interval_seconds=60)

        real_db = tmp_path / "lab_real.db"
        decoy_db = tmp_path / "lab_decoy.db"
        state_db = tmp_path / "lab_state.db"
        monkeypatch.setattr(portal_mod, "REAL_DB_PATH", real_db)
        monkeypatch.setattr(portal_mod, "DECOY_DB_PATH", decoy_db)
        monkeypatch.setattr(portal_mod, "AUTH_STATE_DB_PATH", state_db)
        init_real_employee_database(real_db, force_recreate=True)
        init_portal_state_db(state_db)
        real_meta = scan_real_database_metadata(sqlite_path=real_db)
        build_isolated_decoy_database(real_metadata=real_meta, decoy_db_path=decoy_db)

        monkeypatch.setenv("NEXUSGUARD_API_KEY", api_key)
        monkeypatch.setenv("NEXUSGUARD_INGEST_URL", "http://127.0.0.1:8000")
        monkeypatch.setenv("NEXUSGUARD_BACKEND_URL", "http://127.0.0.1:8000")
        monkeypatch.setenv("NEXUSGUARD_SITE_DOMAIN", "127.0.0.1")
        monkeypatch.setenv("TARGET_PORTAL_URL", "http://127.0.0.1:4000")
        monkeypatch.setenv("TARGET_SITE_DOMAIN", "127.0.0.1")
        console_mod.console_state.active_target_url = None
        console_mod.console_state.active_device_session_id = None

        ng_transport = httpx.ASGITransport(app=ng_app)
        portal_transport = httpx.ASGITransport(app=portal_mod.app)
        orig_async_client = httpx.AsyncClient

        class _RouteClient:
            def __init__(self, *args, **kwargs):
                self._ng = orig_async_client(*args, **{**kwargs, "transport": ng_transport})
                self._portal = orig_async_client(*args, **{**kwargs, "transport": portal_transport})

            async def __aenter__(self):
                await self._ng.__aenter__()
                await self._portal.__aenter__()
                return self

            async def __aexit__(self, *exc):
                await self._ng.__aexit__(*exc)
                await self._portal.__aexit__(*exc)

            def _pick(self, url: str):
                return self._portal if ":4000" in str(url) else self._ng

            async def get(self, url, *args, **kwargs):
                return await self._pick(url).get(url, *args, **kwargs)

            async def post(self, url, *args, **kwargs):
                return await self._pick(url).post(url, *args, **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", _RouteClient)
        import app.onboarding.lab_router as lab_router_mod
        import app.defense.router as defense_router_mod
        monkeypatch.setattr(lab_router_mod.httpx, "AsyncClient", _RouteClient)
        monkeypatch.setattr(defense_router_mod.httpx, "AsyncClient", _RouteClient)
        monkeypatch.setattr(portal_mod.portal_state.ng_client, "last_real_fingerprint", None)
        monkeypatch.setattr(portal_mod.portal_state.ng_client, "last_decoy_fingerprint", None)

        with TestClient(console_mod.app) as c_client, TestClient(portal_mod.app), TestClient(ng_app) as ng_client:
            # 1. Connect displays zero upfront schemas/data, connects terminal cleanly
            conn_res = c_client.post("/api/console/connect", json={"target_url": "http://127.0.0.1:4000"})
            assert conn_res.status_code == 200, conn_res.text
            conn_body = conn_res.json()
            assert conn_body["connected"] is True
            assert conn_body["terminal"]["connected"] is True
            assert "schemas" not in conn_body
            assert "telemetry" not in conn_body
            assert "decoy_database" not in conn_body

            # 2. Execute queries across severities -> hits isolated decoy only, creates unauthorized alerts in NexusGuard
            assert ng_client.post(
                "/api/auth/login",
                json={"email": "lab-e2e@nexusguard.local", "password": "LabPassword!2026"},
            ).status_code == 200

            for sid in ("low_discovery_probe", "high_repeated_schema_access", "critical_decoy_salary_access"):
                r = c_client.post(f"/api/console/scenarios/{sid}/run")
                assert r.status_code == 200, r.text
                rb = r.json()
                assert rb["blocked"] is False
                # Attacker sees zero internal decoy schema names, banners, or real production rows
                assert "nexusguard" not in str(rb["data"]).lower()
                assert "decoy_only" not in str(rb["data"]).lower()
                assert "Jordan Alvarez" not in str(rb)

            events = ng_client.get(f"/api/events?site_id={site.id}").json()["items"]
            assert len(events) == 3
            assert all(ev["is_authorized_test"] is False for ev in events)
            assert {ev["severity"] for ev in events} == {"LOW", "HIGH", "CRITICAL"}

            # 3. Admin clicks Block IP & Revoke Session in NexusGuard -> hacker blocked IMMEDIATELY
            latest_ev = events[0]
            contain_res = ng_client.post(
                "/api/defense/contain-threat",
                json={
                    "site_id": site.id,
                    "event_id": latest_ev["id"],
                    "source_ip": latest_ev["source_ip"],
                    "device_session_id": conn_body["terminal"]["device_session_id"],
                },
            )
            assert contain_res.status_code == 200
            assert contain_res.json()["containment_verified"] is True

            # Immediate rejection on follow-up query, session rotation, and reconnect from blocked IP
            r_blocked = c_client.post("/api/console/scenarios/low_discovery_probe/run")
            assert r_blocked.status_code == 200
            assert r_blocked.json()["blocked"] is True
            assert r_blocked.json()["http_status"] == 403

            assert c_client.post("/api/console/session/new").status_code == 403
            assert c_client.post("/api/console/connect", json={"target_url": "http://127.0.0.1:4000"}).status_code == 403
    finally:
        ng_app.dependency_overrides.clear()
        db.close()


def test_vercel_api_index_rewrite_restores_console_root_and_api_paths():
    import importlib.util
    from pathlib import Path

    v_spec = importlib.util.spec_from_file_location(
        "ac_vercel_index", Path(__file__).resolve().parent / "api" / "index.py"
    )
    assert v_spec and v_spec.loader
    v_mod = importlib.util.module_from_spec(v_spec)
    v_spec.loader.exec_module(v_mod)
    vercel_app = v_mod.app

    with TestClient(vercel_app) as client:
        home_res = client.get("/api/index?__ng_path=/")
        assert home_res.status_code == 200
        assert "BLACKSHELL" in home_res.text

        health_res = client.get("/api/index?__ng_path=/health")
        assert health_res.status_code == 200
        assert health_res.json()["service"] == "BLACKSHELL Console"

        status_res = client.get("/api/index?__ng_path=/api/console/target-status")
        assert status_res.status_code == 200
        assert status_res.json()["requires_target_prompt"] is True

        assert client.get("/api/index?__ng_path=/nonexistent-route").status_code == 404


def test_placeholder_api_key_rejected_cleanly(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "<SAME_NG_LIVE_KEY_AS_EMPLOYEE_PORTAL>")
    monkeypatch.setenv("TARGET_PORTAL_URL", "https://<your-employee-portal.vercel.app>")
    console_mod.console_state.active_target_url = None
    console_mod.console_state.active_device_session_id = None

    with TestClient(console_mod.app) as client:
        health = client.get("/health").json()
        assert health["key_configured"] is False
        assert health["backend_configured"] is True

        status = client.get("/api/console/target-status").json()
        assert status["suggested_target_url"] == "https://nexus-guard-emp.vercel.app"

        res = client.post("/api/console/connect", json={"target_url": "https://nexus-guard-emp.vercel.app"})
        assert res.status_code == 503
        assert "placeholder" in res.json()["detail"].lower()

        html = client.get("/").text
        for state_text in (
            "Checking target",
            "Authentication required",
            "Integration unsupported",
            "Connection failed",
            "Target verified",
        ):
            assert state_text in html


def test_attack_console_forwards_attachment_states_on_401_and_422(monkeypatch):
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "ng_live_valid_console_key_1234")
    monkeypatch.setenv("NEXUSGUARD_BACKEND_URL", "http://127.0.0.1:49998")

    class _FakeBackendResp:
        def __init__(self, status_code, detail, state_hdr):
            self.status_code = status_code
            self._detail = detail
            self.content = b"{}"
            self.headers = {"x-nexusguard-attachment-state": state_hdr}

        def json(self):
            return {"detail": self._detail}

    def _mock_client(resp_obj):
        class _C:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def get(self, *args, **kwargs):
                return _FakeBackendResp(200, "ok", "target_verified")

            async def post(self, *args, **kwargs):
                return resp_obj

        return _C

    with TestClient(console_mod.app) as client:
        monkeypatch.setattr(
            console_mod.httpx,
            "AsyncClient",
            _mock_client(_FakeBackendResp(401, "Target capability 401", "authentication_required")),
        )
        r401 = client.post("/api/console/connect", json={"target_url": "https://nexus-guard-emp.vercel.app"})
        assert r401.status_code == 401
        assert r401.headers.get("X-Attachment-State") == "authentication_required"

        monkeypatch.setattr(
            console_mod.httpx,
            "AsyncClient",
            _mock_client(_FakeBackendResp(422, "Unsupported target", "integration_unsupported")),
        )
        r422 = client.post("/api/console/connect", json={"target_url": "https://nexus-guard-emp.vercel.app"})
        assert r422.status_code == 422
        assert r422.headers.get("X-Attachment-State") == "integration_unsupported"

        class _TargetsResp:
            status_code = 200
            content = b"{}"
            headers = {}

            def json(self):
                return {
                    "tenant_id": 1,
                    "targets": [
                        {
                            "id": 3,
                            "name": "Employee Portal",
                            "url": "https://nexus-guard-emp.vercel.app",
                            "domain": "nexus-guard-emp.vercel.app",
                            "verified_for_lab": True,
                            "integration_ready": True,
                            "health_status": "Healthy",
                        }
                    ],
                }

        class _TargetsClient:
            def __init__(self, *args, **kwargs): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *args): return False
            async def get(self, url, *args, **kwargs):
                assert url.endswith("/api/lab/targets")
                return _TargetsResp()

        monkeypatch.setattr(console_mod.httpx, "AsyncClient", _TargetsClient)
        t_res = client.get("/api/console/targets")
        assert t_res.status_code == 200
        assert t_res.json()["targets"][0]["domain"] == "nexus-guard-emp.vercel.app"

        st_res = client.get("/api/console/target-status")
        assert st_res.status_code == 200
        assert len(st_res.json()["registered_targets"]) == 1

        # Verify dynamic IP observation and zero static 198.51.100.77 fallback
        assert st_res.json()["source_ip"] is None
        assert st_res.json()["ip_type"] == "unknown"
        st_with_ip = client.get(
            "/api/console/target-status",
            headers={"X-Forwarded-For": "8.8.8.8"},
        )
        assert st_with_ip.status_code == 200
        assert st_with_ip.json()["source_ip"] == "8.8.8.8"
        assert st_with_ip.json()["ip_type"] == "public"
        html = client.get("/").text
        assert "198.51.100.77" not in html
        assert "blackshell_device_id" in html
