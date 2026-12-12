"""Focused tests for the standalone Employee Portal, Decoy Engine, Containment Verification, and Scoped Reset."""

import hashlib
import hmac
import importlib.util
from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient

PORTAL_DIR = Path(__file__).resolve().parent
BACKEND_DIR = PORTAL_DIR.parent / "backend"
for p in (PORTAL_DIR, BACKEND_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from decoy_engine import build_isolated_decoy_database, scan_real_database_metadata
from portal_db import init_portal_state_db, init_real_employee_database

_spec = importlib.util.spec_from_file_location("employee_portal_app", PORTAL_DIR / "app.py")
portal_app_mod = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(portal_app_mod)


def _sign(
    api_key: str,
    domain: str,
    nonce: str,
    *,
    method: str = "GET",
    path: str = "/",
    payload=None,
    timestamp: str | None = None,
) -> tuple[dict, bytes]:
    import json as _json

    secret = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    ts = timestamp if timestamp is not None else str(int(time.time()))
    body_bytes = (
        _json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if payload is not None
        else b""
    )
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    msg = (
        f"{ts}.{nonce}.{domain.strip().lower()}.{method.strip().upper()}.{path}.{body_hash}"
    ).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return (
        {
            "Content-Type": "application/json",
            "X-NexusGuard-Test-Timestamp": ts,
            "X-NexusGuard-Test-Nonce": nonce,
            "X-NexusGuard-Test-Signature": sig,
            "X-NexusGuard-Test-Sig-Version": "v2",
            "X-NexusGuard-Site-Domain": domain,
        },
        body_bytes,
    )


def test_employee_portal_auth_separation_and_decoy_isolation(tmp_path, monkeypatch):
    real_db = tmp_path / "emp_real.db"
    decoy_db = tmp_path / "emp_decoy.db"
    state_db = tmp_path / "emp_state.db"

    monkeypatch.setattr(portal_app_mod, "REAL_DB_PATH", real_db)
    monkeypatch.setattr(portal_app_mod, "DECOY_DB_PATH", decoy_db)
    monkeypatch.setattr(portal_app_mod, "AUTH_STATE_DB_PATH", state_db)
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "ng_live_test_secret_123456")
    monkeypatch.setenv("NEXUSGUARD_SITE_DOMAIN", "127.0.0.1")
    monkeypatch.delenv("NEXUSGUARD_INGEST_URL", raising=False)

    init_real_employee_database(real_db, force_recreate=True)
    init_portal_state_db(state_db)
    real_meta = scan_real_database_metadata(sqlite_path=real_db)
    decoy_meta = build_isolated_decoy_database(real_metadata=real_meta, decoy_db_path=decoy_db)

    assert {t["table_name"] for t in real_meta["schemas"][0]["tables"]} == {
        "departments",
        "employees",
        "salaries",
        "payroll_runs",
    }
    assert {t["table_name"] for t in decoy_meta["schemas"][0]["tables"]} == {
        "departments",
        "employees",
        "salaries",
        "payroll_runs",
    }

    with TestClient(portal_app_mod.app) as client:
        # 1. Employee portal homepage contains zero attack/terminal/decoy controls
        home_html = client.get("/").text.lower()
        assert "northstar people portal" in home_html
        for forbidden in ("attack console", "terminal", "decoy", "sql injection", "exploit"):
            assert forbidden not in home_html

        # 2. Protected employee & salary APIs reject unauthenticated callers
        assert client.get("/api/portal/employees").status_code == 401
        assert client.get("/api/portal/payroll").status_code == 401

        # 3. Employee login sees ONLY their own salary, cannot view payroll runs
        emp_login = client.post(
            "/api/portal/login",
            json={"email": "alex.chen@northstar-demo.invalid", "password": "DemoEmpPass!2026"},
        )
        assert emp_login.status_code == 200
        emp_rows = client.get("/api/portal/employees").json()["items"]
        alex = next(r for r in emp_rows if r["email"] == "alex.chen@northstar-demo.invalid")
        jordan = next(r for r in emp_rows if r["email"] == "jordan.alvarez@northstar-demo.invalid")
        assert alex["base_salary_usd"] == 210000
        assert jordan["base_salary_usd"] is None
        assert client.get("/api/portal/payroll").status_code == 403

        # 4. HR Admin login sees all synthetic salaries + payroll runs (also works under /demo prefix)
        hr_login = client.post(
            "/demo/api/portal/login",
            json={"email": "hr.manager@northstar-demo.invalid", "password": "DemoHRPass!2026"},
        )
        assert hr_login.status_code == 200
        assert "Northstar People Portal" in client.get("/demo/").text
        hr_rows = client.get("/demo/api/portal/employees").json()["items"]
        assert all(r["base_salary_usd"] is not None for r in hr_rows)
        assert len(client.get("/api/portal/payroll").json()["items"]) == 3

        # 5. Replay / unsigned scenario request rejected
        assert (
            client.post(
                "/api/nexusguard/scenarios/execute",
                json={"scenario_id": "low_discovery_probe", "site_domain": "127.0.0.1"},
            ).status_code
            == 401
        )

        # 6. Decoy scenario returns ONLY fabricated decoy records (never real employees!)
        decoy_payload = {"scenario_id": "critical_decoy_salary_access", "site_domain": "127.0.0.1"}
        decoy_hdrs, decoy_body_bytes = _sign(
            "ng_live_test_secret_123456",
            "127.0.0.1",
            "nonce-1",
            method="POST",
            path="/api/nexusguard/scenarios/execute",
            payload=decoy_payload,
        )
        decoy_res = client.post(
            "/api/nexusguard/scenarios/execute",
            headers=decoy_hdrs,
            content=decoy_body_bytes,
        )
        assert decoy_res.status_code == 200
        decoy_body = decoy_res.json()
        assert decoy_body["is_decoy"] is True
        assert decoy_body["records"]
        serialized = str(decoy_body)
        assert "Jordan Alvarez" not in serialized
        assert "Alex Chen" not in serialized
        assert "decoy-trap.invalid" in serialized

        # 7. Arbitrary scenario ID rejected
        bad_payload = {"scenario_id": "arbitrary_drop_table", "site_domain": "127.0.0.1"}
        bad_hdrs, bad_body_bytes = _sign(
            "ng_live_test_secret_123456",
            "127.0.0.1",
            "nonce-2",
            method="POST",
            path="/api/nexusguard/scenarios/execute",
            payload=bad_payload,
        )
        bad_sc = client.post(
            "/api/nexusguard/scenarios/execute",
            headers=bad_hdrs,
            content=bad_body_bytes,
        )
        assert bad_sc.status_code == 400


def test_full_end_to_end_nexusguard_containment_and_reset(tmp_path, monkeypatch):
    import httpx
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.auth.models import AuthBase
    import app.onboarding.models  # noqa: F401
    from app.auth.service import AuthService
    from app.compat.database import get_db
    from app.deception.models import DecoyDeployment as DeceptionBase
    from app.defense import router as defense_router
    from app.main import app as ng_app
    from app.onboarding import router as onboarding_router
    from app.onboarding.service import OnboardingService, ingest_rate_limiter
    from app.schema_intelligence.models import Base as SchemaBase
    from app.security_events.models import Base as SecurityBase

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
            email="phase2-verifier@nexusguard.local",
            password="Phase2Password123!",
            full_name="Phase 2 Verifier",
            tenant_slug="phase2-tenant",
            tenant_name="Phase 2 Tenant",
        )
        onb = OnboardingService(db)
        site = onb.create_site(
            tenant_id=user.tenant_id,
            user_id=user.id,
            name="Employee Portal Demo",
            url="http://127.0.0.1:4000",
            runtime="python-fastapi",
        )
        _, api_key = onb.issue_api_key(site, user_id=user.id)
        onb.authorize_schema_scan(site, user_id=user.id, authorized=True, scan_interval_seconds=60)

        real_db = tmp_path / "e2e_real.db"
        decoy_db = tmp_path / "e2e_decoy.db"
        state_db = tmp_path / "e2e_state.db"
        monkeypatch.setattr(portal_app_mod, "REAL_DB_PATH", real_db)
        monkeypatch.setattr(portal_app_mod, "DECOY_DB_PATH", decoy_db)
        monkeypatch.setattr(portal_app_mod, "AUTH_STATE_DB_PATH", state_db)
        monkeypatch.setenv("NEXUSGUARD_API_KEY", api_key)
        monkeypatch.setenv("NEXUSGUARD_INGEST_URL", "http://127.0.0.1:8000")
        monkeypatch.setenv("NEXUSGUARD_SITE_DOMAIN", "127.0.0.1")

        # Route outbound httpx requests by destination port (8000 -> NexusGuard ASGI, 4000 -> Employee Portal ASGI)
        ng_transport = httpx.ASGITransport(app=ng_app)
        portal_transport = httpx.ASGITransport(app=portal_app_mod.app)
        orig_async_client = httpx.AsyncClient

        class _DispatchClient:
            def __init__(self, *args, **kwargs):
                self._args = args
                self._kwargs = dict(kwargs)
                self._ng = orig_async_client(*args, **{**self._kwargs, "transport": ng_transport})
                self._portal = orig_async_client(*args, **{**self._kwargs, "transport": portal_transport})

            async def __aenter__(self):
                await self._ng.__aenter__()
                await self._portal.__aenter__()
                return self

            async def __aexit__(self, *exc):
                await self._ng.__aexit__(*exc)
                await self._portal.__aexit__(*exc)

            def _pick(self, url: str):
                return self._portal if ":4000" in str(url) else self._ng

            async def post(self, url, *args, **kwargs):
                return await self._pick(url).post(url, *args, **kwargs)

            async def get(self, url, *args, **kwargs):
                return await self._pick(url).get(url, *args, **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", _DispatchClient)
        monkeypatch.setattr(portal_app_mod.portal_state.ng_client, "last_real_fingerprint", None)
        monkeypatch.setattr(portal_app_mod.portal_state.ng_client, "last_decoy_fingerprint", None)

        with TestClient(portal_app_mod.app) as p_client, TestClient(ng_app) as ng_client:
            assert (
                ng_client.post(
                    "/api/auth/login",
                    json={"email": "phase2-verifier@nexusguard.local", "password": "Phase2Password123!"},
                ).status_code
                == 200
            )

            # 1. Both real and decoy schemas synced without any row data
            schema_resp = ng_client.get(f"/api/sites/{site.id}/database-schema").json()
            assert schema_resp["real_snapshot"] is not None
            assert schema_resp["decoy_snapshot"] is not None
            assert schema_resp["real_snapshot"]["schema_kind"] == "real"
            assert schema_resp["decoy_snapshot"]["schema_kind"] == "decoy"
            assert "Jordan Alvarez" not in str(schema_resp)

            # 2. Issue lab session on portal and execute Critical Decoy Access scenario
            sess_payload = {"site_domain": "127.0.0.1", "source_ip": "198.51.100.77"}
            sess_hdrs, sess_body = _sign(
                api_key,
                "127.0.0.1",
                "sess-nonce-1",
                method="POST",
                path="/api/nexusguard/lab-session",
                payload=sess_payload,
            )
            sess_res = p_client.post(
                "/api/nexusguard/lab-session",
                headers=sess_hdrs,
                content=sess_body,
            )
            assert sess_res.status_code == 200
            device_session_id = sess_res.json()["device_session_id"]

            sc1_payload = {
                "scenario_id": "critical_decoy_salary_access",
                "site_domain": "127.0.0.1",
                "device_session_id": device_session_id,
                "source_ip": "198.51.100.77",
            }
            sc1_hdrs, sc1_body = _sign(
                api_key,
                "127.0.0.1",
                "sc-nonce-1",
                method="POST",
                path="/api/nexusguard/scenarios/execute",
                payload=sc1_payload,
            )
            sc_res = p_client.post(
                "/api/nexusguard/scenarios/execute",
                headers=sc1_hdrs,
                content=sc1_body,
            )
            assert sc_res.status_code == 200
            assert sc_res.json()["nexusguard_delivery"]["accepted"] is True

            events_list = ng_client.get(f"/api/events?site_id={site.id}").json()["items"]
            assert len(events_list) == 1
            ev = events_list[0]
            assert ev["event_type"] == "DECOY_ACCESS"
            assert ev["severity"] == "CRITICAL"
            assert ev["device_session_id"] == device_session_id
            assert ev["source_ip"] == "198.51.100.77"

            # 3. Contain threat -> enforces on portal & verifies follow-up rejection BEFORE confirming
            contain_res = ng_client.post(
                "/api/defense/contain-threat",
                json={
                    "site_id": site.id,
                    "event_id": ev["id"],
                    "source_ip": "198.51.100.77",
                    "device_session_id": device_session_id,
                },
            )
            assert contain_res.status_code == 200
            c_body = contain_res.json()
            assert c_body["containment_verified"] is True
            assert c_body["session_revoked"] is True
            assert c_body["containment_scope"] == "application_level"
            assert "Threat contained" in c_body["message"]

            # 4. Follow-up scenario execution with revoked session/blocked IP is rejected with 403!
            f_payload = {
                "scenario_id": "low_discovery_probe",
                "site_domain": "127.0.0.1",
                "device_session_id": device_session_id,
                "source_ip": "198.51.100.77",
            }
            f_hdrs, f_body = _sign(
                api_key,
                "127.0.0.1",
                "sc-nonce-2",
                method="POST",
                path="/api/nexusguard/scenarios/execute",
                payload=f_payload,
            )
            followup = p_client.post(
                "/api/nexusguard/scenarios/execute",
                headers=f_hdrs,
                content=f_body,
            )
            assert followup.status_code == 403

            # 5. Scoped attack-data reset clears test events/blocks/sessions while preserving real employee records & schemas
            reset_res = ng_client.post(
                f"/api/sites/{site.id}/reset-attack-data",
                json={"confirm_domain": "127.0.0.1"},
            )
            assert reset_res.status_code == 200
            assert reset_res.json()["nexusguard_reset"]["deleted_events"] == 1
            assert reset_res.json()["nexusguard_reset"]["deleted_test_blocks"] == 1
            assert ng_client.get(f"/api/events?site_id={site.id}").json()["total"] == 0
            assert ng_client.get(f"/api/sites/{site.id}/database-schema").json()["real_snapshot"] is not None

            # Real employee records untouched!
            assert (
                p_client.post(
                    "/api/portal/login",
                    json={"email": "hr.manager@northstar-demo.invalid", "password": "DemoHRPass!2026"},
                ).status_code
                == 200
            )
            assert len(p_client.get("/api/portal/employees").json()["items"]) == 4
    finally:
        ng_app.dependency_overrides.clear()
        db.close()


def test_decoy_probe_paths_and_auth_anomaly_middleware_nonblocking(tmp_path, monkeypatch):
    real_db = tmp_path / "emp_probe_real.db"
    decoy_db = tmp_path / "emp_probe_decoy.db"
    state_db = tmp_path / "emp_probe_state.db"

    monkeypatch.setattr(portal_app_mod, "REAL_DB_PATH", real_db)
    monkeypatch.setattr(portal_app_mod, "DECOY_DB_PATH", decoy_db)
    monkeypatch.setattr(portal_app_mod, "AUTH_STATE_DB_PATH", state_db)
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "ng_live_test_probe_secret_123456")
    monkeypatch.setenv("NEXUSGUARD_INGEST_URL", "http://localhost:5173")
    monkeypatch.setenv("NEXUSGUARD_SITE_DOMAIN", "127.0.0.1")

    init_real_employee_database(real_db, force_recreate=True)
    init_portal_state_db(state_db)
    real_meta = scan_real_database_metadata(sqlite_path=real_db)
    build_isolated_decoy_database(real_metadata=real_meta, decoy_db_path=decoy_db)

    captured = []

    async def _fake_heartbeat(runtime_status: str = "ok"):
        return {"ok": True, "status": "Connected"}

    async def _fake_report_event(**kwargs):
        captured.append(kwargs)
        return {"accepted": True}

    monkeypatch.setattr(portal_app_mod.portal_state.ng_client, "send_heartbeat", _fake_heartbeat)
    monkeypatch.setattr(portal_app_mod.portal_state.ng_client, "report_security_event", _fake_report_event)

    portal_app_mod.portal_state.failed_login_attempts.clear()

    with TestClient(portal_app_mod.app) as client:
        # Normal employee portal homepage, unauthenticated session probe (/me), and single failed login do NOT trigger false threats
        assert client.get("/").status_code == 200
        assert client.get("/api/portal/me").status_code == 401
        assert (
            client.post(
                "/api/portal/login",
                json={"email": "nobody@northstar-demo.invalid", "password": "wrongpassword"},
            ).status_code
            == 401
        )
        assert len(captured) == 0

        # Valid employee login and normal employee directory browsing do NOT trigger threats
        assert (
            client.post(
                "/api/portal/login",
                json={"email": "alex.chen@northstar-demo.invalid", "password": "DemoEmpPass!2026"},
            ).status_code
            == 200
        )
        assert client.get("/api/portal/employees").status_code == 200
        assert client.get("/api/portal/departments").status_code == 200
        assert client.post("/api/portal/logout").status_code == 200
        assert len(captured) == 0

        # Decoy probe paths and direct unauthorized data-API probes ARE detected
        for probe_path in ("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin", "/admin/backup.sql"):
            resp = client.get(probe_path)
            assert resp.status_code == 404

        assert client.get("/api/portal/employees").status_code == 401
        assert client.get("/api/portal/payroll").status_code == 401

    decoy_events = [e for e in captured if e["event_type"] == "DECOY_ACCESS"]
    auth_events = [e for e in captured if e["event_type"] == "AUTHENTICATION_ANOMALY"]
    assert len(decoy_events) == 5
    assert all(e["severity"] == "CRITICAL" and e["status_code"] == 404 for e in decoy_events)
    assert len(auth_events) == 2
    assert all(e["severity"] == "MEDIUM" and e["status_code"] == 401 for e in auth_events)


def test_vercel_api_index_rewrite_restores_portal_root_and_api_paths(tmp_path, monkeypatch):
    import importlib.util
    import sys

    v_spec = importlib.util.spec_from_file_location("emp_vercel_index", PORTAL_DIR / "api" / "index.py")
    assert v_spec and v_spec.loader
    v_mod = importlib.util.module_from_spec(v_spec)
    v_spec.loader.exec_module(v_mod)
    vercel_app = v_mod.app

    ep_mod = sys.modules["employee_portal_server"]
    monkeypatch.setattr(ep_mod, "REAL_DB_PATH", tmp_path / "v_real.db")
    monkeypatch.setattr(ep_mod, "DECOY_DB_PATH", tmp_path / "v_decoy.db")
    monkeypatch.setattr(ep_mod, "AUTH_STATE_DB_PATH", tmp_path / "v_state.db")
    monkeypatch.setenv("NEXUSGUARD_VERIFICATION_TOKEN", "verify-tok-123")

    assert vercel_app.title == "Northstar Employee & Compensation Portal"

    with TestClient(vercel_app) as client:
        home_res = client.get("/api/index?__ng_path=/")
        assert home_res.status_code == 200
        assert "Northstar People Portal" in home_res.text

        health_res = client.get("/api/index?__ng_path=/health")
        assert health_res.status_code == 200
        assert health_res.json()["service"] == "Northstar Employee Portal"

        verify_res = client.get("/api/index?__ng_path=/.well-known/nexusguard-verification.txt")
        assert verify_res.status_code == 200
        assert "nexusguard-verify=verify-tok-123" in verify_res.text

        login_res = client.post(
            "/api/index?__ng_path=/api/portal/login",
            json={"email": "alex.chen@northstar-demo.invalid", "password": "DemoEmpPass!2026"},
        )
        assert login_res.status_code == 200

        emp_res = client.get("/api/index?__ng_path=/api/portal/employees")
        assert emp_res.status_code == 200
        assert len(emp_res.json()["items"]) > 0

        # Nonexistent routes must still return genuine 404
        assert client.get("/api/index?__ng_path=/nonexistent-route").status_code == 404


def test_placeholder_credentials_and_tokens_rejected(monkeypatch):
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "<YOUR_NG_LIVE_KEY_FROM_SOC_ONBOARDING>")
    monkeypatch.setenv("NEXUSGUARD_INGEST_URL", "https://nexusguard-1.onrender.com")
    monkeypatch.setenv("NEXUSGUARD_SITE_DOMAIN", "<your-employee-portal.vercel.app>")
    monkeypatch.setenv("NEXUSGUARD_VERIFICATION_TOKEN", "<YOUR_VERIFICATION_TOKEN_FROM_SOC_ONBOARDING>")

    client_obj = portal_app_mod.EmployeePortalNexusGuardClient()
    assert client_obj.api_key == ""
    assert client_obj.site_domain == ""
    assert client_obj.is_configured() is False

    with TestClient(portal_app_mod.app) as client:
        assert client.get("/.well-known/nexusguard-verification.txt").status_code == 404
        health = client.get("/health").json()
        assert health["nexusguard_configured"] is False
        assert health["integration_version"] == "2.0.0"

        cap_unconfigured = client.get("/api/nexusguard/capabilities")
        assert cap_unconfigured.status_code == 401
        assert cap_unconfigured.headers.get("X-NexusGuard-Auth-Code") == "INTEGRATION_NOT_CONFIGURED"

        # Now configure valid quoted URL/key values to verify normalization + domain-mismatch + signature errors
        monkeypatch.setenv("NEXUSGUARD_API_KEY", '"ng_live_cap_check_secret_9876"')
        monkeypatch.setenv("NEXUSGUARD_SITE_DOMAIN", "https://nexus-guard-emp.vercel.app/")
        assert portal_app_mod.portal_state.ng_client.site_domain == "nexus-guard-emp.vercel.app"

        missing_hdr = client.get("/api/nexusguard/capabilities")
        assert missing_hdr.status_code == 401
        assert missing_hdr.headers.get("X-NexusGuard-Auth-Code") == "MISSING_SIGNATURE"

        bad_fmt_hdr = client.get(
            "/api/nexusguard/capabilities",
            headers={
                "X-NexusGuard-Test-Timestamp": "not-an-int",
                "X-NexusGuard-Test-Nonce": "fmt-1",
                "X-NexusGuard-Test-Signature": "deadbeef",
                "X-NexusGuard-Test-Sig-Version": "v2",
                "X-NexusGuard-Site-Domain": "nexus-guard-emp.vercel.app",
            },
        )
        assert bad_fmt_hdr.status_code == 401
        assert bad_fmt_hdr.headers.get("X-NexusGuard-Auth-Code") == "INVALID_REQUEST_FORMAT"

        expired_hdrs, _ = _sign(
            "ng_live_cap_check_secret_9876",
            "nexus-guard-emp.vercel.app",
            "nonce-expired",
            method="GET",
            path="/api/nexusguard/capabilities",
            timestamp=str(int(time.time()) - 300),
        )
        expired_res = client.get("/api/nexusguard/capabilities", headers=expired_hdrs)
        assert expired_res.status_code == 401
        assert expired_res.headers.get("X-NexusGuard-Auth-Code") == "EXPIRED_TIMESTAMP"

        wrong_key_hdrs, _ = _sign(
            "ng_live_wrong_key_secret_0000",
            "nexus-guard-emp.vercel.app",
            "nonce-wrong-key",
            method="GET",
            path="/api/nexusguard/capabilities",
        )
        wrong_key_res = client.get("/api/nexusguard/capabilities", headers=wrong_key_hdrs)
        assert wrong_key_res.status_code == 401
        assert wrong_key_res.headers.get("X-NexusGuard-Auth-Code") == "INVALID_SIGNATURE"

        wrong_domain_hdrs, _ = _sign(
            "ng_live_cap_check_secret_9876",
            "wrong-domain.vercel.app",
            "nonce-wrong-domain",
            method="GET",
            path="/api/nexusguard/capabilities",
        )
        wrong_domain = client.get("/api/nexusguard/capabilities", headers=wrong_domain_hdrs)
        assert wrong_domain.status_code == 401
        assert wrong_domain.headers.get("X-NexusGuard-Auth-Code") == "SITE_DOMAIN_MISMATCH"

        valid_hdrs, _ = _sign(
            "ng_live_cap_check_secret_9876",
            "nexus-guard-emp.vercel.app",
            "nonce-valid-cap",
            method="GET",
            path="/api/nexusguard/capabilities",
        )
        valid_cap = client.get("/api/nexusguard/capabilities", headers=valid_hdrs)
        assert valid_cap.status_code == 200
        cap_json = valid_cap.json()
        assert cap_json["ready"] is True
        assert cap_json["integration_version"] == "2.0.0"
        assert cap_json["os_shell_access"] is False

        # Replayed nonce rejected
        replay_res = client.get("/api/nexusguard/capabilities", headers=valid_hdrs)
        assert replay_res.status_code == 401
        assert replay_res.headers.get("X-NexusGuard-Auth-Code") == "REPLAY_NONCE_REJECTED"

        # Modified request body rejected with INVALID_SIGNATURE
        tamper_payload = {"site_domain": "nexus-guard-emp.vercel.app", "source_ip": "198.51.100.77"}
        tamper_hdrs, _ = _sign(
            "ng_live_cap_check_secret_9876",
            "nexus-guard-emp.vercel.app",
            "nonce-tamper-body",
            method="POST",
            path="/api/nexusguard/lab-session",
            payload=tamper_payload,
        )
        tamper_res = client.post(
            "/api/nexusguard/lab-session",
            headers=tamper_hdrs,
            json={"site_domain": "nexus-guard-emp.vercel.app", "source_ip": "198.51.100.99"},
        )
        assert tamper_res.status_code == 401
        assert tamper_res.headers.get("X-NexusGuard-Auth-Code") == "INVALID_SIGNATURE"


def test_dynamic_ip_and_browser_device_uuid_tracking(tmp_path, monkeypatch):
    """Employee portal tracks proxy-verified public/private IP and browser UUID without static fallbacks."""
    import uuid
    from portal_db import init_portal_state_db, init_real_employee_database

    real_db = tmp_path / "dyn_real.db"
    state_db = tmp_path / "dyn_state.db"
    monkeypatch.setattr(portal_app_mod, "REAL_DB_PATH", real_db)
    monkeypatch.setattr(portal_app_mod, "AUTH_STATE_DB_PATH", state_db)
    init_real_employee_database(real_db, force_recreate=True)
    init_portal_state_db(state_db)

    recorded_device_calls = []

    async def _fake_register(self, **kwargs):
        recorded_device_calls.append(("register", kwargs))
        return {"ok": True}

    async def _fake_heartbeat(self, **kwargs):
        recorded_device_calls.append(("heartbeat", kwargs))
        return {"ok": True}

    monkeypatch.setattr(portal_app_mod.portal_state.ng_client, "is_configured", lambda: True)
    monkeypatch.setattr(portal_app_mod.portal_state.ng_client.__class__, "register_device", _fake_register)
    monkeypatch.setattr(portal_app_mod.portal_state.ng_client.__class__, "send_device_heartbeat", _fake_heartbeat)

    with TestClient(portal_app_mod.app) as client:
        html = client.get("/").text
        assert "ng_emp_device_id" in html
        assert "clientIdentityBadge" in html

        dev_uuid = str(uuid.uuid4())
        login_res = client.post(
            "/api/portal/login",
            headers={"X-Forwarded-For": "8.8.8.8", "X-Device-Id": dev_uuid},
            json={"email": "hr.manager@northstar-demo.invalid", "password": "DemoHRPass!2026"},
        )
        assert login_res.status_code == 200
        login_body = login_res.json()
        assert login_body["observed_ip"] == "8.8.8.8"
        assert login_body["ip_type"] == "public"
        assert login_body["device_id"] == dev_uuid

        # Unauthenticated heartbeat rejected
        assert portal_app_mod._sanitize_device_id(dev_uuid) == dev_uuid
        assert TestClient(portal_app_mod.app).post("/api/portal/device-heartbeat", json={"device_id": dev_uuid}).status_code == 401

        # Missing proxy header does NOT fall back to 127.0.0.1 under testclient
        me_no_ip = client.get("/api/portal/me", headers={"X-Device-Id": dev_uuid})
        assert me_no_ip.status_code == 200
        assert me_no_ip.json()["observed_ip"] is None
        assert me_no_ip.json()["ip_type"] == "unknown"

        # Authenticated device heartbeat forwards updated IPv6 address
        hb_res = client.post(
            "/api/portal/device-heartbeat",
            headers={"X-Forwarded-For": "2001:4860:4860::8888", "X-Device-Id": dev_uuid},
            json={"device_id": dev_uuid},
        )
        assert hb_res.status_code == 200
        assert hb_res.json()["observed_ip"] == "2001:4860:4860::8888"
        assert hb_res.json()["ip_type"] == "public"
        assert hb_res.json()["heartbeat_forwarded"] is True
        assert any(call[0] == "register" and call[1]["observed_ip"] == "8.8.8.8" for call in recorded_device_calls)
        assert any(call[0] == "heartbeat" and call[1]["observed_ip"] == "2001:4860:4860::8888" for call in recorded_device_calls)


def test_serverless_cross_instance_signin_and_signout_emit_no_alerts(tmp_path, monkeypatch):
    """Normal sign-in and sign-out across ephemeral serverless /tmp instances emit zero alerts."""
    from portal_db import init_portal_state_db, init_real_employee_database

    real_db = tmp_path / "sl_real.db"
    state_db_1 = tmp_path / "sl_state_1.db"
    state_db_2 = tmp_path / "sl_state_2.db"
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "ng_live_shared_serverless_secret")
    monkeypatch.setattr(portal_app_mod, "REAL_DB_PATH", real_db)
    monkeypatch.setattr(portal_app_mod, "AUTH_STATE_DB_PATH", state_db_1)
    init_real_employee_database(real_db, force_recreate=True)
    init_portal_state_db(state_db_1)
    init_portal_state_db(state_db_2)

    captured = []

    async def _fake_report_event(**kwargs):
        captured.append(kwargs)
        return {"ok": True}

    monkeypatch.setattr(portal_app_mod.portal_state.ng_client, "is_configured", lambda: True)
    monkeypatch.setattr(portal_app_mod.portal_state.ng_client, "report_security_event", _fake_report_event)

    with TestClient(portal_app_mod.app) as client:
        login_res = client.post(
            "/api/portal/login",
            json={"email": "hr.manager@northstar-demo.invalid", "password": "DemoHRPass!2026"},
        )
        assert login_res.status_code == 200
        cookie_val = client.cookies.get("portal_session")
        assert cookie_val and cookie_val.startswith("v1.")

        # Switch to a brand new ephemeral serverless /tmp state DB (Instance #2)
        monkeypatch.setattr(portal_app_mod, "AUTH_STATE_DB_PATH", state_db_2)

        assert client.get("/api/portal/me").status_code == 200
        assert client.get("/api/portal/employees").status_code == 200
        assert client.get("/api/portal/departments").status_code == 200
        assert client.get("/api/portal/payroll").status_code == 200

        assert client.post("/api/portal/logout").status_code == 200
        assert client.get("/api/portal/me").status_code == 401
        assert len(captured) == 0


