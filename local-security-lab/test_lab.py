"""
Local-only test workflow for Local Security Lab and its NexusGuard integration.

Verifies:
1. Benign requests return normal synthetic data (never decoy records).
2. Test-attack inputs trigger lab detection rules and return synthetic decoy records.
3. Missing NexusGuard configuration reports 'NexusGuard not connected' honestly.
4. End-to-end integration against NexusGuard delivers real heartbeats & events to the
   authenticated site's event feed and updates site health status.
5. Reset restores only lab_data.db without touching NexusGuard data.
"""

import argparse
import importlib.util
from pathlib import Path
import sys

from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from reset_db import LAB_DB_PATH, reset_lab_database  # noqa: E402
from schema_scanner import scan_database_metadata  # noqa: E402

_spec = importlib.util.spec_from_file_location("lab_app_module", LAB_DIR / "app.py")
lab_app = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(lab_app)


def test_benign_vs_attack_decoy_responses(tmp_path, monkeypatch):
    temp_db = tmp_path / "test_lab.db"
    monkeypatch.setattr("reset_db.LAB_DB_PATH", temp_db)
    monkeypatch.setattr(lab_app, "LAB_DB_PATH", temp_db)
    monkeypatch.delenv("NEXUSGUARD_API_KEY", raising=False)
    monkeypatch.delenv("NEXUSGUARD_INGEST_URL", raising=False)
    reset_lab_database(temp_db)
    lab_app.lab_state.safe_mode = False
    lab_app.lab_state.recent_events = []

    with TestClient(lab_app.app) as client:
        # 1. Missing NexusGuard key -> honest 'NexusGuard not connected'
        status_res = client.get("/lab/status")
        assert status_res.status_code == 200
        assert status_res.json()["nexusguard"]["status"] == "NexusGuard not connected"

        # 2. Benign search returns normal synthetic products, not decoy admin records
        benign = client.get("/api/products/search", params={"q": "Hardware"})
        assert benign.status_code == 200
        benign_body = benign.json()
        assert benign_body["response_type"] == "normal"
        assert len(benign_body["results"]) >= 1
        assert all("synthetic_secret_marker" not in row for row in benign_body["results"])

        # 3. Benign record lookup returns product #1
        lookup_ok = client.get("/api/records/lookup", params={"table": "products", "id": "1"})
        assert lookup_ok.status_code == 200
        assert lookup_ok.json()["response_type"] == "normal"
        assert lookup_ok.json()["record"]["sku"] == "LAB-101"

        # 4. SQLi search probe returns synthetic decoy records
        sqli = client.get("/api/products/search", params={"q": "' OR 1=1 --"})
        assert sqli.status_code == 200
        sqli_body = sqli.json()
        assert sqli_body["response_type"] == "decoy_response"
        assert len(sqli_body["results"]) == 2
        assert sqli_body["results"][0]["synthetic_secret_marker"].startswith("FAKE_DECOY_")
        assert sqli_body["nexusguard_delivery"]["accepted"] is False

        # 5. Exposed decoy table lookup returns decoy records
        decoy_lookup = client.get(
            "/api/records/lookup",
            params={"table": "decoy_admin_credentials", "id": "1"},
        )
        assert decoy_lookup.status_code == 200
        assert decoy_lookup.json()["response_type"] == "decoy_response"

        # 6. Honeypot /.env returns fake env content
        env_probe = client.get("/.env")
        assert env_probe.status_code == 200
        assert "SYNTHETIC DECOY LAB ENV" in env_probe.text

        # 7. Safe mode blocks decoy lookup and parameterizes search
        client.post("/lab/safe-mode", json={"enabled": True})
        safe_sqli = client.get("/api/products/search", params={"q": "' OR 1=1 --"})
        assert safe_sqli.status_code == 200
        assert safe_sqli.json()["response_type"] == "normal"
        assert safe_sqli.json()["results"] == []
        safe_decoy = client.get(
            "/api/records/lookup",
            params={"table": "decoy_admin_credentials", "id": "1"},
        )
        assert safe_decoy.status_code == 403

        # 8. Reset restores clean lab DB and clears recent lab events
        reset_res = client.post("/lab/reset")
        assert reset_res.status_code == 200
        assert reset_res.json()["summary"]["products"] == 4
        assert client.get("/lab/status").json()["recent_events"] == []


def test_end_to_end_nexusguard_telemetry_and_reset(tmp_path, monkeypatch):
    """
    In-process end-to-end test wiring the lab's NexusGuardLabReporter to the real
    NexusGuard FastAPI app via ASGI transport (no external network required).
    """
    backend_dir = LAB_DIR.parent / "backend"
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))

    import httpx
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.auth.models import AuthBase
    import app.onboarding.models  # noqa: F401
    from app.auth.service import AuthService
    from app.compat.database import get_db
    from app.deception.models import DecoyDeployment as DeceptionBase
    from app.main import app as ng_app
    from app.onboarding.service import OnboardingService, ingest_rate_limiter
    from app.schema_intelligence.models import Base as SchemaBase
    from app.security_events.models import Base as SecurityBase

    ingest_rate_limiter.reset()
    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    AuthBase.metadata.create_all(bind=eng)
    SecurityBase.metadata.create_all(bind=eng)
    SchemaBase.metadata.create_all(bind=eng)
    DeceptionBase.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()

    def override_get_db():
        try:
            yield db
        finally:
            pass

    ng_app.dependency_overrides[get_db] = override_get_db

    try:
        user = AuthService(db).provision_user(
            email="lab-verifier@nexusguard.local",
            password="VerifierPassword123!",
            full_name="Lab Verifier",
            tenant_slug="lab-tenant",
            tenant_name="Lab Tenant",
        )
        onb = OnboardingService(db)
        site = onb.create_site(
            tenant_id=user.tenant_id,
            user_id=user.id,
            name="Local Security Lab",
            url="http://127.0.0.1:4000",
            runtime="python-fastapi",
        )
        _, api_key = onb.issue_api_key(site, user_id=user.id)

        # Route httpx requests from the lab reporter directly into NexusGuard's ASGI app
        transport = httpx.ASGITransport(app=ng_app)
        orig_async_client = httpx.AsyncClient

        def _asgi_client(*args, **kwargs):
            kwargs.setdefault("transport", transport)
            return orig_async_client(*args, **kwargs)

        monkeypatch.setattr("nexusguard_client.httpx.AsyncClient", _asgi_client)
        monkeypatch.setenv("NEXUSGUARD_API_KEY", api_key)
        monkeypatch.setenv("NEXUSGUARD_INGEST_URL", "http://127.0.0.1:8000")
        monkeypatch.setenv("NEXUSGUARD_SITE_DOMAIN", "127.0.0.1")

        temp_db = tmp_path / "e2e_lab.db"
        monkeypatch.setattr("reset_db.LAB_DB_PATH", temp_db)
        monkeypatch.setattr(lab_app, "LAB_DB_PATH", temp_db)
        reset_lab_database(temp_db)
        lab_app.lab_state.safe_mode = False
        lab_app.lab_state.recent_events = []

        with TestClient(lab_app.app) as lab_client, TestClient(ng_app) as ng_client:
            assert ng_client.post(
                "/api/auth/login",
                json={"email": "lab-verifier@nexusguard.local", "password": "VerifierPassword123!"},
            ).status_code == 200

            # Heartbeat on startup updated site status to Healthy
            site_status = ng_client.get(f"/api/sites/{site.id}/status").json()
            assert site_status["health_status"] == "Healthy"
            assert site_status["onboarding_state"] == "connected"

            # Benign request creates 0 NexusGuard events
            lab_client.get("/api/products/search", params={"q": "Hardware"})
            assert ng_client.get(f"/api/events?site_id={site.id}").json()["total"] == 0

            # Test attack triggers decoy response + real NexusGuard event
            attack_res = lab_client.get("/api/products/search", params={"q": "' OR 1=1 --"})
            assert attack_res.status_code == 200
            assert attack_res.json()["response_type"] == "decoy_response"
            assert attack_res.json()["nexusguard_delivery"]["accepted"] is True

            # Verify event appears in NexusGuard's real feed & transitions site to Under attack
            events_feed = ng_client.get(f"/api/events?site_id={site.id}").json()
            assert events_feed["total"] == 1
            assert events_feed["items"][0]["event_type"] == "DECOY_ACCESS"
            assert events_feed["items"][0]["severity"] == "CRITICAL"

            updated_site = ng_client.get(f"/api/sites/{site.id}/status").json()
            assert updated_site["health_status"] == "Under attack"

            # Resetting lab database leaves NexusGuard's persisted events intact
            assert lab_client.post("/lab/reset").status_code == 200
            assert ng_client.get(f"/api/events?site_id={site.id}").json()["total"] == 1

            # Read-only metadata-only schema scanner extracts structure with zero row data
            schema_snapshot = scan_database_metadata(sqlite_path=temp_db)
            assert schema_snapshot["engine"] == "sqlite"
            assert schema_snapshot["schemas"]
            table_names = {
                t["table_name"] for s in schema_snapshot["schemas"] for t in s["tables"]
            }
            assert "decoy_admin_credentials" in table_names
            assert "rows" not in str(schema_snapshot)

            # Signed authorized schema-enumeration test endpoint rejects invalid sigs and executes valid ones
            bad_test = lab_client.post(
                "/api/nexusguard/test/schema-enumeration",
                json={"site_domain": "127.0.0.1:4000"},
                headers={
                    "X-NexusGuard-Test-Timestamp": "9999999999",
                    "X-NexusGuard-Test-Nonce": "abc",
                    "X-NexusGuard-Test-Signature": "deadbeef",
                },
            )
            assert bad_test.status_code == 401

            import hashlib, hmac, time
            key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
            ts = str(int(time.time()))
            nonce = "lab-test-nonce"
            domain_val = "127.0.0.1"
            sig = hmac.new(
                key_hash.encode("utf-8"),
                f"{ts}.{nonce}.{domain_val}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            good_test = lab_client.post(
                "/api/nexusguard/test/schema-enumeration",
                json={"site_domain": domain_val},
                headers={
                    "X-NexusGuard-Test-Timestamp": ts,
                    "X-NexusGuard-Test-Nonce": nonce,
                    "X-NexusGuard-Test-Signature": sig,
                    "X-NexusGuard-Site-Domain": domain_val,
                },
            )
            assert good_test.status_code == 200
            assert good_test.json()["authorized_test"] is True
            assert good_test.json()["nexusguard_delivery"]["accepted"] is True

            latest_events = ng_client.get(f"/api/events?site_id={site.id}").json()
            assert latest_events["total"] == 2
            assert latest_events["items"][0]["event_type"] == "SCHEMA_ENUMERATION"
            assert latest_events["items"][0]["severity"] == "CRITICAL"
            assert latest_events["items"][0]["is_authorized_test"] is True
    finally:
        ng_app.dependency_overrides.clear()
        db.close()


def run_live_workflow(lab_url: str, ng_url: str, email: str, password: str) -> int:
    import httpx

    with httpx.Client(timeout=6.0) as client:
        print(f"1. Resetting lab at {lab_url}/lab/reset ...")
        r = client.post(f"{lab_url}/lab/reset")
        r.raise_for_status()

        print("2. Sending benign product search ...")
        benign = client.get(f"{lab_url}/api/products/search", params={"q": "Hardware"}).json()
        assert benign["response_type"] == "normal", f"Unexpected decoy on benign: {benign}"

        print("3. Sending simulated SQLi probe ...")
        attack = client.get(f"{lab_url}/api/products/search", params={"q": "' OR 1=1 --"}).json()
        assert attack["response_type"] == "decoy_response", f"Expected decoy response: {attack}"
        assert attack["nexusguard_delivery"]["accepted"] is True, f"NexusGuard rejected: {attack}"

        print(f"4. Verifying event in NexusGuard at {ng_url} ...")
        login = client.post(f"{ng_url}/api/auth/login", json={"email": email, "password": password})
        login.raise_for_status()
        events = client.get(f"{ng_url}/api/events?page=1&page_size=5").json()
        assert events["total"] >= 1, "Expected ingested event in NexusGuard feed"
        print(f"   Verified {events['total']} event(s); latest: {events['items'][0]['detection_reason']}")

        print("5. Resetting lab database cleanly ...")
        client.post(f"{lab_url}/lab/reset").raise_for_status()
        print("Workflow passed!")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Local Security Lab verification workflow.")
    parser.add_argument("--live", action="store_true", help="Run against already-running localhost servers")
    parser.add_argument("--lab-url", default="http://127.0.0.1:4000")
    parser.add_argument("--nexusguard-url", default="http://127.0.0.1:8000")
    parser.add_argument("--email", default="admin@nexusguard.local")
    parser.add_argument("--password", default="")
    args = parser.parse_args()

    if args.live:
        if not args.password:
            raise SystemExit("--password is required with --live")
        raise SystemExit(run_live_workflow(args.lab_url, args.nexusguard_url, args.email, args.password))

    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
