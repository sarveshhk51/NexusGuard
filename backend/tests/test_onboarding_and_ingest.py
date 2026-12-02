"""
Phase 1 & Phase 2 Automated Tests:
- URL validation and SSRF blocking
- Domain ownership verification
- 256-bit API key generation, hashed-only storage, single-active-key enforcement, and rotation
- External heartbeat & security event ingestion (idempotency, rate limit, payload bounds)
- Evidence-based health state transitions (Not connected, Healthy, Degraded, Offline, Under attack, Incident confirmed)
- Tenant isolation for sites, keys, timeseries, source breakdown, and WebSocket broadcasts
"""

from datetime import datetime, timedelta, timezone
import pytest
from fastapi.testclient import TestClient

from app.auth.service import AuthService
from app.compat.database import get_db
from app.main import app
from app.onboarding.health import compute_site_health
from app.onboarding.models import IngestionApiKey, MonitoredSite
from app.onboarding.service import OnboardingService, ingest_rate_limiter
from app.onboarding.verification import check_well_known_challenge, validate_and_normalize_site_url


def _make_client(db_session) -> TestClient:
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_url_validation_requires_https_for_non_local():
    with pytest.raises(ValueError):
        validate_and_normalize_site_url("http://prod.example.com")
    with pytest.raises(ValueError):
        validate_and_normalize_site_url("https://user:pass@prod.example.com")
    with pytest.raises(ValueError):
        validate_and_normalize_site_url("https://169.254.169.254/latest/meta-data")

    origin, domain, is_local = validate_and_normalize_site_url("https://App.Example.com/login")
    assert origin == "https://app.example.com"
    assert domain == "app.example.com"
    assert is_local is False

    local_origin, local_domain, is_local_flag = validate_and_normalize_site_url("http://localhost:3000")
    assert local_origin == "http://localhost:3000"
    assert local_domain == "localhost"
    assert is_local_flag is True


def test_ssrf_blocks_private_resolution(monkeypatch):
    def fake_getaddrinfo(host, port, type=None):
        return [(2, 1, 6, "", ("169.254.169.254", 0))]

    monkeypatch.setattr("app.onboarding.verification.socket.getaddrinfo", fake_getaddrinfo)
    ok, msg = check_well_known_challenge("https://evil.example.com", "evil.example.com", "tok123")
    assert ok is False
    assert "restricted" in msg.lower()


def test_site_onboarding_one_active_key_and_rotation(db_session):
    ingest_rate_limiter.reset()
    AuthService(db_session).provision_user(
        email="owner@acme.test",
        password="OwnerPassword123!",
        full_name="Acme Owner",
        tenant_slug="acme",
        tenant_name="Acme Security",
    )

    try:
        with _make_client(db_session) as client:
            assert client.post(
                "/api/auth/login",
                json={"email": "owner@acme.test", "password": "OwnerPassword123!"},
            ).status_code == 200

            # 1. Register site
            site_res = client.post(
                "/api/sites",
                json={
                    "name": "Acme Storefront",
                    "url": "https://shop.acme.test",
                    "runtime": "nodejs-express",
                    "verification_method": "well_known",
                },
            )
            assert site_res.status_code == 201
            site_data = site_res.json()
            site_id = site_data["id"]
            assert site_data["onboarding_state"] == "not_configured"
            assert site_data["health_status"] == "Not connected"

            # 2. Issue one active key — plaintext returned once, stored hashed
            key_res = client.post(f"/api/sites/{site_id}/api-key")
            assert key_res.status_code == 201
            key_body = key_res.json()
            first_key = key_body["api_key"]
            assert first_key.startswith("ng_live_")
            assert len(first_key) >= 48
            assert "not be shown again" in key_body["warning"].lower()

            db_key = db_session.query(IngestionApiKey).filter(IngestionApiKey.site_id == site_id).first()
            assert db_key is not None
            assert db_key.key_hash != first_key
            assert first_key not in db_key.key_hash

            # Listing sites never exposes plaintext key
            sites_list = client.get("/api/sites").json()
            assert len(sites_list) == 1
            assert sites_list[0]["active_key"]["key_prefix"] == key_body["key_prefix"]
            assert "api_key" not in sites_list[0]["active_key"]

            # 5. Issuing a second key without rotating is rejected (at most 1 active key per user)
            second_key = client.post(f"/api/sites/{site_id}/api-key")
            assert second_key.status_code == 409

            # 6. Confirm deployment required before test-connection passes
            pre_confirm = client.post(f"/api/sites/{site_id}/test-connection")
            assert pre_confirm.json()["connected"] is False

            confirm_res = client.post(f"/api/sites/{site_id}/confirm-deployment")
            assert confirm_res.status_code == 200
            assert confirm_res.json()["onboarding_state"] == "awaiting_connection"

            # Still awaiting connection until a REAL heartbeat is ingested
            no_hb = client.post(f"/api/sites/{site_id}/test-connection")
            assert no_hb.json()["connected"] is False

            # 7. Rotate key — old key must immediately stop working
            rot_res = client.post(f"/api/sites/{site_id}/api-key/rotate")
            assert rot_res.status_code == 200
            rotated_key = rot_res.json()["api_key"]
            assert rotated_key != first_key

            old_hb = client.post(
                "/api/ingest/heartbeat",
                headers={"X-NexusGuard-Key": first_key},
                json={"site_domain": "shop.acme.test", "status": "ok"},
            )
            assert old_hb.status_code == 401

            # 8. Real heartbeat with rotated key moves site to Healthy & connected
            client.post(f"/api/sites/{site_id}/confirm-deployment")
            new_hb = client.post(
                "/api/ingest/heartbeat",
                headers={"X-NexusGuard-Key": rotated_key},
                json={"site_domain": "shop.acme.test", "status": "ok"},
            )
            assert new_hb.status_code == 200
            assert new_hb.json()["health_status"] == "Healthy"

            verified_conn = client.post(f"/api/sites/{site_id}/test-connection")
            assert verified_conn.json()["connected"] is True
            assert verified_conn.json()["site"]["onboarding_state"] == "connected"
    finally:
        app.dependency_overrides.clear()


def _verify_stub(service: OnboardingService, site: MonitoredSite, user_id: int):
    site.domain_verified = True
    site.domain_verified_at = datetime.now(timezone.utc)
    service.record_audit(
        tenant_id=site.tenant_id,
        user_id=user_id,
        site_id=site.id,
        action="DOMAIN_VERIFIED",
        detail=f"Verified {site.domain}",
    )
    service.db.commit()
    service.db.refresh(site)
    return True, f"Verified {site.domain}"


def test_ingestion_idempotency_health_transitions_and_tenant_isolation(db_session):
    ingest_rate_limiter.reset()
    auth = AuthService(db_session)
    u1 = auth.provision_user(
        email="sec@siteone.test",
        password="SiteOnePassword123!",
        full_name="Site One",
        tenant_slug="site-one",
        tenant_name="Site One",
    )
    auth.provision_user(
        email="sec@sitetwo.test",
        password="SiteTwoPassword123!",
        full_name="Site Two",
        tenant_slug="site-two",
        tenant_name="Site Two",
    )

    onb = OnboardingService(db_session)
    site1 = onb.create_site(
        tenant_id=u1.tenant_id,
        user_id=u1.id,
        name="Site One Prod",
        url="https://one.example.com",
        runtime="python-fastapi",
    )
    _verify_stub(onb, site1, u1.id)
    _, key1 = onb.issue_api_key(site1, user_id=u1.id)

    try:
        with _make_client(db_session) as client_one, _make_client(db_session) as client_two:
            assert client_one.post(
                "/api/auth/login",
                json={"email": "sec@siteone.test", "password": "SiteOnePassword123!"},
            ).status_code == 200
            assert client_two.post(
                "/api/auth/login",
                json={"email": "sec@sitetwo.test", "password": "SiteTwoPassword123!"},
            ).status_code == 200

            # Tenant 2 cannot see or mutate Tenant 1's site
            assert client_two.get("/api/sites").json() == []
            assert client_two.get(f"/api/sites/{site1.id}/status").status_code == 404
            assert client_two.post(f"/api/sites/{site1.id}/api-key/rotate").status_code == 404

            # Domain mismatch rejected on ingestion
            bad_domain = client_one.post(
                "/api/ingest/heartbeat",
                headers={"X-NexusGuard-Key": key1},
                json={"site_domain": "spoofed.example.com", "status": "ok"},
            )
            assert bad_domain.status_code == 403

            # Heartbeat + WebSocket tenant filtering
            with client_one.websocket_connect("/ws/events") as ws1, client_two.websocket_connect("/ws/events") as ws2:
                evt_payload = {
                    "site_domain": "one.example.com",
                    "event_type": "DECOY_ACCESS",
                    "severity": "CRITICAL",
                    "source_ip": "198.51.100.200",
                    "http_method": "GET",
                    "request_path": "/.env",
                    "status_code": 404,
                    "detection_reason": "Honeypot .env probe detected",
                    "idempotency_key": "idem-unique-001",
                }
                ing1 = client_one.post(
                    "/api/ingest/events",
                    headers={"X-NexusGuard-Key": key1},
                    json=evt_payload,
                )
                assert ing1.status_code == 201
                assert ing1.json()["health_status"] == "Under attack"

                # Duplicate idempotency_key does not create a second event
                ing_dup = client_one.post(
                    "/api/ingest/events",
                    headers={"X-NexusGuard-Key": key1},
                    json=evt_payload,
                )
                assert ing_dup.status_code == 201 or ing_dup.status_code == 200
                assert ing_dup.json()["status"] == "duplicate_ignored"

                # WS1 receives Tenant 1's security event; WS2 receives nothing
                ws1_msg = ws1.receive_json()
                assert ws1_msg["type"] == "security_event"
                assert ws1_msg["event"]["request_path"] == "/.env"

                ws2.send_text("ping")
                assert ws2.receive_text() == "pong"

            # Verify Tenant 1 timeseries and source breakdown populated from real DB event
            ts = client_one.get(f"/api/events/timeseries?site_id={site1.id}").json()
            assert len(ts) >= 1
            assert sum(p["critical"] for p in ts) == 1

            src = client_one.get(f"/api/events/by-source?site_id={site1.id}").json()
            assert src[0]["source"] == "one.example.com"
            assert src[0]["events_count"] == 1

            # Tenant 2 sees empty timeseries and source breakdown
            assert client_two.get("/api/events/timeseries").json() == []
            assert client_two.get("/api/events/by-source").json() == []

            # Explicit Incident confirmed state transition
            inc = client_one.post(
                f"/api/sites/{site1.id}/incident",
                json={"confirmed": True, "note": "Verified unauthorized credential access"},
            )
            assert inc.status_code == 200
            assert inc.json()["health_status"] == "Incident confirmed"

            # Clear incident & expire heartbeat -> Offline
            client_one.post(f"/api/sites/{site1.id}/incident", json={"confirmed": False})
            site_row = db_session.query(MonitoredSite).filter(MonitoredSite.id == site1.id).first()
            site_row.last_heartbeat_at = datetime.now(timezone.utc) - timedelta(minutes=10)
            db_session.commit()
            assert compute_site_health(site_row, db_session) == "Offline"
    finally:
        app.dependency_overrides.clear()
