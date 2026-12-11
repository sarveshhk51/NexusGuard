"""Tests for dynamic client IP detection, proxy anti-spoofing, and persistent Device Registry."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import uuid

from fastapi.testclient import TestClient

from app.auth.service import AuthService
from app.compat.database import get_db
from app.core.network_identity import classify_ip_type, parse_user_agent, resolve_client_ip
from app.devices.models import DeviceRecord, IPObservation
from app.devices.router import device_rate_limiter
from app.devices.service import compute_device_status
from app.main import app
from app.onboarding.service import OnboardingService
from app.security_events.schemas import SecurityEventCreate
from app.security_events.service import SecurityEventService


def _make_mock_request(peer_host: str | None, headers: dict[str, str] | None = None):
    norm_headers = {k.lower(): v for k, v in (headers or {}).items()}
    return SimpleNamespace(
        client=SimpleNamespace(host=peer_host) if peer_host is not None else None,
        headers=norm_headers,
    )


def test_ip_detection_ipv4_ipv6_classification_and_anti_spoofing(monkeypatch):
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("TRUSTED_PROXY_CIDRS", raising=False)

    # 1. Direct untrusted public peer attempting to spoof X-Forwarded-For must be ignored
    spoof_req = _make_mock_request(
        "93.184.216.34",
        {"x-forwarded-for": "8.8.8.8", "cf-connecting-ip": "1.1.1.1"},
    )
    resolved_spoof = resolve_client_ip(spoof_req)
    assert resolved_spoof.observed_ip == "93.184.216.34"
    assert resolved_spoof.ip_type == "public"
    assert resolved_spoof.public_ip == "93.184.216.34"
    assert resolved_spoof.private_ip is None
    assert resolved_spoof.proxy_verified is False

    # 2. Trusted proxy (private ingress hop) honors X-Forwarded-For / CF-Connecting-IP
    proxy_req = _make_mock_request(
        "10.0.0.5",
        {"x-forwarded-for": "8.8.8.8, 10.0.0.5"},
    )
    resolved_proxy = resolve_client_ip(proxy_req)
    assert resolved_proxy.observed_ip == "8.8.8.8"
    assert resolved_proxy.ip_type == "public"
    assert resolved_proxy.public_ip == "8.8.8.8"
    assert resolved_proxy.proxy_verified is True

    # 3. IPv6 public address and loopback private IPv6 classification
    ipv6_req = _make_mock_request(
        "127.0.0.1",
        {"x-forwarded-for": "2001:4860:4860::8888"},
    )
    resolved_v6 = resolve_client_ip(ipv6_req)
    assert resolved_v6.observed_ip == "2001:4860:4860::8888"
    assert resolved_v6.ip_type == "public"
    assert resolved_v6.public_ip == "2001:4860:4860::8888"

    priv_v6 = _make_mock_request("::1", {})
    res_priv_v6 = resolve_client_ip(priv_v6)
    assert res_priv_v6.observed_ip == "::1"
    assert res_priv_v6.ip_type == "private"
    assert res_priv_v6.private_ip == "::1"
    assert res_priv_v6.public_ip is None

    # 4. Unavailable IP never substitutes a fake example address
    none_req = _make_mock_request(None, {})
    res_none = resolve_client_ip(none_req)
    assert res_none.observed_ip is None
    assert res_none.ip_type == "unknown"
    assert classify_ip_type("not-an-ip") == "unknown"


def test_user_agent_parser_extracts_os_browser_and_type():
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36"
    parsed = parse_user_agent(ua)
    assert parsed["operating_system"] == "macOS"
    assert parsed["browser"] == "Chrome"
    assert parsed["device_type"] == "desktop"


def test_device_registration_persistence_heartbeat_ip_history_and_isolation(db_session):
    device_rate_limiter.reset()
    auth = AuthService(db_session)
    user_a = auth.provision_user(
        email="alice@tenant-a.test",
        password="StrongPassword!123",
        full_name="Alice Admin",
        role="admin",
        tenant_slug="tenant-a",
        tenant_name="Tenant A",
    )
    user_b = auth.provision_user(
        email="bob@tenant-b.test",
        password="StrongPassword!123",
        full_name="Bob Admin",
        role="admin",
        tenant_slug="tenant-b",
        tenant_name="Tenant B",
    )

    onb = OnboardingService(db_session)
    site_a = onb.create_site(
        tenant_id=user_a.tenant_id,
        user_id=user_a.id,
        name="Portal A",
        url="https://portal-a.example.com",
        runtime="python-fastapi",
    )
    _, site_a_key = onb.issue_api_key(site_a, user_id=user_a.id)

    def _override():
        yield db_session

    app.dependency_overrides[get_db] = _override
    try:
        with TestClient(app) as client_a, TestClient(app) as client_b:
            assert client_a.post(
                "/api/auth/login",
                json={"email": "alice@tenant-a.test", "password": "StrongPassword!123"},
            ).status_code == 200
            assert client_b.post(
                "/api/auth/login",
                json={"email": "bob@tenant-b.test", "password": "StrongPassword!123"},
            ).status_code == 200

            # Client identity endpoint returns real observed IP
            id_res = client_a.get(
                "/api/devices/client-identity",
                headers={"X-Forwarded-For": "8.8.8.8", "User-Agent": "Mozilla/5.0 (Macintosh) Chrome/128.0"},
            )
            assert id_res.status_code == 200
            id_body = id_res.json()
            assert id_body["observed_ip"] == "8.8.8.8"
            assert id_body["ip_type"] == "public"
            assert id_body["operating_system"] == "macOS"

            # Unregistered UUID across refreshes stays a single record
            browser_uuid_1 = str(uuid.uuid4())
            reg1 = client_a.post(
                "/api/devices/register",
                headers={"X-Forwarded-For": "8.8.8.8"},
                json={"device_id": browser_uuid_1, "target_id": site_a.id, "device_name": "Alice Browser"},
            )
            assert reg1.status_code == 200
            assert reg1.json()["is_new_device"] is True
            assert reg1.json()["device"]["device_id"] == browser_uuid_1
            assert reg1.json()["device"]["status"] == "online"

            reg1_refresh = client_a.post(
                "/api/devices/register",
                headers={"X-Forwarded-For": "8.8.8.8"},
                json={"device_id": browser_uuid_1, "target_id": site_a.id, "device_name": "Alice Browser"},
            )
            assert reg1_refresh.status_code == 200
            assert reg1_refresh.json()["is_new_device"] is False

            # Different browser installation creates a separate device record
            browser_uuid_2 = str(uuid.uuid4())
            reg2 = client_a.post(
                "/api/devices/register",
                headers={"X-Forwarded-For": "1.1.1.1"},
                json={"device_id": browser_uuid_2, "device_name": "Second Browser"},
            )
            assert reg2.status_code == 200
            assert reg2.json()["is_new_device"] is True

            # Record a historical security event under the initial IP, then change device IP
            ev_svc = SecurityEventService(db_session)
            hist_ev, _ = ev_svc.record_event(
                SecurityEventCreate(
                    target_id=site_a.id,
                    engine="postgresql",
                    username="alice",
                    source_ip="8.8.8.8",
                    database_name="production_crm",
                    event_type="DECOY_ACCESS",
                    severity="CRITICAL",
                    query="SELECT * FROM salaries",
                    detection_reason="Historical probe under first IP",
                    site_id=site_a.id,
                    device_session_id=browser_uuid_1,
                ),
                tenant_id=user_a.tenant_id,
            )

            # Heartbeat from new IP creates a new IPObservation without overwriting history
            hb_res = client_a.post(
                "/api/devices/heartbeat",
                headers={"X-Forwarded-For": "2001:4860:4860::8844"},
                json={"device_id": browser_uuid_1},
            )
            assert hb_res.status_code == 200
            assert hb_res.json()["ip_changed"] is True
            assert hb_res.json()["device"]["latest_ip"] == "2001:4860:4860::8844"

            act_res = client_a.get(f"/api/devices/{browser_uuid_1}/activity")
            assert act_res.status_code == 200
            ips_recorded = [o["observed_ip"] for o in act_res.json()["ip_observations"]]
            assert "8.8.8.8" in ips_recorded
            assert "2001:4860:4860::8844" in ips_recorded
            # Historical security event preserves its original IP
            assert hist_ev.source_ip == "8.8.8.8"

            # Stale heartbeat (>90s) transitions computed status to offline
            dev_row = db_session.query(DeviceRecord).filter(DeviceRecord.device_id == browser_uuid_2).first()
            assert dev_row is not None
            dev_row.last_heartbeat_at = datetime.now(timezone.utc) - timedelta(seconds=120)
            db_session.commit()
            assert compute_device_status(dev_row) == "offline"

            # Cross-tenant isolation: Tenant B cannot access Tenant A's devices
            assert len(client_b.get("/api/devices").json()["devices"]) == 0
            assert client_b.get(f"/api/devices/{browser_uuid_1}/activity").status_code == 404
            assert client_b.post(f"/api/devices/{browser_uuid_1}/revoke").status_code == 404

            # Device revocation blocks future heartbeats/registration until re-enrolled
            rev_res = client_a.post(f"/api/devices/{browser_uuid_1}/revoke")
            assert rev_res.status_code == 200
            assert rev_res.json()["device"]["status"] == "revoked"

            blocked_hb = client_a.post("/api/devices/heartbeat", json={"device_id": browser_uuid_1})
            assert blocked_hb.status_code == 403

            reenroll_res = client_a.post(f"/api/devices/{browser_uuid_1}/re-enroll")
            assert reenroll_res.status_code == 200
            assert reenroll_res.json()["device"]["status"] != "revoked"
            assert reenroll_res.json()["device"]["revoked_at"] is None

            restored_hb = client_a.post(
                "/api/devices/heartbeat",
                headers={"X-Forwarded-For": "203.0.113.15"},
                json={"device_id": browser_uuid_1},
            )
            assert restored_hb.status_code == 200

            # External portal ingest device registration via X-NexusGuard-Key
            ext_uuid = str(uuid.uuid4())
            ext_reg = client_a.post(
                "/api/ingest/devices/register",
                headers={"X-NexusGuard-Key": site_a_key, "X-Forwarded-For": "8.8.4.4"},
                json={
                    "site_domain": "portal-a.example.com",
                    "device_id": ext_uuid,
                    "device_name": "Portal Browser Visitor",
                    "client_ip": "8.8.4.4",
                    "registration_source": "browser_installation",
                },
            )
            assert ext_reg.status_code == 200
            assert ext_reg.json()["device"]["device_id"] == ext_uuid
            assert ext_reg.json()["device"]["target_id"] == site_a.id
            assert ext_reg.json()["device"]["latest_ip"] == "8.8.4.4"
            assert ext_reg.json()["device"]["latest_ip_type"] == "public"

            # Unauthorized / wrong ingestion key rejected cleanly
            bad_ext = client_a.post(
                "/api/ingest/devices/register",
                headers={"X-NexusGuard-Key": "ng_live_invalid_key_000"},
                json={"site_domain": "portal-a.example.com", "device_id": ext_uuid},
            )
            assert bad_ext.status_code == 401
    finally:
        app.dependency_overrides.clear()
