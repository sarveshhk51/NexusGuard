"""Focused Phase 2 tests for stale 5h heartbeat evaluation, pending containment, and ambiguous-record reset preservation."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx

from app.defense.models import BlockedIP
from app.onboarding.service import ingest_rate_limiter
from app.security_events.models import SecurityEvent


def _setup_site(client, url="http://127.0.0.1:4000"):
    ingest_rate_limiter.reset()
    c = client.post(
        "/api/sites",
        json={"name": "Phase2 Target", "url": url, "runtime": "python-fastapi", "verification_method": "well_known"},
    )
    assert c.status_code == 201
    site_id = c.json()["id"]
    domain = c.json()["domain"]
    k = client.post(f"/api/sites/{site_id}/api-key")
    assert k.status_code == 201
    key = k.json()["api_key"]
    assert client.post(f"/api/sites/{site_id}/confirm-deployment").status_code == 200
    assert (
        client.post(
            "/api/ingest/heartbeat",
            headers={"X-NexusGuard-Key": key},
            json={"site_domain": domain, "runtime": "python-fastapi", "status": "ok"},
        ).status_code
        == 200
    )
    return site_id, key, domain


def test_five_hour_old_heartbeat_reports_offline_never_healthy(client, db_session):
    site_id, _, _ = _setup_site(client)
    from app.onboarding.models import MonitoredSite

    site = db_session.query(MonitoredSite).filter(MonitoredSite.id == site_id).first()
    site.last_heartbeat_at = datetime.now(timezone.utc) - timedelta(hours=5)
    site.health_status = "Healthy"  # even if stale cached string says Healthy, serialize_site computes truth
    db_session.commit()

    listed = client.get("/api/sites").json()
    match = next(s for s in listed if s["id"] == site_id)
    assert match["health_status"] == "Offline"


def test_containment_remains_pending_when_target_verification_fails(client):
    site_id, key, domain = _setup_site(client)
    ev_res = client.post(
        "/api/ingest/events",
        headers={"X-NexusGuard-Key": key},
        json={
            "site_domain": domain,
            "event_type": "DECOY_ACCESS",
            "severity": "CRITICAL",
            "source_ip": "198.51.100.88",
            "device_session_id": "labdev_pending99",
            "schema_name": "nexusguard_decoy",
            "table_name": "salaries",
            "detection_reason": "Decoy access test",
            "metadata": {"is_authorized_test": True},
        },
    )
    assert ev_res.status_code == 201
    event_id = ev_res.json()["event"]["id"]

    class _DownTarget:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            raise httpx.ConnectError("target offline")

    with patch("app.defense.router.httpx.AsyncClient", _DownTarget):
        res = client.post(
            "/api/defense/contain-threat",
            json={
                "site_id": site_id,
                "event_id": event_id,
                "source_ip": "198.51.100.88",
                "device_session_id": "labdev_pending99",
            },
        )
    assert res.status_code == 200
    body = res.json()
    assert body["containment_verified"] is False
    assert body["containment_status"] == "PENDING"
    assert body["containment_scope"] == "application_level"
    assert "Threat contained" not in body["message"]


def test_reset_attack_data_preserves_ambiguous_records_and_rejects_prod(client, db_session):
    # Production site cannot run attack reset
    prod_id, _, prod_dom = _setup_site(client, url="https://prod-portal.example.com")
    prod_reset = client.post(
        f"/api/sites/{prod_id}/reset-attack-data",
        json={"confirm_domain": prod_dom},
    )
    assert prod_reset.status_code == 403

    # Delete prod key so demo site can issue key
    client.delete(f"/api/sites/{prod_id}/api-key")
    demo_id, key, domain = _setup_site(client, url="http://127.0.0.1:4000")

    # 1. Explicit test event -> should be deleted
    assert (
        client.post(
            "/api/ingest/events",
            headers={"X-NexusGuard-Key": key},
            json={
                "site_domain": domain,
                "event_type": "DECOY_ACCESS",
                "severity": "CRITICAL",
                "source_ip": "198.51.100.1",
                "detection_reason": "Authorized test attack",
                "metadata": {"is_authorized_test": True},
            },
        ).status_code
        == 201
    )

    # 2. Ambiguous/non-test event (no is_authorized_test/attack_generated marker) -> must be preserved!
    amb = client.post(
        "/api/ingest/events",
        headers={"X-NexusGuard-Key": key},
        json={
            "site_domain": domain,
            "event_type": "SUSPICIOUS_QUERY",
            "severity": "LOW",
            "source_ip": "203.0.113.55",
            "detection_reason": "Ambiguous external event",
        },
    )
    assert amb.status_code == 201

    # Add one test block and one ambiguous non-test block
    db_session.add(
        BlockedIP(
            tenant_id=1,
            site_id=demo_id,
            ip_address="198.51.100.1",
            reason="Test block",
            is_attack_test_block=True,
            is_active=True,
        )
    )
    db_session.add(
        BlockedIP(
            tenant_id=1,
            site_id=demo_id,
            ip_address="203.0.113.55",
            reason="Manual operator block",
            is_attack_test_block=False,
            is_active=True,
        )
    )
    db_session.commit()

    class _MockResetClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            class _R:
                status_code = 200

                def json(self):
                    return {"status": "reset", "deleted_lab_sessions": 1}

            return _R()

    with patch("app.onboarding.router.httpx.AsyncClient", _MockResetClient):
        reset_res = client.post(
            f"/api/sites/{demo_id}/reset-attack-data",
            json={"confirm_domain": domain},
        )
    assert reset_res.status_code == 200
    data = reset_res.json()
    assert data["nexusguard_reset"]["deleted_events"] == 1
    assert data["nexusguard_reset"]["preserved_ambiguous_events"] == 1
    assert data["nexusguard_reset"]["deleted_test_blocks"] == 1
    assert data["nexusguard_reset"]["preserved_ambiguous_blocks"] == 1

    # Ambiguous event and non-test block remain intact
    remaining_events = db_session.query(SecurityEvent).filter(SecurityEvent.site_id == demo_id).all()
    assert len(remaining_events) == 1
    assert remaining_events[0].source_ip == "203.0.113.55"


def test_vercel_service_binding_resolution(monkeypatch):
    from types import SimpleNamespace
    from app.onboarding.verification import resolve_site_target_base_url

    demo_site = SimpleNamespace(
        is_authorized_demo_lab=True,
        demo_test_base_url=None,
        url="https://example-demo.vercel.app",
    )
    monkeypatch.setenv("EMPLOYEE_PORTAL_URL", "https://employee-portal.internal.vercel.run/")
    assert resolve_site_target_base_url(demo_site) == "https://employee-portal.internal.vercel.run"

    demo_with_prefix = SimpleNamespace(
        is_authorized_demo_lab=True,
        demo_test_base_url="http://127.0.0.1:4000/demo",
        url="http://127.0.0.1:4000",
    )
    assert resolve_site_target_base_url(demo_with_prefix) == "http://127.0.0.1:4000/demo"

    prod_site = SimpleNamespace(
        is_authorized_demo_lab=False,
        demo_test_base_url=None,
        url="http://127.0.0.1:4000",
    )
    assert resolve_site_target_base_url(prod_site) == "http://127.0.0.1:4000"


def test_lab_connect_differentiates_capability_401_422_and_timeout(client, monkeypatch):
    _, key, domain = _setup_site(client, url="http://127.0.0.1:4000")

    class _FakeResp:
        def __init__(self, status_code, body=None, headers=None):
            self.status_code = status_code
            self._body = body
            self.headers = headers or {"content-type": "application/json"}
            self.content = b"{}" if body is not None else b""

        def json(self):
            if self._body is None:
                raise ValueError("not json")
            return self._body

    def _mock_client(cap_resp=None, cap_exc=None):
        class _C:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def get(self, url, *args, **kwargs):
                if "/health" in url:
                    return _FakeResp(200, {"status": "ok"})
                if cap_exc:
                    raise cap_exc
                return cap_resp

        return _C

    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        _mock_client(
            cap_resp=_FakeResp(
                401,
                {"detail": "Not configured"},
                headers={"content-type": "application/json", "x-nexusguard-auth-code": "INTEGRATION_NOT_CONFIGURED"},
            )
        ),
    )
    r401 = client.post(
        "/api/lab/connect",
        headers={"X-NexusGuard-Key": key},
        json={"target_url": f"http://{domain}:4000"},
    )
    assert r401.status_code == 401
    assert r401.headers.get("X-NexusGuard-Attachment-State") == "authentication_required"
    assert "NEXUSGUARD_API_KEY" in r401.json()["detail"]

    monkeypatch.setattr(httpx, "AsyncClient", _mock_client(cap_resp=_FakeResp(404, {"detail": "Not found"})))
    r422 = client.post(
        "/api/lab/connect",
        headers={"X-NexusGuard-Key": key},
        json={"target_url": f"http://{domain}:4000"},
    )
    assert r422.status_code == 422
    assert r422.headers.get("X-NexusGuard-Attachment-State") == "integration_unsupported"

    monkeypatch.setattr(httpx, "AsyncClient", _mock_client(cap_exc=httpx.ReadTimeout("timed out")))
    r504 = client.post(
        "/api/lab/connect",
        headers={"X-NexusGuard-Key": key},
        json={"target_url": f"http://{domain}:4000"},
    )
    assert r504.status_code == 504
    assert r504.headers.get("X-NexusGuard-Attachment-State") == "connection_failed"
