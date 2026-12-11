"""Focused Phase 1 tests covering deployment deletion, schema discovery,
authorized demo testing, cross-tenant safety, and live WebSocket alerts."""

import hashlib
import hmac
from datetime import datetime, timezone
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app.auth.models import Tenant, User
from app.auth.service import AuthService
from app.onboarding.models import IngestionApiKey, MonitoredSite, SecurityAuditLog, SiteSchemaSnapshot
from app.onboarding.service import ingest_rate_limiter
from app.onboarding.verification import ensure_safe_outbound_url
from app.security_events.models import Alert, SecurityEvent


def _register_and_connect_site(client: TestClient, name: str, url: str):
    ingest_rate_limiter.reset()
    create_res = client.post(
        "/api/sites",
        json={
            "name": name,
            "url": url,
            "runtime": "python-fastapi",
            "verification_method": "well_known",
        },
    )
    assert create_res.status_code == 201
    site_id = create_res.json()["id"]
    domain = create_res.json()["domain"]

    key_res = client.post(f"/api/sites/{site_id}/api-key")
    assert key_res.status_code == 201
    plaintext_key = key_res.json()["api_key"]

    confirm_res = client.post(f"/api/sites/{site_id}/confirm-deployment")
    assert confirm_res.status_code == 200

    hb_res = client.post(
        "/api/ingest/heartbeat",
        headers={"X-NexusGuard-Key": plaintext_key},
        json={"site_domain": domain, "runtime": "python-fastapi", "status": "ok"},
    )
    assert hb_res.status_code == 200
    return site_id, plaintext_key, domain


def _sample_schema_payload(domain: str, fingerprint: str, extra_table: bool = False):
    tables = [
        {
            "schema_name": "main",
            "table_name": "users",
            "columns": [
                {"name": "id", "data_type": "INTEGER", "nullable": False, "is_primary_key": True},
                {"name": "email", "data_type": "TEXT", "nullable": False, "is_primary_key": False},
            ],
            "foreign_keys": [],
        },
        {
            "schema_name": "main",
            "table_name": "orders",
            "columns": [
                {"name": "id", "data_type": "INTEGER", "nullable": False, "is_primary_key": True},
                {"name": "user_id", "data_type": "INTEGER", "nullable": False, "is_primary_key": False},
            ],
            "foreign_keys": [
                {
                    "constraint_name": "fk_orders_user",
                    "source_schema": "main",
                    "source_table": "orders",
                    "source_column": "user_id",
                    "target_schema": "main",
                    "target_table": "users",
                    "target_column": "id",
                }
            ],
        },
    ]
    if extra_table:
        tables.append(
            {
                "schema_name": "main",
                "table_name": "audit_trail",
                "columns": [
                    {"name": "id", "data_type": "INTEGER", "nullable": False, "is_primary_key": True}
                ],
                "foreign_keys": [],
            }
        )
    return {
        "site_domain": domain,
        "engine": "sqlite",
        "database_name": "app.db",
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "schema_fingerprint": fingerprint,
        "status": "ok",
        "schemas": [{"schema_name": "main", "tables": tables}],
    }


def test_delete_deployment_confirmation_atomic_and_idempotent(client, db_session):
    site_a_id, key_a, _ = _register_and_connect_site(
        client, "Site Alpha", "https://alpha.example.com"
    )
    # Create a second site & operator in same tenant to verify unrelated sites and telemetry survive deletion
    second_user = AuthService(db_session).provision_user(
        email="co-admin@nexusguard.local",
        password="CoAdminPassword123!",
        full_name="Co Admin",
        tenant_slug="default",
        tenant_name="NexusGuard Primary",
        update_password=True,
    )
    from app.onboarding.service import OnboardingService
    onb = OnboardingService(db_session)
    site_b = onb.create_site(
        tenant_id=second_user.tenant_id,
        user_id=second_user.id,
        name="Site Beta",
        url="https://beta.example.com",
        runtime="python-fastapi",
    )
    site_b_id = site_b.id
    _, key_b = onb.issue_api_key(site_b, user_id=second_user.id)

    # Authorize schema scan & upload metadata + events for both sites
    assert client.post(
        f"/api/sites/{site_a_id}/authorize-schema-scan",
        json={"authorized": True, "scan_interval_seconds": 300},
    ).status_code == 200
    assert client.post(
        f"/api/sites/{site_b_id}/authorize-schema-scan",
        json={"authorized": True, "scan_interval_seconds": 300},
    ).status_code == 200

    assert client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": key_a},
        json=_sample_schema_payload("alpha.example.com", "fp-alpha-0001"),
    ).status_code == 200
    assert client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": key_b},
        json=_sample_schema_payload("beta.example.com", "fp-beta-0001"),
    ).status_code == 200

    evt_a = client.post(
        "/api/ingest/events",
        headers={"X-NexusGuard-Key": key_a},
        json={
            "site_domain": "alpha.example.com",
            "event_type": "DECOY_ACCESS",
            "severity": "CRITICAL",
            "source_ip": "203.0.113.10",
            "detection_reason": "Decoy access on alpha",
            "schema_name": "main",
            "table_name": "users",
        },
    )
    assert evt_a.status_code == 201
    evt_a_id = evt_a.json()["event"]["id"]
    evt_b = client.post(
        "/api/ingest/events",
        headers={"X-NexusGuard-Key": key_b},
        json={
            "site_domain": "beta.example.com",
            "event_type": "DECOY_ACCESS",
            "severity": "HIGH",
            "source_ip": "203.0.113.20",
            "detection_reason": "Decoy access on beta",
        },
    )
    assert evt_b.status_code == 201

    # Wrong domain confirmation rejected without removing records
    bad_del = client.request(
        "DELETE",
        f"/api/sites/{site_a_id}",
        json={"confirm_domain": "wrong.example.com"},
    )
    assert bad_del.status_code == 400
    assert db_session.query(MonitoredSite).filter(MonitoredSite.id == site_a_id).count() == 1

    # Valid deletion succeeds and cleans up site_a only
    ok_del = client.request(
        "DELETE",
        f"/api/sites/{site_a_id}",
        json={"confirm_domain": "alpha.example.com"},
    )
    assert ok_del.status_code == 200
    assert ok_del.json()["status"] == "deleted"

    assert db_session.query(MonitoredSite).filter(MonitoredSite.id == site_a_id).count() == 0
    assert db_session.query(IngestionApiKey).filter(IngestionApiKey.site_id == site_a_id).count() == 0
    assert db_session.query(SiteSchemaSnapshot).filter(SiteSchemaSnapshot.site_id == site_a_id).count() == 0
    assert db_session.query(SecurityEvent).filter(SecurityEvent.site_id == site_a_id).count() == 0
    assert db_session.query(Alert).filter(Alert.event_id == evt_a_id).count() == 0

    # User, site_b, and site_b telemetry remain untouched
    assert db_session.query(User).filter(User.email == "test-admin@nexusguard.local").count() == 1
    assert db_session.query(MonitoredSite).filter(MonitoredSite.id == site_b_id).count() == 1
    assert db_session.query(SiteSchemaSnapshot).filter(SiteSchemaSnapshot.site_id == site_b_id).count() == 1
    assert db_session.query(SecurityEvent).filter(SecurityEvent.site_id == site_b_id).count() == 1

    # Audit log keeps non-secret metadata only
    audit = (
        db_session.query(SecurityAuditLog)
        .filter(SecurityAuditLog.action == "SITE_DELETED", SecurityAuditLog.site_id == site_a_id)
        .first()
    )
    assert audit is not None
    assert "alpha.example.com" in audit.detail
    assert key_a not in audit.detail

    # Idempotent repeat delete succeeds safely
    repeat_del = client.request(
        "DELETE",
        f"/api/sites/{site_a_id}",
        json={"confirm_domain": "alpha.example.com"},
    )
    assert repeat_del.status_code == 200
    assert repeat_del.json()["status"] == "already_deleted"


def test_schema_discovery_auth_strict_metadata_and_failure_preservation(client):
    site_id, api_key, domain = _register_and_connect_site(
        client, "Catalog App", "http://127.0.0.1:4100"
    )

    # 1. Blocked before explicit operator authorization
    unauth_res = client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": api_key},
        json=_sample_schema_payload(domain, "fp-00000001"),
    )
    assert unauth_res.status_code == 403

    # 2. Authorize scan
    auth_res = client.post(
        f"/api/sites/{site_id}/authorize-schema-scan",
        json={"authorized": True, "scan_interval_seconds": 60},
    )
    assert auth_res.status_code == 200
    assert auth_res.json()["schema_scan_authorized"] is True
    assert auth_res.json()["schema_scan_interval_seconds"] == 60

    # 3. Extra row/credential fields strictly forbidden
    bad_payload = _sample_schema_payload(domain, "fp-bad-0001")
    bad_payload["schemas"][0]["tables"][0]["rows"] = [{"email": "secret@example.com"}]
    rejected = client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": api_key},
        json=bad_payload,
    )
    assert rejected.status_code == 422

    # 4. Valid initial metadata upload -> status='updated'
    up1 = client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": api_key},
        json=_sample_schema_payload(domain, "fp-00000001"),
    )
    assert up1.status_code == 200
    assert up1.json()["status"] == "updated"
    assert up1.json()["total_tables"] == 2
    assert up1.json()["total_relationships"] == 1

    # 5. Identical fingerprint -> status='unchanged'
    up2 = client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": api_key},
        json=_sample_schema_payload(domain, "fp-00000001"),
    )
    assert up2.status_code == 200
    assert up2.json()["status"] == "unchanged"

    # 6. Changed fingerprint -> status='updated' and updated table count
    up3 = client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": api_key},
        json=_sample_schema_payload(domain, "fp-00000002", extra_table=True),
    )
    assert up3.status_code == 200
    assert up3.json()["status"] == "updated"
    assert up3.json()["total_tables"] == 3

    # 7. Scan failure preserves last valid snapshot while recording error
    fail_res = client.post(
        "/api/ingest/schema",
        headers={"X-NexusGuard-Key": api_key},
        json={
            "site_domain": domain,
            "engine": "sqlite",
            "database_name": "app.db",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "status": "failed",
            "error": "database locked during read-only pragma",
            "schemas": [],
        },
    )
    assert fail_res.status_code == 200
    view = client.get(f"/api/sites/{site_id}/database-schema").json()
    assert view["site"]["last_schema_error"] == "database locked during read-only pragma"
    assert view["snapshot"] is not None
    assert view["snapshot"]["total_tables"] == 3
    assert view["snapshot"]["schema_fingerprint"] == "fp-00000002"


def test_cross_tenant_isolation_and_ssrf_safety(client, db_session):
    site_id, _, domain = _register_and_connect_site(
        client, "Primary Site", "https://primary.example.com"
    )

    # SSRF validation blocks metadata IP and non-http schemes
    try:
        ensure_safe_outbound_url("http://169.254.169.254/latest/meta-data")
        assert False, "Expected metadata SSRF address to be blocked"
    except ValueError:
        pass
    try:
        ensure_safe_outbound_url("file:///etc/passwd")
        assert False, "Expected non-http scheme to be blocked"
    except ValueError:
        pass

    # Ordinary production site cannot execute authorized demo test
    prod_test = client.post(
        f"/api/sites/{site_id}/tests/schema-enumeration",
        json={"confirm_domain": "primary.example.com"},
    )
    assert prod_test.status_code == 403

    # Create a separate tenant user and log in as them on another session
    AuthService(db_session).provision_user(
        email="other-tenant@nexusguard.local",
        password="OtherPassword123!",
        full_name="Other Tenant Admin",
        tenant_slug="tenant-two",
        tenant_name="Tenant Two",
        update_password=True,
    )
    assert db_session.query(Tenant).filter(Tenant.slug == "tenant-two").count() == 1

    # Switch login cookie in client to tenant-two and assert 404 across all Phase 1 endpoints
    login2 = client.post(
        "/api/auth/login",
        json={"email": "other-tenant@nexusguard.local", "password": "OtherPassword123!"},
    )
    assert login2.status_code == 200

    assert client.get(f"/api/sites/{site_id}/database-schema").status_code == 404
    assert (
        client.post(
            f"/api/sites/{site_id}/authorize-schema-scan",
            json={"authorized": True, "scan_interval_seconds": 300},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/sites/{site_id}/demo-lab-mode",
            json={"enabled": True},
        ).status_code
        == 404
    )
    assert (
        client.request(
            "DELETE",
            f"/api/sites/{site_id}",
            json={"confirm_domain": "primary.example.com"},
        ).status_code
        in (403, 404)
    )


def test_authorized_demo_test_ws_delivery_and_attack_highlight_lifecycle(client, db_session):
    site_id, api_key, domain = _register_and_connect_site(
        client, "Local Lab Demo", "http://127.0.0.1:4000"
    )
    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    # 1. Unavailable target endpoint returns 503 and creates zero fake events
    class _FailingAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            raise httpx.ConnectError("connection refused")

    with patch("app.onboarding.router.httpx.AsyncClient", _FailingAsyncClient):
        unavailable = client.post(
            f"/api/sites/{site_id}/tests/schema-enumeration",
            json={"confirm_domain": domain},
        )
    assert unavailable.status_code == 503
    assert client.get(f"/api/events?site_id={site_id}").json()["total"] == 0

    # 2. Authorized test succeeds over signed request -> emits WS alert -> highlights schema until resolved
    class _SuccessResponse:
        status_code = 200

        def json(self):
            return {
                "status": "executed",
                "authorized_test": True,
                "engine": "sqlite",
                "tables_inspected": ["users", "decoy_admin_credentials"],
                "affected_schema": "main",
                "affected_table": "decoy_admin_credentials",
                "nexusguard_delivery": {"accepted": True},
            }

    captured_headers = {}

    class _WorkingAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, headers=None, json=None, content=b""):
            captured_headers.update(headers or {})
            import json as _json
            body_bytes = content if content else (_json.dumps(json, separators=(",", ":"), sort_keys=True).encode("utf-8") if json is not None else b"")
            payload_obj = _json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            body_hash = hashlib.sha256(body_bytes).hexdigest()
            # Verify NexusGuard signed canonical v2 request with SHA256(api_key) without exposing plaintext key
            msg = (
                f"{headers['X-NexusGuard-Test-Timestamp']}.{headers['X-NexusGuard-Test-Nonce']}."
                f"{payload_obj['site_domain']}.POST./api/nexusguard/test/schema-enumeration.{body_hash}"
            ).encode("utf-8")
            expected_sig = hmac.new(key_hash.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            assert headers.get("X-NexusGuard-Test-Sig-Version") == "v2"
            assert hmac.compare_digest(headers["X-NexusGuard-Test-Signature"], expected_sig)
            assert api_key not in str(headers)
            return _SuccessResponse()

    with client.websocket_connect(f"/ws/events?site_id={site_id}") as ws:
        with patch("app.onboarding.router.httpx.AsyncClient", _WorkingAsyncClient):
            run_res = client.post(
                f"/api/sites/{site_id}/tests/schema-enumeration",
                json={"confirm_domain": domain},
            )
            assert run_res.status_code == 200
            assert run_res.json()["test_result"]["authorized_test"] is True

        # Simulate the lab posting the detected authorized schema-enumeration event into NexusGuard ingest
        ingest_res = client.post(
            "/api/ingest/events",
            headers={"X-NexusGuard-Key": api_key},
            json={
                "site_domain": domain,
                "event_type": "SCHEMA_ENUMERATION",
                "severity": "CRITICAL",
                "source_ip": "127.0.0.1",
                "http_method": "POST",
                "request_path": "/api/nexusguard/test/schema-enumeration",
                "status_code": 200,
                "schema_name": "main",
                "table_name": "decoy_admin_credentials",
                "detection_reason": "[AUTHORIZED DEMO TEST] Metadata schema enumeration detected",
                "metadata": {"is_authorized_test": True},
            },
        )
        assert ingest_res.status_code == 201
        ingest_event = ingest_res.json()["event"]
        alert_id = ingest_event["alert_id"]
        assert alert_id is not None
        assert ingest_event["is_authorized_test"] is True

        # WebSocket receives site_status and immediate critical security_event
        received_types = {}
        for _ in range(3):
            msg = ws.receive_json()
            received_types[msg["type"]] = msg
            if "security_event" in received_types:
                break

        assert "security_event" in received_types
        ws_evt = received_types["security_event"]["event"]
        assert ws_evt["event_type"] == "SCHEMA_ENUMERATION"
        assert ws_evt["severity"] == "CRITICAL"
        assert ws_evt["alert_id"] == alert_id
        assert ws_evt["is_authorized_test"] is True
        assert ws_evt["schema_name"] == "main"
        assert ws_evt["table_name"] == "decoy_admin_credentials"

        # Database schema endpoint shows attacked table highlighted
        schema_view_1 = client.get(f"/api/sites/{site_id}/database-schema").json()
        assert len(schema_view_1["active_attack_targets"]) == 1
        assert schema_view_1["active_attack_targets"][0]["table_name"] == "decoy_admin_credentials"
        assert schema_view_1["active_attack_targets"][0]["is_authorized_test"] is True

        # Acknowledging (INVESTIGATING) retains the event & schema highlight
        ack_res = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "INVESTIGATING"})
        assert ack_res.status_code == 200
        schema_view_2 = client.get(f"/api/sites/{site_id}/database-schema").json()
        assert len(schema_view_2["active_attack_targets"]) == 1

        # Resolving clears the schema attack highlight
        resolve_res = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "RESOLVED"})
        assert resolve_res.status_code == 200
        schema_view_3 = client.get(f"/api/sites/{site_id}/database-schema").json()
        assert schema_view_3["active_attack_targets"] == []

        # Deleting the site emits site_deleted over the site-scoped WebSocket
        del_res = client.request(
            "DELETE",
            f"/api/sites/{site_id}",
            json={"confirm_domain": domain},
        )
        assert del_res.status_code == 200
        deleted_msg = None
        for _ in range(4):
            frame = ws.receive_json()
            if frame.get("type") == "site_deleted":
                deleted_msg = frame
                break
        assert deleted_msg == {"type": "site_deleted", "site_id": site_id}
