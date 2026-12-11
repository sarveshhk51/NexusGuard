"""Tests for single-active-session enforcement and backend-controlled incident state machine."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient

from app.auth.models import UserSession
from app.auth.service import AuthService
from app.compat.database import get_db
from app.main import app
from app.onboarding.models import MonitoredSite
from app.onboarding.service import OnboardingService, ingest_rate_limiter


def test_single_active_session_per_user_and_account_disable(db_session):
    auth = AuthService(db_session)
    admin = auth.provision_user(
        email="primary-admin@single-sess.test",
        password="Password!2026Long",
        full_name="Primary Admin",
        role="admin",
        tenant_slug="single-sess",
        tenant_name="Single Session Workspace",
    )
    other_user = auth.provision_user(
        email="second-operator@single-sess.test",
        password="Password!2026Long",
        full_name="Second Operator",
        role="analyst",
        tenant_slug="single-sess",
        tenant_name="Single Session Workspace",
    )

    def _override():
        yield db_session

    app.dependency_overrides[get_db] = _override
    try:
        with TestClient(app) as browser_a, TestClient(app) as browser_b, TestClient(app) as browser_other:
            # Independent user signs in
            assert browser_other.post(
                "/api/auth/login",
                json={"email": "second-operator@single-sess.test", "password": "Password!2026Long"},
            ).status_code == 200

            # Browser A signs in as Primary Admin
            login_a = browser_a.post(
                "/api/auth/login",
                json={"email": "primary-admin@single-sess.test", "password": "Password!2026Long"},
            )
            assert login_a.status_code == 200
            assert browser_a.get("/api/auth/me").status_code == 200

            # Browser B signs in as same Primary Admin -> atomically invalidates Browser A
            login_b = browser_b.post(
                "/api/auth/login",
                json={"email": "primary-admin@single-sess.test", "password": "Password!2026Long"},
            )
            assert login_b.status_code == 200
            assert browser_b.get("/api/auth/me").status_code == 200
            assert browser_b.get("/api/sites").status_code == 200

            # Browser A is rejected with exact superseded session message
            rejected_a = browser_a.get("/api/auth/me")
            assert rejected_a.status_code == 401
            assert rejected_a.headers.get("X-NexusGuard-Session-Status") == "superseded"
            assert (
                rejected_a.json()["detail"]
                == "Your account was signed in on another device. This session is no longer active."
            )
            assert browser_a.get("/api/sites").status_code == 401

            # Different user remains completely unaffected
            assert browser_other.get("/api/auth/me").status_code == 200

            # Strictly one active non-revoked session row in database for admin
            active_rows = (
                db_session.query(UserSession)
                .filter(UserSession.user_id == admin.id, UserSession.revoked_at.is_(None))
                .all()
            )
            assert len(active_rows) == 1

            # Admin disables second-operator -> immediately revokes their session
            dis_res = browser_b.patch(
                f"/api/auth/users/{other_user.id}/status",
                json={"is_active": False},
            )
            assert dis_res.status_code == 200
            assert dis_res.json()["is_active"] is False

            other_after = browser_other.get("/api/auth/me")
            assert other_after.status_code == 401
            assert other_after.headers.get("X-NexusGuard-Session-Status") == "account_disabled"

            # Re-enabling user must NOT silently revive their previously revoked session
            en_res = browser_b.patch(
                f"/api/auth/users/{other_user.id}/status",
                json={"is_active": True},
            )
            assert en_res.status_code == 200
            assert browser_other.get("/api/auth/me").status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_incident_state_machine_and_attack_button_gating(db_session):
    ingest_rate_limiter.reset()
    auth = AuthService(db_session)
    admin = auth.provision_user(
        email="soc-lead@inc-sm.test",
        password="Password!2026Long",
        full_name="SOC Lead",
        role="admin",
        tenant_slug="inc-sm",
        tenant_name="Incident SM Workspace",
    )
    auth.provision_user(
        email="viewer-only@inc-sm.test",
        password="Password!2026Long",
        full_name="Read Only Viewer",
        role="viewer",
        tenant_slug="inc-sm",
        tenant_name="Incident SM Workspace",
    )
    onb = OnboardingService(db_session)
    site = onb.create_site(
        tenant_id=admin.tenant_id,
        user_id=admin.id,
        name="Portal Target",
        url="https://portal.inc-sm.example.com",
        runtime="python-fastapi",
    )
    _, site_key = onb.issue_api_key(site, user_id=admin.id)

    def _override():
        yield db_session

    app.dependency_overrides[get_db] = _override
    try:
        with TestClient(app) as client, TestClient(app) as viewer_client:
            assert client.post(
                "/api/auth/login",
                json={"email": "soc-lead@inc-sm.test", "password": "Password!2026Long"},
            ).status_code == 200
            assert viewer_client.post(
                "/api/auth/login",
                json={"email": "viewer-only@inc-sm.test", "password": "Password!2026Long"},
            ).status_code == 200

            # 1. No active attack -> Confirm Incident & Check Integration Setup MUST be hidden & rejected
            sites_res = client.get("/api/sites").json()
            s0 = sites_res[0]
            assert s0["connection_status"] == "Initializing"
            assert s0["active_incident"]["status"] == "No Incident"
            assert s0["active_incident"]["controls"]["hide_on_dashboard"] is True
            assert s0["active_incident"]["controls"]["show_confirm_incident"] is False
            assert s0["active_incident"]["controls"]["show_check_integration"] is False
            assert client.post(f"/api/sites/{site.id}/incident", json={"confirmed": True}).status_code == 409
            assert client.post(f"/api/sites/{site.id}/integration-diagnostic").status_code == 409

            # 2. Offline target WITHOUT an attack -> buttons remain hidden
            row = db_session.query(MonitoredSite).filter(MonitoredSite.id == site.id).first()
            row.last_heartbeat_at = datetime.now(timezone.utc) - timedelta(minutes=10)
            db_session.commit()
            s_off = client.get("/api/sites").json()[0]
            assert s_off["connection_status"] == "Offline"
            assert s_off["active_incident"]["controls"]["hide_on_dashboard"] is True
            assert s_off["active_incident"]["controls"]["show_check_integration"] is False

            # Restore fresh heartbeat -> Online
            assert client.post(
                "/api/ingest/heartbeat",
                headers={"X-NexusGuard-Key": site_key},
                json={"site_domain": site.domain, "status": "ok"},
            ).status_code == 200
            assert client.get("/api/sites").json()[0]["connection_status"] == "Online"

            # 3. Genuine CRITICAL attack -> Attack Detected, both buttons visible & enabled
            assert client.post(
                "/api/ingest/events",
                headers={"X-NexusGuard-Key": site_key},
                json={
                    "site_domain": site.domain,
                    "event_type": "DECOY_ACCESS",
                    "severity": "CRITICAL",
                    "source_ip": "8.8.8.8",
                    "request_path": "/admin/backup.sql",
                    "detection_reason": "Decoy SQL backup access",
                },
            ).status_code == 201
            s_atk = client.get("/api/sites").json()[0]
            inc = s_atk["active_incident"]
            inc_id = inc["id"]
            assert inc["status"] == "Attack Detected"
            assert inc["controls"]["show_confirm_incident"] is True
            assert inc["controls"]["enable_confirm_incident"] is True
            assert inc["controls"]["show_check_integration"] is True
            assert inc["controls"]["enable_check_integration"] is True

            # 4. Run non-secret integration diagnostic during active attack (viewer gets 403)
            assert viewer_client.post(f"/api/sites/{site.id}/integration-diagnostic").status_code == 403
            diag = client.post(f"/api/sites/{site.id}/integration-diagnostic")
            assert diag.status_code == 200
            diag_body = diag.json()
            assert site_key not in str(diag_body)
            assert len(diag_body["checks"]) == 4

            # 5. Confirm incident once -> succeeds, disables duplicate confirmation
            conf1 = client.post(
                f"/api/incidents/{inc_id}/transition",
                json={"target_status": "Confirmed", "note": "SOC confirmed intrusion"},
            )
            assert conf1.status_code == 200
            conf_inc = conf1.json()["incident"]
            assert conf_inc["status"] == "Confirmed"
            assert conf_inc["confirmed_by_email"] == "soc-lead@inc-sm.test"
            assert conf_inc["controls"]["enable_confirm_incident"] is False
            assert conf_inc["controls"]["enable_check_integration"] is True
            # Duplicate confirm blocked cleanly
            assert client.post(
                f"/api/incidents/{inc_id}/transition",
                json={"target_status": "Confirmed"},
            ).status_code == 409

            # 6. Transition Confirmed -> Controlled -> both action buttons disabled
            ctrl = client.post(
                f"/api/incidents/{inc_id}/transition",
                json={"target_status": "Controlled"},
            )
            assert ctrl.status_code == 200
            assert ctrl.json()["incident"]["controls"]["enable_confirm_incident"] is False
            assert ctrl.json()["incident"]["controls"]["enable_check_integration"] is False
            # Diagnostic disallowed once controlled
            assert client.post(f"/api/sites/{site.id}/integration-diagnostic").status_code == 409

            # 7. Safe -> Resolved -> buttons hidden on normal dashboard, audit trail preserved
            safe_res = client.post(
                f"/api/incidents/{inc_id}/transition",
                json={"target_status": "Safe"},
            )
            assert safe_res.status_code == 200
            assert safe_res.json()["incident"]["controls"]["hide_on_dashboard"] is True
            assert safe_res.json()["incident"]["resolved_by_email"] == "soc-lead@inc-sm.test"

            res_final = client.post(
                f"/api/incidents/{inc_id}/transition",
                json={"target_status": "Resolved"},
            )
            assert res_final.status_code == 200
            assert client.post(
                f"/api/incidents/{inc_id}/transition",
                json={"target_status": "Confirmed"},
            ).status_code == 409

            hist = client.get(f"/api/incidents?site_id={site.id}").json()["incidents"]
            assert len(hist) == 1
            assert len(hist[0]["history"]) >= 4
    finally:
        app.dependency_overrides.clear()
