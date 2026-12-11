"""
Authenticated Website Onboarding, Schema Discovery, Deletion, and Authorized Test Router.
All routes require a valid authenticated user session and enforce tenant ownership.
"""

from datetime import datetime, timezone
import os
import secrets
from typing import Any, Dict, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, status
import httpx
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import User
from app.compat.database import get_db
from app.incidents.service import ACTIVE_ATTACK_STATES, IncidentService
from app.onboarding.service import (
    OnboardingService,
    SUPPORTED_RUNTIMES,
    build_signed_request,
)
from app.onboarding.verification import ensure_safe_outbound_url, resolve_site_target_base_url
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/sites", tags=["Website Onboarding & Credentials"])


class SiteCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=512)
    url: str = Field(..., min_length=4, max_length=512)
    runtime: str = Field(default="nodejs-express", max_length=64)
    verification_method: str = Field(default="well_known", pattern="^(well_known|dns_txt)$")


class DeleteSiteRequest(BaseModel):
    confirm_domain: str = Field(..., min_length=1, max_length=255)


class SchemaAuthorizationRequest(BaseModel):
    authorized: bool
    scan_interval_seconds: Optional[int] = Field(default=None, ge=30, le=3600)


class DemoLabModeRequest(BaseModel):
    enabled: bool
    demo_test_base_url: Optional[str] = Field(default=None, max_length=512)


class SchemaEnumTestRequest(BaseModel):
    confirm_domain: str = Field(..., min_length=1, max_length=255)


class IncidentConfirmRequest(BaseModel):
    confirmed: bool
    note: Optional[str] = Field(default=None, max_length=512)


@router.get("/runtimes", summary="List supported server-side integration runtimes")
def list_supported_runtimes(current_user: User = Depends(get_current_user)):
    return [
        {"id": key, "label": label}
        for key, label in SUPPORTED_RUNTIMES.items()
    ]


@router.get("", summary="List registered websites for current tenant")
def list_sites(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return OnboardingService(db).list_sites(current_user.tenant_id)


@router.post("", status_code=status.HTTP_201_CREATED, summary="Register a website for monitoring")
def register_site(
    payload: SiteCreateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    try:
        site = service.create_site(
            tenant_id=current_user.tenant_id,
            user_id=current_user.id,
            name=payload.name,
            description=payload.description,
            url=payload.url,
            runtime=payload.runtime,
            verification_method=payload.verification_method,
        )
        return service.serialize_site(site)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("/{site_id}/status", summary="Get onboarding and live health status for a site")
def get_site_status(
    site_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")
    return service.serialize_site(site)


@router.delete("/{site_id}", summary="Permanently delete a website deployment and all associated telemetry")
async def delete_site_deployment(
    site_id: int,
    payload: DeleteSiteRequest = Body(...),
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    try:
        result = service.delete_site_deployment(
            site_id=site_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.id,
            confirm_domain=payload.confirm_domain,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    await ws_manager.close_site_connections(current_user.tenant_id, site_id)
    return result


@router.post("/{site_id}/verification-token", summary="Generate a fresh short-lived domain verification token")
def regenerate_site_verification_token(
    site_id: int,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")
    updated = service.regenerate_verification_token(site, user_id=current_user.id)
    return {"site": service.serialize_site(updated)}


@router.post("/{site_id}/verify-domain", summary="Verify domain ownership via DNS TXT or well-known file")
def verify_site_domain(
    site_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    ok, message = service.verify_site_domain(site, user_id=current_user.id)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)
    return {"verified": True, "message": message, "site": service.serialize_site(site)}


@router.post(
    "/{site_id}/api-key",
    status_code=status.HTTP_201_CREATED,
    summary="Issue one active ingestion API key (plaintext returned once)",
)
def create_site_api_key(
    site_id: int,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    try:
        key_rec, plaintext = service.issue_api_key(site, user_id=current_user.id)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except FileExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    return {
        "api_key": plaintext,
        "key_prefix": key_rec.key_prefix,
        "created_at": key_rec.created_at.isoformat(),
        "warning": "This key will not be shown again. Save it now.",
        "site": service.serialize_site(site),
    }


@router.post(
    "/{site_id}/api-key/rotate",
    summary="Revoke active key and issue a replacement ingestion key",
)
def rotate_site_api_key(
    site_id: int,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    try:
        key_rec, plaintext = service.rotate_api_key(site, user_id=current_user.id)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    return {
        "api_key": plaintext,
        "key_prefix": key_rec.key_prefix,
        "created_at": key_rec.created_at.isoformat(),
        "warning": (
            "This key will not be shown again. Save it now. "
            "Your previous integration key has been revoked and will stop authenticating until redeployed."
        ),
        "site": service.serialize_site(site),
    }


@router.delete("/{site_id}/api-key", summary="Revoke the active ingestion key for this site")
def revoke_site_api_key(
    site_id: int,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    revoked = service.revoke_api_key(site, user_id=current_user.id)
    if not revoked:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active API key found.")
    return {"revoked": True, "site": service.serialize_site(site)}


@router.post("/{site_id}/authorize-schema-scan", summary="Authorize or update metadata-only schema scanning")
def authorize_schema_scan(
    site_id: int,
    payload: SchemaAuthorizationRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    updated = service.authorize_schema_scan(
        site,
        user_id=current_user.id,
        authorized=payload.authorized,
        scan_interval_seconds=payload.scan_interval_seconds,
    )
    return service.serialize_site(updated)


@router.get("/{site_id}/database-schema", summary="Get discovered metadata-only schema map and active attack targets")
def get_site_database_schema(
    site_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")
    return service.get_database_schema_view(site)


@router.post("/{site_id}/demo-lab-mode", summary="Explicitly enable or disable authorized demo/lab testing")
def configure_demo_lab_mode(
    site_id: int,
    payload: DemoLabModeRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    try:
        updated = service.set_demo_lab_mode(
            site,
            user_id=current_user.id,
            enabled=payload.enabled,
            demo_test_base_url=payload.demo_test_base_url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return service.serialize_site(updated)


@router.post(
    "/{site_id}/tests/schema-enumeration",
    summary="Initiate an authorized read-only metadata schema-enumeration test on an approved demo/lab site",
)
async def initiate_schema_enumeration_test(
    site_id: int,
    payload: SchemaEnumTestRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    if not site.is_authorized_demo_lab:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Schema-enumeration tests are restricted to websites explicitly marked as authorized demo/lab deployments.",
        )

    if site.onboarding_state != "connected":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Website must be connected with an active heartbeat before running an authorized test.",
        )

    if payload.confirm_domain.strip().lower() != site.domain.lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target domain confirmation does not match the registered site domain.",
        )

    active_key = service.get_active_key_for_site(site.id, site.tenant_id)
    if not active_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An active API key is required to authenticate the authorized test request.",
        )

    try:
        safe_base_url = resolve_site_target_base_url(site)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    test_payload = {"site_domain": site.domain, "authorized_by": current_user.email}
    test_headers, test_body = build_signed_request(
        key_hash=active_key.key_hash,
        domain=site.domain,
        method="POST",
        url_or_path="/api/nexusguard/test/schema-enumeration",
        payload=test_payload,
    )

    test_endpoint = f"{safe_base_url}/api/nexusguard/test/schema-enumeration"
    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
            resp = await client.post(
                test_endpoint,
                headers=test_headers,
                content=test_body,
            )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Authorized test endpoint is unavailable on {safe_base_url}: {exc}",
        )

    if resp.status_code in (404, 405, 501):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The connected demo website does not support the authorized schema-enumeration test endpoint yet.",
        )

    if resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Demo website test endpoint returned HTTP {resp.status_code}.",
        )

    service.record_audit(
        tenant_id=site.tenant_id,
        user_id=current_user.id,
        site_id=site.id,
        action="AUTHORIZED_SCHEMA_ENUM_TEST",
        detail=f"Initiated authorized metadata-only schema-enumeration test on {site.domain}",
    )
    db.commit()

    return {
        "status": "completed",
        "site_id": site.id,
        "domain": site.domain,
        "test_result": resp.json(),
    }


@router.post("/{site_id}/confirm-deployment", summary="Mark server-side key deployment as confirmed by operator")
def confirm_site_deployment(
    site_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")
    try:
        updated = service.confirm_deployment(site, user_id=current_user.id)
        return service.serialize_site(updated)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{site_id}/test-connection", summary="Verify a real authenticated heartbeat or event was received")
def test_site_connection(
    site_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    connected, message = service.verify_live_connection(site)
    return {
        "connected": connected,
        "message": message,
        "site": service.serialize_site(site),
    }


@router.post("/{site_id}/incident", summary="Explicitly confirm or clear a verified security incident")
async def set_site_incident(
    site_id: int,
    payload: IncidentConfirmRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    inc_svc = IncidentService(db)
    active_inc = inc_svc.get_active_incident(site.tenant_id, site.id)

    if payload.confirmed:
        if not active_inc or active_inc.status not in ACTIVE_ATTACK_STATES:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot confirm incident: no active attack detected for this target.",
            )
        if active_inc.status in ("Confirmed", "Controlled", "Safe", "Resolved"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Incident cannot be confirmed while in '{active_inc.status}' state.",
            )
        updated_inc = inc_svc.transition_incident(
            incident=active_inc,
            target_status="Confirmed",
            actor=current_user,
            note=payload.note,
        )
    else:
        if active_inc and active_inc.status in ACTIVE_ATTACK_STATES:
            updated_inc = inc_svc.transition_incident(
                incident=active_inc,
                target_status="Safe",
                actor=current_user,
                note=payload.note or "Incident declared safe by operator.",
            )
        else:
            site.incident_confirmed = False
            site.incident_note = None
            updated_inc = active_inc

    service.record_audit(
        tenant_id=site.tenant_id,
        user_id=current_user.id,
        site_id=site.id,
        action="INCIDENT_CONFIRMED" if payload.confirmed else "INCIDENT_CLEARED",
        detail=f"site={site.domain} note={(payload.note or '').strip() or 'none'}",
    )
    db.commit()
    db.refresh(site)

    serialized_site = service.serialize_site(site)
    if updated_inc is not None:
        await ws_manager.broadcast_json(
            {
                "type": "incident_updated",
                "incident": inc_svc.serialize_incident(updated_inc, include_history=True),
                "site": serialized_site,
            },
            tenant_id=site.tenant_id,
            site_id=site.id,
        )
    await ws_manager.broadcast_json(
        {"type": "site_status", "site": serialized_site},
        tenant_id=site.tenant_id,
        site_id=site.id,
    )
    return serialized_site


@router.post("/{site_id}/integration-diagnostic", summary="Run a non-secret integration diagnostic during an active attack")
async def run_site_integration_diagnostic(
    site_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    inc_svc = IncidentService(db)
    active_inc = inc_svc.get_active_incident(site.tenant_id, site.id)
    if not active_inc or active_inc.status not in ("Attack Detected", "Investigation", "Confirmed", "Contained"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Integration diagnostics are only available during an active, non-controlled attack incident.",
        )

    active_key = service.get_active_key_for_site(site.id, site.tenant_id)
    checks = [
        {
            "check": "domain_verification",
            "ok": bool(site.domain_verified),
            "detail": f"Domain verification {'passed' if site.domain_verified else 'pending'} for {site.domain}",
        },
        {
            "check": "ingestion_credential",
            "ok": active_key is not None,
            "detail": (
                f"Active ingestion credential prefix {active_key.key_prefix}*** present"
                if active_key
                else "No active ingestion credential configured"
            ),
        },
        {
            "check": "heartbeat_telemetry",
            "ok": site.last_heartbeat_at is not None,
            "detail": (
                f"Last heartbeat recorded at {site.last_heartbeat_at.isoformat()}"
                if site.last_heartbeat_at
                else "No authenticated heartbeat received yet"
            ),
        },
    ]

    capability_ok = False
    capability_detail = "Target capability probe skipped (no active key or remote endpoint)."
    if active_key and (site.demo_test_base_url or site.url):
        try:
            safe_base = resolve_site_target_base_url(site)
            cap_headers, _ = build_signed_request(
                key_hash=active_key.key_hash,
                domain=site.domain,
                method="GET",
                url_or_path="/api/nexusguard/capabilities",
                payload=None,
            )
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                resp = await client.get(f"{safe_base}/api/nexusguard/capabilities", headers=cap_headers)
            if resp.status_code == 200:
                capability_ok = True
                body = resp.json() if resp.content else {}
                capability_detail = (
                    f"Authenticated capability handshake HTTP 200 (version {body.get('integration_version', 'unknown')})"
                )
            else:
                capability_detail = f"Capability handshake returned HTTP {resp.status_code}"
        except Exception as exc:
            capability_detail = f"Target capability probe unreachable: {exc.__class__.__name__}"

    checks.append(
        {
            "check": "capability_handshake",
            "ok": capability_ok,
            "detail": capability_detail,
        }
    )

    inc_svc.record_diagnostic_run(
        incident=active_inc,
        actor=current_user,
        note=f"Integration diagnostic executed ({sum(1 for c in checks if c['ok'])}/{len(checks)} checks passed).",
    )
    service.record_audit(
        tenant_id=site.tenant_id,
        user_id=current_user.id,
        site_id=site.id,
        action="INTEGRATION_DIAGNOSTIC_RUN",
        detail=f"site={site.domain} passed={sum(1 for c in checks if c['ok'])}/{len(checks)}",
    )
    db.commit()

    return {
        "status": "completed",
        "site_id": site.id,
        "domain": site.domain,
        "checks": checks,
        "incident": inc_svc.serialize_incident(active_inc, include_history=True),
    }


@router.post("/{site_id}/mark-healthy", summary="Resolve active threats/alerts and restore website health to Healthy")
async def mark_site_healthy(
    site_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    from app.onboarding.health import compute_site_health
    from app.security_events.models import Alert, EventStatusEnum, SecurityEvent

    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    now = datetime.now(timezone.utc)
    open_statuses = [EventStatusEnum.NEW.value, EventStatusEnum.INVESTIGATING.value]

    open_events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.tenant_id == site.tenant_id,
            SecurityEvent.site_id == site.id,
            SecurityEvent.status.in_(open_statuses),
        )
        .all()
    )
    event_ids = [e.id for e in open_events]
    for ev in open_events:
        ev.status = EventStatusEnum.RESOLVED.value

    resolved_alerts = 0
    if event_ids:
        open_alerts = (
            db.query(Alert)
            .filter(
                Alert.tenant_id == site.tenant_id,
                Alert.event_id.in_(event_ids),
                Alert.status.in_(open_statuses),
            )
            .all()
        )
        for al in open_alerts:
            al.status = EventStatusEnum.RESOLVED.value
            al.resolved_at = now
        resolved_alerts = len(open_alerts)

    site.incident_confirmed = False
    site.incident_note = None
    site.last_error = None
    IncidentService(db).resolve_active_for_mark_healthy(site=site, actor=current_user)
    if site.last_heartbeat_at is not None:
        site.health_status = "Healthy"
    site.health_status = compute_site_health(site, db, now=now)

    service.record_audit(
        tenant_id=site.tenant_id,
        user_id=current_user.id,
        site_id=site.id,
        action="SITE_MARKED_HEALTHY",
        detail=f"site={site.domain} resolved_events={len(open_events)} resolved_alerts={resolved_alerts} status={site.health_status}",
    )
    db.commit()
    db.refresh(site)

    serialized = service.serialize_site(site)
    await ws_manager.broadcast_json(
        {"type": "site_status", "site": serialized},
        tenant_id=site.tenant_id,
        site_id=site.id,
    )
    return {
        "status": "healthy" if serialized["health_status"] == "Healthy" else "updated",
        "resolved_events": len(open_events),
        "resolved_alerts": resolved_alerts,
        "site": serialized,
    }


@router.post(
    "/{site_id}/reset-attack-data",
    summary="Reset only attack-generated test telemetry, lab sessions, and test blocks for an authorized demo site",
)
async def reset_demo_site_attack_data(
    site_id: int,
    payload: DeleteSiteRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    service = OnboardingService(db)
    site = service.get_site(site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found.")

    try:
        ng_summary = service.reset_demo_attack_data(
            site,
            user_id=current_user.id,
            confirm_domain=payload.confirm_domain,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    target_reset: Dict[str, Any] = {"attempted": False}
    active_key = service.get_active_key_for_site(site.id, site.tenant_id)
    if active_key and (site.demo_test_base_url or site.url or os.getenv("EMPLOYEE_PORTAL_URL")):
        try:
            safe_base = resolve_site_target_base_url(site)
            reset_payload = {"site_domain": site.domain}
            reset_headers, reset_body = build_signed_request(
                key_hash=active_key.key_hash,
                domain=site.domain,
                method="POST",
                url_or_path="/api/nexusguard/reset-attack-data",
                payload=reset_payload,
            )
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                resp = await client.post(
                    f"{safe_base}/api/nexusguard/reset-attack-data",
                    headers=reset_headers,
                    content=reset_body,
                )
            target_reset = {
                "attempted": True,
                "status_code": resp.status_code,
                "result": resp.json() if resp.status_code == 200 else resp.text[:200],
            }
        except Exception as exc:
            target_reset = {"attempted": True, "error": str(exc)}

    serialized_site = service.serialize_site(site)
    await ws_manager.broadcast_json(
        {"type": "site_status", "site": serialized_site},
        tenant_id=site.tenant_id,
        site_id=site.id,
    )
    await ws_manager.broadcast_json(
        {"type": "site_attack_data_reset", "site_id": site.id},
        tenant_id=site.tenant_id,
        site_id=site.id,
    )

    return {
        "status": "reset_completed",
        "site_id": site.id,
        "domain": site.domain,
        "nexusguard_reset": ng_summary,
        "target_reset": target_reset,
        "preserved": {
            "employee_demo_records": True,
            "account_credentials": True,
            "integration_settings": True,
            "api_key_configuration": True,
            "baseline_schemas": True,
            "ambiguous_events_preserved": ng_summary["preserved_ambiguous_events"],
            "ambiguous_blocks_preserved": ng_summary["preserved_ambiguous_blocks"],
        },
        "site": serialized_site,
    }
