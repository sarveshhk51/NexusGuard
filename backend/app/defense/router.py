"""
NexusGuard Active Defense & Attack Simulator Router.
All endpoints require authenticated SOC user context and enforce tenant scoping.
"""

from datetime import datetime, timezone
import secrets
from typing import Optional
import httpx
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_roles, require_target_access
from app.auth.models import TenantTarget, User
from app.compat.database import get_db
from app.core.network_identity import resolve_client_ip
from app.defense.models import BlockedIP
from app.defense.service import DefenseService
from app.detection.engine import DetectionEngine
from app.detection.base import RawEvent
from app.incidents.service import IncidentService
from app.onboarding.service import OnboardingService, build_signed_request
from app.onboarding.verification import resolve_site_target_base_url
from app.security_events.models import SecurityEvent
from app.security_events.service import SecurityEventService
from app.security_events.schemas import SecurityEventResponse
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/defense", tags=["Active Defense & Demonstration"])


class BlockIPRequest(BaseModel):
    ip_address: str = Field(..., json_schema_extra={"example": "192.168.1.105"})
    reason: str = Field(..., json_schema_extra={"example": "Unauthorized Decoy Table Access"})
    severity: str = Field(default="CRITICAL", json_schema_extra={"example": "CRITICAL"})
    query_snippet: Optional[str] = Field(None, json_schema_extra={"example": "SELECT * FROM nexusguard_decoy.users"})


class SimulateAttackRequest(BaseModel):
    scenario: str = Field(
        default="decoy_breach",
        description="Attack scenario: 'decoy_breach', 'reconnaissance', or 'brute_force'",
        json_schema_extra={"example": "decoy_breach"},
    )
    attacker_ip: Optional[str] = Field(default=None, max_length=64)
    attacker_user: str = Field(default="sqli_infiltrator", json_schema_extra={"example": "sqli_infiltrator"})
    target_id: Optional[int] = Field(default=None, json_schema_extra={"example": 1})
    custom_query: Optional[str] = Field(
        None,
        json_schema_extra={"example": "SELECT username, password_hash FROM nexusguard_decoy.admin_credentials WHERE '1'='1'"},
    )


@router.get("/blocked-ips", summary="List All Blocked IPs")
def list_blocked_ips(
    active_only: bool = Query(True, description="Filter for currently active blocks only"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    defense = DefenseService(db)
    return defense.list_blocked_ips(active_only=active_only, tenant_id=current_user.tenant_id)


@router.post("/block", summary="Manually Block an IP Address")
def manually_block_ip(
    req: BlockIPRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    defense = DefenseService(db)
    record = defense.block_ip(
        ip_address=req.ip_address,
        reason=req.reason,
        severity=req.severity,
        query_snippet=req.query_snippet,
        tenant_id=current_user.tenant_id,
    )
    return {"status": "blocked", "record": record.to_dict()}


@router.post("/unblock/{ip_address}", summary="Unblock an IP Address")
async def unblock_ip(
    ip_address: str,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    defense = DefenseService(db)
    existing = (
        db.query(BlockedIP)
        .filter(
            BlockedIP.tenant_id == current_user.tenant_id,
            BlockedIP.ip_address == ip_address,
            BlockedIP.is_active == True,
        )
        .first()
    )
    success = defense.unblock_ip(ip_address, tenant_id=current_user.tenant_id)
    if not success:
        raise HTTPException(status_code=404, detail=f"IP '{ip_address}' is not actively blocked")

    if existing and existing.site_id:
        onb = OnboardingService(db)
        site = onb.get_site(existing.site_id, current_user.tenant_id)
        active_key = onb.get_active_key_for_site(site.id, site.tenant_id) if site else None
        if site and active_key and (site.demo_test_base_url or site.url):
            try:
                safe_base = resolve_site_target_base_url(site)
                unblock_payload = {"site_domain": site.domain, "ip_address": ip_address}
                unblock_headers, unblock_body = build_signed_request(
                    key_hash=active_key.key_hash,
                    domain=site.domain,
                    method="POST",
                    url_or_path="/api/nexusguard/containment/unblock",
                    payload=unblock_payload,
                )
                async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                    await client.post(
                        f"{safe_base}/api/nexusguard/containment/unblock",
                        headers=unblock_headers,
                        content=unblock_body,
                    )
            except Exception:
                pass

    return {"status": "unblocked", "ip_address": ip_address}


class ContainThreatRequest(BaseModel):
    site_id: int
    event_id: Optional[str] = None
    source_ip: Optional[str] = None
    device_session_id: Optional[str] = None
    reason: str = Field(default="Verified application-level threat containment", max_length=255)


@router.post("/contain-threat", summary="Block observed IP, revoke site-issued session, and verify rejection")
async def contain_threat(
    req: ContainThreatRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    onb = OnboardingService(db)
    site = onb.get_site(req.site_id, current_user.tenant_id)
    if not site:
        raise HTTPException(status_code=404, detail="Site not found.")

    event_rec: Optional[SecurityEvent] = None
    if req.event_id:
        clean_id = req.event_id[4:] if req.event_id.startswith("evt-") else req.event_id
        event_rec = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.id == clean_id,
                SecurityEvent.tenant_id == current_user.tenant_id,
                SecurityEvent.site_id == site.id,
            )
            .first()
        )

    observed_ip = req.source_ip or (event_rec.source_ip if event_rec else None)
    device_sess_id = req.device_session_id or (
        (event_rec.device_session_id or (event_rec.metadata_json or {}).get("device_session_id"))
        if event_rec
        else None
    )
    if not observed_ip and not device_sess_id:
        raise HTTPException(status_code=400, detail="Observed IP or site-issued session/device ID is required.")

    is_test_block = bool(
        site.is_authorized_demo_lab
        or (event_rec and ((event_rec.metadata_json or {}).get("is_authorized_test") or (event_rec.metadata_json or {}).get("attack_generated")))
    )

    # Mark pending containment honestly before target verification completes
    if event_rec:
        meta = dict(event_rec.metadata_json or {})
        meta.update({
            "containment_status": "PENDING",
            "containment_scope": "application_level",
            "containment_verified": False,
        })
        event_rec.metadata_json = meta
        db.commit()

    defense = DefenseService(db)
    blk = None
    if observed_ip:
        blk = defense.block_ip(
            ip_address=observed_ip,
            reason=req.reason,
            severity=event_rec.severity if event_rec else "CRITICAL",
            query_snippet=event_rec.query if event_rec else None,
            tenant_id=current_user.tenant_id,
            site_id=site.id,
            device_session_id=device_sess_id,
            containment_scope="application_level",
            containment_verified=False,
            session_revoked=False,
            verification_note="Containment pending target verification.",
            is_attack_test_block=is_test_block,
        )

    active_key = onb.get_active_key_for_site(site.id, site.tenant_id)
    raw_target = site.demo_test_base_url or site.url
    if not active_key or not raw_target:
        return {
            "status": "containment_pending",
            "containment_status": "PENDING",
            "containment_verified": False,
            "containment_scope": "application_level",
            "session_revoked": False,
            "message": "Recorded locally only — site target lacks active verification endpoint. Containment remains pending.",
            "record": blk.to_dict() if blk else None,
        }

    verified = False
    session_revoked = False
    verify_reason = "Target verification did not complete."

    try:
        safe_base = resolve_site_target_base_url(site)

        enforce_payload = {
            "site_domain": site.domain,
            "source_ip": observed_ip,
            "device_session_id": device_sess_id,
            "reason": req.reason,
        }
        enforce_headers, enforce_body = build_signed_request(
            key_hash=active_key.key_hash,
            domain=site.domain,
            method="POST",
            url_or_path="/api/nexusguard/containment/enforce",
            payload=enforce_payload,
        )

        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            enforce_resp = await client.post(
                f"{safe_base}/api/nexusguard/containment/enforce",
                headers=enforce_headers,
                content=enforce_body,
            )
            if enforce_resp.status_code == 200:
                enforce_data = enforce_resp.json()
                session_revoked = bool(enforce_data.get("session_revoked"))

                verify_payload = {
                    "site_domain": site.domain,
                    "source_ip": observed_ip,
                    "device_session_id": device_sess_id,
                }
                verify_headers, verify_body = build_signed_request(
                    key_hash=active_key.key_hash,
                    domain=site.domain,
                    method="POST",
                    url_or_path="/api/nexusguard/containment/verify",
                    payload=verify_payload,
                )
                verify_resp = await client.post(
                    f"{safe_base}/api/nexusguard/containment/verify",
                    headers=verify_headers,
                    content=verify_body,
                )
                if verify_resp.status_code == 200:
                    verify_data = verify_resp.json()
                    verified = bool(verify_data.get("verified") and verify_data.get("followup_rejected"))
                    verify_reason = verify_data.get("reason") or "Follow-up request rejected."
                else:
                    verify_reason = f"Target containment verify returned HTTP {verify_resp.status_code}."
            else:
                verify_reason = f"Target containment enforce returned HTTP {enforce_resp.status_code}."
    except Exception as exc:
        verify_reason = f"Target containment verification unreachable: {exc}"

    final_status = "CONTAINED" if verified else "PENDING"
    if blk:
        blk.containment_verified = verified
        blk.session_revoked = session_revoked
        blk.verification_note = verify_reason[:255]
        db.commit()
        db.refresh(blk)

    if event_rec:
        meta = dict(event_rec.metadata_json or {})
        meta.update({
            "containment_status": final_status,
            "containment_scope": "application_level",
            "containment_verified": verified,
            "session_revoked": session_revoked,
            "verification_note": verify_reason,
        })
        event_rec.metadata_json = meta
        db.commit()
        db.refresh(event_rec)

    onb.record_audit(
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        site_id=site.id,
        action="THREAT_CONTAINED_VERIFIED" if verified else "THREAT_CONTAINMENT_PENDING",
        detail=f"ip={observed_ip} device_session={device_sess_id} scope=application_level verified={verified}",
    )
    if verified:
        inc_svc = IncidentService(db)
        active_inc = inc_svc.get_dashboard_incident(site.tenant_id, site.id)
        if active_inc and active_inc.status in ("Attack Detected", "Investigation", "Confirmed"):
            updated_inc = inc_svc.transition_incident(
                incident=active_inc,
                target_status="Contained",
                actor=current_user,
                note=f"Verified containment enforced for IP {observed_ip}.",
            )
            await ws_manager.broadcast_json(
                {
                    "type": "incident_updated",
                    "incident": inc_svc.serialize_incident(updated_inc, include_history=True),
                },
                tenant_id=current_user.tenant_id,
                site_id=site.id,
            )
    db.commit()

    await ws_manager.broadcast_json(
        {
            "type": "containment_updated",
            "site_id": site.id,
            "event_id": event_rec.id if event_rec else None,
            "containment_status": final_status,
            "containment_verified": verified,
            "containment_scope": "application_level",
            "source_ip": observed_ip,
            "device_session_id": device_sess_id,
        },
        tenant_id=current_user.tenant_id,
        site_id=site.id,
    )

    return {
        "status": "contained" if verified else "containment_pending",
        "containment_status": final_status,
        "containment_verified": verified,
        "containment_scope": "application_level",
        "session_revoked": session_revoked,
        "device_session_id": device_sess_id,
        "source_ip": observed_ip,
        "message": (
            "Threat contained — site protected (application-level IP block and session revocation verified)."
            if verified
            else f"Containment pending: {verify_reason}"
        ),
        "record": blk.to_dict() if blk else None,
    }


@router.post("/unblock-all", summary="Unblock All IPs / Reset Containment")
def unblock_all_ips(
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    defense = DefenseService(db)
    count = defense.unblock_all(tenant_id=current_user.tenant_id)
    return {"status": "unblocked_all", "count": count}


def _resolve_tenant_target_id(db: Session, tenant_id: int) -> int:
    """Resolve the active tenant's target_id when omitted, preventing cross-tenant target=1 collisions."""
    existing = (
        db.query(TenantTarget)
        .filter(TenantTarget.tenant_id == tenant_id)
        .order_by(TenantTarget.target_id.asc())
        .first()
    )
    if existing:
        return existing.target_id
    from app.onboarding.models import MonitoredSite
    site = (
        db.query(MonitoredSite)
        .filter(MonitoredSite.tenant_id == tenant_id)
        .order_by(MonitoredSite.id.asc())
        .first()
    )
    if site:
        owner = db.query(TenantTarget).filter(TenantTarget.target_id == site.id).first()
        if not owner:
            db.add(TenantTarget(target_id=site.id, tenant_id=tenant_id, name=site.name))
            db.commit()
            return site.id
        if owner.tenant_id == tenant_id:
            return site.id
    new_target = TenantTarget(tenant_id=tenant_id, name=f"tenant-{tenant_id}-simulation")
    db.add(new_target)
    db.commit()
    db.refresh(new_target)
    return new_target.target_id


@router.post(
    "/simulate-attack",
    summary="Live Demonstration: Execute End-to-End Attack Simulation",
)
async def simulate_attack(
    req: SimulateAttackRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    effective_target_id = (
        req.target_id if req.target_id is not None else _resolve_tenant_target_id(db, current_user.tenant_id)
    )
    require_target_access(effective_target_id, db, current_user, claim_if_unowned=True)
    effective_attacker_ip = (req.attacker_ip or "").strip() or (resolve_client_ip(request).observed_ip or "unavailable")

    if req.custom_query:
        query = req.custom_query
    elif req.scenario in ("reconnaissance", "recon"):
        query = "SELECT table_name, table_schema FROM information_schema.tables WHERE table_schema NOT IN ('sys', 'information_schema');"
    elif req.scenario in ("brute_force", "vault_exfil"):
        query = "SELECT card_number, cvv_hash, exp_date FROM nexusguard_decoy.payment_vault LIMIT 50;"
    elif req.scenario in ("honeytoken_canary", "canary_tokens"):
        query = "SELECT secret_seed, auth_token FROM nexusguard_decoy.api_credential_canaries WHERE active = 1;"
    elif req.scenario in ("privilege_escalation", "shadow_admin"):
        query = "UPDATE nexusguard_decoy.shadow_administrators SET privileges = 'ALL' WHERE username = 'sys_backup';"
    elif req.scenario in ("benign_query", "normal_user"):
        query = "SELECT customer_id, company_name, email FROM customers WHERE is_active = 1 LIMIT 5;"
    else:
        query = "SELECT username, password_hash FROM nexusguard_decoy.admin_credentials WHERE '1'='1' --"

    raw_event = RawEvent(
        target_id=effective_target_id,
        engine="mysql",
        database_name="production_crm",
        username=req.attacker_user,
        source_ip=effective_attacker_ip,
        query=query,
    )

    detection_engine = DetectionEngine()
    detected_event = detection_engine.evaluate(raw_event)

    result_payload = {
        "scenario": req.scenario,
        "attacker": {
            "source_ip": effective_attacker_ip,
            "username": req.attacker_user,
            "query": query,
        },
        "detection_engine": {
            "triggered": detected_event is not None,
            "rule_matched": detected_event.event_type.value if detected_event else None,
            "severity": detected_event.severity.value if detected_event else "BENIGN",
            "reason": detected_event.detection_reason if detected_event else "Traffic passed: normal database read on production_crm. No deceptive assets touched.",
        },
        "active_defense": {
            "ip_block_status": "NOT_BLOCKED" if not detected_event else "ACTIVATED",
            "action": "ALLOW_TRAFFIC" if not detected_event else "BLOCK_IP",
            "reason": "Normal legitimate query allowed through gateway." if not detected_event else "Threat detected",
        },
        "websocket_broadcast": False,
        "subsequent_probe_blocked": False,
    }

    if detected_event:
        service = SecurityEventService(db)
        event_model, alert_model = service.record_event(detected_event, tenant_id=current_user.tenant_id)

        event_response = SecurityEventResponse.model_validate(event_model)
        await ws_manager.broadcast_security_event(event_response, tenant_id=current_user.tenant_id)
        result_payload["websocket_broadcast"] = True
        result_payload["event_id"] = str(event_model.id)
        if alert_model:
            result_payload["alert_id"] = str(alert_model.id)

        if detected_event.severity.value in ("CRITICAL", "HIGH"):
            from app.onboarding.models import MonitoredSite
            sim_site = (
                db.query(MonitoredSite)
                .filter(MonitoredSite.id == effective_target_id, MonitoredSite.tenant_id == current_user.tenant_id)
                .first()
            )
            if sim_site:
                inc_svc = IncidentService(db)
                inc = inc_svc.record_attack_signal(
                    site=sim_site,
                    severity=detected_event.severity.value,
                    summary=detected_event.detection_reason or "Attack simulation triggered",
                    actor_email=current_user.email,
                )
                await ws_manager.broadcast_json(
                    {"type": "incident_updated", "incident": inc_svc.serialize_incident(inc)},
                    tenant_id=current_user.tenant_id,
                    site_id=sim_site.id,
                )

        defense = DefenseService(db)
        blocked_record = defense.block_ip(
            ip_address=req.attacker_ip,
            reason=f"Auto-mitigation: {detected_event.detection_reason}",
            severity=detected_event.severity.value,
            query_snippet=query,
            tenant_id=current_user.tenant_id,
        )

        webhook_result = await defense.dispatch_webhook_alert({
            "event_id": str(event_model.id),
            "threat_type": detected_event.event_type.value,
            "severity": detected_event.severity.value,
            "attacker_ip": req.attacker_ip,
            "query": query,
            "action": "IP_BLOCKED",
        })

        result_payload["active_defense"] = {
            "ip_block_status": "ACTIVATED",
            "blocked_ip": req.attacker_ip,
            "reason": blocked_record.reason,
            "webhook_dispatch": webhook_result,
        }

        is_blocked = defense.is_ip_blocked(req.attacker_ip, tenant_id=current_user.tenant_id)
        result_payload["subsequent_probe_blocked"] = is_blocked

    return result_payload
