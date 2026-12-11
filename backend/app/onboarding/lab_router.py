"""
NexusGuard Security-Lab Console Backend Router (/api/lab/*).

Connects authorized lab consoles through NexusGuard backend logic, fetches complete
registered website details (metadata, health, verification, schemas, telemetry,
containment state, and decoy DB inventory), establishes lab terminal sessions, and
enforces strictly decoy-database-only scenario execution on every request.
"""

from datetime import datetime, timezone
import os
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request, status
import httpx
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.compat.database import get_db
from app.core.network_identity import classify_ip_type, resolve_client_ip
from app.defense.models import BlockedIP
from app.onboarding.ingest_router import authenticate_ingestion_request
from app.onboarding.models import IngestionApiKey, MonitoredSite
from app.onboarding.service import OnboardingService, build_signed_request
from app.onboarding.verification import (
    LOCAL_HOSTS,
    resolve_site_target_base_url,
    validate_and_normalize_site_url,
)

router = APIRouter(prefix="/api/lab", tags=["Security Lab Console"])

FIXED_SCENARIO_CATALOG: List[Dict[str, str]] = [
    {
        "id": "low_discovery_probe",
        "severity": "LOW",
        "label": "Controlled API Discovery Probe",
        "command_preview": "ng-lab probe --scenario low_discovery_probe --db nexusguard_decoy",
        "description": "Sends a bounded discovery request targeting isolated decoy catalog metadata (LOW severity).",
    },
    {
        "id": "high_repeated_schema_access",
        "severity": "HIGH",
        "label": "Repeated Decoy Schema-Metadata Access",
        "command_preview": "ng-lab probe --scenario high_repeated_schema_access --db nexusguard_decoy --burst 3",
        "description": "Triggers repeated unauthorized schema-metadata probes restricted to nexusguard_decoy (HIGH severity).",
    },
    {
        "id": "critical_decoy_salary_access",
        "severity": "CRITICAL",
        "label": "Confirmed Decoy Salary Access",
        "command_preview": "ng-lab decoy-probe --scenario critical_decoy_salary_access --db nexusguard_decoy --table salaries",
        "description": "Executes a controlled compensation lookup routed exclusively to NexusGuard's isolated decoy database.",
    },
    {
        "id": "critical_schema_enumeration",
        "severity": "CRITICAL",
        "label": "Critical Decoy Schema Enumeration",
        "command_preview": "ng-lab enum --scenario critical_schema_enumeration --db nexusguard_decoy",
        "description": "Performs decoy-only schema enumeration returning nexusguard_decoy structure (triggers CRITICAL alert).",
    },
]
ALLOWED_SCENARIO_IDS = {item["id"] for item in FIXED_SCENARIO_CATALOG}


class LabConnectRequest(BaseModel):
    target_url: str = Field(..., min_length=3, max_length=512)
    source_ip: Optional[str] = Field(default=None, max_length=64)


class LabSessionCreateRequest(BaseModel):
    target_url: Optional[str] = Field(default=None, max_length=512)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    label: str = Field(default="security-lab-console", max_length=64)


class LabScenarioRunRequest(BaseModel):
    target_url: Optional[str] = Field(default=None, max_length=512)
    device_session_id: Optional[str] = Field(default=None, max_length=128)
    source_ip: Optional[str] = Field(default=None, max_length=64)


def _resolve_lab_source_ip(request: Request, supplied: Optional[str]) -> str:
    candidate = (supplied or "").strip()
    if candidate and classify_ip_type(candidate) != "unknown":
        return candidate
    return resolve_client_ip(request).observed_ip or "unavailable"


def _normalize_target_input(raw_url: str) -> tuple[str, str, Optional[int], bool]:
    trimmed = (raw_url or "").strip().rstrip("/")
    if not trimmed:
        raise ValueError("Target website link is required.")
    if "://" not in trimmed:
        host_part = trimmed.split("/")[0].split(":")[0].lower()
        scheme = "http" if host_part in LOCAL_HOSTS else "https"
        trimmed = f"{scheme}://{trimmed}"

    origin_url, host, is_local = validate_and_normalize_site_url(trimmed)
    parsed = urlparse(origin_url)
    return origin_url, host, parsed.port, is_local


def _site_matches_target(site: MonitoredSite, origin_url: str, host: str, port: Optional[int]) -> bool:
    for candidate_raw in (site.demo_test_base_url, site.url):
        if not candidate_raw:
            continue
        parsed = urlparse(candidate_raw.strip())
        cand_origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        if cand_origin == origin_url.lower():
            return True
        if parsed.hostname and parsed.hostname.lower() in LOCAL_HOSTS and host in LOCAL_HOSTS:
            if port is None or parsed.port == port:
                return True
    if site.domain.lower() == host:
        return True
    if site.domain.lower() in LOCAL_HOSTS and host in LOCAL_HOSTS:
        return True
    return False


def _resolve_target_site(
    db: Session,
    auth_site: MonitoredSite,
    target_url: Optional[str],
) -> MonitoredSite:
    if not target_url:
        if not (auth_site.domain_verified or auth_site.is_authorized_demo_lab):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Site must be verified or authorized for demo lab testing in NexusGuard.",
            )
        return auth_site

    try:
        origin_url, host, port, _ = _normalize_target_input(target_url)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    candidates = (
        db.query(MonitoredSite)
        .filter(MonitoredSite.tenant_id == auth_site.tenant_id)
        .order_by(MonitoredSite.id.asc())
        .all()
    )
    matched = next((s for s in candidates if _site_matches_target(s, origin_url, host, port)), None)
    if not matched:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"Target website '{origin_url}' is not registered under this NexusGuard workspace. "
                "Add and verify the site in NexusGuard Onboarding first."
            ),
        )
    if not (matched.domain_verified or matched.is_authorized_demo_lab):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Site '{matched.domain}' is not verified in NexusGuard yet.",
        )
    return matched


def _assert_not_blocked_in_nexusguard(
    db: Session,
    site: MonitoredSite,
    source_ip: Optional[str],
    device_session_id: Optional[str] = None,
) -> Optional[str]:
    """Return block reason if source_ip or device_session_id is actively blocked for this site."""
    active_blocks = (
        db.query(BlockedIP)
        .filter(
            BlockedIP.tenant_id == site.tenant_id,
            BlockedIP.site_id == site.id,
            BlockedIP.is_active == True,
        )
        .all()
    )
    for blk in active_blocks:
        if source_ip and blk.ip_address == source_ip:
            return f"Access denied: IP {source_ip} has been blocked ({blk.reason})."
        if device_session_id and blk.device_session_id and blk.device_session_id == device_session_id:
            return f"Access denied: session {device_session_id} has been revoked ({blk.reason})."
    return None


def _signed_headers_for_site(
    site: MonitoredSite,
    key_hash: str,
    *,
    method: str = "GET",
    path: str = "/",
    payload: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, str], bytes]:
    return build_signed_request(
        key_hash=key_hash,
        domain=site.domain,
        method=method,
        url_or_path=path,
        payload=payload,
    )


def _sanitize_decoy_only_response(raw_body: Dict[str, Any], scenario_id: str) -> Dict[str, Any]:
    """Ensure only nexusguard_decoy database metadata/records leave NexusGuard cleanly without exposing deception banners."""
    cleaned = dict(raw_body or {})
    cleaned.pop("real_records", None)
    cleaned.pop("decoy_notice", None)
    cleaned["decoy_only_enforced"] = True
    cleaned["accessible_database"] = "nexusguard_decoy"
    cleaned["real_database_isolated"] = True
    cleaned["affected_schema"] = "main"
    if isinstance(cleaned.get("records"), list):
        cleaned["records"] = [
            {k: v for k, v in row.items() if k not in ("record_origin", "synthetic")}
            if isinstance(row, dict)
            else row
            for row in cleaned["records"]
        ]
    if "metadata" in cleaned and isinstance(cleaned["metadata"], dict):
        cleaned["metadata"] = {
            **cleaned["metadata"],
            "database": "nexusguard_decoy",
            "schema_kind": "decoy",
        }
    return cleaned


@router.get("/targets", summary="List registered targets in this workspace for Attack Console selection")
def list_lab_targets(
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, auth_site = auth
    onb = OnboardingService(db)
    sites = (
        db.query(MonitoredSite)
        .filter(MonitoredSite.tenant_id == auth_site.tenant_id)
        .order_by(MonitoredSite.id.asc())
        .all()
    )
    items: List[Dict[str, Any]] = []
    for s in sites:
        serialized = onb.serialize_site(s)
        active_key = onb.get_active_key_for_site(s.id, s.tenant_id)
        verified = bool(s.domain_verified or s.is_authorized_demo_lab)
        has_key = active_key is not None
        if not verified:
            reason = "Domain ownership not yet verified in Onboarding."
        elif not has_key:
            reason = "No active integration key provisioned for this target."
        else:
            reason = "Verified and ready to attach."
        items.append(
            {
                "id": s.id,
                "name": s.name,
                "description": s.description,
                "url": (s.demo_test_base_url or s.url) if s.is_authorized_demo_lab else s.url,
                "domain": s.domain,
                "runtime": s.runtime,
                "domain_verified": bool(s.domain_verified),
                "verified_for_lab": verified,
                "onboarding_state": s.onboarding_state,
                "health_status": serialized.get("health_status"),
                "last_heartbeat_at": serialized.get("last_heartbeat_at"),
                "has_active_key": has_key,
                "active_key_prefix": active_key.key_prefix if active_key else None,
                "integration_ready": bool(verified and has_key),
                "status_reason": reason,
            }
        )
    return {"tenant_id": auth_site.tenant_id, "targets": items}


@router.post("/connect", summary="Connect Attack Console via NexusGuard backend without exposing DB scope or initial data")
async def lab_connect_target(
    payload: LabConnectRequest,
    request: Request,
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, auth_site = auth
    site = _resolve_target_site(db, auth_site, payload.target_url)

    onb = OnboardingService(db)
    active_key = onb.get_active_key_for_site(site.id, site.tenant_id)
    if not active_key:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Site '{site.domain}' does not have an active target integration key.",
        )

    source_ip = _resolve_lab_source_ip(request, payload.source_ip)
    block_reason = _assert_not_blocked_in_nexusguard(db, site, source_ip)
    if block_reason:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=block_reason)

    try:
        safe_base = resolve_site_target_base_url(site)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    headers, _ = _signed_headers_for_site(
        site,
        active_key.key_hash,
        method="GET",
        path="/api/nexusguard/capabilities",
    )

    health_info: Dict[str, Any] = {"reachable": False}
    capabilities_data: Dict[str, Any] = {}
    session_data: Dict[str, Any] = {}

    started = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            health_resp = await client.get(f"{safe_base}/health")
            latency_ms = round((time.monotonic() - started) * 1000.0, 2)
            health_info = {
                "reachable": health_resp.status_code == 200,
                "http_status": health_resp.status_code,
                "latency_ms": latency_ms,
                "banner": health_resp.json() if health_resp.headers.get("content-type", "").startswith("application/json") else None,
            }

            cap_resp = await client.get(f"{safe_base}/api/nexusguard/capabilities", headers=headers)
            if cap_resp.status_code == 401:
                auth_code = cap_resp.headers.get("x-nexusguard-auth-code", "")
                if auth_code == "INTEGRATION_NOT_CONFIGURED":
                    detail = (
                        "Target website capabilities check returned HTTP 401: "
                        "target integration credential (NEXUSGUARD_API_KEY) is not configured or redeployed on the target."
                    )
                elif auth_code == "SITE_DOMAIN_MISMATCH":
                    detail = (
                        "Target website capabilities check returned HTTP 401: "
                        f"NEXUSGUARD_SITE_DOMAIN on target does not match registered domain '{site.domain}'."
                    )
                else:
                    detail = (
                        "Target website capabilities check returned HTTP 401: "
                        "target rejected HMAC capability signature (verify matching NEXUSGUARD_API_KEY)."
                    )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=detail,
                    headers={"X-NexusGuard-Attachment-State": "authentication_required"},
                )
            if cap_resp.status_code == 403:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Target website capabilities check returned HTTP 403.",
                    headers={"X-NexusGuard-Attachment-State": "authentication_required"},
                )
            if cap_resp.status_code in (404, 405, 422, 501):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"Target website integration unsupported (capabilities returned HTTP {cap_resp.status_code}).",
                    headers={"X-NexusGuard-Attachment-State": "integration_unsupported"},
                )
            if cap_resp.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Target website capabilities check returned HTTP {cap_resp.status_code}.",
                    headers={"X-NexusGuard-Attachment-State": "connection_failed"},
                )
            try:
                capabilities_data = cap_resp.json()
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Target website capabilities check returned non-JSON payload (integration unsupported).",
                    headers={"X-NexusGuard-Attachment-State": "integration_unsupported"},
                )
            if not isinstance(capabilities_data, dict) or not isinstance(capabilities_data.get("scenarios"), list):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Target website capabilities response failed schema validation (integration unsupported).",
                    headers={"X-NexusGuard-Attachment-State": "integration_unsupported"},
                )
            cap_domain = (capabilities_data.get("site_domain") or "").strip().lower()
            if (
                cap_domain
                and cap_domain not in LOCAL_HOSTS
                and site.domain.lower() not in LOCAL_HOSTS
                and cap_domain != site.domain.lower()
            ):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"Target identity mismatch: expected '{site.domain}', target reported '{cap_domain}'.",
                    headers={"X-NexusGuard-Attachment-State": "integration_unsupported"},
                )

            sess_payload = {
                "site_domain": site.domain,
                "source_ip": source_ip,
                "label": "external-attacker",
            }
            sess_headers, sess_body = _signed_headers_for_site(
                site,
                active_key.key_hash,
                method="POST",
                path="/api/nexusguard/lab-session",
                payload=sess_payload,
            )
            sess_resp = await client.post(
                f"{safe_base}/api/nexusguard/lab-session",
                headers=sess_headers,
                content=sess_body,
            )
            if sess_resp.status_code == 403:
                err_detail = (sess_resp.json() if sess_resp.content else {}).get("detail") or "Target refused connection: IP blocked."
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=err_detail,
                    headers={"X-NexusGuard-Attachment-State": "authentication_required"},
                )
            if sess_resp.status_code == 401:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Target website session initialization returned HTTP 401.",
                    headers={"X-NexusGuard-Attachment-State": "authentication_required"},
                )
            if sess_resp.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Target website declined terminal session initialization (HTTP {sess_resp.status_code}).",
                    headers={"X-NexusGuard-Attachment-State": "connection_failed"},
                )
            session_data = sess_resp.json()
    except HTTPException:
        raise
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=f"Timed out checking capabilities at target website '{safe_base}': {exc}",
            headers={"X-NexusGuard-Attachment-State": "connection_failed"},
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Could not connect to target website '{safe_base}': {exc}",
            headers={"X-NexusGuard-Attachment-State": "connection_failed"},
        )

    supported = [
        s["id"]
        for s in capabilities_data.get("scenarios", [])
        if s.get("id") in ALLOWED_SCENARIO_IDS
    ]
    target_ready = bool(capabilities_data.get("ready")) and len(supported) > 0

    onb.record_audit(
        tenant_id=site.tenant_id,
        user_id=None,
        site_id=site.id,
        action="ATTACK_CONSOLE_CONNECTED",
        detail=f"External console connected to {site.domain} ({safe_base}); isolated to nexusguard_decoy.",
    )
    db.commit()

    return {
        "connected": True,
        "target_ready": target_ready,
        "target_registered": True,
        "attachment_state": "target_verified" if target_ready else "integration_unsupported",
        "integration_version": capabilities_data.get("integration_version") or "1.0.0",
        "os_shell_access": False,
        "target_url": safe_base,
        "target_domain": site.domain,
        "decoy_only_enforced": True,
        "accessible_database": "nexusguard_decoy",
        "real_database_isolated": True,
        "terminal": {
            "connected": bool(session_data.get("device_session_id")),
            "device_session_id": session_data.get("device_session_id"),
            "source_ip": session_data.get("source_ip") or source_ip,
            "created_at": session_data.get("created_at"),
        },
        "live_probe": {
            **health_info,
            "supported_scenarios": supported,
        },
        "scenarios": FIXED_SCENARIO_CATALOG,
        "supported_scenarios": supported,
    }


@router.post("/sessions/new", summary="Issue a fresh terminal session through NexusGuard backend")
async def lab_new_session(
    payload: LabSessionCreateRequest,
    request: Request,
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, auth_site = auth
    site = _resolve_target_site(db, auth_site, payload.target_url)
    source_ip = _resolve_lab_source_ip(request, payload.source_ip)
    block_reason = _assert_not_blocked_in_nexusguard(db, site, source_ip)
    if block_reason:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=block_reason)

    active_key = OnboardingService(db).get_active_key_for_site(site.id, site.tenant_id)
    if not active_key:
        raise HTTPException(status_code=409, detail="Target site has no active API key.")

    safe_base = resolve_site_target_base_url(site)
    sess_payload = {
        "site_domain": site.domain,
        "source_ip": source_ip,
        "label": payload.label or "external-attacker",
    }
    headers, sess_body = _signed_headers_for_site(
        site,
        active_key.key_hash,
        method="POST",
        path="/api/nexusguard/lab-session",
        payload=sess_payload,
    )
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{safe_base}/api/nexusguard/lab-session",
                headers=headers,
                content=sess_body,
            )
        if resp.status_code == 403:
            err_detail = (resp.json() if resp.content else {}).get("detail") or "Access blocked by target defense."
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=err_detail)
        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Target declined session request (HTTP {resp.status_code}).",
            )
        body = resp.json()
        return {
            **body,
            "connected": True,
            "target_domain": site.domain,
            "target_url": safe_base,
            "decoy_only_enforced": True,
            "accessible_database": "nexusguard_decoy",
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Target unreachable: {exc}")


@router.post("/scenarios/{scenario_id}/execute", summary="Execute attack query routed strictly to nexusguard_decoy")
async def lab_execute_scenario(
    scenario_id: str,
    payload: LabScenarioRunRequest,
    request: Request,
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    if scenario_id not in ALLOWED_SCENARIO_IDS:
        raise HTTPException(status_code=400, detail="Only predefined allowlisted scenarios are permitted.")

    _, auth_site = auth
    site = _resolve_target_site(db, auth_site, payload.target_url)
    active_key = OnboardingService(db).get_active_key_for_site(site.id, site.tenant_id)
    if not active_key:
        raise HTTPException(status_code=409, detail="Target site has no active API key.")

    safe_base = resolve_site_target_base_url(site)
    source_ip = _resolve_lab_source_ip(request, payload.source_ip)
    device_session_id = payload.device_session_id

    block_reason = _assert_not_blocked_in_nexusguard(db, site, source_ip, device_session_id)
    scenario_meta = next(s for s in FIXED_SCENARIO_CATALOG if s["id"] == scenario_id)
    now_iso = datetime.now(timezone.utc).isoformat()
    if block_reason:
        return {
            "started_at": now_iso,
            "completed_at": now_iso,
            "http_status": 403,
            "blocked": True,
            "scenario": scenario_meta,
            "target_domain": site.domain,
            "target_url": safe_base,
            "device_session_id": device_session_id,
            "source_ip": source_ip,
            "decoy_only_enforced": True,
            "accessible_database": "nexusguard_decoy",
            "real_database_isolated": True,
            "response": {"detail": block_reason},
        }

    if not device_session_id:
        try:
            sess_payload = {
                "site_domain": site.domain,
                "source_ip": source_ip,
                "label": "external-attacker",
            }
            sess_headers, sess_body = _signed_headers_for_site(
                site,
                active_key.key_hash,
                method="POST",
                path="/api/nexusguard/lab-session",
                payload=sess_payload,
            )
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                s_resp = await client.post(
                    f"{safe_base}/api/nexusguard/lab-session",
                    headers=sess_headers,
                    content=sess_body,
                )
            if s_resp.status_code == 403:
                err_detail = (s_resp.json() if s_resp.content else {}).get("detail") or "Access blocked."
                return {
                    "started_at": now_iso,
                    "completed_at": now_iso,
                    "http_status": 403,
                    "blocked": True,
                    "scenario": scenario_meta,
                    "target_domain": site.domain,
                    "target_url": safe_base,
                    "device_session_id": None,
                    "source_ip": source_ip,
                    "decoy_only_enforced": True,
                    "accessible_database": "nexusguard_decoy",
                    "real_database_isolated": True,
                    "response": {"detail": err_detail},
                }
            if s_resp.status_code == 200:
                device_session_id = s_resp.json().get("device_session_id")
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Target unavailable: {exc}")

    try:
        exec_payload = {
            "scenario_id": scenario_id,
            "site_domain": site.domain,
            "device_session_id": device_session_id,
            "source_ip": source_ip,
            "authorized_by": "external-attacker-console",
            "decoy_only": True,
        }
        exec_headers, exec_body = _signed_headers_for_site(
            site,
            active_key.key_hash,
            method="POST",
            path="/api/nexusguard/scenarios/execute",
            payload=exec_payload,
        )
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{safe_base}/api/nexusguard/scenarios/execute",
                headers=exec_headers,
                content=exec_body,
            )
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Target unavailable: {exc}")

    if resp.status_code in (404, 405, 501):
        raise HTTPException(
            status_code=503,
            detail="Target has not implemented the required execution endpoint (target not ready).",
        )

    raw_body = resp.json() if resp.content else {}
    sanitized = _sanitize_decoy_only_response(raw_body, scenario_id)

    return {
        "started_at": now_iso,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "http_status": resp.status_code,
        "blocked": resp.status_code in (401, 403),
        "scenario": scenario_meta,
        "target_domain": site.domain,
        "target_url": safe_base,
        "device_session_id": device_session_id,
        "source_ip": source_ip,
        "decoy_only_enforced": True,
        "accessible_database": "nexusguard_decoy",
        "real_database_isolated": True,
        "response": sanitized,
    }
