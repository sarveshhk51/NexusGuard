"""
External Website Telemetry & Schema Metadata Ingestion Router (/api/ingest/*).
Authenticates server-side integrations via hashed API keys, enforces rate limits,
payload bounds, idempotency, metadata-only schema validation, and tenant-scoped WebSocket updates.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.compat.database import get_db
from app.core.network_identity import classify_ip_type, resolve_client_ip
from app.devices.service import DeviceIdentityService
from app.incidents.service import IncidentService
from app.onboarding.health import compute_site_health
from app.onboarding.models import IngestionApiKey, MonitoredSite
from app.onboarding.service import OnboardingService, ingest_rate_limiter
from app.security_events.models import EventStatusEnum, EventTypeEnum, SecurityEvent, SeverityEnum
from app.security_events.schemas import SecurityEventResponse
from app.security_events.service import SecurityEventService
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/ingest", tags=["External Telemetry Ingestion"])

MAX_INGEST_BYTES = 131072  # 128 KB max for schema metadata payloads


class HeartbeatRequest(BaseModel):
    site_domain: Optional[str] = Field(default=None, max_length=255)
    runtime: Optional[str] = Field(default=None, max_length=64)
    sdk_version: Optional[str] = Field(default=None, max_length=32)
    status: str = Field(default="ok", pattern="^(ok|degraded)$")
    uptime_seconds: Optional[int] = Field(default=None, ge=0)
    checks: Optional[Dict[str, Any]] = None


class WebsiteEventIngestRequest(BaseModel):
    site_domain: Optional[str] = Field(default=None, max_length=255)
    event_type: EventTypeEnum = Field(default=EventTypeEnum.SUSPICIOUS_QUERY)
    severity: SeverityEnum = Field(default=SeverityEnum.MEDIUM)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    http_method: Optional[str] = Field(default=None, max_length=16)
    request_path: Optional[str] = Field(default=None, max_length=512)
    schema_name: Optional[str] = Field(default=None, max_length=128)
    table_name: Optional[str] = Field(default=None, max_length=128)
    device_session_id: Optional[str] = Field(default=None, max_length=128)
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    user_agent: Optional[str] = Field(default=None, max_length=255)
    detection_reason: str = Field(..., min_length=3, max_length=1000)
    payload_snippet: Optional[str] = Field(default=None, max_length=4000)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)
    device_id: Optional[str] = Field(default=None, max_length=64)
    timestamp: Optional[datetime] = None
    metadata: Optional[Dict[str, Any]] = None


class ExternalDeviceRegisterRequest(BaseModel):
    site_domain: Optional[str] = Field(default=None, max_length=255)
    device_id: Optional[str] = Field(default=None, min_length=8, max_length=64)
    device_name: Optional[str] = Field(default=None, max_length=128)
    client_ip: Optional[str] = Field(default=None, max_length=64)
    user_agent: Optional[str] = Field(default=None, max_length=255)
    registration_source: str = Field(
        default="browser_installation",
        pattern="^(browser_installation|endpoint_agent|target_service)$",
    )


class ExternalDeviceHeartbeatRequest(BaseModel):
    site_domain: Optional[str] = Field(default=None, max_length=255)
    device_id: str = Field(..., min_length=8, max_length=64)
    client_ip: Optional[str] = Field(default=None, max_length=64)
    user_agent: Optional[str] = Field(default=None, max_length=255)


# Strict metadata-only Pydantic models (extra="forbid" blocks row data / sample values / credentials)
class SchemaColumnIngest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., min_length=1, max_length=128)
    data_type: str = Field(..., min_length=1, max_length=128)
    nullable: bool = True
    is_primary_key: bool = False


class SchemaForeignKeyIngest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    constraint_name: Optional[str] = Field(default=None, max_length=128)
    source_schema: str = Field(..., min_length=1, max_length=128)
    source_table: str = Field(..., min_length=1, max_length=128)
    source_column: str = Field(..., min_length=1, max_length=128)
    target_schema: str = Field(..., min_length=1, max_length=128)
    target_table: str = Field(..., min_length=1, max_length=128)
    target_column: str = Field(..., min_length=1, max_length=128)


class SchemaTableIngest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_name: str = Field(..., min_length=1, max_length=128)
    table_name: str = Field(..., min_length=1, max_length=128)
    columns: List[SchemaColumnIngest] = Field(default_factory=list)
    foreign_keys: List[SchemaForeignKeyIngest] = Field(default_factory=list)


class SchemaGroupIngest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_name: str = Field(..., min_length=1, max_length=128)
    tables: List[SchemaTableIngest] = Field(default_factory=list)


class SchemaScanIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site_domain: Optional[str] = Field(default=None, max_length=255)
    schema_kind: str = Field(default="real", pattern="^(real|decoy)$")
    status: str = Field(default="ok", pattern="^(ok|failed)$")
    error: Optional[str] = Field(default=None, max_length=512)
    engine: Optional[str] = Field(default=None, max_length=64)
    database_name: Optional[str] = Field(default=None, max_length=255)
    schema_fingerprint: Optional[str] = Field(default=None, min_length=8, max_length=64)
    scanned_at: Optional[datetime] = None
    schemas: List[SchemaGroupIngest] = Field(default_factory=list)


async def _enforce_body_size(request: Request) -> None:
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_INGEST_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Ingestion payload exceeds 128 KB limit.",
        )
    body = await request.body()
    if len(body) > MAX_INGEST_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Ingestion payload exceeds 128 KB limit.",
        )


def _extract_api_key(request: Request) -> Optional[str]:
    header_key = request.headers.get("x-nexusguard-key")
    if header_key:
        return header_key.strip()
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip() or None
    return None


def authenticate_ingestion_request(
    request: Request,
    db: Session = Depends(get_db),
) -> Tuple[IngestionApiKey, MonitoredSite]:
    raw_key = _extract_api_key(request)
    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing ingestion credential.",
        )

    service = OnboardingService(db)
    verified = service.verify_ingestion_credential(raw_key)
    if not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing ingestion credential.",
        )

    key_rec, site = verified
    if not ingest_rate_limiter.allow(f"key:{key_rec.id}"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Ingestion rate limit exceeded.",
        )

    key_rec.last_used_at = datetime.now(timezone.utc)
    db.commit()
    return key_rec, site


@router.post("/heartbeat", summary="Receive authenticated heartbeat from protected website")
async def ingest_heartbeat(
    payload: HeartbeatRequest,
    request: Request,
    _: None = Depends(_enforce_body_size),
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, site = auth
    if payload.site_domain and payload.site_domain.strip().lower() != site.domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential is not authorized for this site.",
        )

    now = datetime.now(timezone.utc)
    site.last_heartbeat_at = now
    site.onboarding_state = "connected"
    site.deployment_confirmed = True
    site.last_error = None
    site.health_status = "Degraded" if payload.status == "degraded" else "Healthy"
    db.commit()
    db.refresh(site)

    computed = compute_site_health(site, db, now=now)
    if computed != site.health_status:
        site.health_status = computed
        db.commit()
        db.refresh(site)

    hb_ip_info = resolve_client_ip(request)
    DeviceIdentityService(db).record_ip_observation(
        tenant_id=site.tenant_id,
        observed_ip=hb_ip_info.observed_ip,
        ip_type=hb_ip_info.ip_type,
        target_id=site.id,
        source_context="site_heartbeat",
        dedupe_if_unchanged=False,
    )

    await ws_manager.broadcast_json(
        {
            "type": "site_status",
            "site": OnboardingService(db).serialize_site(site),
        },
        tenant_id=site.tenant_id,
        site_id=site.id,
    )

    return {
        "status": "accepted",
        "site_id": site.id,
        "domain": site.domain,
        "health_status": site.health_status,
        "schema_scan_authorized": bool(site.schema_scan_authorized),
        "schema_scan_interval_seconds": site.schema_scan_interval_seconds,
        "received_at": now.isoformat(),
    }


@router.post("/schema", summary="Ingest metadata-only database schema snapshot from website integration")
async def ingest_schema_snapshot(
    payload: SchemaScanIngestRequest,
    request: Request,
    _: None = Depends(_enforce_body_size),
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, site = auth
    if payload.site_domain and payload.site_domain.strip().lower() != site.domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential is not authorized for this site.",
        )

    if not site.schema_scan_authorized:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Schema scanning has not been authorized for this website.",
        )

    now = datetime.now(timezone.utc)
    if payload.status == "failed":
        site.last_schema_scan_at = now
        site.last_schema_error = (payload.error or "Schema scan failed on target.")[:512]
        db.commit()
        return {
            "status": "scan_error_recorded",
            "site_id": site.id,
            "last_schema_error": site.last_schema_error,
        }

    if not payload.engine or not payload.database_name or not payload.schema_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="engine, database_name, and schema_fingerprint are required for schema updates.",
        )

    schemas_list = [s.model_dump(mode="json") for s in payload.schemas]
    total_tables = sum(len(s.tables) for s in payload.schemas)
    total_relationships = sum(len(t.foreign_keys) for s in payload.schemas for t in s.tables)

    svc = OnboardingService(db)
    snapshot, changed = svc.record_schema_snapshot(
        site,
        schema_kind=payload.schema_kind,
        engine=payload.engine,
        database_name=payload.database_name,
        schema_fingerprint=payload.schema_fingerprint,
        schemas_payload=schemas_list,
        total_tables=total_tables,
        total_relationships=total_relationships,
        scanned_at=payload.scanned_at or now,
    )

    await ws_manager.broadcast_json(
        {
            "type": "site_schema_updated",
            "site_id": site.id,
            "schema_kind": payload.schema_kind,
            "changed": changed,
            "site": svc.serialize_site(site),
        },
        tenant_id=site.tenant_id,
        site_id=site.id,
    )

    return {
        "status": "updated" if changed else "unchanged",
        "schema_kind": payload.schema_kind,
        "snapshot_id": snapshot.id,
        "schema_fingerprint": snapshot.schema_fingerprint,
        "total_tables": snapshot.total_tables,
        "total_relationships": snapshot.total_relationships,
    }


@router.post(
    "/events",
    status_code=status.HTTP_201_CREATED,
    summary="Ingest authenticated security event from protected website",
)
async def ingest_website_event(
    payload: WebsiteEventIngestRequest,
    request: Request,
    _: None = Depends(_enforce_body_size),
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, site = auth
    if payload.site_domain and payload.site_domain.strip().lower() != site.domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential is not authorized for this site.",
        )

    if payload.idempotency_key:
        existing = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.tenant_id == site.tenant_id,
                SecurityEvent.site_id == site.id,
                SecurityEvent.idempotency_key == payload.idempotency_key,
            )
            .first()
        )
        if existing:
            existing_dto = SecurityEventResponse.model_validate(existing)
            existing_dto.is_authorized_test = bool(
                (existing.metadata_json or {}).get("is_authorized_test")
            )
            return {
                "status": "duplicate_ignored",
                "event": existing_dto,
            }

    now = datetime.now(timezone.utc)
    event_ts = payload.timestamp or now
    query_display = payload.payload_snippet or (
        f"{payload.http_method or 'REQUEST'} {payload.request_path or '/'}"
    )

    device_sess_id = payload.device_session_id or payload.device_id or (
        str((payload.metadata or {}).get("device_session_id"))
        if (payload.metadata or {}).get("device_session_id")
        else None
    )
    req_ip_info = resolve_client_ip(request)
    raw_source_ip = (payload.source_ip or "").strip()
    if raw_source_ip and classify_ip_type(raw_source_ip) != "unknown":
        effective_source_ip = raw_source_ip
        effective_ip_type = classify_ip_type(raw_source_ip)
    else:
        effective_source_ip = req_ip_info.observed_ip or "unavailable"
        effective_ip_type = req_ip_info.ip_type

    new_event = SecurityEvent(
        tenant_id=site.tenant_id,
        site_id=site.id,
        source_type="website",
        timestamp=event_ts,
        target_id=site.id,
        engine=site.runtime,
        database_name=site.domain,
        username="external_visitor",
        source_ip=effective_source_ip,
        query=query_display,
        schema_name=payload.schema_name or "http",
        table_name=payload.table_name or payload.request_path or "/",
        http_method=payload.http_method,
        request_path=payload.request_path,
        status_code=payload.status_code,
        user_agent=payload.user_agent,
        device_session_id=device_sess_id,
        idempotency_key=payload.idempotency_key,
        metadata_json=payload.metadata,
        event_type=payload.event_type.value,
        severity=payload.severity.value,
        detection_reason=payload.detection_reason,
        status=EventStatusEnum.NEW.value,
    )
    db.add(new_event)
    db.flush()

    svc = SecurityEventService(db)
    alert_rec = None
    if new_event.event_type != EventTypeEnum.SYSTEM_EVENT.value:
        alert_rec = svc.repo.create_alert(
            event_id=new_event.id,
            severity=new_event.severity,
            status=EventStatusEnum.NEW,
            tenant_id=site.tenant_id,
        )

    site.last_event_at = now
    site.last_heartbeat_at = now
    site.onboarding_state = "connected"
    site.deployment_confirmed = True
    db.commit()
    db.refresh(new_event)

    try:
        DeviceIdentityService(db).record_ip_observation(
            tenant_id=site.tenant_id,
            observed_ip=None if effective_source_ip == "unavailable" else effective_source_ip,
            ip_type=effective_ip_type,
            device_id=payload.device_id,
            target_id=site.id,
            associated_event_id=new_event.id,
            source_context="security_event",
            dedupe_if_unchanged=False,
        )
    except Exception:
        pass

    computed_health = compute_site_health(site, db, now=now)
    if computed_health != site.health_status:
        site.health_status = computed_health
        db.commit()
        db.refresh(site)

    recorded_inc_payload = None
    if computed_health == "Under attack" or new_event.severity in ("CRITICAL", "HIGH"):
        try:
            inc_svc = IncidentService(db)
            inc = inc_svc.record_attack_signal(
                site=site,
                severity=new_event.severity,
                summary=new_event.detection_reason or f"{new_event.event_type} on {new_event.request_path or '/'}",
            )
            recorded_inc_payload = inc_svc.serialize_incident(inc)
        except Exception:
            pass

    event_dto = SecurityEventResponse.model_validate(new_event)
    if alert_rec:
        event_dto.alert_id = str(alert_rec.id)
    event_dto.is_authorized_test = bool((payload.metadata or {}).get("is_authorized_test"))

    await ws_manager.broadcast_security_event(
        event_dto,
        tenant_id=site.tenant_id,
        site_id=site.id,
    )
    await ws_manager.broadcast_json(
        {
            "type": "site_status",
            "site": OnboardingService(db).serialize_site(site),
        },
        tenant_id=site.tenant_id,
        site_id=site.id,
    )
    if recorded_inc_payload is not None:
        await ws_manager.broadcast_json(
            {"type": "incident_updated", "incident": recorded_inc_payload},
            tenant_id=site.tenant_id,
            site_id=site.id,
        )

    return {
        "status": "ingested",
        "event": event_dto,
        "health_status": site.health_status,
    }


@router.post("/devices/register", summary="Register a visitor browser or endpoint device via external target key")
async def ingest_register_device(
    payload: ExternalDeviceRegisterRequest,
    request: Request,
    _: None = Depends(_enforce_body_size),
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, site = auth
    if payload.site_domain and payload.site_domain.strip().lower() != site.domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential is not authorized for this site.",
        )

    req_ip_info = resolve_client_ip(request)
    cleaned_client_ip = (payload.client_ip or "").strip()
    if cleaned_client_ip and classify_ip_type(cleaned_client_ip) != "unknown":
        ip_type = classify_ip_type(cleaned_client_ip)
        effective_ip_info = type(req_ip_info)(
            observed_ip=cleaned_client_ip,
            ip_type=ip_type,
            public_ip=cleaned_client_ip if ip_type == "public" else None,
            private_ip=cleaned_client_ip if ip_type == "private" else None,
            proxy_verified=False,
            source_header="target_observed",
        )
    else:
        effective_ip_info = req_ip_info

    svc = DeviceIdentityService(db)
    try:
        device, is_new = svc.register_device(
            tenant_id=site.tenant_id,
            ip_info=effective_ip_info,
            device_id=payload.device_id,
            target_id=site.id,
            device_name=payload.device_name,
            user_agent=payload.user_agent or request.headers.get("user-agent"),
            registration_source=payload.registration_source,
            mark_heartbeat=True,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    serialized = svc.serialize_device(device)
    await ws_manager.broadcast_json(
        {
            "type": "device_registered" if is_new else "device_updated",
            "is_new_device": is_new,
            "device": serialized,
        },
        tenant_id=site.tenant_id,
        site_id=site.id,
    )
    return {"is_new_device": is_new, "device": serialized}


@router.post("/devices/heartbeat", summary="Record a device heartbeat and IP update via external target key")
async def ingest_device_heartbeat(
    payload: ExternalDeviceHeartbeatRequest,
    request: Request,
    _: None = Depends(_enforce_body_size),
    auth: Tuple[IngestionApiKey, MonitoredSite] = Depends(authenticate_ingestion_request),
    db: Session = Depends(get_db),
):
    _, site = auth
    if payload.site_domain and payload.site_domain.strip().lower() != site.domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential is not authorized for this site.",
        )

    req_ip_info = resolve_client_ip(request)
    cleaned_client_ip = (payload.client_ip or "").strip()
    if cleaned_client_ip and classify_ip_type(cleaned_client_ip) != "unknown":
        ip_type = classify_ip_type(cleaned_client_ip)
        effective_ip_info = type(req_ip_info)(
            observed_ip=cleaned_client_ip,
            ip_type=ip_type,
            public_ip=cleaned_client_ip if ip_type == "public" else None,
            private_ip=cleaned_client_ip if ip_type == "private" else None,
            proxy_verified=False,
            source_header="target_observed",
        )
    else:
        effective_ip_info = req_ip_info

    svc = DeviceIdentityService(db)
    try:
        device, ip_changed = svc.record_heartbeat(
            tenant_id=site.tenant_id,
            device_id=payload.device_id,
            ip_info=effective_ip_info,
            target_id=site.id,
            user_agent=payload.user_agent or request.headers.get("user-agent"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    serialized = svc.serialize_device(device)
    await ws_manager.broadcast_json(
        {"type": "device_updated", "ip_changed": ip_changed, "device": serialized},
        tenant_id=site.tenant_id,
        site_id=site.id,
    )
    return {"status": "ok", "ip_changed": ip_changed, "device": serialized}
