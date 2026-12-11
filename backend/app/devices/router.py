"""
Dynamic Device Identification and Client IP Observation Router (/api/devices/*).
All endpoints authenticate workspace sessions, verify tenant ownership, apply rate limits,
and emit real-time WebSocket updates without exposing secrets or fabricated values.
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import User
from app.compat.database import get_db
from app.core.network_identity import parse_user_agent, resolve_client_ip
from app.devices.service import DeviceIdentityService
from app.onboarding.service import SlidingWindowRateLimiter
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/devices", tags=["Dynamic Devices & IP Identity"])

device_rate_limiter = SlidingWindowRateLimiter()


class DeviceRegisterRequest(BaseModel):
    device_id: Optional[str] = Field(default=None, min_length=8, max_length=64)
    target_id: Optional[int] = Field(default=None, ge=1)
    device_name: Optional[str] = Field(default=None, max_length=128)
    registration_source: str = Field(
        default="browser_installation",
        pattern="^(browser_installation|endpoint_agent|target_service)$",
    )


class DeviceHeartbeatRequest(BaseModel):
    device_id: str = Field(..., min_length=8, max_length=64)
    target_id: Optional[int] = Field(default=None, ge=1)


class DeviceRevokeRequest(BaseModel):
    reason: str = Field(default="Revoked by administrator", max_length=255)


def _enforce_device_rate_limit(key: str) -> None:
    if not device_rate_limiter.allow(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Device API rate limit exceeded.",
        )


@router.get("/client-identity", summary="Detect current authenticated caller's IP and user-agent identity")
def get_client_identity(
    request: Request,
    current_user: User = Depends(get_current_user),
):
    ip_info = resolve_client_ip(request)
    ua_info = parse_user_agent(request.headers.get("user-agent"))
    return {
        "user_id": current_user.id,
        "tenant_id": current_user.tenant_id,
        "observed_ip": ip_info.observed_ip,
        "ip_type": ip_info.ip_type,
        "public_ip": ip_info.public_ip,
        "private_ip": ip_info.private_ip,
        "proxy_verified": ip_info.proxy_verified,
        "source_header": ip_info.source_header,
        "operating_system": ua_info["operating_system"],
        "browser": ua_info["browser"],
        "device_type": ua_info["device_type"],
    }


@router.post("/register", status_code=status.HTTP_200_OK, summary="Register or identify persistent browser/endpoint device")
async def register_device(
    payload: DeviceRegisterRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _enforce_device_rate_limit(f"dev-reg:{current_user.id}")
    ip_info = resolve_client_ip(request)
    svc = DeviceIdentityService(db)
    try:
        device, is_new = svc.register_device(
            tenant_id=current_user.tenant_id,
            ip_info=ip_info,
            device_id=payload.device_id,
            user_id=current_user.id,
            target_id=payload.target_id,
            device_name=payload.device_name,
            user_agent=request.headers.get("user-agent"),
            registration_source=payload.registration_source,
            mark_heartbeat=True,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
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
        tenant_id=current_user.tenant_id,
        site_id=device.target_id,
    )
    return {
        "is_new_device": is_new,
        "device": serialized,
    }


@router.post("/heartbeat", summary="Record authenticated device heartbeat and update IP observations")
async def device_heartbeat(
    payload: DeviceHeartbeatRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _enforce_device_rate_limit(f"dev-hb:{current_user.id}:{payload.device_id}")
    ip_info = resolve_client_ip(request)
    svc = DeviceIdentityService(db)
    try:
        device, ip_changed = svc.record_heartbeat(
            tenant_id=current_user.tenant_id,
            device_id=payload.device_id,
            ip_info=ip_info,
            user_id=current_user.id,
            target_id=payload.target_id,
            user_agent=request.headers.get("user-agent"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    serialized = svc.serialize_device(device)
    await ws_manager.broadcast_json(
        {
            "type": "device_updated",
            "ip_changed": ip_changed,
            "device": serialized,
        },
        tenant_id=current_user.tenant_id,
        site_id=device.target_id,
    )
    return {
        "status": "ok",
        "ip_changed": ip_changed,
        "device": serialized,
    }


@router.get("", summary="List dynamic registered devices in current workspace")
def list_devices(
    target_id: Optional[int] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    svc = DeviceIdentityService(db)
    return {
        "devices": svc.list_devices(
            tenant_id=current_user.tenant_id,
            target_id=target_id,
            status_filter=status_filter,
            limit=limit,
        )
    }


@router.get("/ip-observations", summary="List historical IP address observations for workspace")
def list_ip_observations(
    device_id: Optional[str] = Query(default=None),
    target_id: Optional[int] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    svc = DeviceIdentityService(db)
    return {
        "observations": svc.list_ip_observations(
            tenant_id=current_user.tenant_id,
            device_id=device_id,
            target_id=target_id,
            limit=limit,
        )
    }


@router.get("/{device_id}/activity", summary="Get device details, IP history, and correlated events")
def get_device_activity(
    device_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    svc = DeviceIdentityService(db)
    activity = svc.get_device_activity(
        tenant_id=current_user.tenant_id,
        device_id=device_id,
    )
    if not activity:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")
    return activity


@router.post("/{device_id}/revoke", summary="Revoke a registered device")
async def revoke_device(
    device_id: str,
    payload: Optional[DeviceRevokeRequest] = None,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    svc = DeviceIdentityService(db)
    reason = payload.reason if payload else "Revoked by administrator"
    device = svc.revoke_device(
        tenant_id=current_user.tenant_id,
        device_id=device_id,
        reason=reason,
    )
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    serialized = svc.serialize_device(device)
    await ws_manager.broadcast_json(
        {"type": "device_revoked", "device": serialized},
        tenant_id=current_user.tenant_id,
        site_id=device.target_id,
    )
    return {"revoked": True, "device": serialized}


@router.post("/{device_id}/re-enroll", summary="Re-enable a previously revoked device")
async def reenroll_device(
    device_id: str,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    svc = DeviceIdentityService(db)
    device = svc.reenroll_device(
        tenant_id=current_user.tenant_id,
        device_id=device_id,
    )
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    serialized = svc.serialize_device(device)
    await ws_manager.broadcast_json(
        {"type": "device_updated", "device": serialized},
        tenant_id=current_user.tenant_id,
        site_id=device.target_id,
    )
    return {"re_enrolled": True, "device": serialized}
