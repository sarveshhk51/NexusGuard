"""
Authentication REST API Router.
Exposes login, logout, and current-session introspection only.
Public registration/signup is intentionally omitted.
"""

from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.dependencies import extract_session_token, get_current_user, require_roles
from app.auth.models import Tenant, User
from app.auth.security import (
    COOKIE_SAMESITE,
    COOKIE_SECURE,
    SESSION_COOKIE_NAME,
    SESSION_TTL_MINUTES,
)
from app.auth.service import AuthService
from app.compat.database import get_db
from app.core.network_identity import resolve_client_ip
from app.devices.service import DeviceIdentityService
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=255)


class AuthenticatedUserDTO(BaseModel):
    id: int
    email: str
    full_name: str
    role: str
    tenant_id: int
    tenant_name: str


class AuthSessionResponse(BaseModel):
    user: AuthenticatedUserDTO
    expires_at: datetime
    session_id: Optional[str] = None
    access_token: Optional[str] = None


def _build_auth_response(
    db: Session,
    user: User,
    expires_at: datetime,
    session_id: Optional[str] = None,
    access_token: Optional[str] = None,
) -> AuthSessionResponse:
    tenant = db.query(Tenant).filter(Tenant.id == user.tenant_id).first()
    return AuthSessionResponse(
        user=AuthenticatedUserDTO(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            tenant_id=user.tenant_id,
            tenant_name=tenant.name if tenant else "Default Workspace",
        ),
        expires_at=expires_at,
        session_id=session_id,
        access_token=access_token,
    )


def _client_ip(request: Request) -> str:
    return resolve_client_ip(request).observed_ip or "unavailable"


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    summary="Authenticate user and start single active session",
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    ip_info = resolve_client_ip(request)
    service = AuthService(db)
    auth_result = service.authenticate(
        email=payload.email,
        password=payload.password,
        user_agent=request.headers.get("user-agent"),
        ip_address=ip_info.observed_ip or "unavailable",
    )
    if not auth_result:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    user, raw_token, session = auth_result
    await ws_manager.close_user_sessions(
        user.id,
        keep_session_id=session.id,
        reason="superseded",
        detail="Your account was signed in on another device. This session is no longer active.",
    )
    try:
        DeviceIdentityService(db).record_ip_observation(
            tenant_id=user.tenant_id,
            observed_ip=ip_info.observed_ip,
            ip_type=ip_info.ip_type,
            user_id=user.id,
            source_context="auth_login",
        )
    except Exception:
        pass
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite=COOKIE_SAMESITE,
        secure=COOKIE_SECURE or is_https,
        max_age=SESSION_TTL_MINUTES * 60,
        path="/",
    )
    return _build_auth_response(
        db,
        user,
        session.expires_at,
        session_id=session.id,
        access_token=raw_token,
    )


@router.post(
    "/logout",
    summary="Revoke current session and clear cookie",
)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    raw_token = extract_session_token(request)
    if raw_token:
        AuthService(db).revoke_session(raw_token)

    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite=COOKIE_SAMESITE,
        secure=COOKIE_SECURE or is_https,
    )
    return {"status": "logged_out"}


class WorkspaceUserCreateRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=10, max_length=255)
    full_name: str = Field(..., min_length=1, max_length=128)
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")


@router.get("/users", summary="List users in the current tenant workspace (admin only)")
def list_workspace_users(
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = (
        db.query(User)
        .filter(User.tenant_id == current_user.tenant_id)
        .order_by(User.id.asc())
        .all()
    )
    return [
        {
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": bool(u.is_active),
            "created_at": u.created_at.isoformat() if u.created_at else None,
        }
        for u in users
    ]


@router.post(
    "/users",
    status_code=status.HTTP_201_CREATED,
    summary="Provision a workspace user with explicit role (admin only)",
)
def provision_workspace_user(
    payload: WorkspaceUserCreateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    tenant = db.query(Tenant).filter(Tenant.id == current_user.tenant_id).first()
    if not tenant:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant workspace not found.")
    try:
        user = AuthService(db).provision_user(
            email=payload.email,
            password=payload.password,
            full_name=payload.full_name,
            tenant_slug=tenant.slug,
            tenant_name=tenant.name,
            role=payload.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "tenant_id": user.tenant_id,
    }


class WorkspaceUserStatusRequest(BaseModel):
    is_active: bool


@router.patch("/users/{user_id}/status", summary="Enable or disable a workspace user (admin only)")
async def update_workspace_user_status(
    user_id: int,
    payload: WorkspaceUserStatusRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    try:
        updated = AuthService(db).set_user_active_status(
            tenant_id=current_user.tenant_id,
            target_user_id=user_id,
            is_active=payload.is_active,
            acting_user_id=current_user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    if not updated.is_active:
        await ws_manager.close_user_sessions(
            updated.id,
            reason="account_disabled",
            detail="Your account has been disabled by an administrator.",
        )
    return {
        "id": updated.id,
        "email": updated.email,
        "full_name": updated.full_name,
        "role": updated.role,
        "is_active": bool(updated.is_active),
    }


@router.get(
    "/me",
    response_model=AuthSessionResponse,
    summary="Get current authenticated user and tenant",
)
def get_me(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    expires_at = getattr(request.state, "session_expires_at", None)
    session_id = getattr(request.state, "session_id", None)
    return _build_auth_response(db, current_user, expires_at, session_id=session_id)
