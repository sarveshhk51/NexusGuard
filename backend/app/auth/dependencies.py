"""
FastAPI dependencies for authenticated HTTP and WebSocket access and tenant authorization.
"""

from typing import Callable, Optional, Tuple
from fastapi import Depends, HTTPException, Request, WebSocket, status
from sqlalchemy.orm import Session

from app.auth.models import Tenant, User, UserSession
from app.auth.security import SESSION_COOKIE_NAME
from app.auth.service import AuthService, assert_target_access
from app.compat.database import get_db


def extract_session_token(request: Request) -> Optional[str]:
    """Read session token from HttpOnly cookie or Authorization Bearer header."""
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token

    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    return None


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """Require an active, unexpired authenticated user session."""
    raw_token = extract_session_token(request)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    service = AuthService(db)
    sess_status, validated = service.validate_session_detailed(raw_token)
    if sess_status != "ok" or not validated:
        if sess_status == "superseded":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Your account was signed in on another device. This session is no longer active.",
                headers={"X-NexusGuard-Session-Status": "superseded"},
            )
        if sess_status == "account_disabled":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Your account has been disabled by an administrator.",
                headers={"X-NexusGuard-Session-Status": "account_disabled"},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or has expired.",
            headers={"X-NexusGuard-Session-Status": sess_status},
        )

    user, session = validated
    request.state.session_id = session.id
    request.state.session_expires_at = session.expires_at
    request.state.tenant_id = user.tenant_id
    return user


VALID_ROLES = frozenset({"admin", "analyst", "viewer"})


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """Enforce three-tier RBAC (admin, analyst, viewer) on protected endpoints."""
    normalized = {r.strip().lower() for r in allowed_roles if r.strip()}

    def _dependency(current_user: User = Depends(get_current_user)) -> User:
        user_role = (current_user.role or "").strip().lower()
        if user_role not in normalized:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions for this operation.",
            )
        return current_user

    return _dependency


def get_current_tenant(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Tenant:
    tenant = db.query(Tenant).filter(Tenant.id == current_user.tenant_id).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant workspace not found.",
        )
    return tenant


def require_target_access(
    target_id: int,
    db: Session,
    current_user: User,
    *,
    claim_if_unowned: bool = False,
) -> None:
    try:
        assert_target_access(
            db,
            target_id=target_id,
            tenant_id=current_user.tenant_id,
            claim_if_unowned=claim_if_unowned,
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access this target.",
        )


def authenticate_websocket_with_session(
    websocket: WebSocket,
    db: Session,
) -> Optional[Tuple[User, "UserSession"]]:
    """Authenticate an incoming WebSocket connection and return (user, session)."""
    raw_token = websocket.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            raw_token = auth_header[7:].strip() or None
    if not raw_token:
        raw_token = websocket.query_params.get("token")

    if not raw_token:
        return None

    validated = AuthService(db).validate_session(raw_token)
    return validated if validated else None


def authenticate_websocket(websocket: WebSocket, db: Session) -> Optional[User]:
    """Authenticate an incoming WebSocket connection using session cookie or Bearer header."""
    validated = authenticate_websocket_with_session(websocket, db)
    return validated[0] if validated else None
