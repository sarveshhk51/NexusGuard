"""
Authentication, session lifecycle, and controlled user provisioning service.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
import uuid
from sqlalchemy.orm import Session

from app.auth.models import Tenant, TenantTarget, User, UserSession
from app.auth.security import (
    DUMMY_PASSWORD_HASH,
    SESSION_TTL_MINUTES,
    generate_session_token,
    hash_password,
    hash_session_token,
    verify_password,
)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class AuthService:
    def __init__(self, db: Session):
        self.db = db

    def authenticate(
        self,
        email: str,
        password: str,
        user_agent: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> Optional[Tuple[User, str, UserSession]]:
        """
        Verify credentials and atomically replace any prior active session so at most
        ONE active session exists per user at any point in time.
        Always evaluates password hashing even for unknown emails to avoid timing leaks.
        """
        normalized_email = (email or "").strip().lower()
        query = self.db.query(User).filter(User.email == normalized_email)
        bind = self.db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            query = query.with_for_update()
        user = query.first()

        if not user:
            verify_password(password or "", DUMMY_PASSWORD_HASH)
            return None

        if not verify_password(password or "", user.password_hash) or not user.is_active:
            return None

        now = datetime.now(timezone.utc)
        new_session_id = str(uuid.uuid4())
        raw_token = generate_session_token()
        token_hash = hash_session_token(raw_token)
        expires_at = now + timedelta(minutes=SESSION_TTL_MINUTES)

        # Atomically revoke all prior non-revoked sessions for this user BEFORE activating new session
        prior_sessions = (
            self.db.query(UserSession)
            .filter(
                UserSession.user_id == user.id,
                UserSession.revoked_at.is_(None),
            )
            .all()
        )
        for prev in prior_sessions:
            prev.revoked_at = now
            prev.revocation_reason = "superseded_by_new_login"
            prev.superseded_by_session_id = new_session_id
        self.db.flush()

        session = UserSession(
            id=new_session_id,
            user_id=user.id,
            tenant_id=user.tenant_id,
            token_hash=token_hash,
            created_at=now,
            expires_at=expires_at,
            user_agent=(user_agent or "")[:255] or None,
            ip_address=(ip_address or "")[:64] or None,
        )
        user.last_login_at = now
        user.active_session_id = new_session_id
        self.db.add(session)
        self.db.commit()
        self.db.refresh(user)
        self.db.refresh(session)
        return user, raw_token, session

    def validate_session_detailed(
        self,
        raw_token: str,
    ) -> Tuple[str, Optional[Tuple[User, UserSession]]]:
        """
        Validate an opaque session token against single-active-session server state.
        Returns (status_code, (user, session) | None) where status_code is one of:
          'ok', 'invalid', 'superseded', 'account_disabled', 'revoked', 'expired'.
        """
        if not raw_token:
            return "invalid", None
        token_hash = hash_session_token(raw_token)
        session = (
            self.db.query(UserSession)
            .filter(UserSession.token_hash == token_hash)
            .first()
        )
        if not session:
            return "invalid", None

        if session.revoked_at is not None:
            if session.revocation_reason == "superseded_by_new_login":
                return "superseded", None
            if session.revocation_reason == "account_disabled":
                return "account_disabled", None
            return "revoked", None

        now = datetime.now(timezone.utc)
        if _as_utc(session.expires_at) <= now:
            return "expired", None

        user = self.db.query(User).filter(User.id == session.user_id).first()
        if not user or not user.is_active:
            return "account_disabled", None

        # Enforce database single-session pointer invariant
        if user.active_session_id and user.active_session_id != session.id:
            session.revoked_at = now
            session.revocation_reason = "superseded_by_new_login"
            session.superseded_by_session_id = user.active_session_id
            self.db.commit()
            return "superseded", None

        return "ok", (user, session)

    def validate_session(self, raw_token: str) -> Optional[Tuple[User, UserSession]]:
        """Validate an opaque session token against active, single-session unexpired sessions."""
        status_code, result = self.validate_session_detailed(raw_token)
        return result if status_code == "ok" else None

    def revoke_session(self, raw_token: str) -> bool:
        """Invalidate an active session on logout."""
        if not raw_token:
            return False
        token_hash = hash_session_token(raw_token)
        session = (
            self.db.query(UserSession)
            .filter(
                UserSession.token_hash == token_hash,
                UserSession.revoked_at.is_(None),
            )
            .first()
        )
        if not session:
            return False

        now = datetime.now(timezone.utc)
        session.revoked_at = now
        session.revocation_reason = "logout"
        user = self.db.query(User).filter(User.id == session.user_id).first()
        if user and user.active_session_id == session.id:
            user.active_session_id = None
        self.db.commit()
        return True

    def revoke_all_user_sessions(self, user_id: int, reason: str = "account_disabled") -> int:
        now = datetime.now(timezone.utc)
        active = (
            self.db.query(UserSession)
            .filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
            .all()
        )
        for sess in active:
            sess.revoked_at = now
            sess.revocation_reason = reason
        user = self.db.query(User).filter(User.id == user_id).first()
        if user:
            user.active_session_id = None
        self.db.commit()
        return len(active)

    def set_user_active_status(
        self,
        *,
        tenant_id: int,
        target_user_id: int,
        is_active: bool,
        acting_user_id: int,
    ) -> Optional[User]:
        if target_user_id == acting_user_id and not is_active:
            raise ValueError("Administrators cannot disable their own active account.")
        user = (
            self.db.query(User)
            .filter(User.id == target_user_id, User.tenant_id == tenant_id)
            .first()
        )
        if not user:
            return None
        user.is_active = bool(is_active)
        if not is_active:
            now = datetime.now(timezone.utc)
            active = (
                self.db.query(UserSession)
                .filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
                .all()
            )
            for sess in active:
                sess.revoked_at = now
                sess.revocation_reason = "account_disabled"
            user.active_session_id = None
        self.db.commit()
        self.db.refresh(user)
        return user

    def get_or_create_tenant(self, slug: str, name: str) -> Tenant:
        normalized_slug = slug.strip().lower()
        tenant = self.db.query(Tenant).filter(Tenant.slug == normalized_slug).first()
        if tenant:
            return tenant
        tenant = Tenant(slug=normalized_slug, name=name.strip() or normalized_slug)
        self.db.add(tenant)
        self.db.commit()
        self.db.refresh(tenant)
        return tenant

    def provision_user(
        self,
        *,
        email: str,
        password: str,
        full_name: str,
        tenant_slug: str = "default",
        tenant_name: str = "NexusGuard Primary",
        role: str = "admin",
        update_password: bool = False,
    ) -> User:
        """
        Controlled server-side user provisioning (CLI / bootstrap only).
        Never exposed as a public registration endpoint.
        """
        normalized_email = email.strip().lower()
        if not normalized_email or "@" not in normalized_email:
            raise ValueError("A valid email address is required.")
        normalized_role = (role or "admin").strip().lower()
        if normalized_role not in ("admin", "analyst", "viewer"):
            raise ValueError("Role must be one of: admin, analyst, viewer.")

        tenant = self.get_or_create_tenant(slug=tenant_slug, name=tenant_name)
        existing = self.db.query(User).filter(User.email == normalized_email).first()
        if existing:
            if not update_password:
                raise ValueError(f"User '{normalized_email}' already exists.")
            existing.password_hash = hash_password(password)
            existing.full_name = full_name.strip() or existing.full_name
            existing.role = normalized_role
            existing.is_active = True
            self.db.commit()
            self.db.refresh(existing)
            return existing

        user = User(
            tenant_id=tenant.id,
            email=normalized_email,
            full_name=full_name.strip() or normalized_email.split("@")[0],
            password_hash=hash_password(password),
            role=normalized_role,
            is_active=True,
        )
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        return user


def assert_target_access(
    db: Session,
    *,
    target_id: int,
    tenant_id: int,
    claim_if_unowned: bool = False,
) -> None:
    """
    Ensure the authenticated tenant is authorized to access the given target_id.
    If the target is owned by a different tenant, raises PermissionError.
    """
    mapping = db.query(TenantTarget).filter(TenantTarget.target_id == target_id).first()
    if mapping:
        if mapping.tenant_id != tenant_id:
            raise PermissionError("Target belongs to a different tenant.")
        return

    if claim_if_unowned:
        db.add(TenantTarget(target_id=target_id, tenant_id=tenant_id))
        db.commit()
