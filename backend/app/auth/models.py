"""
SQLAlchemy ORM models for NexusGuard authentication, sessions, and tenant ownership.
"""

from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
)
from sqlalchemy.orm import declarative_base, relationship

AuthBase = declarative_base()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class Tenant(AuthBase):
    __tablename__ = "nexusguard_tenants"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    slug = Column(String(64), unique=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)

    users = relationship("User", back_populates="tenant", cascade="all, delete-orphan")


class User(AuthBase):
    __tablename__ = "nexusguard_users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(128), nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), default="admin", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    active_session_id = Column(String(36), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    tenant = relationship("Tenant", back_populates="users")
    sessions = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")


class UserSession(AuthBase):
    __tablename__ = "nexusguard_sessions"

    id = Column(String(36), primary_key=True, default=_uuid_str)
    user_id = Column(
        Integer,
        ForeignKey("nexusguard_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revocation_reason = Column(String(64), nullable=True)
    superseded_by_session_id = Column(String(36), nullable=True)
    user_agent = Column(String(255), nullable=True)
    ip_address = Column(String(64), nullable=True)

    user = relationship("User", back_populates="sessions")


class TenantTarget(AuthBase):
    """Maps database target IDs to owning tenants to prevent cross-tenant target access."""

    __tablename__ = "nexusguard_tenant_targets"

    target_id = Column(Integer, primary_key=True)
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
