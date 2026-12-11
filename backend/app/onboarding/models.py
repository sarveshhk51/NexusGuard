"""
SQLAlchemy ORM models for NexusGuard Website Onboarding, API Credentials, Schema Snapshots, and Audit Logs.
"""

from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    text,
)
from app.auth.models import AuthBase


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class MonitoredSite(AuthBase):
    __tablename__ = "nexusguard_sites"

    id = Column(Integer, primary_key=True, autoincrement=True)
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_by_user_id = Column(
        Integer,
        ForeignKey("nexusguard_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = Column(String(128), nullable=False)
    description = Column(String(512), nullable=True)
    url = Column(String(512), nullable=False)
    domain = Column(String(255), nullable=False, index=True)
    runtime = Column(String(64), nullable=False)

    # Domain ownership verification
    verification_method = Column(String(32), default="well_known", nullable=False)
    verification_token = Column(String(128), nullable=False)
    verification_token_expires_at = Column(DateTime(timezone=True), nullable=True)
    domain_verified = Column(Boolean, default=False, nullable=False)
    domain_verified_at = Column(DateTime(timezone=True), nullable=True)
    last_verification_error = Column(String(512), nullable=True)

    # Onboarding & live connection state
    onboarding_state = Column(String(32), default="not_configured", nullable=False)
    health_status = Column(String(32), default="Not connected", nullable=False)
    deployment_confirmed = Column(Boolean, default=False, nullable=False)
    incident_confirmed = Column(Boolean, default=False, nullable=False)
    incident_note = Column(String(512), nullable=True)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    last_event_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(String(512), nullable=True)
    heartbeat_interval_seconds = Column(Integer, default=60, nullable=False)

    # Schema discovery authorization & schedule
    schema_scan_authorized = Column(Boolean, default=False, nullable=False)
    schema_scan_authorized_at = Column(DateTime(timezone=True), nullable=True)
    schema_scan_interval_seconds = Column(Integer, default=300, nullable=False)
    last_schema_scan_at = Column(DateTime(timezone=True), nullable=True)
    last_schema_fingerprint = Column(String(64), nullable=True)
    last_schema_error = Column(String(512), nullable=True)

    # Authorized demo/lab test capability (disabled by default for production safety)
    is_authorized_demo_lab = Column(Boolean, default=False, nullable=False)
    demo_test_base_url = Column(String(512), nullable=True)

    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False)

    __table_args__ = (
        UniqueConstraint("tenant_id", "domain", name="uq_site_tenant_domain"),
    )


class IngestionApiKey(AuthBase):
    """
    One-way hashed external ingestion credential.
    Enforces at most one active key per user via DB partial unique index and service logic.
    """

    __tablename__ = "nexusguard_api_keys"

    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id = Column(
        Integer,
        ForeignKey("nexusguard_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    site_id = Column(
        Integer,
        ForeignKey("nexusguard_sites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    key_prefix = Column(String(24), nullable=False, index=True)
    key_hash = Column(String(64), unique=True, nullable=False, index=True)
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(128), nullable=True)

    __table_args__ = (
        Index(
            "uq_one_active_key_per_user",
            "user_id",
            unique=True,
            sqlite_where=text("is_active = 1"),
            postgresql_where=text("is_active = true"),
        ),
    )


class SiteSchemaSnapshot(AuthBase):
    """
    Stores metadata-only database schema snapshots reported by a connected website's
    local read-only scanner. Never stores row data or database credentials.
    """

    __tablename__ = "nexusguard_site_schemas"

    id = Column(Integer, primary_key=True, autoincrement=True)
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    site_id = Column(
        Integer,
        ForeignKey("nexusguard_sites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    schema_kind = Column(String(16), nullable=False, default="real", index=True)
    engine = Column(String(64), nullable=False)
    database_name = Column(String(255), nullable=False)
    schema_fingerprint = Column(String(64), nullable=False, index=True)
    schemas_json = Column(JSON, nullable=False)
    total_tables = Column(Integer, default=0, nullable=False)
    total_relationships = Column(Integer, default=0, nullable=False)
    scanned_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)


class SecurityAuditLog(AuthBase):
    """Redacted audit trail for site onboarding, deletion, and API key lifecycle events."""

    __tablename__ = "nexusguard_audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    tenant_id = Column(Integer, nullable=False, index=True)
    user_id = Column(Integer, nullable=True, index=True)
    site_id = Column(Integer, nullable=True, index=True)
    action = Column(String(64), nullable=False, index=True)
    detail = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
