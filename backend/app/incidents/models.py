"""
SQLAlchemy ORM Models for NexusGuard Site Incidents and Activity State History.
"""

from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
)
from app.auth.models import AuthBase


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class SiteIncident(AuthBase):
    """Persistent backend-controlled incident state machine record per monitored site."""

    __tablename__ = "nexusguard_incidents"

    id = Column(String(36), primary_key=True, default=_uuid_str)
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
    status = Column(String(32), default="Attack Detected", nullable=False, index=True)
    severity = Column(String(16), default="HIGH", nullable=False)
    summary = Column(String(512), nullable=True)

    detected_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
    confirmed_at = Column(DateTime(timezone=True), nullable=True)
    confirmed_by_user_id = Column(Integer, nullable=True)
    confirmed_by_email = Column(String(255), nullable=True)

    resolved_at = Column(DateTime(timezone=True), nullable=True)
    resolved_by_user_id = Column(Integer, nullable=True)
    resolved_by_email = Column(String(255), nullable=True)

    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False)

    __table_args__ = (
        Index("ix_incidents_tenant_site_status", "tenant_id", "site_id", "status"),
    )


class IncidentActivityLog(AuthBase):
    """Immutable audit timeline of every state transition and diagnostic run on an incident."""

    __tablename__ = "nexusguard_incident_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(
        String(36),
        ForeignKey("nexusguard_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id = Column(Integer, nullable=False, index=True)
    site_id = Column(Integer, nullable=False, index=True)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=False)
    action = Column(String(64), nullable=False)
    actor_user_id = Column(Integer, nullable=True)
    actor_email = Column(String(255), nullable=True)
    note = Column(String(512), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
