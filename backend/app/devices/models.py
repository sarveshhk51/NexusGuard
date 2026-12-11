"""
SQLAlchemy ORM Models for Dynamic Device Registry and Historical IP Observations.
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


class DeviceRecord(AuthBase):
    """Persistent browser-installation or enrolled endpoint device registry."""

    __tablename__ = "nexusguard_devices"

    device_id = Column(String(64), primary_key=True, default=_uuid_str)
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id = Column(
        Integer,
        ForeignKey("nexusguard_users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    target_id = Column(
        Integer,
        ForeignKey("nexusguard_sites.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    device_name = Column(String(128), nullable=False)
    device_type = Column(String(32), default="desktop", nullable=False)
    operating_system = Column(String(64), default="Unknown", nullable=False)
    browser = Column(String(64), default="Unknown", nullable=False)
    registration_source = Column(
        String(32), default="browser_installation", nullable=False
    )  # browser_installation | endpoint_agent | target_service
    first_seen = Column(DateTime(timezone=True), default=_utc_now, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=_utc_now, nullable=False, index=True)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True, index=True)
    status = Column(String(24), default="offline", nullable=False, index=True)  # online | offline | revoked
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(255), nullable=True)

    __table_args__ = (
        Index("ix_devices_tenant_target_status", "tenant_id", "target_id", "status"),
        Index("ix_devices_tenant_last_seen", "tenant_id", "last_seen"),
    )


class IPObservation(AuthBase):
    """Append-only historical IP address observations associated with users, devices, targets, or events."""

    __tablename__ = "nexusguard_ip_observations"

    observation_id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(
        Integer,
        ForeignKey("nexusguard_tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    device_id = Column(
        String(64),
        ForeignKey("nexusguard_devices.device_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    user_id = Column(
        Integer,
        ForeignKey("nexusguard_users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    target_id = Column(
        Integer,
        ForeignKey("nexusguard_sites.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    observed_ip = Column(String(64), nullable=True, index=True)
    ip_type = Column(String(16), default="unknown", nullable=False, index=True)  # public | private | unknown
    observed_at = Column(DateTime(timezone=True), default=_utc_now, nullable=False, index=True)
    associated_event_id = Column(String(36), nullable=True, index=True)
    source_context = Column(String(64), default="request", nullable=False)

    __table_args__ = (
        Index("ix_ip_obs_tenant_observed_at", "tenant_id", "observed_at"),
        Index("ix_ip_obs_device_observed_at", "device_id", "observed_at"),
    )
