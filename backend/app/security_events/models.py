"""
SQLAlchemy Database Models for Security Events and Alerts.
NexusGuard Person 3 — Monitoring, Detection, Events & Real-Time Alerting.
"""

from datetime import datetime, timezone
from typing import Optional
import uuid
import enum

from sqlalchemy import (
    Column,
    String,
    Integer,
    DateTime,
    Text,
    ForeignKey,
    Index,
    JSON,
    Enum as SQLEnum,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def _utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


class SeverityEnum(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventTypeEnum(str, enum.Enum):
    DECOY_ACCESS = "DECOY_ACCESS"
    SUSPICIOUS_QUERY = "SUSPICIOUS_QUERY"
    SCHEMA_ENUMERATION = "SCHEMA_ENUMERATION"
    REPEATED_ACCESS = "REPEATED_ACCESS"
    AUTHENTICATION_ANOMALY = "AUTHENTICATION_ANOMALY"
    SYSTEM_EVENT = "SYSTEM_EVENT"


class EventStatusEnum(str, enum.Enum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


def generate_uuid() -> str:
    """Generate a string UUID for primary keys."""
    return str(uuid.uuid4())


def get_utc_now() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class SecurityEvent(Base):
    """
    Normalized Security Event model.
    Represents an event detected by the Monitoring Provider and Detection Engine.
    """
    __tablename__ = "nexusguard_security_events"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    tenant_id = Column(Integer, default=1, nullable=False, index=True)
    site_id = Column(Integer, nullable=True, index=True)
    source_type = Column(String(32), default="database", nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), default=get_utc_now, nullable=False, index=True)
    target_id = Column(Integer, nullable=False, index=True)
    engine = Column(String(64), nullable=False)  # postgresql, mysql, or web runtime
    database_name = Column(String(255), nullable=False)
    username = Column(String(128), nullable=False)
    source_ip = Column(String(64), nullable=False, default="127.0.0.1", index=True)
    query = Column(Text, nullable=False)
    schema_name = Column(String(128), nullable=True)
    table_name = Column(String(128), nullable=True)
    http_method = Column(String(16), nullable=True)
    request_path = Column(String(512), nullable=True)
    status_code = Column(Integer, nullable=True)
    user_agent = Column(String(255), nullable=True)
    device_session_id = Column(String(128), nullable=True, index=True)
    idempotency_key = Column(String(128), nullable=True, index=True)
    metadata_json = Column(JSON, nullable=True)
    event_type = Column(String(64), default=EventTypeEnum.DECOY_ACCESS.value, nullable=False, index=True)
    severity = Column(String(32), default=SeverityEnum.CRITICAL.value, nullable=False, index=True)
    detection_reason = Column(Text, nullable=False)
    status = Column(String(32), default=EventStatusEnum.NEW.value, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)

    # Relationship to Alert (one-to-one or one-to-many)
    alerts = relationship("Alert", back_populates="security_event", cascade="all, delete-orphan")

    @property
    def is_authorized_test(self) -> bool:
        return bool((self.metadata_json or {}).get("is_authorized_test"))

    @property
    def alert_id(self) -> Optional[str]:
        if self.alerts:
            return str(self.alerts[0].id)
        return None

    @property
    def containment_status(self) -> str:
        return str((self.metadata_json or {}).get("containment_status") or "NONE")

    @property
    def containment_scope(self) -> Optional[str]:
        return (self.metadata_json or {}).get("containment_scope")

    @property
    def containment_verified(self) -> bool:
        return bool((self.metadata_json or {}).get("containment_verified"))

    __table_args__ = (
        Index("ix_security_events_target_status", "target_id", "status"),
        Index("ix_security_events_severity_status", "severity", "status"),
        Index("ix_security_events_tenant_site_ts", "tenant_id", "site_id", "timestamp"),
        Index("ix_security_events_tenant_status_sev", "tenant_id", "status", "severity"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "site_id": self.site_id,
            "source_type": self.source_type,
            "timestamp": _utc_iso(self.timestamp),
            "target_id": self.target_id,
            "engine": self.engine,
            "database_name": self.database_name,
            "username": self.username,
            "source_ip": self.source_ip,
            "query": self.query,
            "schema_name": self.schema_name,
            "table_name": self.table_name,
            "http_method": self.http_method,
            "request_path": self.request_path,
            "status_code": self.status_code,
            "user_agent": self.user_agent,
            "metadata_json": self.metadata_json,
            "event_type": self.event_type,
            "severity": self.severity,
            "detection_reason": self.detection_reason,
            "status": self.status,
            "created_at": _utc_iso(self.created_at),
        }


class Alert(Base):
    """
    Actionable Security Alert model for SOC operations.
    Raised automatically when HIGH or CRITICAL security events occur.
    """
    __tablename__ = "nexusguard_alerts"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    tenant_id = Column(Integer, default=1, nullable=False, index=True)
    event_id = Column(String(36), ForeignKey("nexusguard_security_events.id", ondelete="CASCADE"), nullable=False, index=True)
    severity = Column(String(32), default=SeverityEnum.CRITICAL.value, nullable=False, index=True)
    status = Column(String(32), default=EventStatusEnum.NEW.value, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False, index=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    assigned_user_id = Column(Integer, nullable=True)

    # Relationship back to SecurityEvent
    security_event = relationship("SecurityEvent", back_populates="alerts")

    @property
    def event(self):
        return self.security_event

    __table_args__ = (
        Index("ix_alerts_tenant_created", "tenant_id", "created_at"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "event_id": self.event_id,
            "severity": self.severity,
            "status": self.status,
            "created_at": _utc_iso(self.created_at),
            "acknowledged_at": _utc_iso(self.acknowledged_at),
            "resolved_at": _utc_iso(self.resolved_at),
            "assigned_user_id": self.assigned_user_id,
            "event": self.security_event.to_dict() if self.security_event else None,
        }
