"""
NexusGuard Active Defense Models.
Stores dynamically blocked malicious IP addresses and mitigation logs scoped per tenant.
"""

from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, UniqueConstraint
from app.schema_intelligence.models import Base


class BlockedIP(Base):
    __tablename__ = "nexusguard_blocked_ips"

    id = Column(Integer, primary_key=True, autoincrement=True)
    tenant_id = Column(Integer, default=1, nullable=False, index=True)
    site_id = Column(Integer, nullable=True, index=True)
    ip_address = Column(String(64), index=True, nullable=False)
    device_session_id = Column(String(128), nullable=True)
    reason = Column(String(255), nullable=False)
    severity = Column(String(32), default="CRITICAL")
    query_snippet = Column(Text, nullable=True)
    containment_scope = Column(String(32), default="application_level", nullable=False)
    containment_verified = Column(Boolean, default=False, nullable=False)
    session_revoked = Column(Boolean, default=False, nullable=False)
    verification_note = Column(String(255), nullable=True)
    is_attack_test_block = Column(Boolean, default=False, nullable=False)
    is_active = Column(Boolean, default=True, index=True)
    blocked_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    unblocked_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint("tenant_id", "ip_address", name="uq_blocked_ip_tenant"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "site_id": self.site_id,
            "ip_address": self.ip_address,
            "device_session_id": self.device_session_id,
            "reason": self.reason,
            "severity": self.severity,
            "query_snippet": self.query_snippet,
            "containment_scope": self.containment_scope,
            "containment_verified": bool(self.containment_verified),
            "session_revoked": bool(self.session_revoked),
            "verification_note": self.verification_note,
            "is_attack_test_block": bool(self.is_attack_test_block),
            "is_active": self.is_active,
            "blocked_at": (self.blocked_at.replace(tzinfo=timezone.utc) if self.blocked_at and self.blocked_at.tzinfo is None else self.blocked_at).isoformat() if self.blocked_at else None,
            "unblocked_at": (self.unblocked_at.replace(tzinfo=timezone.utc) if self.unblocked_at and self.unblocked_at.tzinfo is None else self.unblocked_at).isoformat() if self.unblocked_at else None,
        }
