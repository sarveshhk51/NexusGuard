"""
NexusGuard Active Defense Service.
Handles automated IP containment, outbound webhook notifications, and tenant-scoped mitigation state.
"""

import os
import logging
import threading
import time
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
import httpx
from sqlalchemy.orm import Session
from app.compat.database_adapter import _is_production
from app.defense.models import BlockedIP

logger = logging.getLogger("nexusguard.defense")

SECURITY_WEBHOOK_URL = os.getenv("SECURITY_WEBHOOK_URL", "")

_block_cache_lock = threading.Lock()
_block_cache_ips: Optional[frozenset[str]] = None
_block_cache_expires_at: float = 0.0


def _blocklist_cache_ttl() -> float:
    raw = os.getenv("BLOCKLIST_CACHE_TTL_SECONDS", "").strip()
    if raw:
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
    return 5.0 if _is_production() else 0.0


def invalidate_blocked_ip_cache() -> None:
    """Clear the short-lived active blocklist cache immediately after block/unblock changes."""
    global _block_cache_ips, _block_cache_expires_at
    with _block_cache_lock:
        _block_cache_ips = None
        _block_cache_expires_at = 0.0


def get_cached_active_blocked_ips(db_factory) -> frozenset[str]:
    """Return active blocked IPs using a short-lived cache in production to avoid per-request DB overhead."""
    global _block_cache_ips, _block_cache_expires_at
    ttl = _blocklist_cache_ttl()
    now = time.monotonic()
    if ttl > 0:
        with _block_cache_lock:
            if _block_cache_ips is not None and now < _block_cache_expires_at:
                return _block_cache_ips

    db = db_factory()
    try:
        rows = db.query(BlockedIP.ip_address).filter(BlockedIP.is_active == True).all()
        active_set = frozenset(r[0] for r in rows if r and r[0])
    finally:
        db.close()

    if ttl > 0:
        with _block_cache_lock:
            _block_cache_ips = active_set
            _block_cache_expires_at = time.monotonic() + ttl
    return active_set


class DefenseService:
    def __init__(self, db: Session):
        self.db = db

    def is_ip_blocked(self, ip_address: str, tenant_id: Optional[int] = None) -> bool:
        """Checks if an IP address is actively blocked (globally or within a tenant)."""
        query = self.db.query(BlockedIP).filter(
            BlockedIP.ip_address == ip_address,
            BlockedIP.is_active == True,
        )
        if tenant_id is not None:
            query = query.filter(BlockedIP.tenant_id == tenant_id)
        return query.first() is not None

    def block_ip(
        self,
        ip_address: str,
        reason: str,
        severity: str = "CRITICAL",
        query_snippet: Optional[str] = None,
        tenant_id: int = 1,
        *,
        site_id: Optional[int] = None,
        device_session_id: Optional[str] = None,
        containment_scope: str = "application_level",
        containment_verified: bool = False,
        session_revoked: bool = False,
        verification_note: Optional[str] = None,
        is_attack_test_block: bool = False,
    ) -> BlockedIP:
        """Adds or reactivates an IP in the tenant's containment blocklist."""
        existing = (
            self.db.query(BlockedIP)
            .filter(
                BlockedIP.tenant_id == tenant_id,
                BlockedIP.ip_address == ip_address,
            )
            .first()
        )
        if existing:
            existing.is_active = True
            existing.site_id = site_id if site_id is not None else existing.site_id
            existing.device_session_id = device_session_id or existing.device_session_id
            existing.reason = reason
            existing.severity = severity
            existing.query_snippet = query_snippet
            existing.containment_scope = containment_scope
            existing.containment_verified = containment_verified
            existing.session_revoked = session_revoked
            existing.verification_note = verification_note
            existing.is_attack_test_block = is_attack_test_block or existing.is_attack_test_block
            existing.blocked_at = datetime.now(timezone.utc)
            existing.unblocked_at = None
            self.db.commit()
            self.db.refresh(existing)
            invalidate_blocked_ip_cache()
            logger.warning(f"Reactivated block for IP: {ip_address} (tenant={tenant_id}, {reason})")
            return existing

        new_block = BlockedIP(
            tenant_id=tenant_id,
            site_id=site_id,
            ip_address=ip_address,
            device_session_id=device_session_id,
            reason=reason,
            severity=severity,
            query_snippet=query_snippet,
            containment_scope=containment_scope,
            containment_verified=containment_verified,
            session_revoked=session_revoked,
            verification_note=verification_note,
            is_attack_test_block=is_attack_test_block,
            is_active=True,
            blocked_at=datetime.now(timezone.utc),
        )
        self.db.add(new_block)
        self.db.commit()
        self.db.refresh(new_block)
        invalidate_blocked_ip_cache()
        logger.warning(f"Actively blocked attacker IP: {ip_address} (tenant={tenant_id}, {reason})")
        return new_block

    def unblock_ip(self, ip_address: str, tenant_id: int = 1) -> bool:
        """Removes an active block for an IP address within the specified tenant."""
        record = (
            self.db.query(BlockedIP)
            .filter(
                BlockedIP.tenant_id == tenant_id,
                BlockedIP.ip_address == ip_address,
                BlockedIP.is_active == True,
            )
            .first()
        )
        if not record:
            return False

        record.is_active = False
        record.unblocked_at = datetime.now(timezone.utc)
        self.db.commit()
        invalidate_blocked_ip_cache()
        logger.info(f"Unblocked IP: {ip_address} (tenant={tenant_id})")
        return True

    def unblock_all(self, tenant_id: int = 1) -> int:
        """Removes active blocks for all IPs in the tenant's firewall blocklist."""
        records = (
            self.db.query(BlockedIP)
            .filter(
                BlockedIP.tenant_id == tenant_id,
                BlockedIP.is_active == True,
            )
            .all()
        )
        now = datetime.now(timezone.utc)
        count = len(records)
        for r in records:
            r.is_active = False
            r.unblocked_at = now
        self.db.commit()
        invalidate_blocked_ip_cache()
        logger.info(f"Unblocked all ({count}) IPs for tenant={tenant_id}")
        return count

    def list_blocked_ips(
        self,
        active_only: bool = True,
        tenant_id: Optional[int] = 1,
    ) -> List[Dict[str, Any]]:
        """Retrieves list of blocked IPs for SOC display."""
        query = self.db.query(BlockedIP)
        if tenant_id is not None:
            query = query.filter(BlockedIP.tenant_id == tenant_id)
        if active_only:
            query = query.filter(BlockedIP.is_active == True)
        records = query.order_by(BlockedIP.blocked_at.desc()).all()
        return [r.to_dict() for r in records]

    async def dispatch_webhook_alert(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatches outbound HTTP POST notification to external SIEM or webhook."""
        webhook_data = {
            "platform": "NexusGuard Cyber Deception Engine",
            "action": "AUTOMATED_CONTAINMENT_DISPATCH",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": payload,
        }

        if SECURITY_WEBHOOK_URL:
            try:
                async with httpx.AsyncClient(timeout=4.0) as client:
                    resp = await client.post(SECURITY_WEBHOOK_URL, json=webhook_data)
                    return {
                        "status": "delivered",
                        "status_code": resp.status_code,
                        "destination": SECURITY_WEBHOOK_URL,
                        "payload": webhook_data,
                    }
            except Exception as exc:
                logger.error(f"Failed to post to webhook: {exc}")
                return {
                    "status": "delivery_failed",
                    "error": str(exc),
                    "destination": SECURITY_WEBHOOK_URL,
                    "payload": webhook_data,
                }
        else:
            logger.info(f"[OUTBOUND REQUEST DISPATCHED]: {webhook_data}")
            return {
                "status": "simulated_sent",
                "status_code": 200,
                "destination": "Mock Security Webhook / SIEM",
                "payload": webhook_data,
            }
