"""
Service layer for Dynamic Device Registration, Heartbeats, Revocation, and Historical IP Observations.
"""

from datetime import datetime, timedelta, timezone
import re
from typing import Any, Dict, List, Optional, Tuple
import uuid
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.network_identity import ResolvedIpInfo, classify_ip_type, parse_user_agent
from app.devices.models import DeviceRecord, IPObservation
from app.onboarding.models import MonitoredSite
from app.security_events.models import SecurityEvent

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
DEVICE_HEARTBEAT_TTL_SECONDS = 90


def _utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def compute_device_status(device: DeviceRecord, *, now: Optional[datetime] = None) -> str:
    """Only report 'online' when authenticated heartbeat was received within TTL and device is not revoked."""
    if device.status == "revoked" or device.revoked_at is not None:
        return "revoked"
    if device.last_heartbeat_at is None:
        return "offline"
    ref_now = now or datetime.now(timezone.utc)
    hb = (
        device.last_heartbeat_at
        if device.last_heartbeat_at.tzinfo is not None
        else device.last_heartbeat_at.replace(tzinfo=timezone.utc)
    )
    if ref_now - hb <= timedelta(seconds=DEVICE_HEARTBEAT_TTL_SECONDS):
        return "online"
    return "offline"


def validate_device_id(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cleaned = raw.strip()
    if not DEVICE_ID_RE.match(cleaned):
        raise ValueError("device_id must be 8-64 URL-safe alphanumeric/UUID characters.")
    return cleaned


class DeviceIdentityService:
    def __init__(self, db: Session):
        self.db = db

    def serialize_observation(self, obs: IPObservation) -> Dict[str, Any]:
        return {
            "observation_id": obs.observation_id,
            "device_id": obs.device_id,
            "user_id": obs.user_id,
            "target_id": obs.target_id,
            "observed_ip": obs.observed_ip,
            "ip_type": obs.ip_type,
            "observed_at": _utc_iso(obs.observed_at),
            "associated_event_id": obs.associated_event_id,
            "source_context": obs.source_context,
        }

    def serialize_device(
        self,
        device: DeviceRecord,
        *,
        latest_obs: Optional[IPObservation] = None,
    ) -> Dict[str, Any]:
        if latest_obs is None:
            latest_obs = (
                self.db.query(IPObservation)
                .filter(
                    IPObservation.tenant_id == device.tenant_id,
                    IPObservation.device_id == device.device_id,
                )
                .order_by(desc(IPObservation.observed_at))
                .first()
            )
        obs_ip = latest_obs.observed_ip if latest_obs else None
        obs_type = latest_obs.ip_type if latest_obs else "unknown"
        return {
            "device_id": device.device_id,
            "user_id": device.user_id,
            "target_id": device.target_id,
            "device_name": device.device_name,
            "device_type": device.device_type,
            "operating_system": device.operating_system,
            "browser": device.browser,
            "registration_source": device.registration_source,
            "first_seen": _utc_iso(device.first_seen),
            "last_seen": _utc_iso(device.last_seen),
            "last_heartbeat_at": _utc_iso(device.last_heartbeat_at),
            "status": compute_device_status(device),
            "revoked_at": _utc_iso(device.revoked_at),
            "revoked_reason": device.revoked_reason,
            "latest_ip": obs_ip,
            "latest_ip_type": obs_type,
            "public_ip": obs_ip if obs_type == "public" else None,
            "private_ip": obs_ip if obs_type == "private" else None,
        }

    def record_ip_observation(
        self,
        *,
        tenant_id: int,
        observed_ip: Optional[str],
        ip_type: Optional[str] = None,
        device_id: Optional[str] = None,
        user_id: Optional[int] = None,
        target_id: Optional[int] = None,
        associated_event_id: Optional[str] = None,
        source_context: str = "request",
        dedupe_if_unchanged: bool = False,
    ) -> Optional[IPObservation]:
        cleaned_ip = (observed_ip or "").strip() or None
        resolved_type = ip_type or classify_ip_type(cleaned_ip)
        if resolved_type == "unknown":
            cleaned_ip = None

        if dedupe_if_unchanged and device_id:
            prev = (
                self.db.query(IPObservation)
                .filter(
                    IPObservation.tenant_id == tenant_id,
                    IPObservation.device_id == device_id,
                )
                .order_by(desc(IPObservation.observed_at))
                .first()
            )
            if prev and prev.observed_ip == cleaned_ip and prev.ip_type == resolved_type and not associated_event_id:
                return prev

        obs = IPObservation(
            tenant_id=tenant_id,
            device_id=device_id,
            user_id=user_id,
            target_id=target_id,
            observed_ip=cleaned_ip,
            ip_type=resolved_type,
            associated_event_id=associated_event_id,
            source_context=source_context,
        )
        self.db.add(obs)
        self.db.commit()
        self.db.refresh(obs)
        return obs

    def register_device(
        self,
        *,
        tenant_id: int,
        ip_info: ResolvedIpInfo,
        device_id: Optional[str] = None,
        user_id: Optional[int] = None,
        target_id: Optional[int] = None,
        device_name: Optional[str] = None,
        user_agent: Optional[str] = None,
        registration_source: str = "browser_installation",
        mark_heartbeat: bool = False,
    ) -> Tuple[DeviceRecord, bool]:
        """Register or update a device in this workspace. Raises PermissionError if revoked."""
        if target_id is not None:
            site = (
                self.db.query(MonitoredSite)
                .filter(MonitoredSite.id == target_id, MonitoredSite.tenant_id == tenant_id)
                .first()
            )
            if not site:
                raise LookupError("Target not found in this workspace.")

        validated_id = validate_device_id(device_id) or str(uuid.uuid4())
        parsed_ua = parse_user_agent(user_agent)
        now = datetime.now(timezone.utc)

        existing = self.db.query(DeviceRecord).filter(DeviceRecord.device_id == validated_id).first()
        if existing:
            if existing.tenant_id != tenant_id:
                raise PermissionError("Device identifier belongs to another workspace.")
            if existing.status == "revoked" or existing.revoked_at is not None:
                raise PermissionError("Device has been revoked. An administrator must re-enroll it.")

            existing.last_seen = now
            if user_id is not None:
                existing.user_id = user_id
            if target_id is not None:
                existing.target_id = target_id
            if device_name and device_name.strip():
                existing.device_name = device_name.strip()[:128]
            if parsed_ua["operating_system"] != "Unknown":
                existing.operating_system = parsed_ua["operating_system"]
            if parsed_ua["browser"] != "Unknown":
                existing.browser = parsed_ua["browser"]
            if parsed_ua["device_type"] != "unknown":
                existing.device_type = parsed_ua["device_type"]
            if mark_heartbeat:
                existing.last_heartbeat_at = now
                existing.status = "online"
            self.db.commit()
            self.db.refresh(existing)

            self.record_ip_observation(
                tenant_id=tenant_id,
                observed_ip=ip_info.observed_ip,
                ip_type=ip_info.ip_type,
                device_id=existing.device_id,
                user_id=user_id or existing.user_id,
                target_id=target_id or existing.target_id,
                source_context="device_registration",
                dedupe_if_unchanged=True,
            )
            return existing, False

        label = (device_name or "").strip()[:128] or f"{parsed_ua['browser']} on {parsed_ua['operating_system']}"
        rec = DeviceRecord(
            device_id=validated_id,
            tenant_id=tenant_id,
            user_id=user_id,
            target_id=target_id,
            device_name=label,
            device_type=parsed_ua["device_type"],
            operating_system=parsed_ua["operating_system"],
            browser=parsed_ua["browser"],
            registration_source=registration_source,
            first_seen=now,
            last_seen=now,
            last_heartbeat_at=now if mark_heartbeat else None,
            status="online" if mark_heartbeat else "offline",
        )
        self.db.add(rec)
        self.db.commit()
        self.db.refresh(rec)

        self.record_ip_observation(
            tenant_id=tenant_id,
            observed_ip=ip_info.observed_ip,
            ip_type=ip_info.ip_type,
            device_id=rec.device_id,
            user_id=user_id,
            target_id=target_id,
            source_context="device_registration",
            dedupe_if_unchanged=False,
        )
        return rec, True

    def record_heartbeat(
        self,
        *,
        tenant_id: int,
        device_id: str,
        ip_info: ResolvedIpInfo,
        user_id: Optional[int] = None,
        target_id: Optional[int] = None,
        user_agent: Optional[str] = None,
    ) -> Tuple[DeviceRecord, bool]:
        validated_id = validate_device_id(device_id)
        if not validated_id:
            raise ValueError("Valid device_id is required for heartbeat.")

        device = (
            self.db.query(DeviceRecord)
            .filter(DeviceRecord.device_id == validated_id, DeviceRecord.tenant_id == tenant_id)
            .first()
        )
        if not device:
            raise LookupError("Device is not registered in this workspace.")
        if device.status == "revoked" or device.revoked_at is not None:
            raise PermissionError("Device has been revoked.")

        now = datetime.now(timezone.utc)
        device.last_seen = now
        device.last_heartbeat_at = now
        device.status = "online"
        if target_id is not None:
            device.target_id = target_id
        if user_id is not None:
            device.user_id = user_id
        if user_agent:
            ua = parse_user_agent(user_agent)
            if ua["operating_system"] != "Unknown":
                device.operating_system = ua["operating_system"]
            if ua["browser"] != "Unknown":
                device.browser = ua["browser"]
        self.db.commit()
        self.db.refresh(device)

        prev_obs = (
            self.db.query(IPObservation)
            .filter(
                IPObservation.tenant_id == tenant_id,
                IPObservation.device_id == device.device_id,
            )
            .order_by(desc(IPObservation.observed_at))
            .first()
        )
        ip_changed = (
            prev_obs is None
            or prev_obs.observed_ip != ip_info.observed_ip
            or prev_obs.ip_type != ip_info.ip_type
        )
        if ip_changed:
            self.record_ip_observation(
                tenant_id=tenant_id,
                observed_ip=ip_info.observed_ip,
                ip_type=ip_info.ip_type,
                device_id=device.device_id,
                user_id=user_id or device.user_id,
                target_id=target_id or device.target_id,
                source_context="heartbeat_ip_change",
                dedupe_if_unchanged=False,
            )
        return device, ip_changed

    def list_devices(
        self,
        *,
        tenant_id: int,
        target_id: Optional[int] = None,
        status_filter: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        query = self.db.query(DeviceRecord).filter(DeviceRecord.tenant_id == tenant_id)
        if target_id is not None:
            query = query.filter(DeviceRecord.target_id == target_id)
        rows = query.order_by(desc(DeviceRecord.last_seen)).limit(max(1, min(200, limit))).all()

        if not rows:
            return []

        device_ids = [r.device_id for r in rows]
        obs_rows = (
            self.db.query(IPObservation)
            .filter(
                IPObservation.tenant_id == tenant_id,
                IPObservation.device_id.in_(device_ids),
            )
            .order_by(desc(IPObservation.observed_at))
            .all()
        )
        latest_by_device: Dict[str, IPObservation] = {}
        for o in obs_rows:
            if o.device_id and o.device_id not in latest_by_device:
                latest_by_device[o.device_id] = o

        serialized = [
            self.serialize_device(d, latest_obs=latest_by_device.get(d.device_id))
            for d in rows
        ]
        if status_filter:
            serialized = [d for d in serialized if d["status"] == status_filter.strip().lower()]
        return serialized

    def get_device_activity(
        self,
        *,
        tenant_id: int,
        device_id: str,
        limit: int = 50,
    ) -> Optional[Dict[str, Any]]:
        device = (
            self.db.query(DeviceRecord)
            .filter(DeviceRecord.device_id == device_id, DeviceRecord.tenant_id == tenant_id)
            .first()
        )
        if not device:
            return None

        observations = (
            self.db.query(IPObservation)
            .filter(
                IPObservation.tenant_id == tenant_id,
                IPObservation.device_id == device.device_id,
            )
            .order_by(desc(IPObservation.observed_at))
            .limit(max(1, min(200, limit)))
            .all()
        )
        related_events = (
            self.db.query(SecurityEvent)
            .filter(
                SecurityEvent.tenant_id == tenant_id,
                SecurityEvent.device_session_id == device.device_id,
            )
            .order_by(desc(SecurityEvent.timestamp))
            .limit(25)
            .all()
        )
        return {
            "device": self.serialize_device(device, latest_obs=observations[0] if observations else None),
            "ip_observations": [self.serialize_observation(o) for o in observations],
            "security_events": [
                {
                    "id": e.id,
                    "timestamp": _utc_iso(e.timestamp),
                    "severity": e.severity,
                    "event_type": e.event_type,
                    "source_ip": e.source_ip,
                    "detection_reason": e.detection_reason,
                }
                for e in related_events
            ],
        }

    def revoke_device(
        self,
        *,
        tenant_id: int,
        device_id: str,
        reason: str = "Revoked by administrator",
    ) -> Optional[DeviceRecord]:
        device = (
            self.db.query(DeviceRecord)
            .filter(DeviceRecord.device_id == device_id, DeviceRecord.tenant_id == tenant_id)
            .first()
        )
        if not device:
            return None
        device.status = "revoked"
        device.revoked_at = datetime.now(timezone.utc)
        device.revoked_reason = (reason or "Revoked by administrator")[:255]
        self.db.commit()
        self.db.refresh(device)
        return device

    def reenroll_device(
        self,
        *,
        tenant_id: int,
        device_id: str,
    ) -> Optional[DeviceRecord]:
        device = (
            self.db.query(DeviceRecord)
            .filter(DeviceRecord.device_id == device_id, DeviceRecord.tenant_id == tenant_id)
            .first()
        )
        if not device:
            return None
        now = datetime.now(timezone.utc)
        device.status = "offline"
        device.revoked_at = None
        device.revoked_reason = None
        device.last_seen = now
        self.db.commit()
        self.db.refresh(device)
        return device

    def list_ip_observations(
        self,
        *,
        tenant_id: int,
        device_id: Optional[str] = None,
        target_id: Optional[int] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        query = self.db.query(IPObservation).filter(IPObservation.tenant_id == tenant_id)
        if device_id:
            query = query.filter(IPObservation.device_id == device_id)
        if target_id is not None:
            query = query.filter(IPObservation.target_id == target_id)
        rows = query.order_by(desc(IPObservation.observed_at)).limit(max(1, min(200, limit))).all()
        return [self.serialize_observation(o) for o in rows]
