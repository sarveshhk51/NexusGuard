"""
Evidence-based health evaluation for monitored websites.
Distinguishes Not connected, Healthy, Degraded, Offline, Under attack, and Incident confirmed.
"""

from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.onboarding.models import MonitoredSite
from app.security_events.models import EventStatusEnum, SecurityEvent, SeverityEnum


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_site_health(
    site: MonitoredSite,
    db: Session,
    now: datetime | None = None,
) -> str:
    """
    Compute the honest operational state of a monitored site from verified signals:
      1. Incident confirmed — explicit analyst confirmation only
      2. Not connected — no authenticated heartbeat received yet
      3. Offline — heartbeat expired beyond 3x interval (default 180s)
      4. Under attack — live site with active recent CRITICAL or multiple HIGH events
      5. Degraded — heartbeat reported degraded OR stale (> 1.5x interval, default 90s)
      6. Healthy — recent heartbeat and no active attack or confirmed incident
    """
    current_time = now or datetime.now(timezone.utc)

    if site.incident_confirmed:
        return "Incident confirmed"

    if site.last_heartbeat_at is None:
        return "Not connected"

    interval = max(15, site.heartbeat_interval_seconds or 60)
    offline_after = interval * 3
    degraded_after = int(interval * 1.5)
    age_seconds = max(0.0, (current_time - _as_utc(site.last_heartbeat_at)).total_seconds())

    if age_seconds > offline_after:
        return "Offline"

    # Evaluate active unresolved attack signals in the last 15 minutes
    window_start = current_time - timedelta(minutes=15)
    active_events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.tenant_id == site.tenant_id,
            SecurityEvent.site_id == site.id,
            SecurityEvent.status.in_([EventStatusEnum.NEW.value, EventStatusEnum.INVESTIGATING.value]),
            SecurityEvent.timestamp >= window_start,
        )
        .all()
    )
    critical_active = sum(1 for e in active_events if e.severity == SeverityEnum.CRITICAL.value)
    high_active = sum(1 for e in active_events if e.severity == SeverityEnum.HIGH.value)

    if critical_active >= 1 or high_active >= 2:
        return "Under attack"

    if site.health_status == "Degraded" or age_seconds > degraded_after:
        return "Degraded"

    return "Healthy"


def compute_connection_status(
    site: MonitoredSite,
    now: datetime | None = None,
) -> str:
    """
    Compute pure target telemetry connection status independent of security incident posture:
      - Initializing: awaiting first authenticated heartbeat
      - Offline: last authenticated heartbeat exceeded 3x interval
      - Degraded: heartbeat delayed (> 1.5x interval) or target reported degraded
      - Online: fresh authenticated heartbeat received within expected window
    """
    if site.last_heartbeat_at is None:
        return "Initializing"

    current_time = now or datetime.now(timezone.utc)
    interval = max(15, site.heartbeat_interval_seconds or 60)
    offline_after = interval * 3
    degraded_after = int(interval * 1.5)
    age_seconds = max(0.0, (current_time - _as_utc(site.last_heartbeat_at)).total_seconds())

    if age_seconds > offline_after:
        return "Offline"
    if site.health_status == "Degraded" or age_seconds > degraded_after:
        return "Degraded"
    return "Online"
