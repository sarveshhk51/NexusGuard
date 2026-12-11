"""
Security Events and Alerts Repository Layer.
NexusGuard Person 3 — Database queries, filtering, pagination, and tenant-scoped aggregations.
"""

from datetime import datetime, timedelta, timezone
from math import ceil
from typing import Optional, List, Tuple
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import func, desc, case

from app.security_events.models import (
    SecurityEvent,
    Alert,
    SeverityEnum,
    EventTypeEnum,
    EventStatusEnum,
)
from app.security_events.schemas import (
    SecurityEventCreate,
    EventMetricsSummary,
    AlertTimeseriesPoint,
    SourceBreakdownPoint,
)


class SecurityEventRepository:
    """Handles low-level database operations for SecurityEvents and Alerts."""

    def __init__(self, db: Session):
        self.db = db

    # ==========================================
    # Security Event Queries
    # ==========================================

    def create_event(
        self,
        event_in: SecurityEventCreate,
        tenant_id: int = 1,
    ) -> SecurityEvent:
        """Persists a new security event into the metadata database."""
        event_dict = event_in.model_dump()
        db_event = SecurityEvent(**event_dict, tenant_id=tenant_id)
        self.db.add(db_event)
        self.db.commit()
        self.db.refresh(db_event)
        return db_event

    def get_event(
        self,
        event_id: str,
        tenant_id: Optional[int] = None,
    ) -> Optional[SecurityEvent]:
        """Fetch a single security event by its UUID, optionally scoped by tenant."""
        query = self.db.query(SecurityEvent).filter(SecurityEvent.id == event_id)
        if tenant_id is not None:
            query = query.filter(SecurityEvent.tenant_id == tenant_id)
        return query.first()

    def list_events(
        self,
        target_id: Optional[int] = None,
        site_id: Optional[int] = None,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
        date_from: Optional[datetime] = None,
        date_to: Optional[datetime] = None,
        page: int = 1,
        page_size: int = 20,
        tenant_id: Optional[int] = None,
    ) -> Tuple[List[SecurityEvent], int, int]:
        """
        List security events with multi-criteria filtering and pagination.
        Returns: (events_list, total_count, total_pages)
        """
        query = self.db.query(SecurityEvent)

        if tenant_id is not None:
            query = query.filter(SecurityEvent.tenant_id == tenant_id)
        if target_id is not None:
            query = query.filter(SecurityEvent.target_id == target_id)
        if site_id is not None:
            query = query.filter(SecurityEvent.site_id == site_id)
        if severity:
            query = query.filter(SecurityEvent.severity == severity)
        if status:
            query = query.filter(SecurityEvent.status == status)
        if event_type:
            query = query.filter(SecurityEvent.event_type == event_type)
        if source_ip:
            query = query.filter(SecurityEvent.source_ip == source_ip)
        if date_from:
            query = query.filter(SecurityEvent.timestamp >= date_from)
        if date_to:
            query = query.filter(SecurityEvent.timestamp <= date_to)

        total_count = query.count()

        page = max(1, page)
        page_size = max(1, min(100, page_size))
        total_pages = ceil(total_count / page_size) if total_count > 0 else 1
        offset = (page - 1) * page_size

        events = (
            query.order_by(desc(SecurityEvent.timestamp))
            .offset(offset)
            .limit(page_size)
            .all()
        )

        return events, total_count, total_pages

    def update_event_status(
        self,
        event_id: str,
        new_status: EventStatusEnum,
        tenant_id: Optional[int] = None,
    ) -> Optional[SecurityEvent]:
        """Updates the status of an existing security event."""
        event = self.get_event(event_id, tenant_id=tenant_id)
        if not event:
            return None
        event.status = new_status.value
        self.db.commit()
        self.db.refresh(event)
        return event

    def aggregate_metrics(
        self,
        tenant_id: Optional[int] = None,
        site_id: Optional[int] = None,
    ) -> EventMetricsSummary:
        """Calculates security metric counts in one SQL conditional-aggregation round-trip."""
        active_statuses = (EventStatusEnum.NEW.value, EventStatusEnum.INVESTIGATING.value)
        query = self.db.query(
            func.count(SecurityEvent.id),
            func.coalesce(
                func.sum(
                    case(
                        (
                            (SecurityEvent.severity == SeverityEnum.CRITICAL.value)
                            & (SecurityEvent.status.in_(active_statuses)),
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
            func.coalesce(
                func.sum(case((SecurityEvent.severity == SeverityEnum.HIGH.value, 1), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(case((SecurityEvent.severity == SeverityEnum.MEDIUM.value, 1), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(case((SecurityEvent.severity == SeverityEnum.LOW.value, 1), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(case((SecurityEvent.event_type == EventTypeEnum.DECOY_ACCESS.value, 1), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(case((SecurityEvent.status.in_(active_statuses), 1), else_=0)),
                0,
            ),
        )
        if tenant_id is not None:
            query = query.filter(SecurityEvent.tenant_id == tenant_id)
        if site_id is not None:
            query = query.filter(SecurityEvent.site_id == site_id)

        row = query.one()
        return EventMetricsSummary(
            total_events=int(row[0] or 0),
            critical_count=int(row[1] or 0),
            high_count=int(row[2] or 0),
            medium_count=int(row[3] or 0),
            low_count=int(row[4] or 0),
            decoy_interactions_count=int(row[5] or 0),
            active_threats_count=int(row[6] or 0),
        )

    def aggregate_timeseries(
        self,
        *,
        tenant_id: Optional[int] = None,
        site_id: Optional[int] = None,
        days: int = 7,
    ) -> List[AlertTimeseriesPoint]:
        """Compute daily alert counts over the last N days projecting only timestamp and severity."""
        days = max(1, min(30, days))
        today = datetime.now(timezone.utc).date()
        start_date = today - timedelta(days=days - 1)
        start_dt = datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc)

        query = self.db.query(SecurityEvent.timestamp, SecurityEvent.severity).filter(
            SecurityEvent.timestamp >= start_dt
        )
        if tenant_id is not None:
            query = query.filter(SecurityEvent.tenant_id == tenant_id)
        if site_id is not None:
            query = query.filter(SecurityEvent.site_id == site_id)
        rows = query.all()

        if not rows:
            return []

        buckets: dict = {}
        for offset in range(days):
            d = start_date + timedelta(days=offset)
            buckets[d.isoformat()] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for ts, sev in rows:
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            key = ts.astimezone(timezone.utc).date().isoformat()
            if key not in buckets:
                buckets[key] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            sev_key = (sev or "low").lower()
            if sev_key in buckets[key]:
                buckets[key][sev_key] += 1

        result: List[AlertTimeseriesPoint] = []
        for date_iso in sorted(buckets.keys()):
            c = buckets[date_iso]
            d_obj = datetime.fromisoformat(date_iso)
            label = d_obj.strftime("%b %d")
            result.append(
                AlertTimeseriesPoint(
                    date=label,
                    critical=c["critical"],
                    high=c["high"],
                    medium=c["medium"],
                    low=c["low"],
                    total=c["critical"] + c["high"] + c["medium"] + c["low"],
                )
            )
        return result

    def aggregate_by_source(
        self,
        *,
        tenant_id: Optional[int] = None,
        site_id: Optional[int] = None,
    ) -> List[SourceBreakdownPoint]:
        """Aggregate persisted events by monitored domain/database source in SQL."""
        source_col = func.coalesce(SecurityEvent.database_name, "unknown")
        high_crit_expr = func.coalesce(
            func.sum(
                case(
                    (
                        SecurityEvent.severity.in_(
                            (SeverityEnum.CRITICAL.value, SeverityEnum.HIGH.value)
                        ),
                        1,
                    ),
                    else_=0,
                )
            ),
            0,
        )
        total_expr = func.count(SecurityEvent.id)

        query = self.db.query(
            source_col.label("source"),
            total_expr.label("total"),
            high_crit_expr.label("high_or_critical"),
        )
        if tenant_id is not None:
            query = query.filter(SecurityEvent.tenant_id == tenant_id)
        if site_id is not None:
            query = query.filter(SecurityEvent.site_id == site_id)

        rows = query.group_by(source_col).order_by(desc(total_expr)).all()
        return [
            SourceBreakdownPoint(
                source=row.source or "unknown",
                events_count=int(row.total or 0),
                high_or_critical=int(row.high_or_critical or 0),
                other_events=max(0, int(row.total or 0) - int(row.high_or_critical or 0)),
            )
            for row in rows
        ]

    # ==========================================
    # Alert Queries
    # ==========================================

    def create_alert(
        self,
        event_id: str,
        severity: str,
        status: EventStatusEnum = EventStatusEnum.NEW,
        tenant_id: int = 1,
    ) -> Alert:
        """Creates an actionable alert linked to a SecurityEvent."""
        alert = Alert(
            event_id=event_id,
            tenant_id=tenant_id,
            severity=severity,
            status=status.value,
        )
        self.db.add(alert)
        self.db.commit()
        self.db.refresh(alert)
        return alert

    def get_alert(
        self,
        alert_id: str,
        tenant_id: Optional[int] = None,
    ) -> Optional[Alert]:
        """Fetch alert by ID with linked security event, optionally scoped by tenant."""
        query = (
            self.db.query(Alert)
            .options(joinedload(Alert.security_event))
            .filter(Alert.id == alert_id)
        )
        if tenant_id is not None:
            query = query.filter(Alert.tenant_id == tenant_id)
        return query.first()

    def list_alerts(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        page: int = 1,
        page_size: int = 20,
        tenant_id: Optional[int] = None,
    ) -> Tuple[List[Alert], int, int]:
        """List alerts with joined linked SecurityEvent to prevent N+1 frontend fetches."""
        count_q = self.db.query(func.count(Alert.id))
        if tenant_id is not None:
            count_q = count_q.filter(Alert.tenant_id == tenant_id)
        if severity:
            count_q = count_q.filter(Alert.severity == severity)
        if status:
            count_q = count_q.filter(Alert.status == status)
        total_count = int(count_q.scalar() or 0)

        page = max(1, page)
        page_size = max(1, min(100, page_size))
        total_pages = ceil(total_count / page_size) if total_count > 0 else 1
        offset = (page - 1) * page_size

        query = self.db.query(Alert).options(joinedload(Alert.security_event))
        if tenant_id is not None:
            query = query.filter(Alert.tenant_id == tenant_id)
        if severity:
            query = query.filter(Alert.severity == severity)
        if status:
            query = query.filter(Alert.status == status)

        alerts = (
            query.order_by(desc(Alert.created_at))
            .offset(offset)
            .limit(page_size)
            .all()
        )
        return alerts, total_count, total_pages
