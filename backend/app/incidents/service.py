"""
Backend-Controlled Incident State Machine & Lifecycle Service.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.auth.models import User
from app.incidents.models import IncidentActivityLog, SiteIncident
from app.onboarding.models import MonitoredSite

INCIDENT_STATES = (
    "No Incident",
    "Attack Detected",
    "Investigation",
    "Confirmed",
    "Contained",
    "Controlled",
    "Safe",
    "Resolved",
)

ACTIVE_ATTACK_STATES: Set[str] = {
    "Attack Detected",
    "Investigation",
    "Confirmed",
    "Contained",
    "Controlled",
}

TERMINAL_OR_SAFE_STATES: Set[str] = {"No Incident", "Safe", "Resolved"}

VALID_TRANSITIONS: Dict[str, Set[str]] = {
    "No Incident": set(),
    "Attack Detected": {"Investigation", "Confirmed", "Contained", "Safe", "Resolved"},
    "Investigation": {"Confirmed", "Contained", "Safe", "Resolved"},
    "Confirmed": {"Contained", "Controlled", "Safe", "Resolved"},
    "Contained": {"Controlled", "Safe", "Resolved"},
    "Controlled": {"Safe", "Resolved"},
    "Safe": {"Resolved"},
    "Resolved": set(),
}

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def compute_incident_button_controls(status: str) -> Dict[str, Any]:
    """
    Derive strict UI button visibility and enablement strictly from backend incident state.
    Offline targets or No Incident must never display Confirm Incident or Check Integration Setup.
    """
    if status in ("Attack Detected", "Investigation"):
        return {
            "show_confirm_incident": True,
            "enable_confirm_incident": True,
            "show_check_integration": True,
            "enable_check_integration": True,
            "hide_on_dashboard": False,
        }
    if status in ("Confirmed", "Contained"):
        return {
            "show_confirm_incident": True,
            "enable_confirm_incident": False,
            "show_check_integration": True,
            "enable_check_integration": True,
            "hide_on_dashboard": False,
        }
    if status == "Controlled":
        return {
            "show_confirm_incident": True,
            "enable_confirm_incident": False,
            "show_check_integration": True,
            "enable_check_integration": False,
            "hide_on_dashboard": False,
        }
    # No Incident, Safe, Resolved
    return {
        "show_confirm_incident": False,
        "enable_confirm_incident": False,
        "show_check_integration": False,
        "enable_check_integration": False,
        "hide_on_dashboard": True,
    }


class IncidentService:
    def __init__(self, db: Session):
        self.db = db

    def get_active_incident(self, tenant_id: int, site_id: int) -> Optional[SiteIncident]:
        """Return the latest incident whose status is still active (Attack Detected..Safe)."""
        return (
            self.db.query(SiteIncident)
            .filter(
                SiteIncident.tenant_id == tenant_id,
                SiteIncident.site_id == site_id,
                SiteIncident.status != "Resolved",
            )
            .order_by(desc(SiteIncident.detected_at))
            .first()
        )

    def get_dashboard_incident(self, tenant_id: int, site_id: int) -> Optional[SiteIncident]:
        """Return active ongoing incident (excludes Safe/Resolved so normal dashboard clears)."""
        return (
            self.db.query(SiteIncident)
            .filter(
                SiteIncident.tenant_id == tenant_id,
                SiteIncident.site_id == site_id,
                SiteIncident.status.in_(list(ACTIVE_ATTACK_STATES)),
            )
            .order_by(desc(SiteIncident.detected_at))
            .first()
        )

    def get_incident(self, tenant_id: int, incident_id: str) -> Optional[SiteIncident]:
        return (
            self.db.query(SiteIncident)
            .filter(SiteIncident.id == incident_id, SiteIncident.tenant_id == tenant_id)
            .first()
        )

    def serialize_history(self, rows: List[IncidentActivityLog]) -> List[Dict[str, Any]]:
        return [
            {
                "id": r.id,
                "incident_id": r.incident_id,
                "from_status": r.from_status,
                "to_status": r.to_status,
                "action": r.action,
                "actor_user_id": r.actor_user_id,
                "actor_email": r.actor_email,
                "note": r.note,
                "created_at": _utc_iso(r.created_at),
            }
            for r in rows
        ]

    def serialize_incident(
        self,
        incident: Optional[SiteIncident],
        *,
        include_history: bool = False,
    ) -> Dict[str, Any]:
        if incident is None:
            controls = compute_incident_button_controls("No Incident")
            return {
                "id": None,
                "status": "No Incident",
                "severity": None,
                "summary": None,
                "detected_at": None,
                "confirmed_at": None,
                "confirmed_by_email": None,
                "resolved_at": None,
                "resolved_by_email": None,
                "allowed_transitions": [],
                "controls": controls,
                "history": [] if include_history else None,
            }

        controls = compute_incident_button_controls(incident.status)
        allowed = sorted(VALID_TRANSITIONS.get(incident.status, set()))
        history = None
        if include_history:
            logs = (
                self.db.query(IncidentActivityLog)
                .filter(IncidentActivityLog.incident_id == incident.id)
                .order_by(IncidentActivityLog.created_at.asc(), IncidentActivityLog.id.asc())
                .all()
            )
            history = self.serialize_history(logs)

        return {
            "id": incident.id,
            "site_id": incident.site_id,
            "tenant_id": incident.tenant_id,
            "status": incident.status,
            "severity": incident.severity,
            "summary": incident.summary,
            "detected_at": _utc_iso(incident.detected_at),
            "confirmed_at": _utc_iso(incident.confirmed_at),
            "confirmed_by_user_id": incident.confirmed_by_user_id,
            "confirmed_by_email": incident.confirmed_by_email,
            "resolved_at": _utc_iso(incident.resolved_at),
            "resolved_by_user_id": incident.resolved_by_user_id,
            "resolved_by_email": incident.resolved_by_email,
            "updated_at": _utc_iso(incident.updated_at),
            "allowed_transitions": allowed,
            "controls": controls,
            "history": history,
        }

    def record_attack_signal(
        self,
        *,
        site: MonitoredSite,
        severity: str,
        summary: str,
        actor_email: str = "system-detector",
    ) -> SiteIncident:
        """Create or update an Attack Detected incident when genuine threat telemetry triggers."""
        now = datetime.now(timezone.utc)
        norm_sev = (severity or "HIGH").upper()
        if norm_sev not in SEVERITY_RANK:
            norm_sev = "HIGH"

        existing = self.get_dashboard_incident(site.tenant_id, site.id)
        if existing:
            if SEVERITY_RANK.get(norm_sev, 0) > SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = norm_sev
            if summary:
                existing.summary = summary[:512]
            existing.updated_at = now
            self.db.commit()
            self.db.refresh(existing)
            return existing

        incident = SiteIncident(
            tenant_id=site.tenant_id,
            site_id=site.id,
            status="Attack Detected",
            severity=norm_sev,
            summary=(summary or f"Active threat detected on {site.domain}")[:512],
            detected_at=now,
            updated_at=now,
        )
        self.db.add(incident)
        self.db.flush()
        self.db.add(
            IncidentActivityLog(
                incident_id=incident.id,
                tenant_id=site.tenant_id,
                site_id=site.id,
                from_status="No Incident",
                to_status="Attack Detected",
                action="ATTACK_DETECTED",
                actor_email=actor_email,
                note=incident.summary,
                created_at=now,
            )
        )
        self.db.commit()
        self.db.refresh(incident)
        return incident

    def transition_incident(
        self,
        *,
        incident: SiteIncident,
        target_status: str,
        actor: User,
        note: Optional[str] = None,
    ) -> SiteIncident:
        if target_status not in INCIDENT_STATES:
            raise ValueError(f"Unsupported incident state '{target_status}'.")
        if incident.status == target_status:
            raise PermissionError(f"Incident is already in '{target_status}' state.")
        allowed = VALID_TRANSITIONS.get(incident.status, set())
        if target_status not in allowed:
            raise PermissionError(
                f"Invalid incident transition from '{incident.status}' to '{target_status}'."
            )

        now = datetime.now(timezone.utc)
        prev_status = incident.status
        incident.status = target_status
        incident.updated_at = now

        if target_status == "Confirmed":
            incident.confirmed_at = now
            incident.confirmed_by_user_id = actor.id
            incident.confirmed_by_email = actor.email
        elif target_status in ("Controlled", "Safe", "Resolved"):
            if incident.resolved_at is None or target_status in ("Safe", "Resolved"):
                incident.resolved_at = now
                incident.resolved_by_user_id = actor.id
                incident.resolved_by_email = actor.email

        site = (
            self.db.query(MonitoredSite)
            .filter(MonitoredSite.id == incident.site_id, MonitoredSite.tenant_id == incident.tenant_id)
            .first()
        )
        if site:
            if target_status == "Confirmed":
                site.incident_confirmed = True
                if note:
                    site.incident_note = note[:512]
            elif target_status in ("Safe", "Resolved"):
                site.incident_confirmed = False
                site.incident_note = None

        self.db.add(
            IncidentActivityLog(
                incident_id=incident.id,
                tenant_id=incident.tenant_id,
                site_id=incident.site_id,
                from_status=prev_status,
                to_status=target_status,
                action=f"TRANSITION_{target_status.upper().replace(' ', '_')}",
                actor_user_id=actor.id,
                actor_email=actor.email,
                note=(note or "").strip()[:512] or None,
                created_at=now,
            )
        )
        self.db.commit()
        self.db.refresh(incident)
        return incident

    def resolve_active_for_mark_healthy(self, *, site: MonitoredSite, actor: User) -> Optional[SiteIncident]:
        incident = self.get_active_incident(site.tenant_id, site.id)
        if not incident:
            return None
        if incident.status in ACTIVE_ATTACK_STATES:
            incident = self.transition_incident(
                incident=incident,
                target_status="Safe",
                actor=actor,
                note="Site cleared & marked healthy by operator.",
            )
        if incident.status == "Safe":
            incident = self.transition_incident(
                incident=incident,
                target_status="Resolved",
                actor=actor,
                note="Incident resolved cleanly.",
            )
        return incident

    def record_diagnostic_run(
        self,
        *,
        incident: SiteIncident,
        actor: User,
        note: str,
    ) -> None:
        self.db.add(
            IncidentActivityLog(
                incident_id=incident.id,
                tenant_id=incident.tenant_id,
                site_id=incident.site_id,
                from_status=incident.status,
                to_status=incident.status,
                action="INTEGRATION_DIAGNOSTIC",
                actor_user_id=actor.id,
                actor_email=actor.email,
                note=note[:512],
                created_at=datetime.now(timezone.utc),
            )
        )
        self.db.commit()

    def list_incidents(
        self,
        *,
        tenant_id: int,
        site_id: Optional[int] = None,
        limit: int = 30,
    ) -> List[Dict[str, Any]]:
        q = self.db.query(SiteIncident).filter(SiteIncident.tenant_id == tenant_id)
        if site_id is not None:
            q = q.filter(SiteIncident.site_id == site_id)
        rows = q.order_by(desc(SiteIncident.detected_at)).limit(max(1, min(100, limit))).all()
        return [self.serialize_incident(r, include_history=True) for r in rows]
