"""
FastAPI Router for Backend-Controlled Incident State Machine & History.
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import User
from app.compat.database import get_db
from app.incidents.service import IncidentService
from app.onboarding.service import OnboardingService
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/incidents", tags=["Incident Lifecycle"])


class IncidentTransitionRequest(BaseModel):
    target_status: str = Field(..., min_length=2, max_length=32)
    note: Optional[str] = Field(default=None, max_length=512)


@router.get("", summary="List incidents and state transition history for the workspace")
def list_workspace_incidents(
    site_id: Optional[int] = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    svc = IncidentService(db)
    return {
        "incidents": svc.list_incidents(
            tenant_id=current_user.tenant_id,
            site_id=site_id,
            limit=limit,
        )
    }


@router.get("/{incident_id}", summary="Get incident details and audit history")
def get_incident_detail(
    incident_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    svc = IncidentService(db)
    inc = svc.get_incident(current_user.tenant_id, incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    return svc.serialize_incident(inc, include_history=True)


@router.post("/{incident_id}/transition", summary="Validate and execute an incident state transition")
async def transition_incident_state(
    incident_id: str,
    payload: IncidentTransitionRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    svc = IncidentService(db)
    inc = svc.get_incident(current_user.tenant_id, incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    try:
        updated = svc.transition_incident(
            incident=inc,
            target_status=payload.target_status.strip(),
            actor=current_user,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    serialized_incident = svc.serialize_incident(updated, include_history=True)
    onb = OnboardingService(db)
    site = onb.get_site(updated.site_id, updated.tenant_id)
    serialized_site = onb.serialize_site(site) if site else None

    await ws_manager.broadcast_json(
        {
            "type": "incident_updated",
            "incident": serialized_incident,
            "site": serialized_site,
        },
        tenant_id=current_user.tenant_id,
        site_id=updated.site_id,
    )
    if serialized_site:
        await ws_manager.broadcast_json(
            {"type": "site_status", "site": serialized_site},
            tenant_id=current_user.tenant_id,
            site_id=updated.site_id,
        )

    return {
        "incident": serialized_incident,
        "site": serialized_site,
    }
