"""
Deception Engine REST API Endpoints for NexusGuard.
Requires authenticated SOC user context and enforces tenant target ownership.
"""

import logging
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.api.schema_intelligence import get_target_adapter
from app.auth.dependencies import get_current_user, require_roles, require_target_access
from app.auth.models import User
from app.compat.database_adapter import _is_production, get_metadata_db, redact_database_url
from app.deception.constants import DECOY_SCHEMA_NAME, DeploymentStatus
from app.deception.generator import DecoyGenerator
from app.deception.models import DecoyDeploymentRecord
from app.deception.verification import DecoyVerificationService, VerificationResult
from app.schema_intelligence.snapshot import SnapshotRepository

router = APIRouter(prefix="/api/targets", tags=["Deception Engine"])
logger = logging.getLogger("nexusguard.api.deception")

# Ephemeral cache keyed by (tenant_id, deployment_id) to isolate datasets across tenants
_DATASET_CACHE: dict[tuple[int, int], dict[str, list[dict[str, Any]]]] = {}


class DecoyGenerateRequest(BaseModel):
    rows_per_table: int = Field(default=50, ge=1, le=1000)
    snapshot_id: int | None = None
    seed: int | None = 42


class DecoyDeployRequest(BaseModel):
    deployment_id: int


class DecoyDeleteRequest(BaseModel):
    confirm: bool = True


@router.post(
    "/{target_id}/decoy/generate",
    summary="Generate Synthetic Decoy Plan",
)
def generate_decoy(
    target_id: int,
    payload: DecoyGenerateRequest = DecoyGenerateRequest(),
    current_user: User = Depends(require_roles("admin")),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=True)
    generator = DecoyGenerator()
    try:
        record, dataset = generator.generate_decoy_plan(
            session=session,
            target_id=target_id,
            rows_per_table=payload.rows_per_table,
            snapshot_id=payload.snapshot_id,
            seed=payload.seed,
            tenant_id=current_user.tenant_id,
        )
        _DATASET_CACHE[(current_user.tenant_id, record.id)] = dataset

        return {
            "deployment_id": record.id,
            "target_id": record.target_id,
            "status": record.status,
            "decoy_schema": record.decoy_schema,
            "table_count": record.table_count,
            "total_rows": record.total_rows,
            "rows_per_table": record.rows_per_table,
            "relationship_count": record.relationship_count,
            "synthetic_data_summary": record.synthetic_data_summary,
            "created_at": record.created_at,
        }
    except Exception as e:
        logger.exception("Decoy generation failed for target %s", target_id)
        detail = (
            "Decoy generation failed. Ensure a valid schema snapshot exists for this target."
            if _is_production()
            else f"Decoy generation failed: {redact_database_url(str(e))}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        )


@router.post(
    "/{target_id}/decoy/deploy",
    summary="Deploy Decoy to Target Database",
)
def deploy_decoy(
    target_id: int,
    payload: DecoyDeployRequest,
    current_user: User = Depends(require_roles("admin")),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)

    dep_rec = session.get(DecoyDeploymentRecord, payload.deployment_id)
    if dep_rec and (dep_rec.tenant_id != current_user.tenant_id or dep_rec.target_id != target_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Deployment does not belong to your tenant.",
        )

    dataset = _DATASET_CACHE.get((current_user.tenant_id, payload.deployment_id))
    generator = DecoyGenerator()

    if not dataset:
        record = DecoyGenerator.get_latest_deployment(
            session, target_id, tenant_id=current_user.tenant_id
        )
        if not record:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Deployment record not found. Call /decoy/generate first.",
            )
        rec, dataset = generator.generate_decoy_plan(
            session=session,
            target_id=target_id,
            rows_per_table=record.rows_per_table,
            snapshot_id=record.snapshot_id,
            tenant_id=current_user.tenant_id,
        )
        payload.deployment_id = rec.id

    target_adapter = get_target_adapter(target_id)
    target_engine = target_adapter.get_engine()

    try:
        record, ver_result = generator.deploy_decoy(
            session=session,
            target_engine=target_engine,
            deployment_id=payload.deployment_id,
            dataset=dataset,
        )
        return {
            "deployment_id": record.id,
            "target_id": record.target_id,
            "status": record.status,
            "decoy_schema": record.decoy_schema,
            "table_count": record.table_count,
            "total_rows": record.total_rows,
            "verification": ver_result.model_dump(),
            "deployed_at": record.deployed_at,
        }
    except Exception as e:
        logger.exception("Decoy deployment failed for target %s", target_id)
        detail = (
            "Decoy deployment failed. Verify target database connectivity and privileges."
            if _is_production()
            else f"Decoy deployment failed: {redact_database_url(str(e))}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        )


@router.get(
    "/{target_id}/decoy",
    summary="Get Decoy Status",
)
def get_decoy_status(
    target_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)
    record = DecoyGenerator.get_latest_deployment(
        session, target_id, tenant_id=current_user.tenant_id
    )
    if not record:
        return {
            "target_id": target_id,
            "status": "NONE",
            "message": "No deception asset deployed for this target.",
        }

    return {
        "deployment_id": record.id,
        "target_id": record.target_id,
        "status": record.status,
        "decoy_schema": record.decoy_schema,
        "table_count": record.table_count,
        "total_rows": record.total_rows,
        "rows_per_table": record.rows_per_table,
        "relationship_count": record.relationship_count,
        "synthetic_data_summary": record.synthetic_data_summary,
        "verification_status": record.verification_status,
        "verification_details": record.verification_details,
        "created_at": record.created_at,
        "deployed_at": record.deployed_at,
        "removed_at": record.removed_at,
        "error_message": record.error_message,
    }


@router.delete(
    "/{target_id}/decoy",
    summary="Remove Decoy Environment",
)
def remove_decoy(
    target_id: int,
    payload: DecoyDeleteRequest = DecoyDeleteRequest(),
    current_user: User = Depends(require_roles("admin")),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)
    if not payload.confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirmation required to drop decoy schema.",
        )

    target_adapter = get_target_adapter(target_id)
    target_engine = target_adapter.get_engine()
    generator = DecoyGenerator()

    try:
        record = generator.remove_decoy(
            session, target_engine, target_id, tenant_id=current_user.tenant_id
        )
        return {
            "target_id": target_id,
            "status": DeploymentStatus.REMOVED,
            "message": f"Decoy environment '{DECOY_SCHEMA_NAME}' successfully dropped.",
            "removed_at": record.removed_at if record else None,
        }
    except Exception as e:
        logger.exception("Decoy removal failed for target %s", target_id)
        detail = (
            "Failed to remove decoy schema from target database."
            if _is_production()
            else f"Failed to remove decoy: {redact_database_url(str(e))}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        )


@router.post(
    "/{target_id}/decoy/verify",
    response_model=VerificationResult,
    summary="Verify Decoy Health",
)
def verify_decoy(
    target_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)
    snapshot = SnapshotRepository.get_latest_snapshot(
        session, target_id, tenant_id=current_user.tenant_id
    )
    if not snapshot:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No schema snapshot available for verification reference.",
        )

    target_adapter = get_target_adapter(target_id)
    target_engine = target_adapter.get_engine()
    verifier = DecoyVerificationService()
    return verifier.verify(target_engine, snapshot)
