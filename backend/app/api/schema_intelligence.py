"""
Schema Intelligence REST API Endpoints for NexusGuard.
Requires authenticated SOC user context and enforces tenant target ownership.
"""

import logging
import os
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.auth.dependencies import get_current_user, require_roles, require_target_access
from app.auth.models import User
from app.compat.database_adapter import (
    DatabaseAdapterCompat,
    DatabaseConfigError,
    _is_production,
    get_metadata_db,
    get_sqlite_target_demo_path,
    redact_database_url,
)
from app.compat.seed_demo import ensure_demo_target_db
from app.schema_intelligence.graph import ReactFlowGraph, SchemaGraphService
from app.schema_intelligence.normalization import FullSchemaSnapshot
from app.schema_intelligence.reflection import SchemaReflectionService
from app.schema_intelligence.snapshot import SnapshotRepository

router = APIRouter(prefix="/api/targets", tags=["Schema Intelligence"])
logger = logging.getLogger("nexusguard.api.schema_intelligence")


def get_target_adapter(target_id: int) -> DatabaseAdapterCompat:
    """Resolves and validates optional target database connection URL for a given target ID."""
    url = os.getenv(f"TARGET_{target_id}_URL", "").strip()
    if not url:
        if target_id == 1 and os.getenv("POSTGRES_TARGET_URL", "").strip():
            url = os.getenv("POSTGRES_TARGET_URL", "").strip()
        elif target_id == 2 and os.getenv("MYSQL_TARGET_URL", "").strip():
            url = os.getenv("MYSQL_TARGET_URL", "").strip()
        elif _is_production() and os.getenv("ENABLE_DEMO_TARGET_DB", "false").lower() != "true":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    f"Target database URL for target {target_id} is not configured. "
                    f"Set TARGET_{target_id}_URL (or POSTGRES_TARGET_URL / MYSQL_TARGET_URL)."
                ),
            )
        else:
            ensure_demo_target_db()
            url = os.getenv("DEFAULT_TARGET_URL", f"sqlite:///{get_sqlite_target_demo_path()}")
    try:
        return DatabaseAdapterCompat(url, allow_sqlite=not _is_production())
    except DatabaseConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )


@router.post(
    "/{target_id}/reflect",
    response_model=FullSchemaSnapshot,
    summary="Trigger Schema Reflection",
)
def reflect_target_schema(
    target_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=True)
    adapter = get_target_adapter(target_id)
    engine = adapter.get_engine()

    try:
        service = SchemaReflectionService.for_engine(engine)
        snapshot = service.reflect(engine, target_id=target_id)
        SnapshotRepository.save_snapshot(session, snapshot, tenant_id=current_user.tenant_id)
        return snapshot
    except Exception as e:
        logger.exception("Schema reflection failed for target %s", target_id)
        detail = (
            f"Schema reflection failed for target {target_id}. Check target DB connectivity and permissions."
            if _is_production()
            else f"Schema reflection failed for target {target_id}: {redact_database_url(str(e))}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        )


@router.get(
    "/{target_id}/schema",
    response_model=FullSchemaSnapshot,
    summary="Get Latest Schema Snapshot",
)
def get_latest_schema(
    target_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)
    snapshot = SnapshotRepository.get_latest_snapshot(
        session, target_id, tenant_id=current_user.tenant_id
    )
    if not snapshot:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No schema snapshot exists for target {target_id}. Trigger reflection first.",
        )
    return snapshot


@router.get(
    "/{target_id}/graph",
    response_model=ReactFlowGraph,
    summary="Get Schema Dependency Graph for React Flow",
)
def get_schema_graph(
    target_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)
    snapshot = SnapshotRepository.get_latest_snapshot(
        session, target_id, tenant_id=current_user.tenant_id
    )
    if not snapshot:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No schema snapshot found for target {target_id}. Run reflection first.",
        )
    graph_service = SchemaGraphService()
    return graph_service.to_react_flow(snapshot)


@router.get(
    "/{target_id}/snapshots",
    summary="List Schema Snapshots",
)
def list_target_snapshots(
    target_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)
    records = SnapshotRepository.list_snapshots(
        session, target_id, tenant_id=current_user.tenant_id
    )
    return [
        {
            "id": r.id,
            "target_id": r.target_id,
            "engine": r.engine,
            "captured_at": r.captured_at,
            "table_count": r.table_count,
            "relationship_count": r.relationship_count,
        }
        for r in records
    ]


@router.get(
    "/{target_id}/snapshots/{snapshot_id}",
    response_model=FullSchemaSnapshot,
    summary="Get Specific Schema Snapshot",
)
def get_specific_snapshot(
    target_id: int,
    snapshot_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_metadata_db),
):
    require_target_access(target_id, session, current_user, claim_if_unowned=False)
    snapshot = SnapshotRepository.get_snapshot(
        session, snapshot_id, tenant_id=current_user.tenant_id
    )
    if not snapshot or snapshot.target_id != target_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Snapshot ID {snapshot_id} not found for target {target_id}.",
        )
    return snapshot
