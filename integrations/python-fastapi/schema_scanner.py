"""
Reusable Read-Only Schema Scanner for Customer Python / FastAPI Backends.
Connects using a dedicated read-only catalog database credential, inspects metadata only
(never reads row values or secrets), closes immediately, and pushes updates to NexusGuard
only when the schema fingerprint changes.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import httpx


def compute_schema_fingerprint(schemas: List[Dict[str, Any]]) -> str:
    canonical = json.dumps(schemas, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def scan_metadata_readonly(readonly_db_url: str) -> Dict[str, Any]:
    from sqlalchemy import create_engine, inspect

    parsed = urlparse(readonly_db_url)
    engine = create_engine(readonly_db_url, pool_pre_ping=True)
    try:
        insp = inspect(engine)
        dialect = engine.dialect.name.lower()
        engine_label = "postgresql" if "postgres" in dialect else ("mysql" if "mysql" in dialect else dialect)
        ignored = {"information_schema", "pg_catalog", "pg_toast", "mysql", "performance_schema", "sys"}
        schemas_list = sorted([s for s in insp.get_schema_names() if s.lower() not in ignored]) or ["public"]

        schemas: List[Dict[str, Any]] = []
        for s_name in schemas_list:
            tables: List[Dict[str, Any]] = []
            for t_name in sorted(insp.get_table_names(schema=s_name)):
                pk_cols = set(insp.get_pk_constraint(t_name, schema=s_name).get("constrained_columns") or [])
                cols = [
                    {
                        "name": c["name"],
                        "data_type": str(c["type"]).upper(),
                        "nullable": bool(c.get("nullable", True)),
                        "is_primary_key": c["name"] in pk_cols,
                    }
                    for c in insp.get_columns(t_name, schema=s_name)
                ]
                fks = []
                for fk in insp.get_foreign_keys(t_name, schema=s_name):
                    src_cols = fk.get("constrained_columns") or []
                    tgt_cols = fk.get("referred_columns") or []
                    for idx, src_col in enumerate(src_cols):
                        fks.append(
                            {
                                "constraint_name": fk.get("name"),
                                "source_schema": s_name,
                                "source_table": t_name,
                                "source_column": src_col,
                                "target_schema": fk.get("referred_schema") or s_name,
                                "target_table": fk.get("referred_table"),
                                "target_column": tgt_cols[idx] if idx < len(tgt_cols) else "id",
                            }
                        )
                tables.append(
                    {
                        "schema_name": s_name,
                        "table_name": t_name,
                        "columns": cols,
                        "foreign_keys": fks,
                    }
                )
            if tables:
                schemas.append({"schema_name": s_name, "tables": tables})

        return {
            "engine": engine_label,
            "database_name": (parsed.path or "/database").lstrip("/") or "database",
            "schemas": schemas,
            "schema_fingerprint": compute_schema_fingerprint(schemas),
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        engine.dispose()


async def push_schema_if_changed(
    *,
    readonly_db_url: str,
    last_fingerprint: Optional[str] = None,
) -> Optional[str]:
    api_key = os.environ.get("NEXUSGUARD_API_KEY", "").strip()
    ingest_url = os.environ.get("NEXUSGUARD_INGEST_URL", "").strip().rstrip("/")
    site_domain = os.environ.get("NEXUSGUARD_SITE_DOMAIN", "").strip()
    if not api_key or not ingest_url:
        return last_fingerprint

    try:
        snapshot = scan_metadata_readonly(readonly_db_url)
    except Exception as exc:
        async with httpx.AsyncClient(timeout=4.0) as client:
            await client.post(
                f"{ingest_url}/api/ingest/schema",
                headers={"X-NexusGuard-Key": api_key},
                json={"site_domain": site_domain or None, "status": "failed", "error": str(exc)[:400]},
            )
        return last_fingerprint

    if snapshot["schema_fingerprint"] == last_fingerprint:
        return last_fingerprint

    payload = {**snapshot, "site_domain": site_domain or None, "status": "ok"}
    async with httpx.AsyncClient(timeout=6.0) as client:
        resp = await client.post(
            f"{ingest_url}/api/ingest/schema",
            headers={"X-NexusGuard-Key": api_key},
            json=payload,
        )
        if resp.status_code == 200:
            return snapshot["schema_fingerprint"]
    return last_fingerprint
