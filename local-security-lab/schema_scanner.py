"""
Read-only, metadata-only database schema scanner for website-side integration.

- Supports SQLite (via read-only URI mode=ro), PostgreSQL, and MySQL.
- Opens the database connection ONLY during the scan and closes it immediately.
- Never queries, reads, or transmits table rows, sample values, or secrets.
- Computes a deterministic SHA-256 fingerprint so updates are pushed only when schema changes.
"""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


def compute_schema_fingerprint(schemas: List[Dict[str, Any]]) -> str:
    canonical = json.dumps(schemas, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def scan_sqlite_readonly(db_path: Path) -> Dict[str, Any]:
    """Scan SQLite schema metadata using a strict read-only URI and close immediately."""
    if not db_path.exists():
        raise FileNotFoundError(f"SQLite database not found at {db_path}")

    uri = f"file:{db_path.resolve()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    try:
        tables_rows = conn.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name ASC
            """
        ).fetchall()

        tables: List[Dict[str, Any]] = []
        for (table_name,) in tables_rows:
            safe_name = table_name.replace('"', '""')
            col_rows = conn.execute(f'PRAGMA table_info("{safe_name}")').fetchall()
            fk_rows = conn.execute(f'PRAGMA foreign_key_list("{safe_name}")').fetchall()

            columns = [
                {
                    "name": col[1],
                    "data_type": (col[2] or "TEXT").upper(),
                    "nullable": not bool(col[3]),
                    "is_primary_key": bool(col[5]),
                }
                for col in col_rows
            ]

            foreign_keys = [
                {
                    "constraint_name": f"fk_{table_name}_{fk[3]}_{fk[2]}",
                    "source_schema": "main",
                    "source_table": table_name,
                    "source_column": fk[3],
                    "target_schema": "main",
                    "target_table": fk[2],
                    "target_column": fk[4] or "id",
                }
                for fk in fk_rows
            ]

            tables.append(
                {
                    "schema_name": "main",
                    "table_name": table_name,
                    "columns": columns,
                    "foreign_keys": foreign_keys,
                }
            )

        schemas = [{"schema_name": "main", "tables": tables}]
        return {
            "engine": "sqlite",
            "database_name": db_path.name,
            "schemas": schemas,
            "schema_fingerprint": compute_schema_fingerprint(schemas),
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        conn.close()


def scan_sqlalchemy_readonly(connection_url: str) -> Dict[str, Any]:
    """
    Scan PostgreSQL or MySQL catalog metadata using SQLAlchemy Inspector with a
    dedicated read-only database user URL. Closes and disposes the engine immediately.
    """
    from sqlalchemy import create_engine, inspect

    parsed = urlparse(connection_url)
    engine = create_engine(connection_url, pool_pre_ping=True)
    try:
        insp = inspect(engine)
        dialect = engine.dialect.name.lower()
        engine_label = "postgresql" if "postgres" in dialect else ("mysql" if "mysql" in dialect else dialect)

        raw_schemas = insp.get_schema_names()
        ignored = {"information_schema", "pg_catalog", "pg_toast", "mysql", "performance_schema", "sys"}
        target_schemas = sorted([s for s in raw_schemas if s.lower() not in ignored]) or ["public"]

        schemas: List[Dict[str, Any]] = []
        for s_name in target_schemas:
            table_names = sorted(insp.get_table_names(schema=s_name))
            tables: List[Dict[str, Any]] = []
            for t_name in table_names:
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

        db_name = (parsed.path or "/database").lstrip("/") or "database"
        return {
            "engine": engine_label,
            "database_name": db_name,
            "schemas": schemas,
            "schema_fingerprint": compute_schema_fingerprint(schemas),
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        engine.dispose()


def scan_database_metadata(
    *,
    sqlite_path: Optional[Path] = None,
    database_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan local database metadata using a short-lived read-only connection."""
    if database_url:
        if database_url.startswith("sqlite:///"):
            rel = database_url.replace("sqlite:///", "", 1)
            return scan_sqlite_readonly(Path(rel))
        return scan_sqlalchemy_readonly(database_url)
    if sqlite_path is not None:
        return scan_sqlite_readonly(sqlite_path)
    raise ValueError("Either sqlite_path or database_url is required.")
