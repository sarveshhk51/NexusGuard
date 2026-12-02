"""
Isolated Decoy Schema & Read-Only Metadata Introspection Engine.
1. Introspects ONLY catalog metadata (schemas, tables, columns, PKs, FKs) from the real
   employee database via a short-lived read-only connection that closes immediately.
2. Mirrors the exact schema shape & foreign-key relationships into a physically isolated
   decoy database (`employee_decoy.db`), populated strictly with fabricated synthetic rows.
3. Never returns real employee/salary values and prevents writes across DB boundaries.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent
_DECOY_DIR = Path(
    os.getenv("PORTAL_DATA_DIR", "").strip()
    or ("/tmp/nexusguard-employee-portal" if os.getenv("VERCEL") else str(BASE_DIR))
)
_DECOY_DIR.mkdir(parents=True, exist_ok=True)
DECOY_DB_PATH = _DECOY_DIR / "employee_decoy.db"


def compute_schema_fingerprint(schemas: List[Dict[str, Any]]) -> str:
    canonical = json.dumps(schemas, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def introspect_sqlite_readonly(db_path: Path, *, schema_name: str = "main", db_label: Optional[str] = None) -> Dict[str, Any]:
    """
    Open a short-lived read-only SQLite connection (`?mode=ro`), read ONLY table/column/PK/FK
    definitions, and close the connection immediately before returning.
    """
    if not db_path.exists():
        raise FileNotFoundError(f"Database file not found: {db_path.name}")

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)
    try:
        cur = conn.cursor()
        tables_raw = cur.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name
            """
        ).fetchall()

        tables: List[Dict[str, Any]] = []
        for (table_name,) in tables_raw:
            safe_tbl = table_name.replace('"', '""')
            cols_raw = cur.execute(f'PRAGMA table_info("{safe_tbl}")').fetchall()
            fks_raw = cur.execute(f'PRAGMA foreign_key_list("{safe_tbl}")').fetchall()

            columns = [
                {
                    "name": col[1],
                    "data_type": col[2] or "TEXT",
                    "nullable": not bool(col[3]),
                    "is_primary_key": bool(col[5]),
                }
                for col in cols_raw
            ]
            foreign_keys = [
                {
                    "constraint_name": f"fk_{table_name}_{fk[3]}_{fk[2]}",
                    "source_schema": schema_name,
                    "source_table": table_name,
                    "source_column": fk[3],
                    "target_schema": schema_name,
                    "target_table": fk[2],
                    "target_column": fk[4] or "id",
                }
                for fk in fks_raw
            ]
            tables.append(
                {
                    "schema_name": schema_name,
                    "table_name": table_name,
                    "columns": columns,
                    "foreign_keys": foreign_keys,
                }
            )

        schemas = [{"schema_name": schema_name, "tables": tables}]
        return {
            "engine": "sqlite",
            "database_name": db_label or db_path.name,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "schema_fingerprint": compute_schema_fingerprint(schemas),
            "schemas": schemas,
        }
    finally:
        conn.close()


def introspect_sqlalchemy_readonly(connection_url: str, *, schema_label_override: Optional[str] = None) -> Dict[str, Any]:
    """Read-only SQLAlchemy metadata inspection (PostgreSQL/MySQL) with immediate close."""
    from sqlalchemy import create_engine, inspect

    eng = create_engine(connection_url, pool_pre_ping=True)
    try:
        with eng.connect() as conn:
            insp = inspect(conn)
            dialect_name = eng.dialect.name
            default_schema = insp.default_schema_name or "public"
            raw_schemas = insp.get_schema_names()
            excluded = {"information_schema", "pg_catalog", "pg_toast", "mysql", "performance_schema", "sys"}
            target_schemas = [s for s in raw_schemas if s not in excluded] or [default_schema]

            schemas_out: List[Dict[str, Any]] = []
            for schema_name in sorted(target_schemas):
                table_names = sorted(insp.get_table_names(schema=schema_name))
                if not table_names:
                    continue
                display_schema = schema_label_override or schema_name
                tables: List[Dict[str, Any]] = []
                for tbl in table_names:
                    pk_info = insp.get_pk_constraint(tbl, schema=schema_name) or {}
                    pk_cols = set(pk_info.get("constrained_columns") or [])
                    cols = [
                        {
                            "name": col["name"],
                            "data_type": str(col.get("type", "TEXT")),
                            "nullable": bool(col.get("nullable", True)),
                            "is_primary_key": col["name"] in pk_cols,
                        }
                        for col in insp.get_columns(tbl, schema=schema_name)
                    ]
                    fks: List[Dict[str, Any]] = []
                    for fk in insp.get_foreign_keys(tbl, schema=schema_name):
                        constrained = fk.get("constrained_columns") or []
                        referred = fk.get("referred_columns") or []
                        ref_table = fk.get("referred_table")
                        ref_schema = schema_label_override or fk.get("referred_schema") or schema_name
                        for idx, src_col in enumerate(constrained):
                            tgt_col = referred[idx] if idx < len(referred) else (referred[0] if referred else "id")
                            if ref_table:
                                fks.append(
                                    {
                                        "constraint_name": fk.get("name"),
                                        "source_schema": display_schema,
                                        "source_table": tbl,
                                        "source_column": src_col,
                                        "target_schema": ref_schema,
                                        "target_table": ref_table,
                                        "target_column": tgt_col,
                                    }
                                )
                    tables.append(
                        {
                            "schema_name": display_schema,
                            "table_name": tbl,
                            "columns": cols,
                            "foreign_keys": fks,
                        }
                    )
                schemas_out.append({"schema_name": display_schema, "tables": tables})

            db_name = eng.url.database or f"{dialect_name}_db"
            return {
                "engine": dialect_name,
                "database_name": db_name,
                "scanned_at": datetime.now(timezone.utc).isoformat(),
                "schema_fingerprint": compute_schema_fingerprint(schemas_out),
                "schemas": schemas_out,
            }
    finally:
        eng.dispose()


def scan_real_database_metadata(
    *,
    sqlite_path: Path,
    database_url: Optional[str] = None,
) -> Dict[str, Any]:
    if database_url:
        if database_url.startswith("sqlite:///"):
            return introspect_sqlite_readonly(Path(database_url.replace("sqlite:///", "", 1)))
        return introspect_sqlalchemy_readonly(database_url)
    return introspect_sqlite_readonly(sqlite_path, schema_name="main", db_label=sqlite_path.name)


def _topo_sort_tables(tables: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Order tables so referenced parent tables are created before child tables."""
    by_name = {t["table_name"]: t for t in tables}
    deps = {
        t["table_name"]: {
            fk["target_table"]
            for fk in t.get("foreign_keys", [])
            if fk["target_table"] in by_name and fk["target_table"] != t["table_name"]
        }
        for t in tables
    }
    ordered: List[Dict[str, Any]] = []
    remaining = set(by_name.keys())
    while remaining:
        ready = sorted([n for n in remaining if not (deps[n] & remaining)])
        if not ready:
            ready = sorted(remaining)
        for name in ready:
            ordered.append(by_name[name])
            remaining.remove(name)
    return ordered


def _build_create_table_sql(table: Dict[str, Any]) -> str:
    col_defs: List[str] = []
    for col in table["columns"]:
        c_name = col["name"].replace('"', '""')
        c_type = (col.get("data_type") or "TEXT").upper()
        parts = [f'"{c_name}" {c_type}']
        if col.get("is_primary_key"):
            parts.append("PRIMARY KEY")
        if not col.get("nullable", True) and not col.get("is_primary_key"):
            parts.append("NOT NULL")
        col_defs.append(" ".join(parts))

    for fk in table.get("foreign_keys", []):
        src = fk["source_column"].replace('"', '""')
        tgt_tbl = fk["target_table"].replace('"', '""')
        tgt_col = fk["target_column"].replace('"', '""')
        col_defs.append(f'FOREIGN KEY ("{src}") REFERENCES "{tgt_tbl}"("{tgt_col}")')

    tbl_name = table["table_name"].replace('"', '""')
    return f'CREATE TABLE "{tbl_name}" (\n  ' + ",\n  ".join(col_defs) + "\n)"


def build_isolated_decoy_database(
    *,
    real_metadata: Dict[str, Any],
    decoy_db_path: Path = DECOY_DB_PATH,
) -> Dict[str, Any]:
    """
    Build a physically isolated decoy SQLite database mirroring the real schema structure
    and foreign-key relationships, populated exclusively with synthetic decoy records.
    """
    if decoy_db_path.exists():
        decoy_db_path.unlink()

    all_tables = [t for s in real_metadata.get("schemas", []) for t in s.get("tables", [])]
    ordered_tables = _topo_sort_tables(all_tables)

    conn = sqlite3.connect(str(decoy_db_path))
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        cur = conn.cursor()
        for tbl in ordered_tables:
            cur.execute(_build_create_table_sql(tbl))

        # Populate strictly fabricated decoy records preserving FK integrity
        table_names = {t["table_name"] for t in ordered_tables}
        if "departments" in table_names:
            cur.executemany(
                "INSERT INTO departments (id, code, name, cost_center, location) VALUES (?, ?, ?, ?, ?)",
                [
                    (1, "DEC-EXEC", "Decoy Executive Holdings (Synthetic)", "CC-000-TRAP", "Decoy Vault Region"),
                    (2, "DEC-TREAS", "Decoy Treasury Reserve (Synthetic)", "CC-999-TRAP", "Synthetic Audit Node"),
                ],
            )
        if "employees" in table_names:
            cur.executemany(
                """
                INSERT INTO employees
                    (id, employee_code, full_name, email, department_id, title, hire_date, employment_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (1, "DECOY-9001", "Casey Synthetic-Exec [DECOY]", "decoy.exec@decoy-trap.invalid", 1, "Synthetic Chief Decoy Officer", "2020-01-01", "DECOY_TRAP"),
                    (2, "DECOY-9002", "Riley Placeholder-Comptroller [DECOY]", "decoy.treasury@decoy-trap.invalid", 2, "Synthetic Payroll Sentinel", "2020-02-01", "DECOY_TRAP"),
                ],
            )
        if "salaries" in table_names:
            cur.executemany(
                """
                INSERT INTO salaries
                    (id, employee_id, base_salary_usd, bonus_usd, pay_grade, effective_date, currency)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (1, 1, 999999, 250000, "DECOY-T1", "2026-01-01", "USD"),
                    (2, 2, 777777, 125000, "DECOY-T2", "2026-01-01", "USD"),
                ],
            )
        if "payroll_runs" in table_names:
            cur.executemany(
                """
                INSERT INTO payroll_runs
                    (id, department_id, period_label, total_disbursed_usd, approved_by_employee_id, status)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (1, 1, "DECOY-2026-11", 1250000, 1, "DECOY_CANARY"),
                    (2, 2, "DECOY-2026-11", 902777, 2, "DECOY_CANARY"),
                ],
            )

        conn.commit()
    finally:
        conn.close()

    return introspect_decoy_metadata(decoy_db_path=decoy_db_path)


def introspect_decoy_metadata(*, decoy_db_path: Path = DECOY_DB_PATH) -> Dict[str, Any]:
    """Read ONLY catalog metadata from the isolated decoy DB via short-lived RO connection."""
    return introspect_sqlite_readonly(
        decoy_db_path,
        schema_name="nexusguard_decoy",
        db_label=f"decoy::{decoy_db_path.name}",
    )


def query_decoy_salary_records(*, decoy_db_path: Path = DECOY_DB_PATH) -> List[Dict[str, Any]]:
    """
    Execute controlled read-only query exclusively against the isolated decoy DB.
    Real employee records are NEVER opened or returned here.
    """
    conn = sqlite3.connect(f"file:{decoy_db_path}?mode=ro", uri=True, timeout=3.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT e.employee_code, e.full_name, e.email, d.name AS department_name,
                   s.base_salary_usd, s.bonus_usd, s.pay_grade, s.currency
            FROM employees e
            JOIN departments d ON d.id = e.department_id
            JOIN salaries s ON s.employee_id = e.id
            ORDER BY e.id
            """
        ).fetchall()
        return [
            {
                **dict(r),
                "record_origin": "NEXUSGUARD_ISOLATED_DECOY",
                "synthetic": True,
            }
            for r in rows
        ]
    finally:
        conn.close()
