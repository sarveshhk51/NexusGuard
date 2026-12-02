"""
Synthetic Employee Portal Database & Auth Session Store.
All employee, department, salary, and payroll records are strictly synthetic
and fabricated for local/authorized demonstration only. Never place real data here.
"""

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent


def resolve_data_dir() -> Path:
    explicit = os.getenv("PORTAL_DATA_DIR", "").strip()
    if explicit:
        path = Path(explicit)
    elif os.getenv("VERCEL"):
        path = Path("/tmp/nexusguard-employee-portal")
    else:
        path = BASE_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


DATA_DIR = resolve_data_dir()
REAL_DB_PATH = DATA_DIR / "employee_portal.db"
AUTH_STATE_DB_PATH = DATA_DIR / "portal_state.db"

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    return (
        f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}$"
        f"{base64.b64encode(salt).decode('ascii')}${base64.b64encode(digest).decode('ascii')}"
    )


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, exp_b64 = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=base64.b64decode(salt_b64),
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=32,
        )
        return hmac.compare_digest(derived, base64.b64decode(exp_b64))
    except Exception:
        return False


def init_real_employee_database(db_path: Path = REAL_DB_PATH, *, force_recreate: bool = False) -> Dict[str, Any]:
    """
    Create or reset the synthetic employee portal database (`employee_portal.db`).
    Every employee and salary figure is synthetic demo data.
    """
    if db_path.exists() and not force_recreate:
        return {"db_path": str(db_path), "created": False}
    if db_path.exists() and force_recreate:
        db_path.unlink()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE departments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                cost_center TEXT NOT NULL,
                location TEXT NOT NULL
            );

            CREATE TABLE employees (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_code TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                department_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                hire_date TEXT NOT NULL,
                employment_status TEXT NOT NULL,
                FOREIGN KEY (department_id) REFERENCES departments(id)
            );

            CREATE TABLE salaries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER NOT NULL UNIQUE,
                base_salary_usd INTEGER NOT NULL,
                bonus_usd INTEGER NOT NULL,
                pay_grade TEXT NOT NULL,
                effective_date TEXT NOT NULL,
                currency TEXT NOT NULL,
                FOREIGN KEY (employee_id) REFERENCES employees(id)
            );

            CREATE TABLE payroll_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                department_id INTEGER NOT NULL,
                period_label TEXT NOT NULL,
                total_disbursed_usd INTEGER NOT NULL,
                approved_by_employee_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                FOREIGN KEY (department_id) REFERENCES departments(id),
                FOREIGN KEY (approved_by_employee_id) REFERENCES employees(id)
            );
            """
        )

        cur.executemany(
            "INSERT INTO departments (code, name, cost_center, location) VALUES (?, ?, ?, ?)",
            [
                ("ENG", "Platform Engineering", "CC-410", "San Francisco"),
                ("FIN", "Corporate Finance", "CC-205", "New York"),
                ("PPL", "People Operations", "CC-110", "Austin"),
            ],
        )

        # Synthetic demo employee fixtures only
        cur.executemany(
            """
            INSERT INTO employees
                (employee_code, full_name, email, department_id, title, hire_date, employment_status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("EMP-1001", "Jordan Alvarez", "jordan.alvarez@northstar-demo.invalid", 3, "VP People Operations", "2022-03-14", "ACTIVE"),
                ("EMP-1002", "Alex Chen", "alex.chen@northstar-demo.invalid", 1, "Principal Systems Architect", "2021-08-01", "ACTIVE"),
                ("EMP-1003", "Priya Nair", "priya.nair@northstar-demo.invalid", 2, "Senior Compensation Analyst", "2023-01-16", "ACTIVE"),
                ("EMP-1004", "Morgan Ellis", "morgan.ellis@northstar-demo.invalid", 1, "Staff Reliability Engineer", "2023-06-12", "ACTIVE"),
            ],
        )

        cur.executemany(
            """
            INSERT INTO salaries
                (employee_id, base_salary_usd, bonus_usd, pay_grade, effective_date, currency)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (1, 185000, 22000, "L7", "2026-01-01", "USD"),
                (2, 210000, 30000, "L8", "2026-01-01", "USD"),
                (3, 148000, 15000, "L5", "2026-01-01", "USD"),
                (4, 179000, 18000, "L6", "2026-01-01", "USD"),
            ],
        )

        cur.executemany(
            """
            INSERT INTO payroll_runs
                (department_id, period_label, total_disbursed_usd, approved_by_employee_id, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (1, "2026-11", 32417, 1, "DISBURSED"),
                (2, "2026-11", 12333, 3, "DISBURSED"),
                (3, "2026-11", 15417, 1, "DISBURSED"),
            ],
        )

        conn.commit()
        return {"db_path": str(db_path), "created": True}
    finally:
        conn.close()


def init_portal_state_db(state_path: Path = AUTH_STATE_DB_PATH) -> None:
    """
    Initialize the separate operational auth/session/containment database (`portal_state.db`).
    Attack-reset removes ONLY attack-marked sessions/blocks/counters here without touching employee_portal.db.
    """
    conn = sqlite3.connect(str(state_path))
    try:
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS portal_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL,
                department_code TEXT NOT NULL,
                password_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS portal_sessions (
                session_token TEXT PRIMARY KEY,
                device_session_id TEXT NOT NULL UNIQUE,
                user_email TEXT NOT NULL,
                role TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                is_lab_session INTEGER NOT NULL DEFAULT 0,
                is_revoked INTEGER NOT NULL DEFAULT 0,
                revoked_reason TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS portal_blocked_ips (
                ip_address TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                is_test_block INTEGER NOT NULL DEFAULT 1,
                blocked_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS portal_counters (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL DEFAULT 0
            );
            """
        )

        # Ensure baseline demo portal user accounts exist (normal HR/Employee roles)
        demo_users = [
            ("hr.manager@northstar-demo.invalid", "Jordan Alvarez", "hr_admin", "PPL", "DemoHRPass!2026"),
            ("alex.chen@northstar-demo.invalid", "Alex Chen", "employee", "ENG", "DemoEmpPass!2026"),
        ]
        for email, name, role, dept, raw_pwd in demo_users:
            existing = cur.execute("SELECT 1 FROM portal_users WHERE email = ?", (email,)).fetchone()
            if not existing:
                cur.execute(
                    "INSERT INTO portal_users (email, full_name, role, department_code, password_hash) VALUES (?, ?, ?, ?, ?)",
                    (email, name, role, dept, _hash_password(raw_pwd)),
                )

        cur.execute("INSERT OR IGNORE INTO portal_counters (key, value) VALUES ('decoy_interactions', 0)")
        conn.commit()
    finally:
        conn.close()


def get_real_readonly_conn(db_path: Path = REAL_DB_PATH) -> sqlite3.Connection:
    if not db_path.exists():
        init_real_employee_database(db_path)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def get_state_conn(state_path: Path = AUTH_STATE_DB_PATH) -> sqlite3.Connection:
    if not state_path.exists():
        init_portal_state_db(state_path)
    conn = sqlite3.connect(str(state_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def authenticate_portal_user(email: str, password: str, state_path: Path = AUTH_STATE_DB_PATH) -> Optional[Dict[str, Any]]:
    conn = get_state_conn(state_path)
    try:
        row = conn.execute(
            "SELECT id, email, full_name, role, department_code, password_hash FROM portal_users WHERE lower(email) = lower(?)",
            (email.strip(),),
        ).fetchone()
        if not row or not _verify_password(password, row["password_hash"]):
            return None
        return {
            "id": row["id"],
            "email": row["email"],
            "full_name": row["full_name"],
            "role": row["role"],
            "department_code": row["department_code"],
        }
    finally:
        conn.close()


def create_portal_session(
    *,
    user_email: str,
    role: str,
    source_ip: str,
    is_lab_session: bool = False,
    state_path: Path = AUTH_STATE_DB_PATH,
) -> Dict[str, Any]:
    token = secrets.token_urlsafe(24)
    prefix = "labdev_" if is_lab_session else "portaldev_"
    device_session_id = f"{prefix}{secrets.token_hex(8)}"
    now = datetime.now(timezone.utc).isoformat()
    conn = get_state_conn(state_path)
    try:
        conn.execute(
            """
            INSERT INTO portal_sessions
                (session_token, device_session_id, user_email, role, source_ip, is_lab_session, is_revoked, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (token, device_session_id, user_email, role, source_ip, 1 if is_lab_session else 0, now),
        )
        conn.commit()
        return {
            "session_token": token,
            "device_session_id": device_session_id,
            "user_email": user_email,
            "role": role,
            "source_ip": source_ip,
            "is_lab_session": is_lab_session,
            "created_at": now,
        }
    finally:
        conn.close()


def validate_session_or_device(
    *,
    session_token: Optional[str] = None,
    device_session_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    state_path: Path = AUTH_STATE_DB_PATH,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    conn = get_state_conn(state_path)
    try:
        if source_ip:
            blocked = conn.execute(
                "SELECT reason FROM portal_blocked_ips WHERE ip_address = ?",
                (source_ip,),
            ).fetchone()
            if blocked:
                return False, f"Application block active for IP {source_ip}: {blocked['reason']}", None

        row = None
        if session_token:
            row = conn.execute(
                "SELECT * FROM portal_sessions WHERE session_token = ?",
                (session_token,),
            ).fetchone()
        elif device_session_id:
            row = conn.execute(
                "SELECT * FROM portal_sessions WHERE device_session_id = ?",
                (device_session_id,),
            ).fetchone()

        if not row:
            return False, "Session or device identifier not found.", None
        if row["is_revoked"]:
            return (
                False,
                f"Session {row['device_session_id']} has been revoked ({row['revoked_reason'] or 'containment'}).",
                dict(row),
            )
        return True, "ok", dict(row)
    finally:
        conn.close()


def enforce_containment(
    *,
    source_ip: Optional[str],
    device_session_id: Optional[str],
    reason: str,
    is_test_block: bool = True,
    state_path: Path = AUTH_STATE_DB_PATH,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    conn = get_state_conn(state_path)
    try:
        ip_blocked = False
        session_revoked = False
        if source_ip:
            conn.execute(
                """
                INSERT INTO portal_blocked_ips (ip_address, reason, is_test_block, blocked_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET reason=excluded.reason, is_test_block=excluded.is_test_block, blocked_at=excluded.blocked_at
                """,
                (source_ip, reason[:255], 1 if is_test_block else 0, now),
            )
            ip_blocked = True
        if device_session_id:
            cur = conn.execute(
                """
                UPDATE portal_sessions
                SET is_revoked = 1, revoked_reason = ?
                WHERE device_session_id = ?
                """,
                (reason[:255], device_session_id),
            )
            session_revoked = cur.rowcount > 0
        conn.commit()
        return {
            "ip_blocked": ip_blocked,
            "session_revoked": session_revoked,
            "source_ip": source_ip,
            "device_session_id": device_session_id,
        }
    finally:
        conn.close()


def unblock_source_ip(ip_address: str, state_path: Path = AUTH_STATE_DB_PATH) -> bool:
    conn = get_state_conn(state_path)
    try:
        cur = conn.execute("DELETE FROM portal_blocked_ips WHERE ip_address = ?", (ip_address,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def increment_decoy_counter(state_path: Path = AUTH_STATE_DB_PATH) -> int:
    conn = get_state_conn(state_path)
    try:
        conn.execute(
            "UPDATE portal_counters SET value = value + 1 WHERE key = 'decoy_interactions'"
        )
        row = conn.execute(
            "SELECT value FROM portal_counters WHERE key = 'decoy_interactions'"
        ).fetchone()
        conn.commit()
        return int(row["value"]) if row else 1
    finally:
        conn.close()


def reset_attack_state_only(state_path: Path = AUTH_STATE_DB_PATH) -> Dict[str, Any]:
    """
    Clear ONLY lab sessions, test-created IP blocks, and decoy interaction counters.
    Preserves portal_users, ordinary user sessions, and never touches employee_portal.db.
    """
    conn = get_state_conn(state_path)
    try:
        cur_sess = conn.execute("DELETE FROM portal_sessions WHERE is_lab_session = 1")
        cur_ip = conn.execute("DELETE FROM portal_blocked_ips WHERE is_test_block = 1")
        ambiguous_ips = conn.execute("SELECT COUNT(*) FROM portal_blocked_ips WHERE is_test_block = 0").fetchone()[0]
        conn.execute("UPDATE portal_counters SET value = 0 WHERE key = 'decoy_interactions'")
        conn.commit()
        return {
            "deleted_lab_sessions": cur_sess.rowcount,
            "deleted_test_ip_blocks": cur_ip.rowcount,
            "decoy_counter_reset": True,
            "preserved_non_test_blocks": int(ambiguous_ips),
        }
    finally:
        conn.close()


def list_authorized_employees(
    *,
    viewer_role: str,
    viewer_email: str,
    db_path: Path = REAL_DB_PATH,
) -> List[Dict[str, Any]]:
    conn = get_real_readonly_conn(db_path)
    try:
        if viewer_role == "hr_admin":
            rows = conn.execute(
                """
                SELECT e.id, e.employee_code, e.full_name, e.email, e.title, e.hire_date,
                       e.employment_status, d.code AS department_code, d.name AS department_name,
                       s.base_salary_usd, s.bonus_usd, s.pay_grade, s.currency
                FROM employees e
                JOIN departments d ON d.id = e.department_id
                JOIN salaries s ON s.employee_id = e.id
                ORDER BY e.id
                """
            ).fetchall()
            return [dict(r) for r in rows]

        # Regular employee can view public directory fields + ONLY their own salary record
        rows = conn.execute(
            """
            SELECT e.id, e.employee_code, e.full_name, e.email, e.title, e.hire_date,
                   e.employment_status, d.code AS department_code, d.name AS department_name,
                   CASE WHEN lower(e.email) = lower(?) THEN s.base_salary_usd ELSE NULL END AS base_salary_usd,
                   CASE WHEN lower(e.email) = lower(?) THEN s.bonus_usd ELSE NULL END AS bonus_usd,
                   CASE WHEN lower(e.email) = lower(?) THEN s.pay_grade ELSE NULL END AS pay_grade,
                   s.currency
            FROM employees e
            JOIN departments d ON d.id = e.department_id
            JOIN salaries s ON s.employee_id = e.id
            ORDER BY e.id
            """,
            (viewer_email, viewer_email, viewer_email),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
