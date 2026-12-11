"""
Compatibility Adapter Layer for NexusGuard.
Provides unified database connection and session management across all subsystems.
Does NOT seed demo telemetry on normal startup.
"""

import importlib.util
import os
import threading
from urllib.parse import urlparse
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker


def _normalize_db_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        has_psycopg2 = importlib.util.find_spec("psycopg2") is not None
        has_psycopg3 = importlib.util.find_spec("psycopg") is not None
        if not has_psycopg2 and has_psycopg3:
            url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


_DEFAULT_SQLITE_URL = (
    "sqlite:////tmp/nexusguard_metadata.db"
    if os.getenv("VERCEL")
    else "sqlite:///nexusguard_metadata.db"
)
METADATA_DB_URL = _normalize_db_url(
    os.getenv("METADATA_DATABASE_URL")
    or os.getenv("DATABASE_URL")
    or _DEFAULT_SQLITE_URL
)


def _build_engine_kwargs(url: str) -> dict:
    lower = url.lower()
    if "sqlite" in lower:
        return {
            "connect_args": {"check_same_thread": False},
            "pool_pre_ping": True,
        }

    kwargs: dict = {
        "pool_pre_ping": True,
        "pool_size": int(os.getenv("DB_POOL_SIZE", "10")),
        "max_overflow": int(os.getenv("DB_MAX_OVERFLOW", "20")),
        "pool_timeout": int(os.getenv("DB_POOL_TIMEOUT", "30")),
        "pool_recycle": int(os.getenv("DB_POOL_RECYCLE", "1800")),
    }
    if lower.startswith("postgresql") and "sslmode=" not in lower:
        parsed_host = (urlparse(url).hostname or "").lower()
        default_ssl = "disable" if parsed_host in ("localhost", "127.0.0.1", "::1") else "require"
        ssl_mode = os.getenv("DB_SSL_MODE", default_ssl).strip()
        if ssl_mode:
            kwargs["connect_args"] = {"sslmode": ssl_mode}
    elif "mysql" in lower:
        target_ssl = os.getenv("DB_SSL_MODE", "").strip().lower()
        if target_ssl in ("require", "verify-ca", "verify-full"):
            kwargs["connect_args"] = {"ssl": {}}
    return kwargs


_init_lock = threading.Lock()
_default_db_initialized = False
metadata_engine = create_engine(
    METADATA_DB_URL,
    **_build_engine_kwargs(METADATA_DB_URL),
)
MetadataSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=metadata_engine)

engine = metadata_engine
SessionLocal = MetadataSessionLocal


def get_sqlite_decoy_db_path() -> str:
    """Return a writable SQLite decoy DB path for both local dev and Vercel /tmp."""
    custom = os.getenv("NEXUSGUARD_DECOY_DB_PATH", "").strip()
    if custom:
        return custom
    return "/tmp/nexusguard_decoy.db" if os.getenv("VERCEL") else "nexusguard_decoy.db"


def get_sqlite_target_demo_path() -> str:
    """Return a writable SQLite demo target DB path for both local dev and Vercel /tmp."""
    custom = os.getenv("NEXUSGUARD_TARGET_DEMO_DB_PATH", "").strip()
    if custom:
        return custom
    return "/tmp/target_demo.db" if os.getenv("VERCEL") else "target_demo.db"


class DatabaseAdapterCompat:
    """Compatibility shim providing target database engines."""

    def __init__(self, connection_url: str):
        normalized = _normalize_db_url(connection_url)
        self.connection_url = normalized
        self._engine: Engine = create_engine(normalized, **_build_engine_kwargs(normalized))
        if "sqlite" in normalized.lower():
            from sqlalchemy import event

            decoy_db_path = get_sqlite_decoy_db_path()

            @event.listens_for(self._engine, "connect")
            def _auto_attach_decoy(dbapi_conn, _):
                try:
                    cur = dbapi_conn.cursor()
                    cur.execute(f"ATTACH DATABASE '{decoy_db_path}' AS nexusguard_decoy;")
                    cur.close()
                except Exception:
                    pass

    def get_engine(self) -> Engine:
        return self._engine

    def test_connection(self) -> bool:
        try:
            with self._engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    def disconnect(self) -> None:
        self._engine.dispose()


def _ensure_schema_migrations(eng: Engine) -> None:
    """Safely add tenant_id and website telemetry columns to existing SQLite/SQL tables."""
    inspector = inspect(eng)
    is_postgres = eng.dialect.name == "postgresql"
    dt_type = "TIMESTAMP" if is_postgres else "DATETIME"
    bool_false = "FALSE" if is_postgres else "0"
    tables_needing_tenant = [
        "nexusguard_security_events",
        "nexusguard_alerts",
        "nexusguard_blocked_ips",
        "schema_snapshots",
        "decoy_deployments",
    ]
    event_extra_columns = {
        "site_id": "INTEGER",
        "source_type": "VARCHAR(32) NOT NULL DEFAULT 'database'",
        "http_method": "VARCHAR(16)",
        "request_path": "VARCHAR(512)",
        "status_code": "INTEGER",
        "user_agent": "VARCHAR(255)",
        "device_session_id": "VARCHAR(128)",
        "idempotency_key": "VARCHAR(128)",
        "metadata_json": "JSON",
    }
    schema_snapshot_extra_columns = {
        "schema_kind": "VARCHAR(16) NOT NULL DEFAULT 'real'",
    }
    blocked_ip_extra_columns = {
        "site_id": "INTEGER",
        "device_session_id": "VARCHAR(128)",
        "containment_scope": "VARCHAR(32) NOT NULL DEFAULT 'application_level'",
        "containment_verified": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
        "session_revoked": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
        "verification_note": "VARCHAR(255)",
        "is_attack_test_block": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
    }
    site_extra_columns = {
        "schema_scan_authorized": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
        "schema_scan_authorized_at": dt_type,
        "schema_scan_interval_seconds": "INTEGER NOT NULL DEFAULT 300",
        "last_schema_scan_at": dt_type,
        "last_schema_fingerprint": "VARCHAR(64)",
        "last_schema_error": "VARCHAR(512)",
        "is_authorized_demo_lab": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
        "demo_test_base_url": "VARCHAR(512)",
    }
    if_not_exists = "IF NOT EXISTS " if is_postgres else ""
    with eng.begin() as conn:
        for table_name in tables_needing_tenant:
            if not inspector.has_table(table_name):
                continue
            cols = {col["name"] for col in inspector.get_columns(table_name)}
            if "tenant_id" not in cols:
                conn.execute(
                    text(f"ALTER TABLE {table_name} ADD COLUMN {if_not_exists}tenant_id INTEGER NOT NULL DEFAULT 1")
                )

        if inspector.has_table("nexusguard_security_events"):
            evt_cols = {col["name"] for col in inspector.get_columns("nexusguard_security_events")}
            for col_name, col_def in event_extra_columns.items():
                if col_name not in evt_cols:
                    conn.execute(
                        text(f"ALTER TABLE nexusguard_security_events ADD COLUMN {if_not_exists}{col_name} {col_def}")
                    )

        if inspector.has_table("nexusguard_sites"):
            site_cols = {col["name"] for col in inspector.get_columns("nexusguard_sites")}
            for col_name, col_def in site_extra_columns.items():
                if col_name not in site_cols:
                    conn.execute(
                        text(f"ALTER TABLE nexusguard_sites ADD COLUMN {if_not_exists}{col_name} {col_def}")
                    )

        if inspector.has_table("nexusguard_site_schemas"):
            snap_cols = {col["name"] for col in inspector.get_columns("nexusguard_site_schemas")}
            for col_name, col_def in schema_snapshot_extra_columns.items():
                if col_name not in snap_cols:
                    conn.execute(
                        text(f"ALTER TABLE nexusguard_site_schemas ADD COLUMN {if_not_exists}{col_name} {col_def}")
                    )

        if inspector.has_table("nexusguard_blocked_ips"):
            blk_cols = {col["name"] for col in inspector.get_columns("nexusguard_blocked_ips")}
            for col_name, col_def in blocked_ip_extra_columns.items():
                if col_name not in blk_cols:
                    conn.execute(
                        text(f"ALTER TABLE nexusguard_blocked_ips ADD COLUMN {if_not_exists}{col_name} {col_def}")
                    )


def init_metadata_db(target_engine=None):
    """Initializes all metadata database tables without seeding demo events."""
    global _default_db_initialized
    if target_engine is None and _default_db_initialized:
        return

    with _init_lock:
        if target_engine is None and _default_db_initialized:
            return

        from app.auth.models import AuthBase, Tenant
        import app.onboarding.models  # noqa: F401
        from app.schema_intelligence.models import Base as SchemaBase
        from app.deception.models import DecoyDeployment as DeceptionBase
        from app.security_events.models import Base as SecurityBase
        from app.defense.models import BlockedIP  # noqa: F401

        eng = target_engine or metadata_engine
        AuthBase.metadata.create_all(bind=eng)
        SchemaBase.metadata.create_all(bind=eng)
        DeceptionBase.metadata.create_all(bind=eng)
        SecurityBase.metadata.create_all(bind=eng)
        _ensure_schema_migrations(eng)

        try:
            session = sessionmaker(bind=eng)()
            try:
                if session.query(Tenant).count() == 0:
                    session.add(Tenant(slug="default", name="NexusGuard Primary"))
                    session.commit()
            finally:
                session.close()
        except Exception:
            pass

        if target_engine is None:
            try:
                from app.auth.provision import bootstrap_admin_from_env
                bootstrap_admin_from_env()
            except Exception:
                pass
            _default_db_initialized = True


init_db = init_metadata_db


def get_metadata_db():
    """FastAPI dependency for obtaining a metadata DB session."""
    init_metadata_db()
    db = MetadataSessionLocal()
    try:
        yield db
    finally:
        db.close()


get_db = get_metadata_db
