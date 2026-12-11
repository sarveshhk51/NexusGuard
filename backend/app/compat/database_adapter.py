"""
Compatibility Adapter Layer for NexusGuard.
Provides unified lazy database engine initialization, strict environment validation,
single-driver PostgreSQL normalization (psycopg 3), connection pooling, SSL/TLS,
safe logging redaction, idempotent schema migrations, and clean shutdown disposal.
Does NOT connect to PostgreSQL or seed demo telemetry at Python module import time.
"""

import logging
import os
from pathlib import Path
import threading
from typing import Any, Optional
from urllib.parse import urlparse, urlunparse

from dotenv import load_dotenv
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

# Load local .env if present (never overrides explicitly exported Render/container env vars)
_BACKEND_DIR = Path(__file__).resolve().parents[2]
load_dotenv(_BACKEND_DIR / ".env", override=False)

logger = logging.getLogger("nexusguard.database")

_PLACEHOLDER_HOSTS = frozenset({
    "host",
    "your-host",
    "your_host",
    "db-host",
    "target-db-host",
    "placeholder",
    "<host>",
    "<render_db_host>",
    "example.com",
    "postgres.example.com",
})

_PLACEHOLDER_LITERALS = frozenset({
    "user",
    "username",
    "your-user",
    "your_user",
    "<user>",
    "<render_db_user>",
    "password",
    "your-password",
    "your_password",
    "<password>",
    "<render_db_password>",
    "database",
    "your-database",
    "dbname",
    "<database>",
    "<render_db_name>",
})


class DatabaseConfigError(RuntimeError):
    """Raised when required database configuration is missing, malformed, or uses placeholders."""


def _is_production() -> bool:
    return (
        os.getenv("ENVIRONMENT", "").strip().lower() == "production"
        or os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
        or os.getenv("VERCEL", "").strip().lower() in ("1", "true", "yes")
    )


def redact_database_url(raw_url: str) -> str:
    """Return connection URL with password masked for safe logging."""
    if not raw_url:
        return "<unset>"
    try:
        parsed = urlparse(raw_url)
        if not parsed.scheme:
            return "<invalid-url>"
        if parsed.password is not None:
            userinfo = f"{parsed.username or ''}:***@"
            host_port = parsed.hostname or ""
            if parsed.port:
                host_port = f"{host_port}:{parsed.port}"
            return urlunparse(
                (parsed.scheme, f"{userinfo}{host_port}", parsed.path, parsed.params, parsed.query, parsed.fragment)
            )
        return raw_url
    except Exception:
        return "<unparseable-url>"


def _normalize_postgres_driver(url: str) -> str:
    """Standardize all PostgreSQL connection schemes onto the single psycopg 3 driver."""
    trimmed = (url or "").strip()
    lower = trimmed.lower()
    for prefix in (
        "postgres://",
        "postgresql://",
        "postgresql+psycopg2://",
        "postgresql+psycopg://",
    ):
        if lower.startswith(prefix):
            return "postgresql+psycopg://" + trimmed[len(prefix):]
    return trimmed


def validate_database_url(
    raw_url: str,
    *,
    var_name: str = "METADATA_DATABASE_URL",
    allow_sqlite: bool = True,
) -> str:
    """
    Validate and normalize a database connection URL before passing it to SQLAlchemy.
    Supports URL-encoded passwords and rejects empty, malformed, or placeholder URLs.
    """
    trimmed = (raw_url or "").strip()
    if not trimmed:
        raise DatabaseConfigError(
            f"Missing database URL: set {var_name} (or DATABASE_URL) in environment variables."
        )

    normalized = _normalize_postgres_driver(trimmed)
    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "").lower()

    if not scheme:
        raise DatabaseConfigError(
            f"Malformed database URL in {var_name}: missing URL scheme."
        )

    if scheme.startswith("sqlite"):
        if not allow_sqlite:
            raise DatabaseConfigError(
                f"SQLite is not permitted for {var_name} in production. "
                "Configure a valid PostgreSQL connection URL in METADATA_DATABASE_URL or DATABASE_URL."
            )
        return normalized

    supported_prefixes = ("postgresql+psycopg", "mysql", "mysql+pymysql")
    if not any(scheme == p or scheme.startswith(f"{p}+") for p in supported_prefixes):
        raise DatabaseConfigError(
            f"Unsupported database scheme '{scheme}' in {var_name}. "
            "Expected PostgreSQL (postgresql:// or postgresql+psycopg://)."
        )

    host = (parsed.hostname or "").strip()
    if not host:
        raise DatabaseConfigError(
            f"Malformed database URL in {var_name}: missing database hostname."
        )

    lower_host = host.lower()
    if (
        lower_host in _PLACEHOLDER_HOSTS
        or lower_host.startswith("<")
        or lower_host.startswith("your-")
        or "replace-with" in lower_host
    ):
        raise DatabaseConfigError(
            f"Placeholder hostname '{host}' detected in {var_name}. "
            "Replace template placeholders with your actual Render PostgreSQL Internal Database URL."
        )

    if _is_production() and lower_host in ("localhost", "127.0.0.1", "::1"):
        if os.getenv("ALLOW_LOCAL_DB_IN_PROD", "false").strip().lower() != "true":
            raise DatabaseConfigError(
                f"Database hostname '{host}' in {var_name} is not reachable in production. "
                "Set METADATA_DATABASE_URL / DATABASE_URL to your Render PostgreSQL URL."
            )

    db_name = (parsed.path or "").lstrip("/").strip()
    if not db_name or db_name.lower() in _PLACEHOLDER_LITERALS or db_name.startswith("<"):
        raise DatabaseConfigError(
            f"Invalid or placeholder database name in {var_name}. Verify the full PostgreSQL connection string."
        )

    if parsed.username and (
        parsed.username.lower() in _PLACEHOLDER_LITERALS or parsed.username.startswith("<")
    ) and lower_host in _PLACEHOLDER_HOSTS:
        raise DatabaseConfigError(
            f"Placeholder credentials detected in {var_name}. Supply your real database URL."
        )

    if parsed.password and (
        "replace-with" in parsed.password.lower() or parsed.password.startswith("<")
    ):
        raise DatabaseConfigError(
            f"Placeholder password detected in {var_name}. Supply your real database credentials."
        )

    return normalized


def resolve_metadata_db_url() -> str:
    """
    Resolve and validate the metadata database URL.
    Checks METADATA_DB_URL -> METADATA_DATABASE_URL -> DATABASE_URL.
    In production, PostgreSQL is mandatory and automatic SQLite fallback is disabled.
    """
    is_prod = _is_production()
    for env_name in ("METADATA_DB_URL", "METADATA_DATABASE_URL", "DATABASE_URL"):
        candidate = os.getenv(env_name, "").strip()
        if candidate:
            return validate_database_url(
                candidate,
                var_name=env_name,
                allow_sqlite=not is_prod,
            )

    if is_prod:
        raise DatabaseConfigError(
            "Missing PostgreSQL configuration: set METADATA_DATABASE_URL or DATABASE_URL "
            "in Render environment variables. SQLite fallback is disabled in production."
        )

    return "sqlite:///nexusguard_metadata.db"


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
    if lower.startswith("postgresql"):
        connect_args: dict[str, Any] = {
            "connect_timeout": int(os.getenv("DB_CONNECT_TIMEOUT", "10")),
        }
        if "sslmode=" not in lower:
            parsed_host = (urlparse(url).hostname or "").lower()
            default_ssl = "disable" if parsed_host in ("localhost", "127.0.0.1", "::1") else "require"
            ssl_mode = os.getenv("DB_SSL_MODE", default_ssl).strip()
            if ssl_mode:
                connect_args["sslmode"] = ssl_mode
        kwargs["connect_args"] = connect_args
    elif "mysql" in lower:
        target_ssl = os.getenv("DB_SSL_MODE", "").strip().lower()
        connect_args = {"connect_timeout": int(os.getenv("DB_CONNECT_TIMEOUT", "10"))}
        if target_ssl in ("require", "verify-ca", "verify-full"):
            connect_args["ssl"] = {}
        kwargs["connect_args"] = connect_args
    return kwargs


_engine_lock = threading.Lock()
_init_lock = threading.Lock()
_metadata_engine: Optional[Engine] = None
_metadata_engine_url: Optional[str] = None
_session_factory: Optional[sessionmaker] = None
_default_db_initialized = False


def get_metadata_engine(*, force_reinit: bool = False) -> Engine:
    """
    Lazily validate configuration and return the unified metadata SQLAlchemy engine.
    Avoids connecting or instantiating PostgreSQL drivers during module import.
    """
    global _metadata_engine, _metadata_engine_url, _session_factory
    with _engine_lock:
        if _metadata_engine is None or force_reinit:
            if _metadata_engine is not None:
                _metadata_engine.dispose()
                _metadata_engine = None
                _session_factory = None
            url = resolve_metadata_db_url()
            safe_url = redact_database_url(url)
            logger.info("Initializing NexusGuard metadata database engine (%s)", safe_url)
            try:
                eng = create_engine(url, **_build_engine_kwargs(url))
            except Exception as exc:
                logger.error("Failed to create SQLAlchemy engine for %s: %s", safe_url, exc)
                raise
            _metadata_engine = eng
            _metadata_engine_url = url
            _session_factory = sessionmaker(autocommit=False, autoflush=False, bind=eng)
        return _metadata_engine


def get_session_factory() -> sessionmaker:
    """Return the sessionmaker bound to the initialized metadata engine."""
    get_metadata_engine()
    assert _session_factory is not None
    return _session_factory


def MetadataSessionLocal():
    """Create a new database session using the lazily initialized metadata engine."""
    factory = get_session_factory()
    return factory()


SessionLocal = MetadataSessionLocal


def dispose_metadata_engines() -> None:
    """Dispose pooled metadata database connections cleanly on application shutdown."""
    global _metadata_engine, _metadata_engine_url, _session_factory, _default_db_initialized
    with _engine_lock:
        if _metadata_engine is not None:
            logger.info("Disposing NexusGuard metadata database engine...")
            try:
                _metadata_engine.dispose()
            finally:
                _metadata_engine = None
                _metadata_engine_url = None
                _session_factory = None
                _default_db_initialized = False


def verify_database_connection(target_engine: Optional[Engine] = None) -> None:
    """Execute a lightweight connectivity probe (`SELECT 1`). Raises on failure."""
    eng = target_engine or get_metadata_engine()
    safe_url = redact_database_url(str(eng.url))
    try:
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:
        logger.error("Database connectivity check failed for %s: %s", safe_url, exc)
        raise


def __getattr__(name: str) -> Any:
    """Backwards-compatible lazy attribute access for legacy imports."""
    if name in ("metadata_engine", "engine"):
        return get_metadata_engine()
    if name == "METADATA_DB_URL":
        return resolve_metadata_db_url()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def get_sqlite_decoy_db_path() -> str:
    """Return a writable SQLite decoy DB path for local dev."""
    custom = os.getenv("NEXUSGUARD_DECOY_DB_PATH", "").strip()
    if custom:
        return custom
    return "/tmp/nexusguard_decoy.db" if os.getenv("VERCEL") else "nexusguard_decoy.db"


def get_sqlite_target_demo_path() -> str:
    """Return a writable SQLite demo target DB path for local dev."""
    custom = os.getenv("NEXUSGUARD_TARGET_DEMO_DB_PATH", "").strip()
    if custom:
        return custom
    return "/tmp/target_demo.db" if os.getenv("VERCEL") else "target_demo.db"


class DatabaseAdapterCompat:
    """Compatibility shim providing validated target database engines."""

    def __init__(self, connection_url: str, *, allow_sqlite: bool = True):
        normalized = validate_database_url(
            connection_url,
            var_name="TARGET_DATABASE_URL",
            allow_sqlite=allow_sqlite,
        )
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
    """Safely add tenant_id and website telemetry columns to existing SQLite/PostgreSQL tables."""
    inspector = inspect(eng)
    is_postgres = eng.dialect.name == "postgresql"
    dt_type = "TIMESTAMP WITH TIME ZONE" if is_postgres else "DATETIME"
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
        "description": "VARCHAR(512)",
        "verification_token_expires_at": dt_type,
        "schema_scan_authorized": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
        "schema_scan_authorized_at": dt_type,
        "schema_scan_interval_seconds": "INTEGER NOT NULL DEFAULT 300",
        "last_schema_scan_at": dt_type,
        "last_schema_fingerprint": "VARCHAR(64)",
        "last_schema_error": "VARCHAR(512)",
        "is_authorized_demo_lab": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
        "demo_test_base_url": "VARCHAR(512)",
    }
    user_extra_columns = {
        "active_session_id": "VARCHAR(36)",
    }
    session_extra_columns = {
        "revocation_reason": "VARCHAR(64)",
        "superseded_by_session_id": "VARCHAR(36)",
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

        if inspector.has_table("nexusguard_users"):
            u_cols = {col["name"] for col in inspector.get_columns("nexusguard_users")}
            for col_name, col_def in user_extra_columns.items():
                if col_name not in u_cols:
                    conn.execute(
                        text(f"ALTER TABLE nexusguard_users ADD COLUMN {if_not_exists}{col_name} {col_def}")
                    )

        if inspector.has_table("nexusguard_sessions"):
            s_cols = {col["name"] for col in inspector.get_columns("nexusguard_sessions")}
            for col_name, col_def in session_extra_columns.items():
                if col_name not in s_cols:
                    conn.execute(
                        text(f"ALTER TABLE nexusguard_sessions ADD COLUMN {if_not_exists}{col_name} {col_def}")
                    )

        # Preserve only the newest active session per user before creating the single-session unique index
        if inspector.has_table("nexusguard_sessions"):
            try:
                conn.execute(
                    text(
                        "UPDATE nexusguard_sessions SET revoked_at = CURRENT_TIMESTAMP, "
                        "revocation_reason = 'superseded_by_new_login' "
                        "WHERE revoked_at IS NULL AND id NOT IN ("
                        "  SELECT id FROM ("
                        "    SELECT id, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY created_at DESC) AS rn "
                        "    FROM nexusguard_sessions WHERE revoked_at IS NULL"
                        "  ) latest WHERE rn = 1"
                        ")"
                    )
                )
            except Exception:
                pass

        # Composite performance & single-session indexes (idempotent for SQLite and Supabase PostgreSQL)
        index_stmts = [
            "CREATE INDEX IF NOT EXISTS ix_security_events_tenant_site_ts ON nexusguard_security_events (tenant_id, site_id, timestamp)",
            "CREATE INDEX IF NOT EXISTS ix_security_events_tenant_status_sev ON nexusguard_security_events (tenant_id, status, severity)",
            "CREATE INDEX IF NOT EXISTS ix_alerts_tenant_created ON nexusguard_alerts (tenant_id, created_at)",
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_active_user_session ON nexusguard_sessions (user_id) WHERE revoked_at IS NULL",
        ]
        for stmt in index_stmts:
            try:
                conn.execute(text(stmt))
            except Exception:
                pass


def init_metadata_db(target_engine: Optional[Engine] = None):
    """Initializes all metadata database tables and ensures safe migrations without seeding demo telemetry."""
    global _default_db_initialized
    if target_engine is None and _default_db_initialized:
        return

    with _init_lock:
        if target_engine is None and _default_db_initialized:
            return

        from app.auth.models import AuthBase, Tenant
        import app.onboarding.models  # noqa: F401
        import app.devices.models  # noqa: F401
        import app.incidents.models  # noqa: F401
        from app.schema_intelligence.models import Base as SchemaBase
        from app.deception.models import DecoyDeployment as DeceptionBase
        from app.security_events.models import Base as SecurityBase
        from app.defense.models import BlockedIP  # noqa: F401

        eng = target_engine or get_metadata_engine()
        verify_database_connection(eng)

        AuthBase.metadata.create_all(bind=eng)
        SchemaBase.metadata.create_all(bind=eng)
        DeceptionBase.metadata.create_all(bind=eng)
        SecurityBase.metadata.create_all(bind=eng)
        _ensure_schema_migrations(eng)

        session = sessionmaker(bind=eng)()
        try:
            if session.query(Tenant).count() == 0:
                session.add(Tenant(slug="default", name="NexusGuard Primary"))
                session.commit()
        finally:
            session.close()

        if target_engine is None:
            from app.auth.provision import bootstrap_admin_from_env
            bootstrap_admin_from_env()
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
