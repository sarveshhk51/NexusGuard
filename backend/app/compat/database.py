"""
Compatibility Re-export for Person 3 database imports.
Points directly to the unified lazy metadata engine and session provider.
"""

from app.compat.database_adapter import (
    DatabaseConfigError,
    DatabaseAdapterCompat,
    SessionLocal,
    MetadataSessionLocal,
    get_metadata_engine,
    dispose_metadata_engines,
    verify_database_connection,
    resolve_metadata_db_url,
    validate_database_url,
    redact_database_url,
    init_db,
    init_metadata_db,
    get_db,
    get_metadata_db,
)


def __getattr__(name: str):
    if name in ("engine", "metadata_engine"):
        return get_metadata_engine()
    if name == "METADATA_DB_URL":
        return resolve_metadata_db_url()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "DatabaseConfigError",
    "DatabaseAdapterCompat",
    "SessionLocal",
    "MetadataSessionLocal",
    "get_metadata_engine",
    "dispose_metadata_engines",
    "verify_database_connection",
    "resolve_metadata_db_url",
    "validate_database_url",
    "redact_database_url",
    "init_db",
    "init_metadata_db",
    "get_db",
    "get_metadata_db",
]
