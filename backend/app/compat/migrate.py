"""
Safe, idempotent metadata database migration and optional initial admin bootstrap runner.
Run before web workers start on Render (`python -m app.compat.migrate`).
"""

import logging
import sys

from app.compat.database_adapter import (
    DatabaseConfigError,
    dispose_metadata_engines,
    init_metadata_db,
    verify_database_connection,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("nexusguard.migrate")


def run_migrations() -> None:
    logger.info("Validating NexusGuard database configuration and running migrations...")
    init_metadata_db()
    verify_database_connection()
    logger.info("Metadata database migration and connectivity check succeeded.")


if __name__ == "__main__":
    try:
        run_migrations()
    except DatabaseConfigError as exc:
        logger.error("Database configuration error: %s", exc)
        sys.exit(1)
    except Exception as exc:
        logger.exception("Database migration failed: %s", exc)
        sys.exit(1)
    finally:
        dispose_metadata_engines()
