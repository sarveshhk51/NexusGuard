"""
Safe, idempotent metadata database migration and optional initial admin bootstrap runner.
Run before web workers start on Render (`python -m app.compat.migrate`).
"""

import logging
import sys

from sqlalchemy import text

from app.compat.database_adapter import init_metadata_db, metadata_engine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("nexusguard.migrate")


def run_migrations() -> None:
    logger.info("Running NexusGuard metadata schema initialization and safe migrations...")
    init_metadata_db()
    with metadata_engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    logger.info("Metadata database migration and connectivity check succeeded.")


if __name__ == "__main__":
    try:
        run_migrations()
    except Exception as exc:
        logger.exception("Database migration failed: %s", exc)
        sys.exit(1)
