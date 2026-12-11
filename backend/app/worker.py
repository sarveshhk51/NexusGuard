"""
Standalone Render Background Worker for NexusGuard.
Runs continuous monitored-site health checks and expired session cleanup
outside web API worker processes so multiple Uvicorn instances do not
duplicate monitoring loops.

Start on Render:
    python -m app.worker
"""

import logging
import os
import signal
import time
from datetime import datetime, timezone

from app.auth.models import UserSession
from app.compat.database_adapter import (
    MetadataSessionLocal,
    dispose_metadata_engines,
    init_metadata_db,
)
from app.onboarding.health import compute_site_health
from app.onboarding.models import MonitoredSite

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("nexusguard.worker")

_running = True


def _handle_shutdown(signum, _frame) -> None:
    global _running
    logger.info("Received signal %s; shutting down NexusGuard monitor worker gracefully...", signum)
    _running = False


def run_monitoring_cycle() -> dict:
    """Execute one health-sweep & expired-session cleanup pass. Recoverable on error."""
    db = MetadataSessionLocal()
    now = datetime.now(timezone.utc)
    updated_sites = 0
    pruned_sessions = 0
    try:
        sites = (
            db.query(MonitoredSite)
            .filter(MonitoredSite.onboarding_state == "connected")
            .all()
        )
        for site in sites:
            new_health = compute_site_health(site, db, now=now)
            if new_health != site.health_status:
                logger.info(
                    "Site health transition site_id=%s domain=%s %s -> %s",
                    site.id,
                    site.domain,
                    site.health_status,
                    new_health,
                )
                site.health_status = new_health
                updated_sites += 1

        pruned_sessions = (
            db.query(UserSession)
            .filter(UserSession.expires_at < now)
            .delete(synchronize_session=False)
        )
        db.commit()
        return {"updated_sites": updated_sites, "pruned_sessions": pruned_sessions}
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_shutdown)
    signal.signal(signal.SIGINT, _handle_shutdown)

    interval = max(10, int(os.getenv("WORKER_INTERVAL_SECONDS", "30")))
    backoff = interval
    logger.info("Initializing NexusGuard background monitor worker (interval=%ss)...", interval)
    try:
        init_metadata_db()

        while _running:
            try:
                stats = run_monitoring_cycle()
                logger.debug("Worker cycle completed: %s", stats)
                backoff = interval
            except Exception as exc:
                logger.exception("Worker cycle failed (retrying in %ss): %s", backoff, exc)
                time.sleep(backoff)
                backoff = min(300, backoff * 2)
                continue

            slept = 0
            while _running and slept < interval:
                time.sleep(1)
                slept += 1
    finally:
        dispose_metadata_engines()

    logger.info("NexusGuard monitor worker stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
