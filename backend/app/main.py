"""
NexusGuard — Unified Cyber Deception Database Security Platform.
"""

import asyncio
from contextlib import asynccontextmanager
import logging
import os
import re
from typing import List, Optional

from fastapi import Depends, FastAPI, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import text

from app.compat.database_adapter import (
    DatabaseConfigError,
    dispose_metadata_engines,
    get_metadata_engine,
    init_metadata_db,
)
from app.compat.infrastructure import (
    InfrastructureConfigError,
    detect_database_provider,
    fetch_render_service_status,
    load_infrastructure_settings,
)
from app.auth.dependencies import require_roles
from app.auth.models import User
from app.auth.security import IS_PRODUCTION, SESSION_SECRET
from app.auth.router import router as auth_router
from app.onboarding.router import router as sites_router
from app.onboarding.ingest_router import router as ingest_router
from app.onboarding.lab_router import router as lab_router
from app.api.schema_intelligence import router as schema_router
from app.api.deception import router as deception_router
from app.security_events.router import router as security_events_router
from app.websocket.router import router as websocket_router
from app.defense.router import router as defense_router
from app.defense.middleware import IPContainmentMiddleware
from app.devices.router import router as devices_router
from app.incidents.router import router as incidents_router

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("nexusguard.main")


_OFFICIAL_VERCEL_ORIGINS = (
    "https://nexusguard-main.vercel.app",
    "https://nexus-guard-emp.vercel.app",
    "https://nexus-guard-attack-console.vercel.app",
)

_PLACEHOLDER_ORIGIN_MARKERS = (
    "your-main-portal.vercel.app",
    "your-employee-portal.vercel.app",
    "your-attack-console.vercel.app",
    "your-nexusguard-backend.onrender.com",
)


def resolve_allowed_origins() -> List[str]:
    """
    Resolve explicit allowed CORS & WebSocket origins.
    Wildcard '*' and template placeholder URLs are intentionally rejected.
    """
    default_origins = (
        ""
        if IS_PRODUCTION
        else "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173"
    )
    raw_combined = ",".join(
        part
        for part in (
            os.getenv("CORS_ORIGINS", default_origins),
            os.getenv("FRONTEND_ORIGINS", ""),
        )
        if part
    )
    origins: List[str] = []
    for item in raw_combined.split(","):
        cleaned = item.strip().rstrip("/")
        if not cleaned:
            continue
        if cleaned == "*":
            logger.warning("Ignoring wildcard '*' in CORS_ORIGINS because credentialed auth is enabled.")
            continue
        if any(marker in cleaned.lower() for marker in _PLACEHOLDER_ORIGIN_MARKERS):
            logger.warning("Ignoring placeholder origin '%s' in CORS_ORIGINS; replace with deployed domain.", cleaned)
            continue
        if cleaned not in origins:
            origins.append(cleaned)

    for host_env in (
        "VERCEL_URL",
        "VERCEL_BRANCH_URL",
        "VERCEL_PROJECT_PRODUCTION_URL",
        "RENDER_EXTERNAL_URL",
        "NEXUSGUARD_BASE_URL",
        "NEXUSGUARD_API_BASE_URL",
        "MAIN_PORTAL_URL",
        "EMPLOYEE_PORTAL_URL",
        "ATTACK_CONSOLE_URL",
    ):
        val = os.getenv(host_env, "").strip().rstrip("/")
        if val:
            origin = val if val.startswith("http") else f"https://{val}"
            if origin not in origins:
                origins.append(origin)

    if IS_PRODUCTION and os.getenv("RENDER_SERVICE_ID", "").strip() == "srv-dce2fonavr4c738lsb40":
        for official_origin in _OFFICIAL_VERCEL_ORIGINS:
            if official_origin not in origins:
                origins.append(official_origin)
    return origins


def resolve_allowed_origin_regex() -> Optional[str]:
    """
    Resolve optional explicit regex for dynamic Vercel preview/production subdomains
    (e.g. ^https://nexusguard-[a-z0-9-]+\\.vercel\\.app$). Rejects wildcard-equivalent patterns.
    """
    raw = os.getenv("CORS_ORIGIN_REGEX", "").strip()
    if not raw:
        return None
    if raw in (".*", "^.*$", "https://.*", "^https://.*$"):
        logger.warning("Ignoring overly broad CORS_ORIGIN_REGEX pattern.")
        return None
    try:
        re.compile(raw)
    except re.error as exc:
        logger.warning("Ignoring invalid CORS_ORIGIN_REGEX: %s", exc)
        return None
    return raw


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Controlled startup initialization (infrastructure & DB validation, migrations, worker) and shutdown disposal."""
    try:
        infra = load_infrastructure_settings()
        app.state.infrastructure = infra
        logger.info(
            "NexusGuard infrastructure validated (env=%s, render_service_id=%s, egress_cidrs=%d)",
            infra.environment,
            infra.render_service_id or "none",
            len(infra.network_cidrs),
        )
    except InfrastructureConfigError as exc:
        logger.critical("Startup aborted due to invalid infrastructure configuration: %s", exc)
        raise

    try:
        init_metadata_db()
    except DatabaseConfigError as exc:
        logger.critical("Startup aborted due to invalid database configuration: %s", exc)
        raise
    except Exception as exc:
        logger.critical("Startup aborted because metadata database initialization failed: %s", exc)
        raise

    if IS_PRODUCTION and not SESSION_SECRET:
        logger.warning(
            "AUTH_SESSION_SECRET / SECRET_KEY is not set in production; "
            "set a strong secret in Render environment variables."
        )
    if IS_PRODUCTION:
        raw_cors = os.getenv("CORS_ORIGINS", "").strip()
        if not raw_cors and not ALLOWED_ORIGIN_REGEX and not os.getenv("FRONTEND_ORIGINS", "").strip():
            logger.warning(
                "CORS_ORIGINS is unset in production; browser requests from Vercel will fail preflight "
                "until your Vercel origin(s) are added to CORS_ORIGINS or CORS_ORIGIN_REGEX."
            )

    worker_task = None
    if os.getenv("ENABLE_IN_PROCESS_WORKER", "false").strip().lower() == "true":
        from app.worker import run_monitoring_cycle

        async def _in_process_loop():
            interval = max(15, int(os.getenv("WORKER_INTERVAL_SECONDS", "30")))
            while True:
                await asyncio.sleep(interval)
                try:
                    await asyncio.to_thread(run_monitoring_cycle)
                except Exception as exc:
                    logger.warning("In-process monitor sweep failed: %s", exc)

        worker_task = asyncio.create_task(_in_process_loop())

    try:
        yield
    finally:
        if worker_task is not None:
            worker_task.cancel()
            try:
                await worker_task
            except asyncio.CancelledError:
                pass
        dispose_metadata_engines()


_API_DOCS_ENABLED = not IS_PRODUCTION or os.getenv("ENABLE_API_DOCS", "false").lower() == "true"

app = FastAPI(
    title="NexusGuard — Cyber Deception & Database Defense Platform",
    description=(
        "Next-generation cyber-deception database security platform. "
        "Provides automated schema reflection, topology-aware synthetic decoy generation, "
        "real-time threat detection, live WebSocket SOC broadcasting, and dynamic IP containment."
    ),
    version="1.0.0",
    docs_url="/docs" if _API_DOCS_ENABLED else None,
    redoc_url="/redoc" if _API_DOCS_ENABLED else None,
    openapi_url="/openapi.json" if _API_DOCS_ENABLED else None,
    lifespan=lifespan,
)

# 1. IP Containment Middleware
app.add_middleware(IPContainmentMiddleware)

# 2. CORS configuration (explicit origins so credentialed HttpOnly session cookies work cleanly)
ALLOWED_ORIGINS = resolve_allowed_origins()
ALLOWED_ORIGIN_REGEX = resolve_allowed_origin_regex()
app.state.allowed_origins = ALLOWED_ORIGINS
app.state.allowed_origin_regex = ALLOWED_ORIGIN_REGEX

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=ALLOWED_ORIGIN_REGEX,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["X-NexusGuard-Session-Status", "X-Attachment-State"],
)

# 3. Mount Routers
app.include_router(auth_router)
app.include_router(sites_router)
app.include_router(ingest_router)
app.include_router(lab_router)
app.include_router(schema_router)
app.include_router(deception_router)
app.include_router(security_events_router)
app.include_router(websocket_router)
app.include_router(defense_router)
app.include_router(devices_router)
app.include_router(incidents_router)


@app.get("/", include_in_schema=False)
def root():
    if app.docs_url:
        return RedirectResponse(url="/docs")
    return {"service": "NexusGuard API", "status": "running", "health": "/health"}


@app.get("/health", tags=["System"])
@app.get("/api/health", tags=["System"])
def health_check(request: Request):
    """
    Production health verification reporting process status, database/Supabase connectivity,
    and subsystem availability without exposing credentials or internal connection details.
    """
    db_ok = False
    db_provider = "unconfigured"
    try:
        eng = get_metadata_engine()
        db_provider = detect_database_provider(str(eng.url))
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        db_ok = True
    except DatabaseConfigError as exc:
        logger.error("Health check configuration error: %s", exc)
    except Exception as exc:
        logger.error("Health check database probe failed: %s", exc.__class__.__name__)

    infra = getattr(request.app.state, "infrastructure", None) or load_infrastructure_settings()
    supabase_status = (
        ("connected" if db_ok else "disconnected")
        if db_provider == "supabase"
        else ("not_configured" if db_provider in ("unconfigured", "sqlite") else db_provider)
    )
    worker_mode = (
        "in_process"
        if os.getenv("ENABLE_IN_PROCESS_WORKER", "false").strip().lower() == "true"
        else "external"
    )
    payload = {
        "status": "healthy" if db_ok else "unhealthy",
        "process": "ok",
        "api_responsive": True,
        "environment": infra.environment,
        "database": "connected" if db_ok else "disconnected",
        "supabase": supabase_status,
        "service": "NexusGuard Unified Cyber Deception Platform",
        "subsystems": {
            "auth": "available" if db_ok else "degraded",
            "schema_intelligence": "available" if db_ok else "degraded",
            "detection_and_alerts": "available" if db_ok else "degraded",
            "active_defense": "available" if db_ok else "degraded",
            "websocket": "available",
            "background_worker": worker_mode,
        },
        "version": "1.0.0",
    }
    if not db_ok:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


@app.get("/api/system/infrastructure", tags=["System"])
async def get_system_infrastructure(
    request: Request,
    verify_render: bool = Query(False, description="Optionally query Render REST API if RENDER_API_KEY is configured"),
    current_user: User = Depends(require_roles("admin")),
):
    """
    Admin-only production infrastructure & network CIDR diagnostics.
    Never exposes RENDER_API_KEY, Supabase passwords, or connection strings.
    """
    infra = getattr(request.app.state, "infrastructure", None) or load_infrastructure_settings()
    summary = infra.sanitized_summary()

    db_provider = "unconfigured"
    try:
        eng = get_metadata_engine()
        db_provider = detect_database_provider(str(eng.url))
    except Exception:
        pass
    summary["database_provider"] = db_provider

    if verify_render:
        summary["render_live_status"] = await fetch_render_service_status(infra)

    return summary
