"""
NexusGuard — Unified Cyber Deception Database Security Platform.
"""

import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from app.compat.database_adapter import init_metadata_db
from app.auth.provision import bootstrap_admin_from_env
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


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize metadata tables and optional env-provisioned first admin."""
    init_metadata_db()
    bootstrap_admin_from_env()
    yield


app = FastAPI(
    title="NexusGuard — Cyber Deception & Database Defense Platform",
    description=(
        "Next-generation cyber-deception database security platform. "
        "Provides automated schema reflection, topology-aware synthetic decoy generation, "
        "real-time threat detection, live WebSocket SOC broadcasting, and dynamic IP containment."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# 1. IP Containment Middleware
app.add_middleware(IPContainmentMiddleware)

# 2. CORS configuration (explicit origins so credentialed HttpOnly session cookies work cleanly)
_raw_origins = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
)
_allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()]
for _vercel_host_env in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
    _vh = os.getenv(_vercel_host_env, "").strip()
    if _vh:
        _origin = _vh if _vh.startswith("http") else f"https://{_vh}"
        if _origin not in _allowed_origins:
            _allowed_origins.append(_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")


@app.get("/health", tags=["System"])
@app.get("/api/health", tags=["System"])
def health_check():
    return {
        "status": "healthy",
        "service": "NexusGuard Unified Cyber Deception Platform",
        "subsystems": {
            "auth": "Session Authentication & Tenant Isolation",
            "subsystem_2": "Schema Intelligence & Deception Engine (Person 2)",
            "subsystem_3": "Threat Detection & WebSocket SOC (Person 3)",
            "active_defense": "Dynamic IP Containment & Webhook Mitigation",
        },
        "version": "1.0.0",
    }
