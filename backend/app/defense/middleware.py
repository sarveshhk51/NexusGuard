"""
NexusGuard IP Containment Middleware.
Inspects incoming client IP addresses against the active blocked IP repository.
If an attacker IP has been blocked, immediately drops/rejects the connection with HTTP 403.
"""

import logging
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from app.compat.database import DatabaseConfigError, init_metadata_db, SessionLocal
from app.defense.service import get_cached_active_blocked_ips

logger = logging.getLogger("nexusguard.defense.middleware")

# Endpoints that are always accessible even when under containment
WHITELIST_PATHS = {
    "/docs",
    "/openapi.json",
    "/redoc",
    "/health",
    "/api/health",
    "/api/auth/",
    "/api/ingest/",
    "/api/lab/",
    "/api/defense/unblock",
    "/api/defense/simulate-attack",
    "/api/defense/blocked-ips",
    "/api/defense/block",
}


class IPContainmentMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if request.method == "OPTIONS" or any(path.startswith(w) for w in WHITELIST_PATHS):
            return await call_next(request)

        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            client_ip = forwarded_for.split(",")[0].strip()
        elif request.client and request.client.host:
            client_ip = request.client.host
        else:
            client_ip = "127.0.0.1"

        try:
            init_metadata_db()
            blocked_ips = get_cached_active_blocked_ips(SessionLocal)
            if client_ip in blocked_ips:
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "IP_ACCESS_BLOCKED",
                        "detail": "Connection terminated by NexusGuard Active Defense.",
                        "client_ip": client_ip,
                        "mitigation": "Automated containment active. Contact SOC administrator.",
                    },
                )
        except DatabaseConfigError as exc:
            logger.error("Containment check database configuration error: %s", exc)
            return JSONResponse(
                status_code=503,
                content={"detail": "Database service configuration unavailable."},
            )
        except Exception as exc:
            logger.error("Containment check database unavailable: %s", exc.__class__.__name__)
            return JSONResponse(
                status_code=503,
                content={"detail": "Database service temporarily unavailable."},
            )

        return await call_next(request)
