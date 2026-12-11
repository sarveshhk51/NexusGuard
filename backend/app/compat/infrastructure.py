"""
Centralized Production Infrastructure & Networking Configuration for NexusGuard.

Validates and exposes:
- Environment mode (development vs production)
- Render service identification (`RENDER_SERVICE_ID`)
- Production application & API base URLs (`NEXUSGUARD_BASE_URL`, `NEXUSGUARD_API_BASE_URL`)
- Health-check endpoint URL
- Render regional outbound egress IPv4 CIDR blocks (`RENDER_NETWORK_CIDRS`) validated via `ipaddress`
- Optional authenticated server-side Render API service/deploy verification (`RENDER_API_KEY`)

Important networking semantics:
The configured Render CIDRs (74.220.52.0/24, 74.220.60.0/24) are shared regional outbound
(egress) NAT pools used by Render Singapore services when initiating connections to external
targets (such as Supabase or monitored sites). They MUST NOT be used as Uvicorn bind hosts,
public hostnames, or inbound end-user access restrictions.
"""

from dataclasses import dataclass
import ipaddress
import logging
import os
import re
from typing import Any, Optional, Tuple
from urllib.parse import urlparse

import httpx

from app.compat.database_adapter import _is_production

logger = logging.getLogger("nexusguard.infrastructure")

DEFAULT_LOCAL_API_URL = "http://127.0.0.1:8000"
DEFAULT_PRODUCTION_RENDER_SERVICE_ID = "srv-dce2fonavr4c738lsb40"
DEFAULT_PRODUCTION_BASE_URL = "https://nexusguard-1.onrender.com"
DEFAULT_RENDER_EGRESS_CIDRS = ("74.220.52.0/24", "74.220.60.0/24")

_RENDER_SERVICE_ID_RE = re.compile(r"^srv-[a-z0-9]{10,40}$")


class InfrastructureConfigError(RuntimeError):
    """Raised when infrastructure, base URL, service ID, or CIDR configuration is invalid."""


def parse_and_validate_cidrs(
    raw_cidrs: Optional[str],
    *,
    var_name: str = "RENDER_NETWORK_CIDRS",
) -> Tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """
    Parse and strictly validate comma-separated CIDR blocks using Python's ipaddress module.
    Rejects malformed ranges, missing prefix masks, host-bit typos (e.g. 74.220.52.5/24),
    and overly permissive wildcard CIDRs (0.0.0.0/0 or ::/0).
    """
    if raw_cidrs is None:
        return ()
    trimmed = raw_cidrs.strip()
    if not trimmed:
        return ()

    networks = []
    seen = set()
    for part in trimmed.split(","):
        token = part.strip()
        if not token:
            continue
        if "/" not in token:
            raise InfrastructureConfigError(
                f"Invalid CIDR '{token}' in {var_name}: expected explicit prefix length (e.g. x.x.x.0/24)."
            )
        try:
            net = ipaddress.ip_network(token, strict=True)
        except ValueError as exc:
            raise InfrastructureConfigError(
                f"Malformed CIDR '{token}' in {var_name}: {exc}"
            ) from exc

        if net.prefixlen == 0:
            raise InfrastructureConfigError(
                f"Overly permissive wildcard CIDR '{token}' is not permitted in {var_name}."
            )
        canonical = str(net)
        if canonical not in seen:
            seen.add(canonical)
            networks.append(net)

    return tuple(networks)


def validate_service_url(
    raw_url: str,
    *,
    var_name: str,
    require_https: bool,
) -> str:
    """Validate an application or API base URL without allowing embedded credentials or paths."""
    trimmed = (raw_url or "").strip().rstrip("/")
    if not trimmed:
        raise InfrastructureConfigError(f"Missing required URL in {var_name}.")

    parsed = urlparse(trimmed)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise InfrastructureConfigError(f"Invalid URL scheme '{scheme}' in {var_name}; expected http/https.")
    if parsed.username or parsed.password:
        raise InfrastructureConfigError(f"URL in {var_name} must not contain credentials.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise InfrastructureConfigError(f"URL in {var_name} is missing a hostname.")

    is_local = host in ("localhost", "127.0.0.1", "::1")
    if require_https and scheme != "https" and not is_local:
        raise InfrastructureConfigError(f"Production URL in {var_name} must use HTTPS.")

    netloc = host if parsed.port is None else f"{host}:{parsed.port}"
    return f"{scheme}://{netloc}"


def detect_database_provider(raw_db_url: str) -> str:
    """Safely classify database provider from URL without exposing hostnames or secrets."""
    trimmed = (raw_db_url or "").strip()
    if not trimmed:
        return "unconfigured"
    lower = trimmed.lower()
    if lower.startswith("sqlite"):
        return "sqlite"
    try:
        host = (urlparse(trimmed).hostname or "").lower()
    except Exception:
        return "unknown"
    if host.endswith(".supabase.co") or host.endswith(".supabase.com"):
        return "supabase"
    if lower.startswith("postgres"):
        return "postgresql"
    if lower.startswith("mysql"):
        return "mysql"
    return "other"


@dataclass(frozen=True)
class InfrastructureSettings:
    environment: str
    is_production: bool
    render_service_id: str
    base_url: str
    api_base_url: str
    health_check_path: str
    health_check_url: str
    network_cidrs: Tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    render_api_configured: bool

    def sanitized_summary(self) -> dict[str, Any]:
        """Return non-sensitive infrastructure metadata (never includes secrets or DB credentials)."""
        return {
            "environment": self.environment,
            "is_production": self.is_production,
            "render_service_id": self.render_service_id or None,
            "base_url": self.base_url,
            "api_base_url": self.api_base_url,
            "health_check_path": self.health_check_path,
            "health_check_url": self.health_check_url,
            "network_egress_cidrs": [
                {
                    "cidr": str(net),
                    "version": net.version,
                    "address_count": net.num_addresses,
                    "direction": "outbound_egress",
                    "scope": "render_shared_regional_pool",
                    "purpose": (
                        "Shared Render Singapore outbound IPv4 egress pool for external "
                        "database (Supabase) and webhook/site verification connections. "
                        "Never used for Uvicorn bind or inbound end-user restriction."
                    ),
                }
                for net in self.network_cidrs
            ],
            "render_api_configured": self.render_api_configured,
        }


def load_infrastructure_settings() -> InfrastructureSettings:
    """
    Resolve and validate centralized infrastructure settings from environment variables.
    Does not require Render metadata in local development while supporting strict validation
    when explicit Render/production values are provided.
    """
    is_prod = _is_production()
    environment = "production" if is_prod else os.getenv("ENVIRONMENT", "development").strip().lower() or "development"

    raw_service_id = os.getenv("RENDER_SERVICE_ID", "").strip()
    if not raw_service_id and is_prod:
        if os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/") == DEFAULT_PRODUCTION_BASE_URL:
            raw_service_id = DEFAULT_PRODUCTION_RENDER_SERVICE_ID
    if raw_service_id and not _RENDER_SERVICE_ID_RE.match(raw_service_id):
        raise InfrastructureConfigError(
            "Invalid RENDER_SERVICE_ID format; expected Render service identifier like 'srv-...'."
        )

    raw_base_url = (
        os.getenv("NEXUSGUARD_BASE_URL", "").strip()
        or os.getenv("RENDER_EXTERNAL_URL", "").strip()
        or (DEFAULT_PRODUCTION_BASE_URL if is_prod else DEFAULT_LOCAL_API_URL)
    )
    base_url = validate_service_url(raw_base_url, var_name="NEXUSGUARD_BASE_URL", require_https=is_prod)

    raw_api_url = os.getenv("NEXUSGUARD_API_BASE_URL", "").strip() or base_url
    api_base_url = validate_service_url(raw_api_url, var_name="NEXUSGUARD_API_BASE_URL", require_https=is_prod)

    health_path = "/" + os.getenv("HEALTH_CHECK_PATH", "/health").strip().lstrip("/")
    health_check_url = f"{api_base_url}{health_path}"

    raw_cidrs = os.getenv("RENDER_NETWORK_CIDRS")
    if raw_cidrs is None:
        raw_cidrs = ",".join(DEFAULT_RENDER_EGRESS_CIDRS) if is_prod else ""
    cidrs = parse_and_validate_cidrs(raw_cidrs, var_name="RENDER_NETWORK_CIDRS")

    render_api_key = os.getenv("RENDER_API_KEY", "").strip()

    return InfrastructureSettings(
        environment=environment,
        is_production=is_prod,
        render_service_id=raw_service_id,
        base_url=base_url,
        api_base_url=api_base_url,
        health_check_path=health_path,
        health_check_url=health_check_url,
        network_cidrs=cidrs,
        render_api_configured=bool(render_api_key),
    )


async def fetch_render_service_status(settings: Optional[InfrastructureSettings] = None) -> dict[str, Any]:
    """
    Query the official Render REST API server-side using RENDER_API_KEY + RENDER_SERVICE_ID.
    Never logs or returns the API key and bounds latency with a 4.0s timeout.
    """
    cfg = settings or load_infrastructure_settings()
    api_key = os.getenv("RENDER_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "unconfigured",
            "configured": False,
            "service_id": cfg.render_service_id or None,
            "message": "Set RENDER_API_KEY server-side to enable live Render deployment status checks.",
        }
    if not cfg.render_service_id:
        return {
            "status": "missing_service_id",
            "configured": True,
            "service_id": None,
            "message": "Set RENDER_SERVICE_ID (e.g. srv-dce2fonavr4c738lsb40).",
        }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }
    base_api = "https://api.render.com/v1"
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            svc_resp = await client.get(f"{base_api}/services/{cfg.render_service_id}", headers=headers)
            if svc_resp.status_code != 200:
                return {
                    "status": "error",
                    "configured": True,
                    "service_id": cfg.render_service_id,
                    "http_status": svc_resp.status_code,
                    "message": f"Render API returned HTTP {svc_resp.status_code}.",
                }
            svc_data = svc_resp.json() or {}
            dep_resp = await client.get(
                f"{base_api}/services/{cfg.render_service_id}/deploys",
                params={"limit": 1},
                headers=headers,
            )
            latest_deploy = None
            if dep_resp.status_code == 200:
                dep_items = dep_resp.json() or []
                if isinstance(dep_items, list) and dep_items:
                    dep = dep_items[0].get("deploy", dep_items[0]) if isinstance(dep_items[0], dict) else {}
                    latest_deploy = {
                        "id": dep.get("id"),
                        "status": dep.get("status"),
                        "commit_id": (dep.get("commit") or {}).get("id") if isinstance(dep.get("commit"), dict) else None,
                        "finished_at": dep.get("finishedAt"),
                    }

            service_obj = svc_data.get("service", svc_data) if isinstance(svc_data, dict) else {}
            details = service_obj.get("serviceDetails", {}) if isinstance(service_obj, dict) else {}
            return {
                "status": "ok",
                "configured": True,
                "service_id": cfg.render_service_id,
                "service_name": service_obj.get("name"),
                "suspended": service_obj.get("suspended"),
                "region": details.get("region"),
                "runtime": details.get("runtime"),
                "service_url": details.get("url"),
                "updated_at": service_obj.get("updatedAt"),
                "latest_deploy": latest_deploy,
            }
    except Exception as exc:
        logger.warning("Render API status lookup failed for %s: %s", cfg.render_service_id, exc.__class__.__name__)
        return {
            "status": "unreachable",
            "configured": True,
            "service_id": cfg.render_service_id,
            "message": f"Render API probe failed ({exc.__class__.__name__}).",
        }
