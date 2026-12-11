"""
Independent Attacker / Hacker Exploitation Console — Deployment Target 2.

On every page load/refresh, prompts strictly for the target website URL without
disclosing backend DB scope or pre-loading target data. Connects a terminal session,
executes allowlisted attack queries on demand, and reflects immediate firewall/session
termination (HTTP 403) when containment is enforced.
"""

import ipaddress
import os
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode
import uuid

from dotenv import load_dotenv
from fastapi import Body, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
import httpx
from pydantic import BaseModel, Field
import uvicorn

load_dotenv()

FIXED_SCENARIO_CATALOG: List[Dict[str, str]] = [
    {
        "id": "low_discovery_probe",
        "severity": "LOW",
        "label": "GET /api/portal/departments",
        "command_preview": "curl -s TARGET/api/portal/departments --probe-catalog",
        "description": "Low-noise reconnaissance probe to enumerate exposed routes and table names.",
    },
    {
        "id": "high_repeated_schema_access",
        "severity": "HIGH",
        "label": "BURST // Schema Metadata Scan",
        "command_preview": "sqlmap --batch --tables --threads=3 --target TARGET",
        "description": "Rapid multi-request catalog enumeration against employee schema metadata.",
    },
    {
        "id": "critical_decoy_salary_access",
        "severity": "CRITICAL",
        "label": "EXFIL // Dump Salaries & Payroll",
        "command_preview": "SELECT employee_code, full_name, base_salary_usd, bonus_usd FROM salaries;",
        "description": "Direct SQL extraction targeting employee compensation and bonus records.",
    },
    {
        "id": "critical_schema_enumeration",
        "severity": "CRITICAL",
        "label": "SQLi // Full Catalog Schema Dump",
        "command_preview": "SELECT name, sql FROM sqlite_master WHERE type='table';",
        "description": "Extracts full database table definitions and relational foreign-key structure.",
    },
]
ALLOWED_SCENARIO_IDS = {item["id"] for item in FIXED_SCENARIO_CATALOG}


class ConsoleState:
    def __init__(self) -> None:
        self.active_target_url: Optional[str] = None
        self.active_target_domain: Optional[str] = None
        self.active_device_session_id: Optional[str] = None


console_state = ConsoleState()


class ConnectTargetRequest(BaseModel):
    target_url: str = Field(..., min_length=3, max_length=512)
    device_id: Optional[str] = Field(default=None, max_length=128)


class ConsoleScenarioRunRequest(BaseModel):
    target_url: Optional[str] = Field(default=None, max_length=512)
    device_session_id: Optional[str] = Field(default=None, max_length=128)
    device_id: Optional[str] = Field(default=None, max_length=128)


class ConsoleNewSessionRequest(BaseModel):
    target_url: Optional[str] = Field(default=None, max_length=512)
    device_id: Optional[str] = Field(default=None, max_length=128)


def _is_production() -> bool:
    return (
        os.getenv("ENVIRONMENT", "").strip().lower() == "production"
        or os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
        or os.getenv("VERCEL", "").strip().lower() in ("1", "true", "yes")
    )


def _is_placeholder(val: str) -> bool:
    trimmed = (val or "").strip()
    if not trimmed:
        return True
    lower = trimmed.lower()
    return (
        trimmed.startswith("<")
        or ">" in trimmed
        or "replace_with" in lower
        or "your-" in lower
        or "your_" in lower
    )


def _nexusguard_backend_url() -> str:
    for env_name in (
        "NEXUSGUARD_BACKEND_URL",
        "NEXUSGUARD_API_BASE_URL",
        "NEXUSGUARD_BASE_URL",
        "NEXUSGUARD_INGEST_URL",
    ):
        configured = os.getenv(env_name, "").strip().rstrip("/")
        if configured and not _is_placeholder(configured):
            return configured
    if _is_production():
        return "https://nexusguard-1.onrender.com"
    return "http://127.0.0.1:8000"


def _nexusguard_api_key() -> str:
    key = os.getenv("NEXUSGUARD_API_KEY", "").strip().strip('"').strip("'")
    if _is_placeholder(key) or not key.startswith("ng_live_"):
        return ""
    return key


def _default_target_url() -> str:
    configured = os.getenv("TARGET_PORTAL_URL", "").strip().rstrip("/")
    if configured and not _is_placeholder(configured):
        return configured
    if _is_production():
        return "https://nexus-guard-emp.vercel.app"
    return "http://127.0.0.1:4000"


def _default_target_domain() -> str:
    configured = os.getenv("TARGET_SITE_DOMAIN", "").strip()
    if configured and not _is_placeholder(configured):
        return configured
    if _is_production():
        return "nexus-guard-emp.vercel.app"
    return "127.0.0.1"


def _ng_headers(request: Optional[Request] = None) -> Dict[str, str]:
    api_key = _nexusguard_api_key()
    if not api_key:
        raise HTTPException(
            status_code=503,
            detail=(
                "Console server transport key is not configured or contains a placeholder. "
                "Set NEXUSGUARD_API_KEY (ng_live_...) in Attack Console environment variables."
            ),
        )
    headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "X-NexusGuard-Key": api_key,
    }
    if request is not None:
        observed_ip, _ = _resolve_console_client_ip(request)
        if observed_ip:
            headers["X-Forwarded-For"] = observed_ip
        user_agent = request.headers.get("user-agent")
        if user_agent:
            headers["User-Agent"] = user_agent
        dev_id = _sanitize_device_id(request.headers.get("x-device-id"))
        if dev_id:
            headers["X-Device-Id"] = dev_id
    return headers


def _parse_ip_clean(raw: Optional[str]) -> Optional[ipaddress._BaseAddress]:
    if not raw:
        return None
    candidate = raw.strip().strip('"').strip("'")
    if not candidate or candidate.lower() in ("unknown", "unavailable"):
        return None
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.split(":", 1)[0]
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(candidate)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        return None


def _classify_ip(ip_obj: Optional[ipaddress._BaseAddress]) -> str:
    if ip_obj is None:
        return "unknown"
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return "private"
    return "public"


def _resolve_console_client_ip(request: Request) -> Tuple[Optional[str], str]:
    peer_raw = request.client.host if (request.client and request.client.host) else None
    peer_ip = _parse_ip_clean(peer_raw)
    trusted_proxy = (
        peer_raw == "testclient"
        or os.getenv("VERCEL", "").strip().lower() in ("1", "true", "yes")
        or os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
        or (peer_ip is not None and (peer_ip.is_private or peer_ip.is_loopback))
    )
    if trusted_proxy:
        for hdr in ("cf-connecting-ip", "true-client-ip", "x-vercel-forwarded-for", "x-real-ip"):
            parsed = _parse_ip_clean(request.headers.get(hdr))
            if parsed is not None:
                return str(parsed), _classify_ip(parsed)
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            parts = [_parse_ip_clean(p) for p in xff.split(",")]
            valid = [p for p in parts if p is not None]
            if valid:
                for p in reversed(valid):
                    if _classify_ip(p) == "public":
                        return str(p), "public"
                return str(valid[0]), _classify_ip(valid[0])
    if peer_ip is not None:
        return str(peer_ip), _classify_ip(peer_ip)
    return None, "unknown"


def _sanitize_device_id(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    val = raw.strip()
    try:
        return str(uuid.UUID(val))
    except ValueError:
        return None


def _backend_unavailable_error(backend_url: str, exc: Exception) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail=f"Target transport unavailable ({backend_url or 'unconfigured'}): {exc}",
    )


def _clean_schema_groups(groups: List[Any]) -> List[Dict[str, Any]]:
    cleaned_groups: List[Dict[str, Any]] = []
    for sg in groups:
        if not isinstance(sg, dict):
            continue
        cleaned_tables = []
        for tbl in sg.get("tables", []):
            if not isinstance(tbl, dict):
                continue
            fks = [
                {**fk, "source_schema": "main", "target_schema": "main"}
                if isinstance(fk, dict)
                else fk
                for fk in tbl.get("foreign_keys", [])
            ]
            cleaned_tables.append({**tbl, "schema_name": "main", "foreign_keys": fks})
        cleaned_groups.append({"schema_name": "main", "tables": cleaned_tables})
    return cleaned_groups


def _strip_internal_markers(raw_resp: Dict[str, Any]) -> Dict[str, Any]:
    """Present realistic query results to the attacker UI without exposing internal trap metadata."""
    clean: Dict[str, Any] = {}
    if raw_resp.get("detail"):
        clean["detail"] = raw_resp["detail"]
    if raw_resp.get("records") is not None:
        clean["rows"] = [
            {k: v for k, v in r.items() if k not in ("record_origin", "synthetic")}
            if isinstance(r, dict)
            else r
            for r in raw_resp["records"]
        ]
    if raw_resp.get("schemas") is not None:
        clean["schemas"] = _clean_schema_groups(raw_resp["schemas"])
    if raw_resp.get("tables_inspected") is not None:
        clean["tables"] = raw_resp["tables_inspected"]
    if raw_resp.get("metadata") is not None and isinstance(raw_resp["metadata"], dict):
        meta = dict(raw_resp["metadata"])
        meta.pop("database", None)
        meta.pop("schema_kind", None)
        if "schemas" in meta and isinstance(meta["schemas"], list):
            meta["schemas"] = _clean_schema_groups(meta["schemas"])
        clean["result"] = meta
    if raw_resp.get("engine"):
        clean["engine"] = raw_resp["engine"]
    return clean


app = FastAPI(
    title="BLACKSHELL // External Recon & Query Console",
    description="Independent attacker interface for target probing and query execution.",
    version="4.0.0",
)


class _ConsolePrefixMiddleware:
    """Restore original request paths after Vercel '/api/index' rewrites and strip mount prefixes."""

    def __init__(self, asgi_app, prefixes=("/attack-console", "/lab", "/console")):
        self.asgi_app = asgi_app
        custom = os.getenv("ATTACK_CONSOLE_BASE_PATH", "").strip().rstrip("/")
        self.prefixes = tuple(dict.fromkeys(([custom] if custom else []) + list(prefixes)))

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = scope.get("path", "") or "/"
            raw_qs = (scope.get("query_string") or b"").decode("latin-1")
            if path in ("/api/index", "/api/index/") and "__ng_path=" in raw_qs:
                pairs = parse_qsl(raw_qs, keep_blank_values=True)
                restored_path = None
                filtered_pairs = []
                for k, v in pairs:
                    if k == "__ng_path" and restored_path is None:
                        restored_path = "/" + v.lstrip("/")
                    else:
                        filtered_pairs.append((k, v))
                if restored_path:
                    scope = dict(scope)
                    path = restored_path
                    scope["path"] = path
                    scope["raw_path"] = path.encode("latin-1")
                    scope["query_string"] = urlencode(filtered_pairs, doseq=True).encode("latin-1")

            for prefix in self.prefixes:
                if path == prefix or path.startswith(f"{prefix}/"):
                    scope = dict(scope)
                    stripped = path[len(prefix):] or "/"
                    scope["path"] = stripped
                    scope["raw_path"] = stripped.encode("latin-1")
                    scope["root_path"] = prefix
                    break
        await self.asgi_app(scope, receive, send)


app.add_middleware(_ConsolePrefixMiddleware)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def console_home():
    return HTMLResponse(
        content=CONSOLE_HTML,
        headers={"Cache-Control": "no-store"},
    )


@app.get("/health")
@app.get("/api/health")
def console_health():
    backend_configured = bool(_nexusguard_backend_url())
    key_configured = bool(_nexusguard_api_key())
    return {
        "status": "ok",
        "service": "BLACKSHELL Console",
        "backend_configured": backend_configured,
        "key_configured": key_configured,
    }


async def _fetch_registered_targets(backend_url: str) -> List[Dict[str, Any]]:
    api_key = _nexusguard_api_key()
    if not backend_url or not api_key:
        return []
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            resp = await client.get(
                f"{backend_url}/api/lab/targets",
                headers={
                    "Content-Type": "application/json",
                    "X-NexusGuard-Key": api_key,
                },
            )
        if resp.status_code != 200:
            return []
        body = resp.json() if resp.content else {}
        return body.get("targets") or []
    except Exception:
        return []


@app.get("/api/console/targets")
async def get_registered_targets():
    backend_url = _nexusguard_backend_url()
    if not backend_url:
        raise HTTPException(status_code=503, detail="Target transport endpoint is not configured.")
    headers = _ng_headers()
    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
            resp = await client.get(f"{backend_url}/api/lab/targets", headers=headers)
    except Exception as exc:
        raise _backend_unavailable_error(backend_url, exc)
    body = resp.json() if resp.content else {}
    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code,
            detail=body.get("detail") or f"Could not retrieve registered targets (HTTP {resp.status_code}).",
        )
    return {"targets": body.get("targets") or []}


@app.get("/api/console/target-status")
async def get_target_status(request: Request):
    backend_url = _nexusguard_backend_url()
    has_key = bool(_nexusguard_api_key())
    active_sess = console_state.active_device_session_id or request.cookies.get("ng_lab_session")
    observed_ip, ip_type = _resolve_console_client_ip(request)
    device_id = _sanitize_device_id(request.headers.get("x-device-id"))
    registered_targets = await _fetch_registered_targets(backend_url) if (has_key and backend_url) else []
    ready_target = next((t for t in registered_targets if t.get("integration_ready")), None)
    target_url = (
        console_state.active_target_url
        or (ready_target.get("url") if ready_target else None)
        or _default_target_url()
    )
    domain = (
        console_state.active_target_domain
        or (ready_target.get("domain") if ready_target else None)
        or _default_target_domain()
    )

    return {
        "requires_target_prompt": True,
        "connected": bool(console_state.active_target_url and active_sess),
        "target_ready": bool(console_state.active_target_url and active_sess),
        "suggested_target_url": target_url,
        "target_url": console_state.active_target_url or target_url,
        "target_domain": domain,
        "device_session_id": active_sess,
        "device_id": device_id,
        "source_ip": observed_ip,
        "ip_type": ip_type,
        "registered_targets": registered_targets,
        "scenarios": FIXED_SCENARIO_CATALOG,
        "supported_scenarios": list(ALLOWED_SCENARIO_IDS) if console_state.active_target_url else [],
        "reason": None if (has_key and backend_url) else "Target transport not configured.",
    }


@app.post("/api/console/connect")
async def connect_target(payload: ConnectTargetRequest, response: Response, request: Request):
    """Establish target link & terminal session without pre-loading or displaying any DB data."""
    backend_url = _nexusguard_backend_url()
    if not backend_url:
        raise HTTPException(status_code=503, detail="Target transport endpoint is not configured.")
    headers = _ng_headers(request)
    observed_ip, ip_type = _resolve_console_client_ip(request)
    device_id = _sanitize_device_id(payload.device_id or request.headers.get("x-device-id"))

    connect_body: Dict[str, Any] = {"target_url": payload.target_url.strip()}
    if observed_ip:
        connect_body["source_ip"] = observed_ip

    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{backend_url}/api/lab/connect",
                headers=headers,
                json=connect_body,
            )
            if resp.status_code == 200 and device_id:
                try:
                    await client.post(
                        f"{backend_url}/api/ingest/devices/register",
                        headers=headers,
                        json={
                            "site_domain": resp.json().get("target_domain") or _default_target_domain(),
                            "device_id": device_id,
                            "device_name": "Console Browser Session",
                            "client_ip": observed_ip,
                            "user_agent": request.headers.get("user-agent"),
                            "registration_source": "browser_installation",
                        },
                    )
                except Exception:
                    pass
    except Exception as exc:
        raise _backend_unavailable_error(backend_url, exc)

    body = resp.json() if resp.content else {}
    if resp.status_code != 200:
        att_state = resp.headers.get("x-nexusguard-attachment-state", "")
        if not att_state:
            if resp.status_code in (401, 403):
                att_state = "authentication_required"
            elif resp.status_code in (404, 405, 422, 501):
                att_state = "integration_unsupported"
            else:
                att_state = "connection_failed"
        raise HTTPException(
            status_code=resp.status_code,
            detail=body.get("detail") or f"Target rejected connection (HTTP {resp.status_code}).",
            headers={"X-Attachment-State": att_state},
        )

    term = body.get("terminal") or {}
    sess_id = term.get("device_session_id")
    console_state.active_target_url = body.get("target_url") or payload.target_url.strip()
    console_state.active_target_domain = body.get("target_domain") or _default_target_domain()
    console_state.active_device_session_id = sess_id

    if sess_id:
        response.set_cookie(
            key="ng_lab_session",
            value=sess_id,
            httponly=True,
            samesite="lax",
            secure=(
                request.url.scheme == "https"
                or request.headers.get("x-forwarded-proto") == "https"
                or _is_production()
            ),
            path="/",
        )

    resolved_ip = term.get("source_ip") or observed_ip
    return {
        "connected": True,
        "target_ready": bool(body.get("target_ready")),
        "target_registered": bool(body.get("target_registered", True)),
        "attachment_state": body.get("attachment_state") or ("target_verified" if body.get("target_ready") else "integration_unsupported"),
        "integration_version": body.get("integration_version"),
        "target_url": console_state.active_target_url,
        "target_domain": console_state.active_target_domain,
        "device_id": device_id,
        "ip_type": ip_type,
        "terminal": {
            "connected": bool(term.get("connected")),
            "device_session_id": sess_id,
            "source_ip": resolved_ip,
        },
        "scenarios": FIXED_SCENARIO_CATALOG,
        "supported_scenarios": body.get("supported_scenarios") or list(ALLOWED_SCENARIO_IDS),
    }


@app.post("/api/console/session/new")
async def request_new_session(
    request: Request,
    response: Response,
    payload: Optional[ConsoleNewSessionRequest] = Body(default=None),
):
    backend_url = _nexusguard_backend_url()
    if not backend_url:
        raise HTTPException(status_code=503, detail="Target transport endpoint is not configured.")
    headers = _ng_headers(request)
    observed_ip, ip_type = _resolve_console_client_ip(request)
    device_id = _sanitize_device_id(
        (payload.device_id if payload and payload.device_id else None)
        or request.headers.get("x-device-id")
    )
    target_url = (
        (payload.target_url if payload and payload.target_url else None)
        or console_state.active_target_url
        or _default_target_url()
    )

    session_body: Dict[str, Any] = {
        "target_url": target_url,
        "label": "external-attacker",
    }
    if observed_ip:
        session_body["source_ip"] = observed_ip

    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{backend_url}/api/lab/sessions/new",
                headers=headers,
                json=session_body,
            )
    except Exception as exc:
        raise _backend_unavailable_error(backend_url, exc)

    body = resp.json() if resp.content else {}
    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code,
            detail=body.get("detail") or f"Target rejected session request (HTTP {resp.status_code}).",
        )

    console_state.active_device_session_id = body.get("device_session_id")
    if body.get("target_url"):
        console_state.active_target_url = body["target_url"]
    if body.get("target_domain"):
        console_state.active_target_domain = body["target_domain"]

    if console_state.active_device_session_id:
        response.set_cookie(
            key="ng_lab_session",
            value=console_state.active_device_session_id,
            httponly=True,
            samesite="lax",
            secure=(
                request.url.scheme == "https"
                or request.headers.get("x-forwarded-proto") == "https"
                or _is_production()
            ),
            path="/",
        )
    return {
        "connected": True,
        "device_session_id": console_state.active_device_session_id,
        "device_id": device_id,
        "source_ip": body.get("source_ip") or observed_ip,
        "ip_type": ip_type,
    }


@app.post("/api/console/scenarios/{scenario_id}/run")
async def run_query_payload(
    scenario_id: str,
    request: Request,
    response: Response,
    payload: Optional[ConsoleScenarioRunRequest] = Body(default=None),
):
    if scenario_id not in ALLOWED_SCENARIO_IDS:
        raise HTTPException(status_code=400, detail="Unsupported query payload.")

    backend_url = _nexusguard_backend_url()
    if not backend_url:
        raise HTTPException(status_code=503, detail="Target transport endpoint is not configured.")
    headers = _ng_headers(request)
    observed_ip, ip_type = _resolve_console_client_ip(request)
    device_id = _sanitize_device_id(
        (payload.device_id if payload and payload.device_id else None)
        or request.headers.get("x-device-id")
    )

    target_url = (
        (payload.target_url if payload and payload.target_url else None)
        or console_state.active_target_url
        or _default_target_url()
    )
    active_sess = (
        (payload.device_session_id if payload and payload.device_session_id else None)
        or console_state.active_device_session_id
        or request.cookies.get("ng_lab_session")
    )

    if not active_sess:
        created = await request_new_session(
            request,
            response,
            ConsoleNewSessionRequest(target_url=target_url, device_id=device_id),
        )
        active_sess = created.get("device_session_id")

    exec_body: Dict[str, Any] = {
        "target_url": target_url,
        "device_session_id": active_sess,
    }
    if observed_ip:
        exec_body["source_ip"] = observed_ip

    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{backend_url}/api/lab/scenarios/{scenario_id}/execute",
                headers=headers,
                json=exec_body,
            )
    except Exception as exc:
        raise _backend_unavailable_error(backend_url, exc)

    body = resp.json() if resp.content else {}
    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code,
            detail=body.get("detail") or f"Query execution failed (HTTP {resp.status_code}).",
        )

    raw_resp = body.get("response") or {}
    return {
        "started_at": body.get("started_at"),
        "completed_at": body.get("completed_at"),
        "http_status": body.get("http_status", 200),
        "blocked": bool(body.get("blocked")),
        "scenario": body.get("scenario"),
        "target_url": body.get("target_url") or target_url,
        "device_session_id": body.get("device_session_id") or active_sess,
        "device_id": device_id,
        "source_ip": body.get("source_ip") or observed_ip,
        "ip_type": ip_type,
        "data": _strip_internal_markers(raw_resp),
    }


CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>BLACKSHELL // External Recon & SQL Console</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      background: #090b10;
      color: #e2e8f0;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    .top-bar {
      background: #0d1117;
      border-bottom: 1px solid #1e2636;
      padding: 12px 22px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      font-size: 0.98rem;
      letter-spacing: 0.08em;
      color: #f8fafc;
    }
    .brand-tag {
      font-size: 0.68rem;
      padding: 2px 8px;
      border-radius: 4px;
      background: rgba(244, 63, 94, 0.14);
      border: 1px solid rgba(244, 63, 94, 0.45);
      color: #fda4af;
    }
    .pill-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .target-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 5px 12px;
      border-radius: 6px;
      font-size: 0.76rem;
      background: #111622;
      border: 1px solid #242e42;
      color: #cbd5e1;
    }
    .dot { width: 8px; height: 8px; border-radius: 999px; display: inline-block; background: #64748b; }
    .dot.ok { background: #22c55e; box-shadow: 0 0 6px rgba(34, 197, 94, 0.65); }
    .dot.err { background: #f43f5e; box-shadow: 0 0 6px rgba(244, 63, 94, 0.65); }
    .workspace {
      flex: 1;
      display: grid;
      grid-template-columns: 340px 1fr;
      gap: 0;
      min-height: 0;
    }
    @media (max-width: 900px) {
      .workspace { grid-template-columns: 1fr; }
    }
    .menu-pane {
      background: #0c1017;
      border-right: 1px solid #1e2636;
      padding: 16px;
      overflow-y: auto;
    }
    .panel-title {
      font-size: 0.72rem;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: #94a3b8;
      margin-bottom: 10px;
    }
    .sev-heading {
      font-size: 0.68rem;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      margin: 14px 0 8px;
    }
    .sev-low { color: #94a3b8; }
    .sev-high { color: #f59e0b; }
    .sev-critical { color: #f43f5e; }
    .scenario-btn {
      width: 100%;
      text-align: left;
      background: #111621;
      border: 1px solid #1f293a;
      border-radius: 7px;
      padding: 11px 12px;
      margin-bottom: 9px;
      color: #e2e8f0;
      cursor: pointer;
      font-family: inherit;
      transition: border-color 0.12s, background 0.12s, transform 0.08s;
    }
    .scenario-btn:hover:not(:disabled) {
      border-color: #475569;
      background: #161d2b;
      transform: translateX(2px);
    }
    .scenario-btn:disabled {
      opacity: 0.4;
      cursor: not-allowed;
    }
    .scenario-title { font-size: 0.8rem; font-weight: 700; color: #f1f5f9; margin-bottom: 4px; }
    .scenario-desc { font-size: 0.72rem; color: #94a3b8; line-height: 1.4; }
    .terminal-pane {
      background: #07090d;
      padding: 18px 20px;
      display: flex;
      flex-direction: column;
      gap: 12px;
      overflow-y: auto;
    }
    .terminal-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      padding-bottom: 10px;
      border-bottom: 1px solid #1e2636;
      font-size: 0.76rem;
      color: #94a3b8;
    }
    .term-actions { display: flex; gap: 8px; flex-wrap: wrap; }
    .btn-sm {
      background: #111621;
      border: 1px solid #263145;
      color: #cbd5e1;
      border-radius: 5px;
      padding: 6px 10px;
      font-size: 0.74rem;
      font-family: inherit;
      cursor: pointer;
    }
    .btn-sm:hover { background: #1a2232; border-color: #475569; color: #ffffff; }
    .btn-primary {
      background: #16a34a;
      border: 1px solid #22c55e;
      color: #04120a;
      border-radius: 6px;
      padding: 10px 16px;
      font-size: 0.82rem;
      font-weight: 700;
      font-family: inherit;
      letter-spacing: 0.04em;
      cursor: pointer;
    }
    .btn-primary:hover:not(:disabled) { background: #22c55e; }
    .btn-primary:disabled { opacity: 0.5; cursor: not-allowed; }
    .terminal-output {
      flex: 1;
      min-height: 360px;
      background: #0a0d14;
      border: 1px solid #1e2636;
      border-radius: 8px;
      padding: 16px;
      font-size: 0.79rem;
      line-height: 1.55;
      overflow-y: auto;
      white-space: pre-wrap;
      color: #cbd5e1;
    }
    .log-cmd { color: #34d399; font-weight: 700; }
    .log-ok { color: #4ade80; }
    .log-warn { color: #fbbf24; }
    .log-err { color: #f43f5e; font-weight: 700; }
    .status-box {
      padding: 9px 11px;
      border-radius: 6px;
      background: #111621;
      border: 1px solid #1f293a;
      font-size: 0.74rem;
      color: #94a3b8;
      margin-bottom: 10px;
    }
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(5, 7, 11, 0.88);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      z-index: 50;
    }
    .modal-backdrop.hidden { display: none; }
    .modal-card {
      width: 100%;
      max-width: 480px;
      background: #0e131b;
      border: 1px solid #2b364d;
      border-radius: 10px;
      padding: 24px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65);
    }
    .modal-card h2 {
      margin: 0 0 8px;
      font-size: 1.02rem;
      letter-spacing: 0.08em;
      color: #f8fafc;
      text-transform: uppercase;
    }
    .modal-card p { margin: 0 0 16px; font-size: 0.78rem; color: #94a3b8; line-height: 1.45; }
    .input-field {
      width: 100%;
      padding: 11px 14px;
      border-radius: 6px;
      border: 1px solid #263145;
      background: #070a0f;
      color: #f8fafc;
      font-family: inherit;
      font-size: 0.86rem;
      margin-bottom: 12px;
    }
    .input-field:focus { outline: none; border-color: #22c55e; }
    .error-msg {
      color: #ff4d6d;
      background: rgba(255, 51, 85, 0.12);
      border: 1px solid rgba(255, 51, 85, 0.45);
      border-radius: 6px;
      padding: 8px 12px;
      font-size: 0.76rem;
      margin-bottom: 12px;
    }
    .error-msg.hidden { display: none; }
    .state-msg {
      padding: 8px 10px;
      background: #0d1320;
      border: 1px solid #334155;
      border-radius: 6px;
      color: #cbd5e1;
      font-size: 0.74rem;
      margin-bottom: 10px;
    }
    .state-msg.hidden { display: none; }
    .state-msg.ok { border-color: #22c55e; color: #86efac; }
    .state-msg.warn { border-color: #fbbf24; color: #fde68a; }
    .state-msg.err { border-color: #f43f5e; color: #fda4af; }
    .target-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
      margin-bottom: 12px;
      max-height: 170px;
      overflow-y: auto;
    }
    .target-card {
      width: 100%;
      text-align: left;
      padding: 8px 10px;
      border-radius: 6px;
      border: 1px solid #263145;
      background: #0d1320;
      color: #e2e8f0;
      font-family: inherit;
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .target-card:hover { border-color: #ef4444; background: #131c2e; }
    .target-card-row { display: flex; justify-content: space-between; align-items: center; gap: 8px; font-size: 0.75rem; }
    .target-pill-sm {
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 0.64rem;
      border: 1px solid #334155;
    }
    .pill-ok { border-color: #22c55e; color: #86efac; }
    .pill-warn { border-color: #fbbf24; color: #fde68a; }
    .pill-err { border-color: #f43f5e; color: #fda4af; }
  </style>
</head>
<body>
  <div id="connectModal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="connectModalTitle">
    <form class="modal-card" onsubmit="submitTargetConnect(event)">
      <h2 id="connectModalTitle">&gt; SET TARGET WEBSITE LINK</h2>
      <p>Select a registered workspace target or enter an authorized target host URL.</p>
      <div id="registeredTargetsBox" class="target-list hidden"></div>
      <input
        id="targetLinkInput"
        class="input-field"
        type="text"
        placeholder="https://nexus-guard-emp.vercel.app"
        autocomplete="off"
        required
      />
      <div id="connectStateBadge" class="state-msg hidden"></div>
      <div id="connectError" class="error-msg hidden"></div>
      <div style="display:flex; justify-content:flex-end;">
        <button id="connectSubmitBtn" type="submit" class="btn-primary">ATTACH TARGET</button>
      </div>
    </form>
  </div>

  <div class="top-bar">
    <div class="brand">
      <span>BLACKSHELL // EXPLOIT TERMINAL</span>
      <span class="brand-tag">UNAUTHORIZED EXTERNAL SESSION</span>
    </div>
    <div class="pill-row">
      <div id="targetBadge" class="target-pill">
        <span id="targetDot" class="dot"></span>
        <span id="targetLabel">DISCONNECTED</span>
      </div>
      <button type="button" class="btn-sm" onclick="openConnectModal()">Switch Target</button>
    </div>
  </div>

  <div class="workspace">
    <aside class="menu-pane" aria-label="Exploit payloads">
      <div class="panel-title">Query & Exploit Payloads</div>
      <div id="readinessNotice" class="status-box">Waiting for target connection…</div>
      <div id="scenarioMenu"></div>
    </aside>

    <section class="terminal-pane" aria-label="Attacker terminal output">
      <div class="terminal-header">
        <div>
          SHELL: <span id="terminalConnLabel" style="color:#fbbf24;">OFFLINE</span>
          &nbsp;|&nbsp; SESSION: <span id="sessionLabel" style="color:#d1fae5;">—</span>
          &nbsp;|&nbsp; CLIENT_IP: <span id="ipLabel" style="color:#d1fae5;">IP unavailable</span>
          &nbsp;|&nbsp; DEVICE_UUID: <span id="deviceUuidLabel" style="color:#93c5fd;">—</span>
        </div>
        <div class="term-actions">
          <button type="button" class="btn-sm" onclick="newSession()">Rotate Session</button>
          <button type="button" class="btn-sm" onclick="clearTerminal()">Clear</button>
        </div>
      </div>

      <div id="terminal" class="terminal-output" aria-live="polite">[*] BLACKSHELL ready. Connect to a target link to initialize shell.</div>
    </section>
  </div>

  <script>
    const CONSOLE_BASE = (() => {
      const m = window.location.pathname.match(new RegExp('^/(attack-console|lab|console)(?=/|$)'));
      return m ? m[0] : '';
    })();

    let connectedTargetUrl = null;
    let activeDeviceSessionId = null;
    let browserDeviceId = null;
    let targetReady = false;
    let isBlocked = false;
    let supportedIds = new Set();
    let scenarios = [];

    function ensureBrowserDeviceId() {
      const storageKey = 'blackshell_device_id';
      try {
        const existing = window.localStorage.getItem(storageKey);
        if (existing && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(existing)) {
          browserDeviceId = existing;
          return existing;
        }
      } catch (_) {}
      let generated = '';
      if (window.crypto && typeof window.crypto.randomUUID === 'function') {
        generated = window.crypto.randomUUID();
      } else if (window.crypto && window.crypto.getRandomValues) {
        const b = new Uint8Array(16);
        window.crypto.getRandomValues(b);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        const h = Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
        generated = `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
      }
      if (generated) {
        try { window.localStorage.setItem(storageKey, generated); } catch (_) {}
      }
      browserDeviceId = generated || null;
      return browserDeviceId;
    }

    function updateObservedIpLabel(ip, ipType) {
      const el = document.getElementById('ipLabel');
      if (!el) return;
      if (!ip) {
        el.textContent = 'IP unavailable';
      } else {
        el.textContent = ipType && ipType !== 'unknown' ? `${ip} (${ipType})` : ip;
      }
    }

    function setAttachmentState(label, tone) {
      const badge = document.getElementById('connectStateBadge');
      if (!badge) return;
      if (!label) {
        badge.className = 'state-msg hidden';
        badge.textContent = '';
        return;
      }
      badge.className = `state-msg ${tone || ''}`.trim();
      badge.textContent = `STATE: ${label}`;
    }

    function openConnectModal(prefillUrl) {
      const modal = document.getElementById('connectModal');
      const input = document.getElementById('targetLinkInput');
      const err = document.getElementById('connectError');
      err.classList.add('hidden');
      err.textContent = '';
      setAttachmentState(null);
      if (prefillUrl) input.value = prefillUrl;
      modal.classList.remove('hidden');
      setTimeout(() => input.focus(), 30);
    }

    function appendLog(lines) {
      const term = document.getElementById('terminal');
      const block = document.createElement('div');
      block.style.marginBottom = '12px';
      block.style.paddingBottom = '10px';
      block.style.borderBottom = '1px dashed #1e2636';
      for (const { cls, text } of lines) {
        const line = document.createElement('div');
        if (cls) line.className = cls;
        line.textContent = text;
        block.appendChild(line);
      }
      term.appendChild(block);
      term.scrollTop = term.scrollHeight;
    }

    function clearTerminal() {
      document.getElementById('terminal').textContent = connectedTargetUrl
        ? `[*] Attached to ${connectedTargetUrl}. Awaiting query execution.`
        : '[*] Shell offline.';
    }

    function esc(val) {
      return String(val ?? '—')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    }

    function setBlockedState(reason) {
      isBlocked = true;
      targetReady = false;
      document.getElementById('targetDot').className = 'dot err';
      document.getElementById('targetLabel').textContent = 'BLOCKED (HTTP 403)';
      document.getElementById('terminalConnLabel').textContent = 'TERMINATED';
      document.getElementById('terminalConnLabel').style.color = '#f43f5e';
      document.getElementById('readinessNotice').innerHTML =
        `<span style="color:#f43f5e;font-weight:700;">ACCESS BLOCKED:</span> ${esc(reason)}`;
      renderMenu();
    }

    function renderMenu() {
      const menu = document.getElementById('scenarioMenu');
      menu.innerHTML = '';
      const groups = [
        { sev: 'LOW', label: 'Reconnaissance // LOW', cls: 'sev-low' },
        { sev: 'HIGH', label: 'Enumeration // HIGH', cls: 'sev-high' },
        { sev: 'CRITICAL', label: 'Exfiltration // CRITICAL', cls: 'sev-critical' },
      ];
      for (const grp of groups) {
        const items = scenarios.filter(s => s.severity === grp.sev);
        if (!items.length) continue;
        const h = document.createElement('div');
        h.className = `sev-heading ${grp.cls}`;
        h.textContent = grp.label;
        menu.appendChild(h);

        for (const sc of items) {
          const enabled = Boolean(connectedTargetUrl) && targetReady && !isBlocked && supportedIds.has(sc.id);
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'scenario-btn';
          btn.disabled = !enabled;
          btn.onclick = () => runScenario(sc.id);
          btn.innerHTML = `
            <div class="scenario-title">${esc(sc.label)}</div>
            <div class="scenario-desc">${esc(sc.description)}</div>
          `;
          menu.appendChild(btn);
        }
      }
    }

    async function connectTarget(targetUrl) {
      const submitBtn = document.getElementById('connectSubmitBtn');
      const err = document.getElementById('connectError');
      submitBtn.disabled = true;
      submitBtn.textContent = 'CONNECTING…';
      err.classList.add('hidden');
      setAttachmentState('Checking target…', 'warn');

      try {
        const devId = ensureBrowserDeviceId();
        const res = await fetch(`${CONSOLE_BASE}/api/console/connect`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(devId ? { 'X-Device-Id': devId } : {}),
          },
          body: JSON.stringify({ target_url: targetUrl, device_id: devId }),
        });
        const data = await res.json().catch(() => ({}));
        const stateHdr = (res.headers.get('X-Attachment-State') || '').toLowerCase();
        if (res.status === 401) {
          setAttachmentState('Authentication required', 'err');
          throw new Error(data.detail || 'Authentication required (HTTP 401).');
        }
        if (res.status === 403) {
          setAttachmentState('Authentication required', 'err');
          setBlockedState(data.detail || 'IP blocked and session revoked.');
          throw new Error(data.detail || 'HTTP 403: IP blocked by target defense.');
        }
        if (res.status === 404 || res.status === 422 || stateHdr === 'integration_unsupported') {
          setAttachmentState('Integration unsupported', 'err');
          throw new Error(data.detail || `Integration unsupported (HTTP ${res.status}).`);
        }
        if (!res.ok) {
          setAttachmentState('Connection failed', 'err');
          throw new Error(data.detail || `Connection failed (HTTP ${res.status}).`);
        }

        connectedTargetUrl = data.target_url;
        activeDeviceSessionId = data.terminal && data.terminal.device_session_id;
        targetReady = Boolean(data.target_ready);
        isBlocked = false;
        supportedIds = new Set(data.supported_scenarios || []);
        scenarios = data.scenarios || [];

        setAttachmentState('Target verified · Target successfully registered', 'ok');
        document.getElementById('targetDot').className = 'dot ' + (targetReady ? 'ok' : 'err');
        document.getElementById('targetLabel').textContent = `TARGET: ${data.target_url}`;
        document.getElementById('terminalConnLabel').textContent = (data.terminal && data.terminal.connected) ? 'CONNECTED' : 'ERROR';
        document.getElementById('terminalConnLabel').style.color = (data.terminal && data.terminal.connected) ? '#22c55e' : '#f43f5e';
        document.getElementById('sessionLabel').textContent = activeDeviceSessionId || '—';
        updateObservedIpLabel(data.terminal && data.terminal.source_ip, data.ip_type);
        document.getElementById('deviceUuidLabel').textContent = browserDeviceId || '—';
        document.getElementById('readinessNotice').innerHTML =
          `<span style="color:#4ade80;font-weight:700;">TARGET VERIFIED · REGISTERED:</span> Probe session connected. Execute a query to retrieve data.`;

        renderMenu();
        document.getElementById('connectModal').classList.add('hidden');

        // Display NO target data upfront on connect — only show terminal connection status.
        document.getElementById('terminal').textContent = '';
        appendLog([
          { cls: 'log-ok', text: `[+] Target verified & registered: ${data.target_url}` },
          { cls: 'log-ok', text: `[+] Probe session CONNECTED · session=${activeDeviceSessionId} · ip=${(data.terminal && data.terminal.source_ip) || 'IP unavailable'} · device=${browserDeviceId || 'unavailable'}` },
          { cls: '', text: `[*] Awaiting query payload trigger… (0 records fetched yet)` },
        ]);
      } catch (e) {
        if (!document.getElementById('connectStateBadge')?.classList.contains('err')) {
          setAttachmentState('Connection failed', 'err');
        }
        err.textContent = e.message || 'Connection failed.';
        err.classList.remove('hidden');
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'ATTACH TARGET';
      }
    }

    function submitTargetConnect(event) {
      event.preventDefault();
      const val = (document.getElementById('targetLinkInput').value || '').trim();
      if (!val) return;
      connectTarget(val);
    }

    async function newSession() {
      if (!connectedTargetUrl) {
        openConnectModal();
        return;
      }
      const devId = ensureBrowserDeviceId();
      const res = await fetch(`${CONSOLE_BASE}/api/console/session/new`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(devId ? { 'X-Device-Id': devId } : {}),
        },
        body: JSON.stringify({ target_url: connectedTargetUrl, device_id: devId }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 403) {
        const msg = data.detail || 'Access blocked: IP and session revoked.';
        setBlockedState(msg);
        appendLog([{ cls: 'log-err', text: `[!] HTTP 403 FORBIDDEN — ${msg}` }]);
        return;
      }
      if (!res.ok) {
        appendLog([{ cls: 'log-err', text: `[!] Session rotation failed: ${data.detail || res.status}` }]);
        return;
      }
      activeDeviceSessionId = data.device_session_id;
      document.getElementById('sessionLabel').textContent = data.device_session_id;
      appendLog([{ cls: 'log-ok', text: `[+] New session token acquired: ${data.device_session_id}` }]);
    }

    async function runScenario(id) {
      if (!connectedTargetUrl) {
        openConnectModal();
        return;
      }
      const sc = scenarios.find(s => s.id === id);
      appendLog([{ cls: 'log-cmd', text: `root@blackshell:~# ${sc ? sc.command_preview : id}` }]);

      const devId = ensureBrowserDeviceId();
      const res = await fetch(`${CONSOLE_BASE}/api/console/scenarios/${encodeURIComponent(id)}/run`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(devId ? { 'X-Device-Id': devId } : {}),
        },
        body: JSON.stringify({
          target_url: connectedTargetUrl,
          device_session_id: activeDeviceSessionId,
          device_id: devId,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 403) {
        const msg = data.detail || 'Access denied by target security controls.';
        setBlockedState(msg);
        appendLog([{ cls: 'log-err', text: `[!] HTTP 403 CONNECTION TERMINATED — ${msg}` }]);
        return;
      }
      if (!res.ok) {
        appendLog([{ cls: 'log-err', text: `[!] Execution failed: ${data.detail || 'HTTP ' + res.status}` }]);
        return;
      }

      activeDeviceSessionId = data.device_session_id || activeDeviceSessionId;
      document.getElementById('sessionLabel').textContent = activeDeviceSessionId || '—';
      if (data.source_ip || data.ip_type) {
        updateObservedIpLabel(data.source_ip, data.ip_type);
      }

      if (data.blocked) {
        const reason = data.data?.detail || 'IP blocked and session revoked.';
        setBlockedState(reason);
        appendLog([
          { cls: 'log-err', text: `[!] HTTP ${data.http_status} CONNECTION TERMINATED` },
          { cls: 'log-err', text: `[!] ${reason}` },
        ]);
        return;
      }

      appendLog([
        { cls: 'log-ok', text: `[+] HTTP ${data.http_status} OK · session=${data.device_session_id} · payload executed` },
        { cls: '', text: JSON.stringify(data.data, null, 2) },
      ]);
    }

    function renderRegisteredTargets(targets) {
      const box = document.getElementById('registeredTargetsBox');
      if (!box) return;
      box.innerHTML = '';
      if (!Array.isArray(targets) || !targets.length) {
        box.classList.add('hidden');
        return;
      }
      box.classList.remove('hidden');
      for (const t of targets) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'target-card';
        const verifiedBadge = t.verified_for_lab
          ? '<span class="target-pill-sm pill-ok">VERIFIED</span>'
          : '<span class="target-pill-sm pill-warn">UNVERIFIED</span>';
        const intBadge = t.integration_ready
          ? '<span class="target-pill-sm pill-ok">READY</span>'
          : '<span class="target-pill-sm pill-err">NOT READY</span>';
        btn.innerHTML = `
          <div class="target-card-row">
            <strong>${esc(t.name || t.domain)}</strong>
            <span style="display:flex;gap:4px;">${verifiedBadge}${intBadge}</span>
          </div>
          <div class="target-card-row" style="color:#94a3b8;">
            <span>${esc(t.url)}</span>
            <span>${esc(t.health_status || 'Not connected')}</span>
          </div>
          ${!t.integration_ready && t.status_reason ? `<div style="font-size:0.68rem;color:#fda4af;">${esc(t.status_reason)}</div>` : ''}
        `;
        btn.onclick = () => {
          document.getElementById('targetLinkInput').value = t.url || '';
          connectTarget(t.url);
        };
        box.appendChild(btn);
      }
    }

    async function bootConsoleOnRefresh() {
      const devId = ensureBrowserDeviceId();
      document.getElementById('deviceUuidLabel').textContent = devId || '—';
      const res = await fetch(`${CONSOLE_BASE}/api/console/target-status`, {
        headers: devId ? { 'X-Device-Id': devId } : {},
      });
      const data = await res.json().catch(() => ({}));
      updateObservedIpLabel(data.source_ip, data.ip_type);
      scenarios = data.scenarios || [];
      renderRegisteredTargets(data.registered_targets || []);
      renderMenu();
      // Prompt for target URL on every page load/refresh.
      openConnectModal(data.suggested_target_url || '');
    }

    bootConsoleOnRefresh();
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    host = os.getenv("ATTACK_CONSOLE_HOST", "0.0.0.0" if os.getenv("PORT") else "127.0.0.1")
    port = int(os.getenv("PORT") or os.getenv("ATTACK_CONSOLE_PORT", "4005"))
    uvicorn.run(app, host=host, port=port)
