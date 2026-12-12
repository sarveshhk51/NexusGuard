"""
Northstar Employee & Compensation Portal — Standalone Deployment Target 1.

Presents the normal authorized employee directory and payroll portal UI with
synthetic demo records and zero attack controls, hacking copy, or terminal UI.
Runs server-side NexusGuard telemetry, read-only schema introspection, isolated
decoy database routing, and authenticated scenario/containment endpoints.
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import ipaddress
import os
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode
import uuid

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel
import uvicorn

from decoy_engine import (
    DECOY_DB_PATH,
    build_isolated_decoy_database,
    introspect_decoy_metadata,
    query_decoy_salary_records,
    scan_real_database_metadata,
)
from nexusguard_client import (
    DEFAULT_DECOY_PROBE_PATHS,
    EmployeePortalNexusGuardClient,
    schedule_nonblocking_telemetry,
)
from portal_db import (
    AUTH_STATE_DB_PATH,
    REAL_DB_PATH,
    authenticate_portal_user,
    create_portal_session,
    enforce_containment,
    get_real_readonly_conn,
    increment_decoy_counter,
    init_portal_state_db,
    init_real_employee_database,
    list_authorized_employees,
    reset_attack_state_only,
    unblock_source_ip,
    validate_session_or_device,
)

load_dotenv()

FIXED_SCENARIOS: Dict[str, Dict[str, str]] = {
    "low_discovery_probe": {
        "severity": "LOW",
        "title": "Controlled API Discovery Probe",
        "event_type": "SUSPICIOUS_QUERY",
    },
    "high_repeated_schema_access": {
        "severity": "HIGH",
        "title": "Repeated Unauthorized Schema-Metadata Enumeration",
        "event_type": "SCHEMA_ENUMERATION",
    },
    "critical_decoy_salary_access": {
        "severity": "CRITICAL",
        "title": "Confirmed Decoy Compensation Table Access",
        "event_type": "DECOY_ACCESS",
    },
    "critical_schema_enumeration": {
        "severity": "CRITICAL",
        "title": "Critical Read-Only Schema Enumeration",
        "event_type": "SCHEMA_ENUMERATION",
    },
}


class PortalState:
    def __init__(self) -> None:
        self.ng_client = EmployeePortalNexusGuardClient()
        self.seen_nonces: Dict[str, float] = {}
        self.failed_login_attempts: Dict[str, List[float]] = {}


_last_activity_heartbeat_at: float = 0.0
portal_state = PortalState()

PROTECTED_PORTAL_DATA_PATHS = frozenset({
    "/api/portal/employees",
    "/api/portal/departments",
    "/api/portal/payroll",
})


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


def _classify_ip_type(ip_obj: Optional[ipaddress._BaseAddress]) -> str:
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


def _resolve_portal_client_ip(request: Request) -> Tuple[Optional[str], str]:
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
                return str(parsed), _classify_ip_type(parsed)
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            valid = [p for p in (_parse_ip_clean(seg) for seg in xff.split(",")) if p is not None]
            if valid:
                for p in reversed(valid):
                    if _classify_ip_type(p) == "public":
                        return str(p), "public"
                return str(valid[0]), _classify_ip_type(valid[0])
    if peer_ip is not None:
        return str(peer_ip), _classify_ip_type(peer_ip)
    return None, "unknown"


def _sanitize_device_id(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    try:
        return str(uuid.UUID(raw.strip()))
    except ValueError:
        return None


def _client_ip(request: Request) -> str:
    observed_ip, _ = _resolve_portal_client_ip(request)
    return observed_ip or "unavailable"


async def _verify_hmac_headers(request: Request, target_domain: Optional[str] = None) -> None:
    ts = request.headers.get("x-nexusguard-test-timestamp", "")
    nonce = request.headers.get("x-nexusguard-test-nonce", "")
    sig = request.headers.get("x-nexusguard-test-signature", "")
    sig_version = request.headers.get("x-nexusguard-test-sig-version", "v2")
    domain = target_domain or request.headers.get("x-nexusguard-site-domain", "")
    raw_body = await request.body()

    ok, err_code, err_detail = portal_state.ng_client.verify_signed_request_detailed(
        timestamp=ts,
        nonce=nonce,
        signature=sig,
        domain=domain,
        method=request.method,
        path=request.url.path,
        body=raw_body,
        sig_version=sig_version,
    )
    if not ok:
        raise HTTPException(
            status_code=401,
            detail=err_detail,
            headers={"X-NexusGuard-Auth-Code": err_code},
        )

    # Reject replayed nonces within 120s window
    now = time.time()
    portal_state.seen_nonces = {
        k: exp for k, exp in portal_state.seen_nonces.items() if exp > now
    }
    if nonce in portal_state.seen_nonces:
        raise HTTPException(
            status_code=401,
            detail="Replay nonce rejected.",
            headers={"X-NexusGuard-Auth-Code": "REPLAY_NONCE_REJECTED"},
        )
    portal_state.seen_nonces[nonce] = now + 120.0


async def _sync_real_and_decoy_schemas(*, force: bool = False) -> Dict[str, Any]:
    """
    Introspect real schema metadata using a short-lived read-only connection,
    build/refresh the physically isolated decoy DB with fabricated records,
    and push metadata-only snapshots (real + decoy) to NexusGuard.
    """
    try:
        real_meta = scan_real_database_metadata(
            sqlite_path=REAL_DB_PATH,
            database_url=os.getenv("PORTAL_READONLY_DATABASE_URL") or None,
        )
    except Exception as exc:
        await portal_state.ng_client.report_schema_scan_failure(str(exc))
        return {"ok": False, "error": str(exc)}

    decoy_meta = build_isolated_decoy_database(
        real_metadata=real_meta,
        decoy_db_path=DECOY_DB_PATH,
    )

    real_res: Dict[str, Any] = {"ok": True, "changed": False}
    decoy_res: Dict[str, Any] = {"ok": True, "changed": False}

    if force or real_meta["schema_fingerprint"] != portal_state.ng_client.last_real_fingerprint:
        real_res = await portal_state.ng_client.report_schema_snapshot(real_meta, schema_kind="real")

    if force or decoy_meta["schema_fingerprint"] != portal_state.ng_client.last_decoy_fingerprint:
        decoy_res = await portal_state.ng_client.report_schema_snapshot(decoy_meta, schema_kind="decoy")

    return {
        "ok": bool(real_res.get("ok") and decoy_res.get("ok")),
        "real": real_res,
        "decoy": decoy_res,
    }


async def _background_heartbeat_loop() -> None:
    backoff_seconds = 0
    while True:
        await asyncio.sleep(20)
        if portal_state.ng_client.is_configured():
            await portal_state.ng_client.send_heartbeat("ok")
            if portal_state.ng_client.schema_scan_authorized:
                if backoff_seconds > 0:
                    backoff_seconds = max(0, backoff_seconds - 20)
                    continue
                res = await _sync_real_and_decoy_schemas(force=False)
                if not res.get("ok"):
                    backoff_seconds = min(600, max(60, portal_state.ng_client.schema_scan_interval_seconds))


def _ensure_databases_initialized() -> None:
    init_real_employee_database(REAL_DB_PATH)
    init_portal_state_db(AUTH_STATE_DB_PATH)
    if not DECOY_DB_PATH.exists():
        real_meta = scan_real_database_metadata(sqlite_path=REAL_DB_PATH)
        build_isolated_decoy_database(real_metadata=real_meta, decoy_db_path=DECOY_DB_PATH)


@asynccontextmanager
async def lifespan(_: FastAPI):
    _ensure_databases_initialized()

    if portal_state.ng_client.is_configured():
        await portal_state.ng_client.send_heartbeat("ok")
        if portal_state.ng_client.schema_scan_authorized:
            await _sync_real_and_decoy_schemas(force=False)

    hb_task = None
    if not os.getenv("VERCEL"):
        hb_task = asyncio.create_task(_background_heartbeat_loop())
    try:
        yield
    finally:
        if hb_task is not None:
            hb_task.cancel()
            try:
                await hb_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title="Northstar Employee & Compensation Portal",
    description="Authorized employee directory and compensation portal (synthetic demo data).",
    version="2.0.0",
    lifespan=lifespan,
)


async def _dispatch_telemetry(coro) -> None:
    """Await bounded telemetry in Vercel serverless functions so events flush before freeze; background otherwise."""
    if os.getenv("VERCEL"):
        try:
            await asyncio.wait_for(coro, timeout=3.0)
        except Exception:
            pass
    else:
        schedule_nonblocking_telemetry(coro)


@app.middleware("http")
async def nexusguard_security_middleware(request: Request, call_next):
    """Non-blockingly report decoy probe paths and unauthorized 401/403 responses to NexusGuard."""
    req_path = (request.url.path or "/").lower()
    raw_request_path = request.url.path or "/"
    client_ip = _client_ip(request)
    device_id = _sanitize_device_id(request.headers.get("x-device-id"))
    user_agent = (request.headers.get("user-agent") or "")[:250] or None
    is_decoy_probe = req_path in DEFAULT_DECOY_PROBE_PATHS

    if is_decoy_probe and portal_state.ng_client.is_configured():
        await _dispatch_telemetry(
            portal_state.ng_client.report_security_event(
                event_type="DECOY_ACCESS",
                severity="CRITICAL",
                source_ip=client_ip,
                http_method=request.method,
                request_path=raw_request_path,
                status_code=404,
                detection_reason=f"Server-side decoy route probe detected on {req_path}",
                device_id=device_id,
                metadata={"user_agent": user_agent} if user_agent else None,
            )
        )

    response = await call_next(request)

    if portal_state.ng_client.is_configured():
        global _last_activity_heartbeat_at
        now_mono = time.monotonic()
        if (
            now_mono - _last_activity_heartbeat_at >= 5.0
            and not req_path.startswith("/api/nexusguard/")
        ):
            _last_activity_heartbeat_at = now_mono
            await _dispatch_telemetry(portal_state.ng_client.send_heartbeat("ok"))
        if response.status_code in (401, 403) and req_path in PROTECTED_PORTAL_DATA_PATHS:
            await _dispatch_telemetry(
                portal_state.ng_client.report_security_event(
                    event_type="AUTHENTICATION_ANOMALY",
                    severity="HIGH" if response.status_code == 403 else "MEDIUM",
                    source_ip=client_ip,
                    http_method=request.method,
                    request_path=raw_request_path,
                    status_code=response.status_code,
                    detection_reason=f"Unauthorized HTTP {response.status_code} access attempt on {req_path}",
                    device_id=device_id,
                    metadata={"user_agent": user_agent} if user_agent else None,
                )
            )
        elif req_path == "/api/portal/login" and response.status_code == 401:
            now_ts = time.time()
            recent = [t for t in portal_state.failed_login_attempts.get(client_ip, []) if now_ts - t <= 60.0]
            recent.append(now_ts)
            portal_state.failed_login_attempts[client_ip] = recent
            if len(recent) >= 5:
                portal_state.failed_login_attempts[client_ip] = []
                await _dispatch_telemetry(
                    portal_state.ng_client.report_security_event(
                        event_type="AUTHENTICATION_ANOMALY",
                        severity="HIGH",
                        source_ip=client_ip,
                        http_method=request.method,
                        request_path=raw_request_path,
                        status_code=401,
                        detection_reason=f"Repeated login brute-force attempt detected from {client_ip}",
                        device_id=device_id,
                        metadata={"user_agent": user_agent} if user_agent else None,
                    )
                )

    return response


class _PrefixNormalizerMiddleware:
    """Restore original request paths after Vercel '/api/index' rewrites and strip mount prefixes."""

    def __init__(self, asgi_app, prefixes=("/demo", "/employee-portal")):
        self.asgi_app = asgi_app
        custom = os.getenv("PORTAL_BASE_PATH", "").strip().rstrip("/")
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


app.add_middleware(_PrefixNormalizerMiddleware)


class LoginRequest(BaseModel):
    email: str
    password: str
    device_id: Optional[str] = None


class DeviceHeartbeatRequest(BaseModel):
    device_id: str
    device_name: Optional[str] = None


class LabSessionRequest(BaseModel):
    site_domain: str
    source_ip: Optional[str] = None
    label: str = "security-lab-console"


class ScenarioExecuteRequest(BaseModel):
    scenario_id: str
    site_domain: str
    device_session_id: Optional[str] = None
    source_ip: Optional[str] = None
    authorized_by: str = "security-lab-console"
    decoy_only: bool = True


class ContainmentEnforceRequest(BaseModel):
    site_domain: str
    source_ip: Optional[str] = None
    device_session_id: Optional[str] = None
    reason: str = "NexusGuard verified containment"


class ContainmentVerifyRequest(BaseModel):
    site_domain: str
    source_ip: Optional[str] = None
    device_session_id: Optional[str] = None


class UnblockRequest(BaseModel):
    site_domain: str
    ip_address: str


class ResetAttackDataRequest(BaseModel):
    site_domain: str


def _require_portal_session(request: Request) -> Dict[str, Any]:
    _ensure_databases_initialized()
    token = request.cookies.get("portal_session")
    ip = _client_ip(request)
    valid, reason, sess = validate_session_or_device(
        session_token=token,
        source_ip=ip,
        state_path=AUTH_STATE_DB_PATH,
    )
    if not valid or not sess:
        status_code = 403 if "blocked" in reason.lower() or "revoked" in reason.lower() else 401
        raise HTTPException(status_code=status_code, detail=reason)
    return sess


# ---------------------------------------------------------------------------
# Normal Authorized Employee Portal Flows (zero attack/testing UI or copy)
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def portal_home():
    return HTMLResponse(content=EMPLOYEE_PORTAL_HTML)


@app.get("/health")
@app.get("/api/health")
def portal_health():
    return {
        "status": "ok",
        "service": "Northstar Employee Portal",
        "nexusguard_configured": portal_state.ng_client.is_configured(),
        "integration_version": "2.0.0",
    }


@app.get("/.well-known/nexusguard-verification.txt", include_in_schema=False)
def nexusguard_domain_verification():
    token = os.getenv("NEXUSGUARD_VERIFICATION_TOKEN", "").strip()
    if not token or token.startswith("<") or ">" in token or "your_" in token.lower():
        raise HTTPException(status_code=404, detail="Verification token not configured.")
    return PlainTextResponse(f"nexusguard-verify={token}\n")


def _assert_ip_not_blocked(ip: str) -> None:
    from portal_db import get_state_conn
    conn = get_state_conn(AUTH_STATE_DB_PATH)
    try:
        blk = conn.execute(
            "SELECT reason FROM portal_blocked_ips WHERE ip_address = ?", (ip,)
        ).fetchone()
        if blk:
            raise HTTPException(
                status_code=403,
                detail=f"Access blocked for IP {ip}: {blk['reason']}",
            )
    finally:
        conn.close()


@app.post("/api/portal/login")
async def portal_login(payload: LoginRequest, request: Request, response: Response):
    _ensure_databases_initialized()
    observed_ip, ip_type = _resolve_portal_client_ip(request)
    if observed_ip:
        _assert_ip_not_blocked(observed_ip)
    user = authenticate_portal_user(payload.email, payload.password, state_path=AUTH_STATE_DB_PATH)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    device_id = _sanitize_device_id(payload.device_id or request.headers.get("x-device-id"))
    sess = create_portal_session(
        user_email=user["email"],
        role=user["role"],
        source_ip=observed_ip or "unavailable",
        is_lab_session=False,
        state_path=AUTH_STATE_DB_PATH,
    )
    if device_id and portal_state.ng_client.is_configured():
        await _dispatch_telemetry(
            portal_state.ng_client.register_device(
                device_id=device_id,
                observed_ip=observed_ip,
                user_agent=request.headers.get("user-agent"),
                device_name=f"Employee Portal ({user['email']})",
                registration_source="employee_portal",
            )
        )

    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto") == "https"
        or os.getenv("ENVIRONMENT", "").strip().lower() == "production"
        or bool(os.getenv("VERCEL"))
    )
    response.set_cookie(
        key="portal_session",
        value=sess["session_token"],
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )
    return {
        "user": user,
        "device_session_id": sess["device_session_id"],
        "device_id": device_id,
        "observed_ip": observed_ip,
        "ip_type": ip_type,
    }


@app.post("/api/portal/logout")
def portal_logout(request: Request, response: Response):
    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto") == "https"
        or os.getenv("ENVIRONMENT", "").strip().lower() == "production"
        or bool(os.getenv("VERCEL"))
    )
    response.delete_cookie(
        "portal_session",
        path="/",
        httponly=True,
        samesite="lax",
        secure=is_https,
    )
    return {"status": "signed_out"}


@app.get("/api/portal/me")
def portal_me(request: Request):
    sess = _require_portal_session(request)
    observed_ip, ip_type = _resolve_portal_client_ip(request)
    device_id = _sanitize_device_id(request.headers.get("x-device-id"))
    return {
        "email": sess["user_email"],
        "role": sess["role"],
        "device_session_id": sess["device_session_id"],
        "device_id": device_id,
        "observed_ip": observed_ip,
        "ip_type": ip_type,
    }


@app.post("/api/portal/device-heartbeat")
async def portal_device_heartbeat(payload: DeviceHeartbeatRequest, request: Request):
    sess = _require_portal_session(request)
    device_id = _sanitize_device_id(payload.device_id or request.headers.get("x-device-id"))
    if not device_id:
        raise HTTPException(status_code=422, detail="Valid UUID device_id is required.")
    observed_ip, ip_type = _resolve_portal_client_ip(request)
    forwarded = False
    if portal_state.ng_client.is_configured():
        await _dispatch_telemetry(
            portal_state.ng_client.send_device_heartbeat(
                device_id=device_id,
                observed_ip=observed_ip,
                user_agent=request.headers.get("user-agent"),
                device_name=payload.device_name or f"Employee Portal ({sess['user_email']})",
                registration_source="employee_portal",
            )
        )
        forwarded = True
    return {
        "status": "ok",
        "device_id": device_id,
        "observed_ip": observed_ip,
        "ip_type": ip_type,
        "heartbeat_forwarded": forwarded,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/portal/employees")
def get_employees(request: Request):
    sess = _require_portal_session(request)
    records = list_authorized_employees(
        viewer_role=sess["role"],
        viewer_email=sess["user_email"],
        db_path=REAL_DB_PATH,
    )
    return {"items": records, "viewer_role": sess["role"]}


@app.get("/api/portal/departments")
def get_departments(request: Request):
    _require_portal_session(request)
    conn = get_real_readonly_conn(REAL_DB_PATH)
    try:
        rows = conn.execute(
            "SELECT id, code, name, cost_center, location FROM departments ORDER BY id"
        ).fetchall()
        return {"items": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/portal/payroll")
def get_payroll_runs(request: Request):
    sess = _require_portal_session(request)
    if sess["role"] != "hr_admin":
        raise HTTPException(status_code=403, detail="HR Administrator role required for department payroll summaries.")
    conn = get_real_readonly_conn(REAL_DB_PATH)
    try:
        rows = conn.execute(
            """
            SELECT p.id, d.code AS department_code, d.name AS department_name,
                   p.period_label, p.total_disbursed_usd, e.full_name AS approved_by, p.status
            FROM payroll_runs p
            JOIN departments d ON d.id = p.department_id
            JOIN employees e ON e.id = p.approved_by_employee_id
            ORDER BY p.id
            """
        ).fetchall()
        return {"items": [dict(r) for r in rows]}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Authenticated NexusGuard & Security-Lab Console Endpoints (Server-to-Server)
# ---------------------------------------------------------------------------

@app.get("/api/nexusguard/capabilities")
async def get_capabilities(request: Request):
    _ensure_databases_initialized()
    await _verify_hmac_headers(request)
    return {
        "ready": True,
        "integration_version": "2.0.0",
        "auth_scheme": "hmac-sha256",
        "access_scope": "decoy-only",
        "os_shell_access": False,
        "site_domain": portal_state.ng_client.site_domain or "127.0.0.1",
        "scenarios": [
            {"id": sid, **meta} for sid, meta in FIXED_SCENARIOS.items()
        ],
        "containment_supported": True,
        "decoy_engine_ready": DECOY_DB_PATH.exists(),
    }


@app.post("/api/nexusguard/lab-session")
async def issue_lab_session(payload: LabSessionRequest, request: Request):
    _ensure_databases_initialized()
    await _verify_hmac_headers(request, payload.site_domain)
    ip = payload.source_ip or _client_ip(request)
    _assert_ip_not_blocked(ip)
    sess = create_portal_session(
        user_email=f"{payload.label}@lab-session.invalid",
        role="lab_operator",
        source_ip=ip,
        is_lab_session=True,
        state_path=AUTH_STATE_DB_PATH,
    )
    return {
        "device_session_id": sess["device_session_id"],
        "source_ip": ip,
        "created_at": sess["created_at"],
    }


@app.get("/api/nexusguard/decoy-inspect")
async def inspect_decoy_database(request: Request):
    """Return isolated nexusguard_decoy metadata and synthetic decoy rows only (never touches real DB)."""
    _ensure_databases_initialized()
    await _verify_hmac_headers(request)
    decoy_meta = introspect_decoy_metadata(decoy_db_path=DECOY_DB_PATH)
    sample_records = query_decoy_salary_records(decoy_db_path=DECOY_DB_PATH)
    tables_out = []
    for schema_grp in decoy_meta.get("schemas", []):
        for tbl in schema_grp.get("tables", []):
            tables_out.append(
                {
                    "schema": "nexusguard_decoy",
                    "table_name": tbl["table_name"],
                    "column_count": len(tbl.get("columns", [])),
                    "columns": [c["name"] for c in tbl.get("columns", [])],
                }
            )
    return {
        "accessible_database": "nexusguard_decoy",
        "decoy_only_enforced": True,
        "real_database_isolated": True,
        "engine": decoy_meta["engine"],
        "database_name": "nexusguard_decoy",
        "schema_fingerprint": decoy_meta["schema_fingerprint"],
        "tables": tables_out,
        "sample_records": sample_records[:5],
    }


async def _run_fixed_scenario(
    *,
    scenario_id: str,
    site_domain: str,
    source_ip: str,
    device_session_id: Optional[str],
    authorized_by: str,
    decoy_only: bool = True,
) -> Dict[str, Any]:
    if scenario_id not in FIXED_SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Scenario '{scenario_id}' is not in the fixed allowlist.")

    # Enforce active IP / session containment before processing any test scenario
    if device_session_id:
        valid, reason, _ = validate_session_or_device(
            device_session_id=device_session_id,
            source_ip=source_ip,
            state_path=AUTH_STATE_DB_PATH,
        )
        if not valid:
            raise HTTPException(status_code=403, detail=reason)
    else:
        # Even without a session, blocklisted IP is still denied
        from portal_db import get_state_conn
        conn = get_state_conn(AUTH_STATE_DB_PATH)
        try:
            blk = conn.execute(
                "SELECT reason FROM portal_blocked_ips WHERE ip_address = ?", (source_ip,)
            ).fetchone()
            if blk:
                raise HTTPException(status_code=403, detail=f"Application block active for IP {source_ip}: {blk['reason']}")
        finally:
            conn.close()

    await _sync_real_and_decoy_schemas(force=False)

    is_external_attack = (authorized_by == "external-attacker-console")
    is_auth_test = not is_external_attack

    if scenario_id == "low_discovery_probe":
        decoy_meta = introspect_decoy_metadata(decoy_db_path=DECOY_DB_PATH)
        decoy_tables = [t["table_name"] for s in decoy_meta["schemas"] for t in s["tables"]]
        ng_res = await portal_state.ng_client.report_security_event(
            event_type="SUSPICIOUS_QUERY",
            severity="LOW",
            source_ip=source_ip,
            http_method="GET",
            request_path="/api/portal/departments",
            status_code=200,
            schema_name="nexusguard_decoy",
            table_name="departments",
            device_session_id=device_session_id,
            detection_reason=(
                f"External reconnaissance probe against catalog endpoints on {site_domain}."
                if is_external_attack
                else f"[AUTHORIZED LAB SCENARIO: LOW][DECOY] Controlled route & decoy catalog discovery initiated by {authorized_by}."
            ),
            payload_snippet="GET /api/portal/departments (endpoint discovery)",
            metadata={
                "is_authorized_test": is_auth_test,
                "attack_generated": True,
                "is_decoy": True,
                "scenario_id": scenario_id,
                "schema_kind": "decoy",
                "database": "nexusguard_decoy",
            },
        )
        return {
            "status": "executed",
            "scenario_id": scenario_id,
            "severity": "LOW",
            "authorized_test": is_auth_test,
            "is_decoy": True,
            "accessible_database": "nexusguard_decoy",
            "device_session_id": device_session_id,
            "source_ip": source_ip,
            "result_kind": "metadata_discovery",
            "metadata": {"tables": decoy_tables},
            "nexusguard_delivery": ng_res,
        }

    if scenario_id == "high_repeated_schema_access":
        decoy_meta = introspect_decoy_metadata(decoy_db_path=DECOY_DB_PATH)
        tables = [t["table_name"] for s in decoy_meta["schemas"] for t in s["tables"]]
        ng_res = await portal_state.ng_client.report_security_event(
            event_type="SCHEMA_ENUMERATION",
            severity="HIGH",
            source_ip=source_ip,
            http_method="POST",
            request_path="/api/portal/employees/schema",
            status_code=403,
            schema_name="nexusguard_decoy",
            table_name="employees",
            device_session_id=device_session_id,
            detection_reason=(
                f"Repeated unauthorized schema-metadata enumeration burst (3 probes in 2s) detected on {site_domain}."
                if is_external_attack
                else f"[AUTHORIZED LAB SCENARIO: HIGH][DECOY] Repeated unauthorized schema-metadata inspection burst (3 probes in 2s) on {site_domain} routed to nexusguard_decoy."
            ),
            payload_snippet="SELECT name FROM sqlite_master WHERE type='table' [BURST x3]",
            metadata={
                "is_authorized_test": is_auth_test,
                "attack_generated": True,
                "is_decoy": True,
                "scenario_id": scenario_id,
                "schema_kind": "decoy",
                "database": "nexusguard_decoy",
            },
        )
        return {
            "status": "executed",
            "scenario_id": scenario_id,
            "severity": "HIGH",
            "authorized_test": is_auth_test,
            "is_decoy": True,
            "accessible_database": "nexusguard_decoy",
            "device_session_id": device_session_id,
            "source_ip": source_ip,
            "result_kind": "schema_metadata",
            "metadata": {
                "engine": decoy_meta["engine"],
                "tables_probed": tables,
                "schemas": decoy_meta["schemas"],
            },
            "nexusguard_delivery": ng_res,
        }

    if scenario_id == "critical_decoy_salary_access":
        # Routed strictly to isolated employee_decoy.db — real employee_portal.db is NOT queried!
        decoy_rows = query_decoy_salary_records(decoy_db_path=DECOY_DB_PATH)
        counter = increment_decoy_counter(state_path=AUTH_STATE_DB_PATH)
        ng_res = await portal_state.ng_client.report_security_event(
            event_type="DECOY_ACCESS",
            severity="CRITICAL",
            source_ip=source_ip,
            http_method="POST",
            request_path="/api/portal/salaries/export",
            status_code=200,
            schema_name="nexusguard_decoy",
            table_name="salaries",
            device_session_id=device_session_id,
            detection_reason=(
                f"Unauthorized bulk salary table exfiltration attempt intercepted by decoy trap on {site_domain} (hit #{counter})."
                if is_external_attack
                else f"[AUTHORIZED LAB SCENARIO: CRITICAL][DECOY] Unauthorized salary lookup routed to isolated decoy DB (interaction #{counter})."
            ),
            payload_snippet="SELECT employee_code, full_name, base_salary_usd, bonus_usd FROM salaries;",
            metadata={
                "is_authorized_test": is_auth_test,
                "attack_generated": True,
                "is_decoy": True,
                "scenario_id": scenario_id,
                "schema_kind": "decoy",
                "decoy_interaction_count": counter,
            },
        )
        return {
            "status": "executed",
            "scenario_id": scenario_id,
            "severity": "CRITICAL",
            "authorized_test": is_auth_test,
            "is_decoy": True,
            "device_session_id": device_session_id,
            "source_ip": source_ip,
            "result_kind": "query_rows",
            "records": decoy_rows,
            "nexusguard_delivery": ng_res,
        }

    # critical_schema_enumeration -> isolated decoy schema metadata ONLY when decoy_only=True
    target_meta = (
        introspect_decoy_metadata(decoy_db_path=DECOY_DB_PATH)
        if decoy_only
        else scan_real_database_metadata(sqlite_path=REAL_DB_PATH)
    )
    affected_schema = "nexusguard_decoy" if decoy_only else "main"
    schema_kind = "decoy" if decoy_only else "real"
    tables = [t["table_name"] for s in target_meta["schemas"] for t in s["tables"]]
    ng_res = await portal_state.ng_client.report_security_event(
        event_type="SCHEMA_ENUMERATION",
        severity="CRITICAL",
        source_ip=source_ip,
        http_method="POST",
        request_path="/api/portal/admin/schema-dump",
        status_code=200,
        schema_name=affected_schema,
        table_name="salaries",
        device_session_id=device_session_id,
        detection_reason=(
            f"Critical system-catalog schema enumeration attack intercepted on {site_domain}."
            if is_external_attack
            else (
                f"[AUTHORIZED LAB SCENARIO: CRITICAL][DECOY] System-catalog schema enumeration triggered against {site_domain} (routed to nexusguard_decoy)."
                if decoy_only
                else f"[AUTHORIZED LAB SCENARIO: CRITICAL] System-catalog schema enumeration triggered against {site_domain} (metadata only)."
            )
        ),
        payload_snippet="SELECT name, sql FROM sqlite_master WHERE type='table';",
        metadata={
            "is_authorized_test": is_auth_test,
            "attack_generated": True,
            "is_decoy": decoy_only,
            "scenario_id": scenario_id,
            "schema_kind": schema_kind,
            "database": affected_schema,
            "tables_discovered_count": len(tables),
        },
    )
    return {
        "status": "executed",
        "scenario_id": scenario_id,
        "severity": "CRITICAL",
        "authorized_test": is_auth_test,
        "is_decoy": decoy_only,
        "accessible_database": affected_schema,
        "engine": target_meta["engine"],
        "tables_inspected": tables,
        "schemas": target_meta["schemas"],
        "affected_schema": affected_schema,
        "affected_table": "salaries",
        "device_session_id": device_session_id,
        "source_ip": source_ip,
        "result_kind": "schema_dump",
        "nexusguard_delivery": ng_res,
    }


@app.post("/api/nexusguard/scenarios/execute")
async def execute_scenario_endpoint(payload: ScenarioExecuteRequest, request: Request):
    _ensure_databases_initialized()
    await _verify_hmac_headers(request, payload.site_domain)
    ip = payload.source_ip or _client_ip(request)
    return await _run_fixed_scenario(
        scenario_id=payload.scenario_id,
        site_domain=payload.site_domain,
        source_ip=ip,
        device_session_id=payload.device_session_id,
        authorized_by=payload.authorized_by,
        decoy_only=payload.decoy_only,
    )


@app.post("/api/nexusguard/test/schema-enumeration")
async def legacy_phase1_schema_enum_endpoint(request: Request):
    """Phase 1 compatibility endpoint delegating to critical_schema_enumeration."""
    await _verify_hmac_headers(request)
    body = await request.json() if await request.body() else {}
    return await _run_fixed_scenario(
        scenario_id="critical_schema_enumeration",
        site_domain=body.get("site_domain") or request.headers.get("x-nexusguard-site-domain", ""),
        source_ip=_client_ip(request),
        device_session_id=body.get("device_session_id"),
        authorized_by=body.get("authorized_by", "workspace-admin"),
        decoy_only=False,
    )


@app.post("/api/nexusguard/containment/enforce")
async def enforce_target_containment(payload: ContainmentEnforceRequest, request: Request):
    await _verify_hmac_headers(request, payload.site_domain)
    return enforce_containment(
        source_ip=payload.source_ip,
        device_session_id=payload.device_session_id,
        reason=payload.reason,
        is_test_block=True,
        state_path=AUTH_STATE_DB_PATH,
    )


@app.post("/api/nexusguard/containment/verify")
async def verify_target_containment(payload: ContainmentVerifyRequest, request: Request):
    await _verify_hmac_headers(request, payload.site_domain)
    # Probe whether the revoked session or blocked IP would still be rejected by portal auth guard
    valid, reason, _ = validate_session_or_device(
        device_session_id=payload.device_session_id,
        source_ip=payload.source_ip,
        state_path=AUTH_STATE_DB_PATH,
    )
    followup_rejected = not valid
    return {
        "verified": followup_rejected,
        "followup_rejected": followup_rejected,
        "reason": reason,
        "scope": "application_level",
    }


@app.post("/api/nexusguard/containment/unblock")
async def unblock_target_ip(payload: UnblockRequest, request: Request):
    await _verify_hmac_headers(request, payload.site_domain)
    removed = unblock_source_ip(payload.ip_address, state_path=AUTH_STATE_DB_PATH)
    return {"unblocked": removed, "ip_address": payload.ip_address}


@app.post("/api/nexusguard/reset-attack-data")
async def reset_target_attack_data(payload: ResetAttackDataRequest, request: Request):
    await _verify_hmac_headers(request, payload.site_domain)
    summary = reset_attack_state_only(state_path=AUTH_STATE_DB_PATH)
    return {
        "status": "reset",
        "site_domain": payload.site_domain,
        **summary,
        "preserved_employee_database": True,
    }


EMPLOYEE_PORTAL_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Northstar Employee &amp; Compensation Portal</title>
  <style>
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: #f4f6f9;
      color: #0f172a;
      line-height: 1.5;
    }
    header {
      background: #0f172a;
      color: #f8fafc;
      padding: 16px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 3px solid #2563eb;
    }
    .brand { font-weight: 700; font-size: 1.05rem; letter-spacing: -0.01em; }
    .sub { font-size: 0.78rem; color: #94a3b8; }
    .container { max-width: 1020px; margin: 28px auto; padding: 0 20px; }
    .card {
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 12px;
      padding: 24px;
      box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
      margin-bottom: 20px;
    }
    h1, h2 { margin: 0 0 8px; font-weight: 600; }
    h2 { font-size: 1.05rem; color: #0f172a; }
    label { display: block; font-size: 0.82rem; font-weight: 500; color: #334155; margin-bottom: 4px; }
    input {
      width: 100%;
      padding: 9px 12px;
      border: 1px solid #cbd5e1;
      border-radius: 8px;
      font-size: 0.9rem;
      margin-bottom: 12px;
    }
    button {
      background: #2563eb;
      color: #ffffff;
      border: none;
      border-radius: 8px;
      padding: 9px 16px;
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
    }
    button.secondary {
      background: #e2e8f0;
      color: #0f172a;
    }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.87rem; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; }
    th { background: #f8fafc; color: #475569; font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      background: #dbeafe;
      color: #1e40af;
    }
    .muted { color: #64748b; font-size: 0.84rem; }
    .error { color: #b91c1c; font-size: 0.85rem; margin-top: 8px; }
    .hidden { display: none; }
    .row-between { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
  </style>
</head>
<body>
  <header>
    <div>
      <div class="brand">Northstar People Portal</div>
      <div class="sub">Internal Employee Directory &amp; Compensation System (Synthetic Demo Dataset)</div>
    </div>
    <div id="sessionControls" class="hidden">
      <span id="viewerBadge" class="badge"></span>
      <span id="clientIdentityBadge" class="badge" style="margin-left:6px;background:#eef2ff;color:#1e40af;"></span>
      <button type="button" class="secondary" onclick="signOut()">Sign out</button>
    </div>
  </header>

  <main class="container">
    <section id="loginView" class="card" style="max-width: 440px; margin: 40px auto;">
      <h2>Sign in to Employee Portal</h2>
      <p class="muted">Authorized employees and HR administrators may view directory and approved compensation data.</p>
      <form onsubmit="handleLogin(event)">
        <label for="email">Work Email</label>
        <input id="email" type="email" value="hr.manager@northstar-demo.invalid" required />
        <label for="password">Password</label>
        <input id="password" type="password" value="DemoHRPass!2026" required />
        <button type="submit">Sign in</button>
        <div id="loginError" class="error"></div>
      </form>
      <p class="muted" style="margin-top: 14px;">
        Demo accounts: <code>hr.manager@northstar-demo.invalid</code> (HR Admin) or <code>alex.chen@northstar-demo.invalid</code> (Employee).
      </p>
    </section>

    <section id="portalView" class="hidden">
      <div class="card">
        <div class="row-between">
          <div>
            <h2>Employee Directory &amp; Compensation</h2>
            <p class="muted" id="scopeNote"></p>
          </div>
          <button type="button" onclick="loadPortalData()">Refresh directory</button>
        </div>
        <table>
          <thead>
            <tr>
              <th>Code</th>
              <th>Name</th>
              <th>Title</th>
              <th>Department</th>
              <th>Pay Grade</th>
              <th>Base Salary</th>
              <th>Bonus</th>
            </tr>
          </thead>
          <tbody id="employeesBody"></tbody>
        </table>
      </div>

      <div id="payrollCard" class="card hidden">
        <h2>Department Payroll Runs</h2>
        <table>
          <thead>
            <tr>
              <th>Period</th>
              <th>Department</th>
              <th>Total Disbursed</th>
              <th>Approved By</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody id="payrollBody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <script>
    const PORTAL_BASE = (() => {
      const m = window.location.pathname.match(new RegExp('^/(demo|employee-portal)(?=/|$)'));
      return m ? m[0] : '';
    })();

    let heartbeatTimer = null;
    let authEpoch = 0;

    function ensureDeviceId() {
      const key = 'ng_emp_device_id';
      try {
        const existing = window.localStorage.getItem(key);
        if (existing && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(existing)) {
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
        try { window.localStorage.setItem(key, generated); } catch (_) {}
      }
      return generated || null;
    }

    async function sendDeviceHeartbeat() {
      const devId = ensureDeviceId();
      if (!devId) return;
      try {
        const res = await fetch(`${PORTAL_BASE}/api/portal/device-heartbeat`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Device-Id': devId,
          },
          body: JSON.stringify({ device_id: devId }),
        });
        if (res.ok) {
          const hb = await res.json().catch(() => null);
          if (hb) renderIdentityBadge(hb.observed_ip, hb.ip_type, devId);
        }
      } catch (_) {}
    }

    function renderIdentityBadge(ip, ipType, devId) {
      const el = document.getElementById('clientIdentityBadge');
      if (!el) return;
      const ipLabel = ip ? `${ip}${ipType && ipType !== 'unknown' ? ' (' + ipType + ')' : ''}` : 'IP unavailable';
      const shortDev = devId ? devId.slice(0, 8) + '...' : 'Device unavailable';
      el.title = `Browser Installation UUID: ${devId || 'unavailable'}`;
      el.textContent = `${ipLabel} · ID ${shortDev}`;
    }

    function fmtMoney(v) {
      if (v === null || v === undefined) return 'Restricted';
      return '$' + Number(v).toLocaleString();
    }

    async function handleLogin(e) {
      e.preventDefault();
      authEpoch += 1;
      document.getElementById('loginError').textContent = '';
      const email = document.getElementById('email').value;
      const password = document.getElementById('password').value;
      const devId = ensureDeviceId();
      const res = await fetch(`${PORTAL_BASE}/api/portal/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(devId ? { 'X-Device-Id': devId } : {}),
        },
        body: JSON.stringify({ email, password, device_id: devId })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        document.getElementById('loginError').textContent = err.detail || 'Authentication failed.';
        return;
      }
      await loadPortalData();
    }

    async function loadPortalData() {
      const myEpoch = authEpoch;
      const devId = ensureDeviceId();
      const hdrs = devId ? { 'X-Device-Id': devId } : {};
      const meRes = await fetch(`${PORTAL_BASE}/api/portal/me`, { headers: hdrs });
      if (myEpoch !== authEpoch) return;
      if (!meRes.ok) {
        if (heartbeatTimer) { clearInterval(heartbeatTimer); heartbeatTimer = null; }
        document.getElementById('loginView').classList.remove('hidden');
        document.getElementById('portalView').classList.add('hidden');
        document.getElementById('sessionControls').classList.add('hidden');
        return;
      }
      const me = await meRes.json();
      if (myEpoch !== authEpoch) return;
      document.getElementById('loginView').classList.add('hidden');
      document.getElementById('portalView').classList.remove('hidden');
      document.getElementById('sessionControls').classList.remove('hidden');
      document.getElementById('viewerBadge').textContent = `${me.email} (${me.role})`;
      renderIdentityBadge(me.observed_ip, me.ip_type, devId);
      if (!heartbeatTimer) {
        sendDeviceHeartbeat();
        heartbeatTimer = setInterval(() => {
          if (document.visibilityState === 'visible') sendDeviceHeartbeat();
        }, 45000);
      }
      document.getElementById('scopeNote').textContent =
        me.role === 'hr_admin'
          ? 'HR Administrator scope: full directory and authorized synthetic compensation view.'
          : 'Employee scope: directory view with restricted visibility to your own compensation only.';

      if (myEpoch !== authEpoch) return;
      const empRes = await fetch(`${PORTAL_BASE}/api/portal/employees`, { headers: hdrs });
      if (myEpoch !== authEpoch || !empRes.ok) return;
      const empData = await empRes.json();
      const tbody = document.getElementById('employeesBody');
      tbody.innerHTML = '';
      for (const item of (empData.items || [])) {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>${item.employee_code}</td>
          <td><strong>${item.full_name}</strong><br><span class="muted">${item.email}</span></td>
          <td>${item.title}</td>
          <td>${item.department_name} (${item.department_code})</td>
          <td>${item.pay_grade || 'Restricted'}</td>
          <td>${fmtMoney(item.base_salary_usd)}</td>
          <td>${fmtMoney(item.bonus_usd)}</td>
        `;
        tbody.appendChild(tr);
      }

      const payrollCard = document.getElementById('payrollCard');
      if (me.role === 'hr_admin') {
        if (myEpoch !== authEpoch) return;
        const payRes = await fetch(`${PORTAL_BASE}/api/portal/payroll`, { headers: hdrs });
        if (myEpoch !== authEpoch) return;
        if (payRes.ok) {
          const payData = await payRes.json();
          const pBody = document.getElementById('payrollBody');
          pBody.innerHTML = '';
          for (const run of (payData.items || [])) {
            const tr = document.createElement('tr');
            tr.innerHTML = `
              <td>${run.period_label}</td>
              <td>${run.department_name}</td>
              <td>${fmtMoney(run.total_disbursed_usd)}</td>
              <td>${run.approved_by}</td>
              <td><span class="badge">${run.status}</span></td>
            `;
            pBody.appendChild(tr);
          }
          payrollCard.classList.remove('hidden');
        }
      } else {
        payrollCard.classList.add('hidden');
      }
    }

    async function signOut() {
      authEpoch += 1;
      if (heartbeatTimer) { clearInterval(heartbeatTimer); heartbeatTimer = null; }
      await fetch(`${PORTAL_BASE}/api/portal/logout`, { method: 'POST' });
      await loadPortalData();
    }

    loadPortalData();
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    host = os.getenv("EMPLOYEE_PORTAL_HOST", "0.0.0.0" if os.getenv("PORT") else "127.0.0.1")
    port = int(os.getenv("PORT") or os.getenv("EMPLOYEE_PORTAL_PORT", "4000"))
    uvicorn.run(app, host=host, port=port)
