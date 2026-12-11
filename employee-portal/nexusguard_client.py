"""
Server-side NexusGuard client for the Employee Portal (Deployment Target 1).
Reads NEXUSGUARD_API_KEY strictly from server env vars. Never exposes secrets to browsers.
"""

from datetime import datetime, timezone
import asyncio
import hashlib
import hmac
import os
from typing import Any, Coroutine, Dict, Optional, Tuple
from urllib.parse import urlparse
import uuid
import httpx

DEFAULT_DECOY_PROBE_PATHS = frozenset({
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/phpmyadmin",
    "/admin/backup.sql",
})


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


def schedule_nonblocking_telemetry(coro: Coroutine[Any, Any, Any]) -> None:
    """Dispatch an async telemetry call without blocking request handling or leaking unhandled task errors."""
    try:
        task = asyncio.create_task(coro)
    except RuntimeError:
        coro.close()
        return

    def _consume_exception(done_task: asyncio.Task[Any]) -> None:
        if not done_task.cancelled():
            done_task.exception()

    task.add_done_callback(_consume_exception)


class EmployeePortalNexusGuardClient:
    def __init__(self) -> None:
        self.last_status: str = "NexusGuard not connected"
        self.last_error: Optional[str] = None
        self.last_heartbeat_at: Optional[str] = None
        self.schema_scan_authorized: bool = False
        self.schema_scan_interval_seconds: int = int(
            os.getenv("NEXUSGUARD_SCHEMA_SCAN_INTERVAL_SECONDS", "300")
        )
        self.last_real_fingerprint: Optional[str] = None
        self.last_decoy_fingerprint: Optional[str] = None

    @property
    def api_key(self) -> str:
        val = os.getenv("NEXUSGUARD_API_KEY", "").strip().strip('"').strip("'")
        if _is_placeholder(val) or not val.startswith("ng_live_"):
            return ""
        return val

    @property
    def ingest_url(self) -> str:
        for env_name in ("NEXUSGUARD_INGEST_URL", "NEXUSGUARD_API_BASE_URL", "NEXUSGUARD_BASE_URL"):
            val = os.getenv(env_name, "").strip().rstrip("/")
            if val and not _is_placeholder(val):
                return val
        is_prod = (
            os.getenv("ENVIRONMENT", "").strip().lower() == "production"
            or os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
            or os.getenv("VERCEL", "").strip().lower() in ("1", "true", "yes")
        )
        return "https://nexusguard-1.onrender.com" if is_prod else ""

    @property
    def site_domain(self) -> str:
        val = os.getenv("NEXUSGUARD_SITE_DOMAIN", "").strip().strip('"').strip("'")
        if _is_placeholder(val):
            return ""
        if "://" in val:
            parsed = urlparse(val)
            return (parsed.hostname or "").strip().lower()
        return val.split("/")[0].split(":")[0].strip().lower()

    def is_configured(self) -> bool:
        return bool(self.api_key and self.ingest_url)

    def _signing_secrets(self) -> list[str]:
        """Allowed HMAC signing secrets (SHA256(NEXUSGUARD_API_KEY), optional PREVIOUS key for rotation, optional LAB_CONSOLE_SHARED_SECRET)."""
        secrets_list: list[str] = []
        if self.api_key:
            secrets_list.append(hashlib.sha256(self.api_key.encode("utf-8")).hexdigest())
        prev_key = os.getenv("NEXUSGUARD_PREVIOUS_API_KEY", "").strip().strip('"').strip("'")
        if prev_key and not _is_placeholder(prev_key) and prev_key.startswith("ng_live_"):
            prev_digest = hashlib.sha256(prev_key.encode("utf-8")).hexdigest()
            if prev_digest not in secrets_list:
                secrets_list.append(prev_digest)
        lab_secret = os.getenv("LAB_CONSOLE_SHARED_SECRET", "").strip()
        if lab_secret and lab_secret not in secrets_list:
            secrets_list.append(lab_secret)
        return secrets_list

    @staticmethod
    def canonical_path(raw_path: str) -> str:
        path = urlparse(raw_path or "/").path or "/"
        for prefix in ("/demo", "/employee", "/api/index"):
            if path == prefix:
                path = "/"
                break
            if path.startswith(prefix + "/"):
                path = path[len(prefix):]
                break
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        return path

    def verify_signed_request_detailed(
        self,
        *,
        timestamp: str,
        nonce: str,
        signature: str,
        domain: str,
        method: str = "GET",
        path: str = "/",
        body: bytes = b"",
        sig_version: str = "v2",
    ) -> Tuple[bool, str, str]:
        """Verify canonical v2 HMAC-SHA256 signature and return (ok, error_code, detail_message)."""
        signing_secrets = self._signing_secrets()
        if not signing_secrets:
            return (
                False,
                "INTEGRATION_NOT_CONFIGURED",
                "Target integration credential (NEXUSGUARD_API_KEY) is not configured on this portal.",
            )
        clean_sig = (signature or "").strip().lower()
        clean_ts = (timestamp or "").strip()
        clean_nonce = (nonce or "").strip()
        if not clean_sig or not clean_ts or not clean_nonce:
            return (
                False,
                "MISSING_SIGNATURE",
                "Missing X-NexusGuard-Test-Signature, Timestamp, or Nonce header.",
            )
        clean_version = (sig_version or "v2").strip().lower()
        if clean_version != "v2" or not clean_ts.isdigit() or len(clean_sig) != 64:
            return (
                False,
                "INVALID_REQUEST_FORMAT",
                "Malformed HMAC authentication headers or unsupported signature format.",
            )
        try:
            int(clean_sig, 16)
        except ValueError:
            return (
                False,
                "INVALID_REQUEST_FORMAT",
                "Malformed hex signature format.",
            )
        ts_int = int(clean_ts)
        now_ts = int(datetime.now(timezone.utc).timestamp())
        if abs(now_ts - ts_int) > 120:
            return (
                False,
                "EXPIRED_TIMESTAMP",
                "Signed request timestamp expired.",
            )
        normalized_domain = (domain or "").strip().lower()
        if "://" in normalized_domain:
            normalized_domain = (urlparse(normalized_domain).hostname or "").strip().lower()
        if not normalized_domain:
            return (
                False,
                "INVALID_REQUEST_FORMAT",
                "Missing or invalid X-NexusGuard-Site-Domain header.",
            )
        if self.site_domain and normalized_domain != self.site_domain:
            return (
                False,
                "SITE_DOMAIN_MISMATCH",
                "Target site domain header does not match configured NEXUSGUARD_SITE_DOMAIN.",
            )

        norm_method = (method or "GET").strip().upper()
        norm_path = self.canonical_path(path)
        body_digest = hashlib.sha256(body or b"").hexdigest()
        msg = (
            f"{clean_ts}.{clean_nonce}.{normalized_domain}.{norm_method}.{norm_path}.{body_digest}"
        ).encode("utf-8")
        for secret in signing_secrets:
            expected = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, clean_sig):
                return (True, "OK", "Authenticated")
        return (
            False,
            "INVALID_SIGNATURE",
            "Invalid or expired signed request.",
        )

    def verify_signed_request(
        self,
        *,
        timestamp: str,
        nonce: str,
        signature: str,
        domain: str,
        method: str = "GET",
        path: str = "/",
        body: bytes = b"",
        sig_version: str = "v2",
    ) -> bool:
        """Verify HMAC-SHA256 signature from NexusGuard backend or authorized Attack Console."""
        ok, _, _ = self.verify_signed_request_detailed(
            timestamp=timestamp,
            nonce=nonce,
            signature=signature,
            domain=domain,
            method=method,
            path=path,
            body=body,
            sig_version=sig_version,
        )
        return ok

    async def send_heartbeat(self, runtime_status: str = "ok") -> Dict[str, Any]:
        if not self.is_configured():
            self.last_status = "NexusGuard not connected"
            self.last_error = "NEXUSGUARD_API_KEY or NEXUSGUARD_INGEST_URL not configured."
            return {"ok": False, "status": self.last_status, "error": self.last_error}

        payload: Dict[str, Any] = {
            "runtime": "python-fastapi",
            "sdk_version": "portal-2.0.0",
            "status": runtime_status,
        }
        if self.site_domain:
            payload["site_domain"] = self.site_domain

        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.post(
                    f"{self.ingest_url}/api/ingest/heartbeat",
                    headers={
                        "Content-Type": "application/json",
                        "X-NexusGuard-Key": self.api_key,
                    },
                    json=payload,
                )
            if resp.status_code == 200:
                body = resp.json()
                self.last_status = "Connected"
                self.last_error = None
                self.last_heartbeat_at = datetime.now(timezone.utc).isoformat()
                if "schema_scan_authorized" in body:
                    self.schema_scan_authorized = bool(body["schema_scan_authorized"])
                if "schema_scan_interval_seconds" in body and not os.getenv("NEXUSGUARD_SCHEMA_SCAN_INTERVAL_SECONDS"):
                    self.schema_scan_interval_seconds = int(body["schema_scan_interval_seconds"])
                return {"ok": True, "status": "Connected", "response": body}

            err = f"Heartbeat rejected (HTTP {resp.status_code})"
            self.last_status = "Connection error"
            self.last_error = err
            return {"ok": False, "status": "Connection error", "error": err}
        except Exception as exc:
            self.last_status = "Connection error"
            self.last_error = f"Unable to reach NexusGuard: {exc}"
            return {"ok": False, "status": "Connection error", "error": self.last_error}

    async def report_schema_snapshot(self, snapshot: Dict[str, Any], *, schema_kind: str = "real") -> Dict[str, Any]:
        if not self.is_configured():
            return {"ok": False, "status": "NexusGuard not connected"}

        payload: Dict[str, Any] = {
            "status": "ok",
            "schema_kind": schema_kind,
            "engine": snapshot["engine"],
            "database_name": snapshot["database_name"],
            "schema_fingerprint": snapshot["schema_fingerprint"],
            "scanned_at": snapshot["scanned_at"],
            "schemas": snapshot["schemas"],
        }
        if self.site_domain:
            payload["site_domain"] = self.site_domain

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.post(
                    f"{self.ingest_url}/api/ingest/schema",
                    headers={
                        "Content-Type": "application/json",
                        "X-NexusGuard-Key": self.api_key,
                    },
                    json=payload,
                )
            if resp.status_code == 200:
                if schema_kind == "decoy":
                    self.last_decoy_fingerprint = snapshot["schema_fingerprint"]
                else:
                    self.last_real_fingerprint = snapshot["schema_fingerprint"]
                return {"ok": True, "response": resp.json()}
            return {"ok": False, "status_code": resp.status_code, "error": resp.text[:240]}
        except Exception as exc:
            return {"ok": False, "error": f"Schema sync failed: {exc}"}

    async def report_schema_scan_failure(self, error_message: str) -> None:
        if not self.is_configured():
            return
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                await client.post(
                    f"{self.ingest_url}/api/ingest/schema",
                    headers={
                        "Content-Type": "application/json",
                        "X-NexusGuard-Key": self.api_key,
                    },
                    json={
                        "site_domain": self.site_domain or None,
                        "status": "failed",
                        "error": error_message[:512],
                    },
                )
        except Exception:
            pass

    async def report_security_event(
        self,
        *,
        event_type: str,
        severity: str,
        source_ip: str,
        http_method: str,
        request_path: str,
        status_code: int,
        detection_reason: str,
        payload_snippet: Optional[str] = None,
        schema_name: Optional[str] = None,
        table_name: Optional[str] = None,
        device_session_id: Optional[str] = None,
        device_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self.is_configured():
            return {"accepted": False, "status": "NexusGuard not connected"}

        merged_meta = dict(metadata or {})
        if device_session_id:
            merged_meta["device_session_id"] = device_session_id
        if device_id:
            merged_meta["device_id"] = device_id

        body: Dict[str, Any] = {
            "event_type": event_type,
            "severity": severity,
            "source_ip": source_ip,
            "http_method": http_method,
            "request_path": request_path[:512],
            "schema_name": schema_name,
            "table_name": table_name,
            "device_session_id": device_session_id,
            "device_id": device_id,
            "status_code": status_code,
            "detection_reason": detection_reason[:1000],
            "payload_snippet": payload_snippet[:4000] if payload_snippet else None,
            "idempotency_key": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": merged_meta,
        }
        if self.site_domain:
            body["site_domain"] = self.site_domain

        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.post(
                    f"{self.ingest_url}/api/ingest/events",
                    headers={
                        "Content-Type": "application/json",
                        "X-NexusGuard-Key": self.api_key,
                    },
                    json=body,
                )
            if resp.status_code in (200, 201):
                data = resp.json()
                return {"accepted": True, "status": "Accepted", "response": data}
            return {"accepted": False, "status": "Rejected", "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
        except Exception as exc:
            return {"accepted": False, "status": "Connection error", "error": str(exc)}

    async def _post_device_payload(self, endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.is_configured():
            return {"ok": False, "status": "NexusGuard not connected"}
        body = dict(payload)
        if self.site_domain:
            body["site_domain"] = self.site_domain
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.post(
                    f"{self.ingest_url}{endpoint}",
                    headers={
                        "Content-Type": "application/json",
                        "X-NexusGuard-Key": self.api_key,
                    },
                    json=body,
                )
            if resp.status_code in (200, 201):
                return {"ok": True, "response": resp.json()}
            return {"ok": False, "status": "Rejected", "error": f"HTTP {resp.status_code}"}
        except Exception as exc:
            return {"ok": False, "status": "Connection error", "error": str(exc)}

    async def register_device(
        self,
        *,
        device_id: str,
        observed_ip: Optional[str],
        user_agent: Optional[str],
        device_name: str = "Employee Portal Browser",
        device_type: str = "browser",
        registration_source: str = "browser_installation",
    ) -> Dict[str, Any]:
        return await self._post_device_payload(
            "/api/ingest/devices/register",
            {
                "device_id": device_id,
                "device_name": device_name,
                "client_ip": observed_ip,
                "user_agent": user_agent,
                "registration_source": "browser_installation" if registration_source not in ("browser_installation", "endpoint_agent", "target_service") else registration_source,
            },
        )

    async def send_device_heartbeat(
        self,
        *,
        device_id: str,
        observed_ip: Optional[str],
        user_agent: Optional[str],
        device_name: Optional[str] = None,
        registration_source: str = "browser_installation",
    ) -> Dict[str, Any]:
        return await self._post_device_payload(
            "/api/ingest/devices/heartbeat",
            {
                "device_id": device_id,
                "client_ip": observed_ip,
                "user_agent": user_agent,
            },
        )
