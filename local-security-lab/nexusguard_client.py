"""
Server-side NexusGuard integration client for the Local Security Lab.
Reads NEXUSGUARD_API_KEY strictly from server environment variables.
Reports connection status and errors honestly without fabricating telemetry.
"""

from datetime import datetime, timezone
import hashlib
import hmac
import os
from typing import Any, Dict, Optional
import uuid
import httpx


class NexusGuardLabReporter:
    def __init__(self) -> None:
        self.last_status: str = "NexusGuard not connected"
        self.last_error: Optional[str] = None
        self.last_heartbeat_at: Optional[str] = None
        self.last_event_status: Optional[str] = None
        self.schema_scan_authorized: bool = False
        self.schema_scan_interval_seconds: int = int(
            os.getenv("NEXUSGUARD_SCHEMA_SCAN_INTERVAL_SECONDS", "300")
        )
        self.last_schema_fingerprint: Optional[str] = None
        self.last_schema_scan_at: Optional[str] = None
        self.last_schema_error: Optional[str] = None

    @property
    def api_key(self) -> str:
        return os.getenv("NEXUSGUARD_API_KEY", "").strip()

    @property
    def ingest_url(self) -> str:
        return os.getenv("NEXUSGUARD_INGEST_URL", "").strip().rstrip("/")

    @property
    def site_domain(self) -> str:
        return os.getenv("NEXUSGUARD_SITE_DOMAIN", "").strip()

    def is_configured(self) -> bool:
        return bool(
            self.api_key
            and self.ingest_url
            and self.api_key != "ng_live_replace_with_your_saved_key"
        )

    def status_summary(self) -> Dict[str, Any]:
        if not self.is_configured():
            return {
                "configured": False,
                "status": "NexusGuard not connected",
                "detail": "Set NEXUSGUARD_API_KEY and NEXUSGUARD_INGEST_URL in server environment variables.",
                "last_heartbeat_at": None,
                "last_error": None,
            }
        return {
            "configured": True,
            "status": self.last_status,
            "detail": self.last_error or "Server-side credentials configured.",
            "last_heartbeat_at": self.last_heartbeat_at,
            "last_error": self.last_error,
            "ingest_url": self.ingest_url,
            "site_domain": self.site_domain or None,
        }

    async def send_heartbeat(self, runtime_status: str = "ok") -> Dict[str, Any]:
        if not self.is_configured():
            self.last_status = "NexusGuard not connected"
            self.last_error = "Missing NEXUSGUARD_API_KEY or NEXUSGUARD_INGEST_URL."
            return {"ok": False, "status": self.last_status, "error": self.last_error}

        payload: Dict[str, Any] = {
            "runtime": "python-fastapi",
            "sdk_version": "lab-1.0.0",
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

            detail = resp.text[:240]
            self.last_status = "Connection error"
            self.last_error = f"Heartbeat rejected (HTTP {resp.status_code}): {detail}"
            return {"ok": False, "status": "Connection error", "error": self.last_error}
        except Exception as exc:
            self.last_status = "Connection error"
            self.last_error = f"Unable to reach NexusGuard: {exc}"
            return {"ok": False, "status": "Connection error", "error": self.last_error}

    def verify_test_signature(
        self,
        *,
        timestamp: str,
        nonce: str,
        signature: str,
        domain: str,
    ) -> bool:
        """Verify HMAC-SHA256 signature from NexusGuard backend using SHA256(NEXUSGUARD_API_KEY)."""
        if not self.is_configured() or not timestamp or not nonce or not signature:
            return False
        try:
            ts_int = int(timestamp)
        except ValueError:
            return False
        now_ts = int(datetime.now(timezone.utc).timestamp())
        if abs(now_ts - ts_int) > 120:
            return False
        if self.site_domain and domain.strip().lower() != self.site_domain.lower():
            return False

        key_hash = hashlib.sha256(self.api_key.encode("utf-8")).hexdigest()
        expected = hmac.new(
            key_hash.encode("utf-8"),
            f"{timestamp}.{nonce}.{domain}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, signature)

    async def report_schema_snapshot(self, snapshot: Dict[str, Any]) -> Dict[str, Any]:
        if not self.is_configured():
            return {"ok": False, "status": "NexusGuard not connected"}

        payload: Dict[str, Any] = {
            "status": "ok",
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
                self.last_schema_fingerprint = snapshot["schema_fingerprint"]
                self.last_schema_scan_at = snapshot["scanned_at"]
                self.last_schema_error = None
                return {"ok": True, "response": resp.json()}

            err = f"Schema ingest returned HTTP {resp.status_code}: {resp.text[:200]}"
            self.last_schema_error = err
            return {"ok": False, "error": err, "status_code": resp.status_code}
        except Exception as exc:
            err = f"Failed to send schema snapshot: {exc}"
            self.last_schema_error = err
            return {"ok": False, "error": err}

    async def report_schema_scan_failure(self, error_message: str) -> None:
        self.last_schema_error = error_message[:512]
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
                        "error": self.last_schema_error,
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
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self.is_configured():
            return {
                "accepted": False,
                "status": "NexusGuard not connected",
                "error": "NEXUSGUARD_API_KEY or NEXUSGUARD_INGEST_URL not configured.",
            }

        body: Dict[str, Any] = {
            "event_type": event_type,
            "severity": severity,
            "source_ip": source_ip,
            "http_method": http_method,
            "request_path": request_path[:512],
            "schema_name": schema_name,
            "table_name": table_name,
            "status_code": status_code,
            "detection_reason": detection_reason[:1000],
            "payload_snippet": payload_snippet[:4000] if payload_snippet else None,
            "idempotency_key": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": metadata,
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
                self.last_event_status = f"Accepted ({data.get('status', 'ingested')})"
                return {"accepted": True, "status": self.last_event_status, "response": data}

            err = f"NexusGuard rejected event (HTTP {resp.status_code})"
            self.last_event_status = err
            return {"accepted": False, "status": "Rejected", "error": err}
        except Exception as exc:
            err = f"Failed to send event to NexusGuard: {exc}"
            self.last_event_status = err
            return {"accepted": False, "status": "Connection error", "error": err}
