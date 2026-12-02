"""
NexusGuard Server-Side Python / FastAPI Integration Client.

Reads NEXUSGUARD_API_KEY and NEXUSGUARD_INGEST_URL from server environment variables.
Never expose NEXUSGUARD_API_KEY in browser-delivered HTML or client JavaScript.
"""

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional
import httpx


class NexusGuardClient:
    def __init__(
        self,
        *,
        ingest_url: Optional[str] = None,
        site_domain: Optional[str] = None,
        runtime: str = "python-fastapi",
    ) -> None:
        self.api_key = os.environ.get("NEXUSGUARD_API_KEY", "")
        self.base_url = (ingest_url or os.environ.get("NEXUSGUARD_INGEST_URL", "")).rstrip("/")
        self.site_domain = site_domain or os.environ.get("NEXUSGUARD_SITE_DOMAIN")
        self.runtime = runtime

    def _headers(self) -> Dict[str, str]:
        return {
            "Content-Type": "application/json",
            "X-NexusGuard-Key": self.api_key,
        }

    async def send_heartbeat(self, status: str = "ok") -> bool:
        if not self.api_key or not self.base_url:
            return False
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.post(
                    f"{self.base_url}/api/ingest/heartbeat",
                    headers=self._headers(),
                    json={
                        "site_domain": self.site_domain,
                        "runtime": self.runtime,
                        "sdk_version": "1.0.0",
                        "status": status,
                    },
                )
                return resp.status_code == 200
        except Exception:
            return False

    async def report_event(
        self,
        *,
        event_type: str,
        severity: str,
        source_ip: str,
        detection_reason: str,
        http_method: Optional[str] = None,
        request_path: Optional[str] = None,
        status_code: Optional[int] = None,
        payload_snippet: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        if not self.api_key or not self.base_url:
            return False
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.post(
                    f"{self.base_url}/api/ingest/events",
                    headers=self._headers(),
                    json={
                        "site_domain": self.site_domain,
                        "event_type": event_type,
                        "severity": severity,
                        "source_ip": source_ip,
                        "http_method": http_method,
                        "request_path": request_path,
                        "status_code": status_code,
                        "payload_snippet": payload_snippet,
                        "detection_reason": detection_reason,
                        "idempotency_key": str(uuid.uuid4()),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "metadata": metadata,
                    },
                )
                return resp.status_code in (200, 201)
        except Exception:
            return False
