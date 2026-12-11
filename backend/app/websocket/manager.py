"""
WebSocket Connection Manager.
Manages authenticated SOC client connections with strict tenant and optional site isolation.
"""

import logging
from typing import Dict, Any, Optional, Tuple
from fastapi import WebSocket

from app.security_events.schemas import (
    SecurityEventResponse,
    WebSocketSecurityEventPayload,
)

logger = logging.getLogger("nexusguard.websocket")


class ConnectionManager:
    """
    Manages active WebSocket connections mapped to (tenant_id, optional site_id).
    Broadcasts security events only to clients authenticated for the matching tenant/site.
    """

    def __init__(self):
        # Backwards-compatible mapping: value is tenant_id (int | None) or stored alongside _site_scopes
        self.active_connections: Dict[WebSocket, Optional[int]] = {}
        self._site_scopes: Dict[WebSocket, Optional[int]] = {}
        self._user_sessions: Dict[WebSocket, Tuple[int, Optional[str]]] = {}

    async def connect(
        self,
        websocket: WebSocket,
        tenant_id: Optional[int] = None,
        site_id: Optional[int] = None,
        user_id: Optional[int] = None,
        session_id: Optional[str] = None,
    ) -> None:
        """Accept an incoming WebSocket connection and register its tenant, site, and session scope."""
        await websocket.accept()
        self.active_connections[websocket] = tenant_id
        self._site_scopes[websocket] = site_id
        if user_id is not None:
            self._user_sessions[websocket] = (user_id, session_id)
        logger.info(
            f"WebSocket client connected (tenant={tenant_id}, site={site_id}). "
            f"Total active connections: {len(self.active_connections)}"
        )

    def disconnect(self, websocket: WebSocket) -> None:
        """Unregister a disconnected client."""
        self.active_connections.pop(websocket, None)
        self._site_scopes.pop(websocket, None)
        self._user_sessions.pop(websocket, None)
        logger.info(f"WebSocket client disconnected. Total active connections: {len(self.active_connections)}")

    async def broadcast_json(
        self,
        data: Dict[str, Any],
        tenant_id: Optional[int] = None,
        site_id: Optional[int] = None,
    ) -> None:
        """
        Broadcast JSON dictionary to connected clients.
        When tenant_id / site_id are provided, restricts delivery to authorized sockets.
        """
        dead_connections = []
        for connection, conn_tenant_id in list(self.active_connections.items()):
            if tenant_id is not None and conn_tenant_id is not None and conn_tenant_id != tenant_id:
                continue
            conn_site_id = self._site_scopes.get(connection)
            if site_id is not None and conn_site_id is not None and conn_site_id != site_id:
                continue
            try:
                await connection.send_json(data)
            except Exception as exc:
                logger.warning(f"Failed to send alert to client, marking for cleanup: {exc}")
                dead_connections.append(connection)

        for dead in dead_connections:
            self.disconnect(dead)

    async def broadcast_security_event(
        self,
        event: SecurityEventResponse,
        tenant_id: Optional[int] = None,
        site_id: Optional[int] = None,
    ) -> None:
        """Broadcasts a normalized SecurityEvent to authorized tenant/site sockets."""
        payload = WebSocketSecurityEventPayload(
            type="security_event",
            event=event,
        )
        effective_site_id = site_id if site_id is not None else getattr(event, "site_id", None)
        await self.broadcast_json(
            payload.model_dump(mode="json"),
            tenant_id=tenant_id,
            site_id=effective_site_id,
        )

    async def close_site_connections(self, tenant_id: int, site_id: int) -> int:
        """Notify and close active WebSocket subscriptions scoped to a deleted site."""
        closed = 0
        for connection, conn_tenant_id in list(self.active_connections.items()):
            if conn_tenant_id != tenant_id:
                continue
            conn_site_id = self._site_scopes.get(connection)
            if conn_site_id is None or conn_site_id == site_id:
                try:
                    await connection.send_json({"type": "site_deleted", "site_id": site_id})
                except Exception:
                    pass
                if conn_site_id == site_id:
                    try:
                        await connection.close(code=1000, reason="Site deployment deleted")
                    except Exception:
                        pass
                    self.disconnect(connection)
                    closed += 1
        return closed

    async def close_user_sessions(
        self,
        user_id: int,
        *,
        keep_session_id: Optional[str] = None,
        reason: str = "superseded",
        detail: str = "Your account was signed in on another device. This session is no longer active.",
    ) -> int:
        """Notify and close active WebSocket connections for superseded or disabled user sessions."""
        closed = 0
        for connection, meta in list(self._user_sessions.items()):
            conn_user_id, conn_session_id = meta
            if conn_user_id != user_id:
                continue
            if keep_session_id and conn_session_id == keep_session_id:
                continue
            try:
                await connection.send_json({"type": "session_revoked", "reason": reason, "detail": detail})
            except Exception:
                pass
            try:
                await connection.close(code=1008, reason=reason[:120])
            except Exception:
                pass
            self.disconnect(connection)
            closed += 1
        return closed

    def get_active_count(self) -> int:
        return len(self.active_connections)


ws_manager = ConnectionManager()
