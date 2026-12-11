"""
WebSocket Router for Real-Time Threat Broadcasting.
Requires authenticated session cookie or Bearer token and scopes broadcasts by tenant.
"""

import logging
import re
from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect, status
from sqlalchemy.orm import Session

from app.auth.dependencies import authenticate_websocket_with_session
from app.auth.security import IS_PRODUCTION
from app.compat.database import get_db
from app.websocket.manager import ws_manager

logger = logging.getLogger("nexusguard.websocket.router")

router = APIRouter(tags=["WebSocket SOC Stream"])


def _is_valid_ws_origin(websocket: WebSocket) -> bool:
    origin = (websocket.headers.get("origin") or "").strip().rstrip("/")
    if not origin:
        # Non-browser clients / TestClient omit Origin; enforce Origin when browser-supplied
        return not IS_PRODUCTION
    allowed = getattr(websocket.app.state, "allowed_origins", []) or []
    if origin in allowed:
        return True
    origin_regex = getattr(websocket.app.state, "allowed_origin_regex", None)
    if origin_regex and re.fullmatch(origin_regex, origin):
        return True
    return False


@router.websocket("/ws")
@router.websocket("/ws/alerts")
@router.websocket("/ws/events")
async def alerts_websocket_endpoint(
    websocket: WebSocket,
    db: Session = Depends(get_db),
):
    """
    Authenticated WebSocket endpoint for real-time cyber deception alerts.
    Rejects unauthenticated connections with policy violation close code 1008.
    Supports optional ?site_id=<id> scope verified against the user's tenant.
    """
    if not _is_valid_ws_origin(websocket):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Origin not allowed")
        return

    auth_pair = authenticate_websocket_with_session(websocket, db)
    if not auth_pair:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication required")
        return
    user, session = auth_pair

    site_id_param = websocket.query_params.get("site_id")
    scoped_site_id = None
    if site_id_param:
        try:
            scoped_site_id = int(site_id_param)
        except ValueError:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid site_id")
            return
        from app.onboarding.models import MonitoredSite
        site = (
            db.query(MonitoredSite)
            .filter(MonitoredSite.id == scoped_site_id, MonitoredSite.tenant_id == user.tenant_id)
            .first()
        )
        if not site:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Unauthorized site scope")
            return

    await ws_manager.connect(
        websocket,
        tenant_id=user.tenant_id,
        site_id=scoped_site_id,
        user_id=user.id,
        session_id=session.id,
    )
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as exc:
        logger.warning(f"WebSocket client terminated with error: {exc}")
        ws_manager.disconnect(websocket)
