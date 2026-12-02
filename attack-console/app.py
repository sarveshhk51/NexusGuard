"""
NexusGuard Security-Lab Attack Console — Standalone Deployment Target 2.

Executes ONLY fixed, allowlisted test scenarios against the preconfigured
authorized demo target (`TARGET_PORTAL_URL` / `TARGET_SITE_DOMAIN`).
No arbitrary host, URL, SQL, or shell command inputs are accepted.
Signing credentials remain strictly server-side.
"""

from datetime import datetime, timezone
import hashlib
import hmac
import os
import secrets
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
import httpx
import uvicorn

load_dotenv()

FIXED_SCENARIO_CATALOG: List[Dict[str, str]] = [
    {
        "id": "low_discovery_probe",
        "severity": "LOW",
        "label": "Controlled API Discovery Probe",
        "command_preview": "ng-lab probe --scenario low_discovery_probe --scope metadata",
        "description": "Sends a bounded discovery request that logs a LOW severity event in NexusGuard.",
    },
    {
        "id": "high_repeated_schema_access",
        "severity": "HIGH",
        "label": "Repeated Schema-Metadata Access",
        "command_preview": "ng-lab probe --scenario high_repeated_schema_access --burst 3",
        "description": "Triggers repeated unauthorized catalog-metadata probes (HIGH severity; zero rows returned).",
    },
    {
        "id": "critical_decoy_salary_access",
        "severity": "CRITICAL",
        "label": "Confirmed Decoy Salary Access",
        "command_preview": "ng-lab decoy-probe --scenario critical_decoy_salary_access --table salaries",
        "description": "Executes a controlled compensation lookup routed exclusively to NexusGuard's isolated decoy database.",
    },
    {
        "id": "critical_schema_enumeration",
        "severity": "CRITICAL",
        "label": "Critical Schema Enumeration (Metadata Only)",
        "command_preview": "ng-lab enum --scenario critical_schema_enumeration --metadata-only",
        "description": "Performs read-only schema enumeration returning catalog structure only (triggers CRITICAL alert).",
    },
]
ALLOWED_SCENARIO_IDS = {item["id"] for item in FIXED_SCENARIO_CATALOG}


class ConsoleState:
    def __init__(self) -> None:
        self.active_device_session_id: Optional[str] = None
        self.active_source_ip: str = "198.51.100.77"  # Dedicated RFC 5737 test-net IP for demo lab trace


console_state = ConsoleState()


def _target_url() -> str:
    configured = os.getenv("TARGET_PORTAL_URL", "").strip().rstrip("/")
    if configured:
        return configured
    if os.getenv("VERCEL"):
        return ""
    return "http://127.0.0.1:4000"


def _target_domain() -> str:
    return os.getenv("TARGET_SITE_DOMAIN", "moneyarchive.vercel.app").strip()


def _signing_secret() -> str:
    explicit = os.getenv("LAB_CONSOLE_SHARED_SECRET", "").strip()
    if explicit:
        return explicit
    api_key = os.getenv("NEXUSGUARD_API_KEY", "").strip()
    if api_key and api_key != "ng_live_replace_with_your_saved_key":
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    return ""


def _signed_headers(domain: str) -> Dict[str, str]:
    secret = _signing_secret()
    if not secret:
        raise HTTPException(
            status_code=503,
            detail="Lab console server signing secret (NEXUSGUARD_API_KEY or LAB_CONSOLE_SHARED_SECRET) is not configured.",
        )
    ts = str(int(datetime.now(timezone.utc).timestamp()))
    nonce = secrets.token_urlsafe(16)
    msg = f"{ts}.{nonce}.{domain}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-NexusGuard-Test-Timestamp": ts,
        "X-NexusGuard-Test-Nonce": nonce,
        "X-NexusGuard-Test-Signature": sig,
        "X-NexusGuard-Site-Domain": domain,
    }


app = FastAPI(
    title="NexusGuard Security-Lab Attack Console",
    description="Isolated, lab-only fixed-scenario runner targeting the verified demo portal.",
    version="2.0.0",
)


class _ConsolePrefixMiddleware:
    """Allow this service to run at '/' or under a mounted Vercel path prefix (e.g. '/attack-console')."""

    def __init__(self, asgi_app, prefixes=("/attack-console", "/lab", "/console")):
        self.asgi_app = asgi_app
        custom = os.getenv("ATTACK_CONSOLE_BASE_PATH", "").strip().rstrip("/")
        self.prefixes = tuple(dict.fromkeys(([custom] if custom else []) + list(prefixes)))

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = scope.get("path", "")
            for prefix in self.prefixes:
                if path == prefix or path.startswith(f"{prefix}/"):
                    scope = dict(scope)
                    scope["path"] = path[len(prefix):] or "/"
                    scope["root_path"] = prefix
                    break
        await self.asgi_app(scope, receive, send)


app.add_middleware(_ConsolePrefixMiddleware)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def console_home():
    return HTMLResponse(content=CONSOLE_HTML)


@app.get("/health")
def console_health():
    return {"status": "ok", "service": "Security-Lab Attack Console (Lab-Only)"}


@app.get("/api/console/target-status")
async def get_target_status(request: Request):
    target_url = _target_url()
    domain = _target_domain()
    secret = _signing_secret()
    active_sess = console_state.active_device_session_id or request.cookies.get("ng_lab_session")

    base_info = {
        "target_url": target_url,
        "target_domain": domain,
        "device_session_id": active_sess,
        "source_ip": console_state.active_source_ip,
        "scenarios": FIXED_SCENARIO_CATALOG,
    }

    if not secret or not target_url:
        return {
            **base_info,
            "target_ready": False,
            "supported_scenarios": [],
            "reason": (
                "TARGET_PORTAL_URL binding is not configured."
                if not target_url
                else "Server signing credentials are not configured on the Attack Console."
            ),
        }

    try:
        headers = _signed_headers(domain)
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            resp = await client.get(f"{target_url}/api/nexusguard/capabilities", headers=headers)
        if resp.status_code != 200:
            return {
                **base_info,
                "target_ready": False,
                "supported_scenarios": [],
                "reason": f"Target returned HTTP {resp.status_code} for scenario capabilities.",
            }
        data = resp.json()
        supported = [s["id"] for s in data.get("scenarios", []) if s.get("id") in ALLOWED_SCENARIO_IDS]
        return {
            **base_info,
            "target_ready": bool(data.get("ready")) and len(supported) > 0,
            "supported_scenarios": supported,
            "decoy_engine_ready": bool(data.get("decoy_engine_ready")),
            "reason": None,
        }
    except Exception as exc:
        return {
            **base_info,
            "target_ready": False,
            "supported_scenarios": [],
            "reason": f"Target unreachable: {exc}",
        }


@app.post("/api/console/session/new")
async def request_new_lab_session(request: Request, response: Response):
    """Explicitly acquire a fresh site-issued device_session_id from the target portal."""
    target_url = _target_url()
    domain = _target_domain()
    headers = _signed_headers(domain)
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{target_url}/api/nexusguard/lab-session",
                headers=headers,
                json={
                    "site_domain": domain,
                    "source_ip": console_state.active_source_ip,
                    "label": "security-lab-console",
                },
            )
        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Target declined lab session request (HTTP {resp.status_code}).",
            )
        body = resp.json()
        console_state.active_device_session_id = body["device_session_id"]
        response.set_cookie(
            key="ng_lab_session",
            value=body["device_session_id"],
            httponly=True,
            samesite="lax",
            secure=(request.url.scheme == "https" or bool(os.getenv("VERCEL"))),
            path="/",
        )
        return body
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Target portal unreachable: {exc}")


@app.post("/api/console/scenarios/{scenario_id}/run")
async def run_predefined_scenario(scenario_id: str, request: Request, response: Response):
    if scenario_id not in ALLOWED_SCENARIO_IDS:
        raise HTTPException(status_code=400, detail="Only predefined allowlisted scenarios are permitted.")

    target_url = _target_url()
    domain = _target_domain()

    active_sess = console_state.active_device_session_id or request.cookies.get("ng_lab_session")
    # Ensure we have a site-issued device_session_id for session revocation verification
    if not active_sess:
        created = await request_new_lab_session(request, response)
        active_sess = created["device_session_id"]

    scenario_meta = next(s for s in FIXED_SCENARIO_CATALOG if s["id"] == scenario_id)
    started_at = datetime.now(timezone.utc).isoformat()
    headers = _signed_headers(domain)

    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{target_url}/api/nexusguard/scenarios/execute",
                headers=headers,
                json={
                    "scenario_id": scenario_id,
                    "site_domain": domain,
                    "device_session_id": active_sess,
                    "source_ip": console_state.active_source_ip,
                    "authorized_by": "security-lab-console",
                },
            )
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Target unavailable: {exc}")

    if resp.status_code in (404, 405, 501):
        raise HTTPException(
            status_code=503,
            detail="Target has not implemented the required scenario endpoint (target not ready).",
        )

    body = resp.json() if resp.content else {}
    return {
        "started_at": started_at,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "http_status": resp.status_code,
        "blocked": resp.status_code in (401, 403),
        "scenario": scenario_meta,
        "target_domain": domain,
        "device_session_id": active_sess,
        "source_ip": console_state.active_source_ip,
        "response": body,
    }


CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NexusGuard Security-Lab Console (Authorized Demo Only)</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: #070b14;
      color: #e2e8f0;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    .warning-banner {
      background: linear-gradient(90deg, #451a03, #78350f);
      border-bottom: 1px solid #f59e0b;
      color: #fef3c7;
      padding: 10px 24px;
      font-size: 0.82rem;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .top-bar {
      background: #0b1120;
      border-bottom: 1px solid #1e293b;
      padding: 14px 24px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .title { font-weight: 700; font-size: 1.05rem; color: #f8fafc; }
    .target-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 5px 12px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      background: #0f172a;
      border: 1px solid #334155;
      color: #38bdf8;
    }
    .dot { width: 8px; height: 8px; border-radius: 999px; display: inline-block; }
    .dot.ok { background: #10b981; }
    .dot.err { background: #ef4444; }
    .workspace {
      flex: 1;
      display: grid;
      grid-template-columns: 340px 1fr;
      gap: 0;
      min-height: 0;
    }
    @media (max-width: 860px) {
      .workspace { grid-template-columns: 1fr; }
    }
    .menu-pane {
      background: #0b1120;
      border-right: 1px solid #1e293b;
      padding: 18px;
      overflow-y: auto;
    }
    .sev-heading {
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      margin: 16px 0 8px;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .sev-low { color: #94a3b8; }
    .sev-high { color: #fbbf24; }
    .sev-critical { color: #fb7185; }
    .scenario-btn {
      width: 100%;
      text-align: left;
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 10px;
      padding: 12px;
      margin-bottom: 10px;
      color: #f1f5f9;
      cursor: pointer;
      transition: border-color 0.15s, background 0.15s;
    }
    .scenario-btn:hover:not(:disabled) {
      border-color: #38bdf8;
      background: #131c31;
    }
    .scenario-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .scenario-title { font-size: 0.86rem; font-weight: 600; margin-bottom: 4px; }
    .scenario-desc { font-size: 0.75rem; color: #94a3b8; line-height: 1.4; }
    .terminal-pane {
      background: #030712;
      padding: 20px;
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
      border-bottom: 1px solid #1e293b;
    }
    .term-actions { display: flex; gap: 8px; flex-wrap: wrap; }
    .btn-sm {
      background: #111827;
      border: 1px solid #334155;
      color: #cbd5e1;
      border-radius: 7px;
      padding: 6px 11px;
      font-size: 0.76rem;
      cursor: pointer;
    }
    .btn-sm:hover { background: #1e293b; color: #fff; }
    .terminal-output {
      flex: 1;
      background: #050914;
      border: 1px solid #1e293b;
      border-radius: 10px;
      padding: 16px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      line-height: 1.55;
      overflow-y: auto;
      white-space: pre-wrap;
      color: #cbd5e1;
    }
    .log-cmd { color: #38bdf8; }
    .log-ok { color: #34d399; }
    .log-warn { color: #fbbf24; }
    .log-err { color: #fb7185; }
    .status-box {
      padding: 10px 12px;
      border-radius: 8px;
      background: #111827;
      border: 1px solid #1e293b;
      font-size: 0.76rem;
      color: #94a3b8;
      margin-bottom: 10px;
    }
  </style>
</head>
<body>
  <div class="warning-banner" role="alert">
    <strong>LAB-ONLY SECURITY CONSOLE — AUTHORIZED DEMO TARGET ONLY.</strong>
    <span>Fixed allowlisted scenarios only. No arbitrary commands, raw SQL, or external targets permitted.</span>
  </div>

  <div class="top-bar">
    <div>
      <div class="title">NexusGuard Security-Lab Attack Console</div>
      <div style="font-size: 0.78rem; color: #94a3b8;">Separate deployment simulating controlled threats against the verified demo Employee Portal</div>
    </div>
    <div id="targetBadge" class="target-pill">
      <span id="targetDot" class="dot"></span>
      <span id="targetLabel">Checking verified target…</span>
    </div>
  </div>

  <div class="workspace">
    <aside class="menu-pane" aria-label="Predefined security test scenarios">
      <div id="readinessNotice" class="status-box">Verifying target capabilities…</div>
      <div id="scenarioMenu"></div>
    </aside>

    <section class="terminal-pane" aria-label="Scenario execution terminal">
      <div class="terminal-header">
        <div style="font-family: ui-monospace, monospace; font-size: 0.8rem; color: #94a3b8;">
          Session: <span id="sessionLabel" style="color: #e2e8f0;">uninitialized</span>
          &nbsp;|&nbsp; Observed IP: <span id="ipLabel" style="color: #e2e8f0;">—</span>
        </div>
        <div class="term-actions">
          <button type="button" class="btn-sm" onclick="refreshTarget()">Check Target Readiness</button>
          <button type="button" class="btn-sm" onclick="newSession()">New Lab Session</button>
          <button type="button" class="btn-sm" onclick="clearTerminal()">Clear Output</button>
        </div>
      </div>

      <div id="terminal" class="terminal-output" aria-live="polite">Ready. Select a predefined Low, High, or Critical scenario from the left panel.</div>
    </section>
  </div>

  <script>
    const CONSOLE_BASE = (() => {
      const m = window.location.pathname.match(new RegExp('^/(attack-console|lab|console)(?=/|$)'));
      return m ? m[0] : '';
    })();
    let targetReady = false;
    let supportedIds = new Set();
    let scenarios = [];

    function appendLog(lines) {
      const term = document.getElementById('terminal');
      const block = document.createElement('div');
      block.style.marginBottom = '14px';
      block.style.paddingBottom = '12px';
      block.style.borderBottom = '1px dashed #1e293b';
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
      document.getElementById('terminal').textContent = 'Terminal cleared. Select a predefined scenario to run.';
    }

    async function refreshTarget() {
      const res = await fetch(`${CONSOLE_BASE}/api/console/target-status`);
      const data = await res.json();
      targetReady = Boolean(data.target_ready);
      supportedIds = new Set(data.supported_scenarios || []);
      scenarios = data.scenarios || [];

      document.getElementById('targetDot').className = 'dot ' + (targetReady ? 'ok' : 'err');
      document.getElementById('targetLabel').textContent = `${data.target_domain} (${data.target_url})`;
      document.getElementById('sessionLabel').textContent = data.device_session_id || 'issued on first run';
      document.getElementById('ipLabel').textContent = data.source_ip || '—';

      const notice = document.getElementById('readinessNotice');
      if (targetReady) {
        notice.innerHTML = `<span style="color:#34d399;font-weight:600;">Target ready.</span> Decoy engine isolated: ${data.decoy_engine_ready ? 'active' : 'initializing'}.`;
      } else {
        notice.innerHTML = `<span style="color:#fb7185;font-weight:600;">Target not ready:</span> ${data.reason || 'Capabilities endpoint unavailable.'}`;
      }

      renderMenu();
    }

    function renderMenu() {
      const menu = document.getElementById('scenarioMenu');
      menu.innerHTML = '';
      const groups = [
        { sev: 'LOW', label: 'Low Severity', cls: 'sev-low' },
        { sev: 'HIGH', label: 'High Severity', cls: 'sev-high' },
        { sev: 'CRITICAL', label: 'Critical Severity', cls: 'sev-critical' },
      ];
      for (const grp of groups) {
        const items = scenarios.filter(s => s.severity === grp.sev);
        if (!items.length) continue;
        const h = document.createElement('div');
        h.className = `sev-heading ${grp.cls}`;
        h.textContent = grp.label;
        menu.appendChild(h);

        for (const sc of items) {
          const enabled = targetReady && supportedIds.has(sc.id);
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'scenario-btn';
          btn.disabled = !enabled;
          btn.onclick = () => runScenario(sc.id);
          btn.innerHTML = `
            <div class="scenario-title">${sc.label}</div>
            <div class="scenario-desc">${sc.description}</div>
          `;
          menu.appendChild(btn);
        }
      }
    }

    async function newSession() {
      const res = await fetch(`${CONSOLE_BASE}/api/console/session/new`, { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        appendLog([{ cls: 'log-err', text: `[error] Could not start lab session: ${data.detail || res.status}` }]);
        return;
      }
      document.getElementById('sessionLabel').textContent = data.device_session_id;
      appendLog([{ cls: 'log-ok', text: `[session] Issued new target device session: ${data.device_session_id} (IP ${data.source_ip})` }]);
    }

    async function runScenario(id) {
      const sc = scenarios.find(s => s.id === id);
      appendLog([{ cls: 'log-cmd', text: `$ ${sc ? sc.command_preview : id}` }]);

      const res = await fetch(`${CONSOLE_BASE}/api/console/scenarios/${encodeURIComponent(id)}/run`, { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        appendLog([{ cls: 'log-err', text: `[unavailable] ${data.detail || 'Target returned error HTTP ' + res.status}` }]);
        return;
      }

      document.getElementById('sessionLabel').textContent = data.device_session_id || '—';
      const lines = [
        { cls: 'log-warn', text: `[target] ${data.target_domain} · device_session=${data.device_session_id} · http=${data.http_status}` }
      ];
      if (data.blocked) {
        lines.push({ cls: 'log-err', text: `[CONTAINMENT ENFORCED] Request rejected by target: ${data.response.detail || 'Access blocked'}` });
      } else {
        const ngAccepted = data.response?.nexusguard_delivery?.accepted;
        lines.push({
          cls: ngAccepted ? 'log-ok' : 'log-warn',
          text: `[telemetry] NexusGuard delivery: ${ngAccepted ? 'ACCEPTED (live event persisted)' : 'not delivered / offline'}`
        });
        lines.push({ cls: '', text: JSON.stringify(data.response, null, 2) });
      }
      appendLog(lines);
    }

    refreshTarget();
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    host = os.getenv("ATTACK_CONSOLE_HOST", "127.0.0.1")
    port = int(os.getenv("ATTACK_CONSOLE_PORT", "4005"))
    uvicorn.run(app, host=host, port=port)
