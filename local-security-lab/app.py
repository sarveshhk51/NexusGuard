"""
NexusGuard Local Security Lab — Intentionally Vulnerable Target (LOCALHOST ONLY).

WARNING: This application contains deliberate security vulnerabilities for local
educational testing of NexusGuard telemetry. Bind ONLY to 127.0.0.1 and NEVER
expose it to the public internet or deploy it to a public host.
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
import re
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel
import uvicorn

from nexusguard_client import NexusGuardLabReporter
from reset_db import LAB_DB_PATH, get_lab_connection, reset_lab_database
from schema_scanner import scan_database_metadata

load_dotenv()

SQLI_PATTERN = re.compile(
    r"('|\-\-|;|/\*|\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|\binformation_schema\b|\bdrop\b\s+\btable\b)",
    re.IGNORECASE,
)


class LabState:
    def __init__(self) -> None:
        self.safe_mode: bool = False
        self.recent_events: List[Dict[str, Any]] = []
        self.reporter = NexusGuardLabReporter()


lab_state = LabState()


def _record_local_event(
    *,
    rule: str,
    severity: str,
    route: str,
    detail: str,
    nexusguard_result: Dict[str, Any],
) -> None:
    lab_state.recent_events.insert(
        0,
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "rule": rule,
            "severity": severity,
            "route": route,
            "detail": detail,
            "nexusguard_accepted": bool(nexusguard_result.get("accepted")),
            "nexusguard_status": nexusguard_result.get("status") or nexusguard_result.get("error"),
        },
    )
    lab_state.recent_events = lab_state.recent_events[:25]


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def _fetch_decoy_records() -> List[Dict[str, Any]]:
    conn = get_lab_connection()
    try:
        rows = conn.execute(
            "SELECT id, username, email, role, synthetic_secret_marker, note FROM decoy_admin_credentials"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


async def _run_local_schema_scan(*, force: bool = False) -> Dict[str, Any]:
    """Perform a short-lived read-only schema scan and push only if metadata changed."""
    try:
        snapshot = scan_database_metadata(
            sqlite_path=LAB_DB_PATH,
            database_url=os.getenv("LAB_READONLY_DATABASE_URL"),
        )
    except Exception as exc:
        await lab_state.reporter.report_schema_scan_failure(str(exc))
        return {"ok": False, "error": str(exc)}

    if not force and snapshot["schema_fingerprint"] == lab_state.reporter.last_schema_fingerprint:
        return {"ok": True, "changed": False, "fingerprint": snapshot["schema_fingerprint"]}

    res = await lab_state.reporter.report_schema_snapshot(snapshot)
    return {**res, "fingerprint": snapshot["schema_fingerprint"]}


async def _heartbeat_loop() -> None:
    backoff_seconds = 0
    while True:
        await asyncio.sleep(45)
        if lab_state.reporter.is_configured():
            await lab_state.reporter.send_heartbeat("ok")
            if lab_state.reporter.schema_scan_authorized:
                if backoff_seconds > 0:
                    backoff_seconds = max(0, backoff_seconds - 45)
                    continue
                scan_res = await _run_local_schema_scan(force=False)
                if not scan_res.get("ok"):
                    backoff_seconds = min(600, max(60, lab_state.reporter.schema_scan_interval_seconds))


@asynccontextmanager
async def lifespan(_: FastAPI):
    if not LAB_DB_PATH.exists():
        reset_lab_database(LAB_DB_PATH)
    if lab_state.reporter.is_configured():
        await lab_state.reporter.send_heartbeat("ok")
        if lab_state.reporter.schema_scan_authorized:
            await _run_local_schema_scan(force=False)
    hb_task = asyncio.create_task(_heartbeat_loop())
    try:
        yield
    finally:
        hb_task.cancel()
        try:
            await hb_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="Local Security Lab (Intentionally Vulnerable Target)",
    description="Isolated localhost-only target for testing NexusGuard telemetry.",
    version="1.0.0",
    lifespan=lifespan,
)


class SafeModeToggle(BaseModel):
    enabled: bool


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def lab_home():
    return HTMLResponse(content=LAB_HTML)


@app.get("/lab/status")
def get_lab_status():
    conn = get_lab_connection()
    try:
        counts = {
            "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "products": conn.execute("SELECT COUNT(*) FROM products").fetchone()[0],
            "orders": conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
            "decoy_admin_credentials": conn.execute(
                "SELECT COUNT(*) FROM decoy_admin_credentials"
            ).fetchone()[0],
        }
    finally:
        conn.close()

    return {
        "lab_mode": "Local Security Lab (127.0.0.1 only)",
        "safe_mode": lab_state.safe_mode,
        "counts": counts,
        "nexusguard": lab_state.reporter.status_summary(),
        "recent_events": lab_state.recent_events,
    }


@app.post("/lab/safe-mode")
def set_safe_mode(payload: SafeModeToggle):
    lab_state.safe_mode = payload.enabled
    return {"safe_mode": lab_state.safe_mode}


@app.post("/lab/reset")
def reset_lab():
    summary = reset_lab_database(LAB_DB_PATH)
    lab_state.safe_mode = False
    lab_state.recent_events = []
    return {"status": "reset_complete", "summary": summary}


@app.post("/lab/heartbeat")
async def trigger_manual_heartbeat():
    hb = await lab_state.reporter.send_heartbeat("ok")
    if hb.get("ok") and lab_state.reporter.schema_scan_authorized:
        await _run_local_schema_scan(force=True)
    return hb


@app.post("/lab/scan-schema")
async def trigger_manual_schema_scan():
    await lab_state.reporter.send_heartbeat("ok")
    return await _run_local_schema_scan(force=True)


@app.post("/api/nexusguard/test/schema-enumeration")
async def authorized_schema_enumeration_test(request: Request):
    """
    Authenticated, read-only metadata test endpoint invoked by the NexusGuard backend.
    Performs ONLY catalog metadata inspection (no row data) and emits a CRITICAL
    SCHEMA_ENUMERATION event clearly labeled as an authorized demo test.
    """
    ts = request.headers.get("x-nexusguard-test-timestamp", "")
    nonce = request.headers.get("x-nexusguard-test-nonce", "")
    sig = request.headers.get("x-nexusguard-test-signature", "")
    domain = request.headers.get("x-nexusguard-site-domain", "")

    if not lab_state.reporter.verify_test_signature(
        timestamp=ts,
        nonce=nonce,
        signature=sig,
        domain=domain,
    ):
        raise HTTPException(status_code=401, detail="Invalid or expired NexusGuard test signature.")

    body = await request.json() if await request.body() else {}
    authorized_by = body.get("authorized_by", "workspace-admin")

    # Read-only metadata-only inspection (never queries table rows or secrets)
    snapshot = scan_database_metadata(
        sqlite_path=LAB_DB_PATH,
        database_url=os.getenv("LAB_READONLY_DATABASE_URL"),
    )
    all_tables = [
        f"{t['schema_name']}.{t['table_name']}"
        for s in snapshot["schemas"]
        for t in s["tables"]
    ]
    target_table = "decoy_admin_credentials"
    target_schema = "main"
    for s in snapshot["schemas"]:
        for t in s["tables"]:
            if "decoy" in t["table_name"] or "admin" in t["table_name"]:
                target_schema = t["schema_name"]
                target_table = t["table_name"]
                break

    reason = (
        f"[AUTHORIZED DEMO TEST] Read-only metadata schema enumeration detected across "
        f"{len(all_tables)} catalog tables (initiated by {authorized_by}); sensitive target: "
        f"{target_schema}.{target_table}."
    )
    ng_res = await lab_state.reporter.report_security_event(
        event_type="SCHEMA_ENUMERATION",
        severity="CRITICAL",
        source_ip=_client_ip(request),
        http_method="POST",
        request_path="/api/nexusguard/test/schema-enumeration",
        status_code=200,
        schema_name=target_schema,
        table_name=target_table,
        detection_reason=reason,
        payload_snippet="SELECT name FROM sqlite_master WHERE type='table' (metadata-only authorized test)",
        metadata={
            "is_authorized_test": True,
            "authorized_by": authorized_by,
            "tables_discovered_count": len(all_tables),
        },
    )
    _record_local_event(
        rule="AUTHORIZED_SCHEMA_ENUMERATION_TEST",
        severity="CRITICAL",
        route="/api/nexusguard/test/schema-enumeration",
        detail=f"Enumerated {len(all_tables)} metadata tables (authorized test)",
        nexusguard_result=ng_res,
    )

    return {
        "status": "executed",
        "authorized_test": True,
        "engine": snapshot["engine"],
        "tables_inspected": all_tables,
        "affected_schema": target_schema,
        "affected_table": target_table,
        "nexusguard_delivery": ng_res,
    }


@app.get("/api/products/search")
async def search_products(request: Request, q: str = Query(default="")):
    """
    Deliberately vulnerable search route when safe_mode=False.
    Detects SQLi test inputs and serves synthetic decoy records while reporting to NexusGuard.
    """
    query_text = q.strip()
    is_attack = bool(SQLI_PATTERN.search(query_text))

    if lab_state.safe_mode:
        conn = get_lab_connection()
        try:
            like = f"%{query_text}%"
            rows = conn.execute(
                "SELECT id, sku, name, category, price, stock FROM products WHERE name LIKE ? OR category LIKE ?",
                (like, like),
            ).fetchall()
            return {
                "safe_mode": True,
                "response_type": "normal",
                "results": [dict(r) for r in rows],
            }
        finally:
            conn.close()

    if is_attack:
        decoy_rows = _fetch_decoy_records()
        ng_res = await lab_state.reporter.report_security_event(
            event_type="DECOY_ACCESS",
            severity="CRITICAL",
            source_ip=_client_ip(request),
            http_method=request.method,
            request_path=str(request.url.path) + (f"?q={query_text}" if query_text else ""),
            status_code=200,
            detection_reason=f"Lab Rule 1 (SQLi probe): suspicious pattern matched in /api/products/search ({query_text[:80]})",
            payload_snippet=f"GET /api/products/search?q={query_text}",
        )
        _record_local_event(
            rule="SQLI_SEARCH_DECOY",
            severity="CRITICAL",
            route="/api/products/search",
            detail=f"Input '{query_text}' triggered decoy response",
            nexusguard_result=ng_res,
        )
        return {
            "safe_mode": False,
            "response_type": "decoy_response",
            "warning": "Test attack detected by lab rule; synthetic decoy records returned.",
            "results": decoy_rows,
            "nexusguard_delivery": ng_res,
        }

    # Intentionally unparameterized read on benign input when safe_mode=False
    conn = get_lab_connection()
    try:
        sql = f"SELECT id, sku, name, category, price, stock FROM products WHERE name LIKE '%{query_text}%' OR category LIKE '%{query_text}%'"
        rows = conn.execute(sql).fetchall()
        return {
            "safe_mode": False,
            "response_type": "normal",
            "results": [dict(r) for r in rows],
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Lab query error: {exc}")
    finally:
        conn.close()


@app.get("/api/records/lookup")
async def lookup_record(
    request: Request,
    table: str = Query(default="products"),
    id: str = Query(default="1"),
):
    """
    Deliberately exposed record lookup demonstrating unvalidated table/id access.
    Access to decoy_admin_credentials or injection triggers NexusGuard DECOY_ACCESS telemetry.
    """
    clean_table = table.strip().lower()
    clean_id = id.strip()

    if lab_state.safe_mode:
        if clean_table not in ("products", "orders") or not clean_id.isdigit():
            raise HTTPException(
                status_code=403,
                detail="Safe mode restricts lookup to products or orders with numeric IDs.",
            )
        conn = get_lab_connection()
        try:
            row = conn.execute(
                f"SELECT * FROM {clean_table} WHERE id = ?",
                (int(clean_id),),
            ).fetchone()
            return {
                "safe_mode": True,
                "response_type": "normal",
                "record": dict(row) if row else None,
            }
        finally:
            conn.close()

    is_decoy_table = "decoy" in clean_table or "admin" in clean_table or "credential" in clean_table
    is_sqli = bool(SQLI_PATTERN.search(clean_id)) or bool(SQLI_PATTERN.search(clean_table))

    if is_decoy_table or is_sqli:
        decoy_rows = _fetch_decoy_records()
        ng_res = await lab_state.reporter.report_security_event(
            event_type="DECOY_ACCESS",
            severity="CRITICAL",
            source_ip=_client_ip(request),
            http_method=request.method,
            request_path=f"/api/records/lookup?table={clean_table}&id={clean_id}",
            status_code=200,
            detection_reason=f"Lab Rule 2 (Exposed decoy lookup): attempted access to table='{clean_table}', id='{clean_id}'",
            payload_snippet=f"SELECT * FROM {clean_table} WHERE id = {clean_id}",
        )
        _record_local_event(
            rule="EXPOSED_DECOY_LOOKUP",
            severity="CRITICAL",
            route="/api/records/lookup",
            detail=f"table={clean_table}, id={clean_id}",
            nexusguard_result=ng_res,
        )
        return {
            "safe_mode": False,
            "response_type": "decoy_response",
            "warning": "Decoy table probe detected; synthetic decoy records returned.",
            "records": decoy_rows,
            "nexusguard_delivery": ng_res,
        }

    if clean_table not in ("users", "products", "orders"):
        raise HTTPException(status_code=404, detail="Unknown lab table.")

    conn = get_lab_connection()
    try:
        row = conn.execute(f"SELECT * FROM {clean_table} WHERE id = {int(clean_id)}").fetchone()
        return {
            "safe_mode": False,
            "response_type": "normal",
            "record": dict(row) if row else None,
        }
    except ValueError:
        raise HTTPException(status_code=400, detail="ID must be numeric for normal lookup.")
    finally:
        conn.close()


@app.get("/.env", include_in_schema=False)
@app.get("/.git/config", include_in_schema=False)
@app.get("/wp-login.php", include_in_schema=False)
@app.get("/phpmyadmin", include_in_schema=False)
@app.get("/admin/backup.sql", include_in_schema=False)
async def honeypot_probe_paths(request: Request):
    """Honeypot trap endpoints that return synthetic decoy content and alert NexusGuard."""
    path = request.url.path
    ng_res = await lab_state.reporter.report_security_event(
        event_type="DECOY_ACCESS",
        severity="CRITICAL",
        source_ip=_client_ip(request),
        http_method=request.method,
        request_path=path,
        status_code=200,
        detection_reason=f"Lab Rule 3 (Honeypot route probe): unauthorized access attempt on {path}",
        payload_snippet=f"{request.method} {path}",
    )
    _record_local_event(
        rule="HONEYPOT_ROUTE",
        severity="CRITICAL",
        route=path,
        detail=f"Probed decoy path {path}",
        nexusguard_result=ng_res,
    )

    if path == "/.env":
        return PlainTextResponse(
            "# SYNTHETIC DECOY LAB ENV — NOT REAL SECRETS\n"
            "DECOY_DB_HOST=fake-db.example.invalid\n"
            "DECOY_ADMIN_TOKEN=FAKE_DECOY_ENV_TOKEN_NOT_REAL\n",
            headers={"X-Lab-Decoy": "true"},
        )
    if path == "/.git/config":
        return PlainTextResponse(
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://decoy.example.invalid/lab/repo.git\n",
            headers={"X-Lab-Decoy": "true"},
        )
    if path == "/admin/backup.sql":
        return PlainTextResponse(
            "-- SYNTHETIC DECOY SQL DUMP — NOT REAL DATA\n"
            "INSERT INTO decoy_admin_credentials VALUES (1, 'decoy_sysadmin_01', 'decoy-admin-01@example.invalid', 'FAKE_DECOY_HASH');\n",
            headers={"X-Lab-Decoy": "true"},
        )
    return JSONResponse(
        {
            "response_type": "decoy_response",
            "message": "Synthetic decoy admin portal stub",
            "nexusguard_delivery": ng_res,
        }
    )


LAB_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Local Security Lab — NexusGuard Target</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090e1a;
      --surface: #111827;
      --elevated: #172033;
      --border: #263248;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --blue: #3b82f6;
      --emerald: #10b981;
      --amber: #f59e0b;
      --red: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .banner {
      background: rgba(127, 29, 29, 0.35);
      border-bottom: 1px solid rgba(239, 68, 68, 0.5);
      color: #fecaca;
      padding: 10px 20px;
      font-size: 13px;
      text-align: center;
      font-weight: 600;
    }
    .container {
      max-width: 1040px;
      margin: 0 auto;
      padding: 24px 16px 48px;
      display: grid;
      gap: 20px;
    }
    .header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--elevated);
    }
    .badge-amber { border-color: rgba(245, 158, 11, 0.5); color: #fde68a; background: rgba(120, 53, 15, 0.4); }
    .badge-green { border-color: rgba(16, 185, 129, 0.5); color: #a7f3d0; background: rgba(6, 78, 59, 0.4); }
    .badge-red { border-color: rgba(239, 68, 68, 0.5); color: #fecaca; background: rgba(127, 29, 29, 0.4); }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 16px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    h1 { margin: 0; font-size: 22px; }
    h2 { margin: 0; font-size: 16px; }
    p { margin: 0; color: var(--muted); font-size: 13px; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    input[type="text"] {
      flex: 1;
      min-width: 180px;
      padding: 8px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 13px;
    }
    button {
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--elevated);
      color: var(--text);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
    }
    button:hover { border-color: #475569; }
    button.primary { background: #2563eb; border-color: #3b82f6; color: #fff; }
    button.danger { background: rgba(185, 28, 28, 0.45); border-color: rgba(239, 68, 68, 0.6); color: #fecaca; }
    pre {
      margin: 0;
      padding: 12px;
      border-radius: 8px;
      background: #050811;
      border: 1px solid var(--border);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px;
      overflow-x: auto;
      max-height: 280px;
      color: #e2e8f0;
    }
    .event-item {
      padding: 10px 12px;
      border-radius: 8px;
      background: var(--bg);
      border: 1px solid var(--border);
      font-size: 12px;
      display: flex;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
    }
  </style>
</head>
<body>
  <div class="banner">
    LOCAL SECURITY LAB — INTENTIONALLY VULNERABLE TARGET. BIND TO 127.0.0.1 ONLY. DO NOT DEPLOY PUBLICLY.
  </div>

  <main class="container">
    <div class="header">
      <div>
        <div class="row" style="margin-bottom:6px;">
          <span class="badge badge-amber">Local Security Lab</span>
          <span id="safe-mode-badge" class="badge">Safe Mode: OFF</span>
          <span id="ng-badge" class="badge">Checking NexusGuard...</span>
        </div>
        <h1>Demo Shop &amp; Decoy Lab</h1>
        <p>Controlled local website using synthetic SQLite records and server-side NexusGuard telemetry.</p>
      </div>
      <div class="row">
        <button id="toggle-safe-btn" type="button">Toggle Safe Mode</button>
        <button id="hb-btn" type="button">Send Heartbeat</button>
        <button id="reset-btn" type="button" class="danger">Reset Lab Database</button>
      </div>
    </div>

    <div class="grid">
      <section class="card">
        <h2>1. Product Search (Unsafe Filter Demo)</h2>
        <p>Benign searches return synthetic products. SQLi test inputs trigger a decoy response and alert NexusGuard (unless Safe Mode is ON).</p>
        <div class="row">
          <input id="search-input" type="text" value="Hardware" aria-label="Product search query" />
          <button id="search-btn" type="button" class="primary">Search</button>
          <button id="sqli-btn" type="button" class="danger">Test SQLi Probe</button>
        </div>
      </section>

      <section class="card">
        <h2>2. Record Lookup &amp; Honeypot Paths</h2>
        <p>Test normal product lookup vs. exposed <code>decoy_admin_credentials</code> lookup or honeypot routes.</p>
        <div class="row">
          <button id="benign-lookup-btn" type="button">Lookup Product #1</button>
          <button id="decoy-lookup-btn" type="button" class="danger">Probe Decoy Admin Table</button>
          <button id="env-probe-btn" type="button" class="danger">Probe /.env Honeypot</button>
        </div>
      </section>
    </div>

    <section class="card">
      <h2>Last Lab Response</h2>
      <pre id="response-output">Run a benign request or test attack above to inspect the lab response.</pre>
    </section>

    <section class="card">
      <div class="row" style="justify-content:space-between;">
        <h2>Lab Telemetry &amp; NexusGuard Delivery Log</h2>
        <span id="db-counts" style="font-size:12px;color:var(--muted);">Loading counts...</span>
      </div>
      <div id="events-log" style="display:grid;gap:8px;">
        <p>No lab detection events triggered yet.</p>
      </div>
    </section>
  </main>

  <script>
    async function refreshStatus() {
      try {
        const res = await fetch('/lab/status');
        const data = await res.json();

        const safeBadge = document.getElementById('safe-mode-badge');
        safeBadge.textContent = 'Safe Mode: ' + (data.safe_mode ? 'ON' : 'OFF');
        safeBadge.className = 'badge ' + (data.safe_mode ? 'badge-green' : 'badge-amber');

        const ngBadge = document.getElementById('ng-badge');
        const ngStatus = data.nexusguard?.status || 'NexusGuard not connected';
        ngBadge.textContent = 'NexusGuard: ' + ngStatus;
        ngBadge.className = 'badge ' + (ngStatus === 'Connected' ? 'badge-green' : 'badge-red');

        const c = data.counts || {};
        document.getElementById('db-counts').textContent =
          `Synthetic DB: ${c.users} users · ${c.products} products · ${c.orders} orders · ${c.decoy_admin_credentials} decoy rows`;

        const logEl = document.getElementById('events-log');
        if (!data.recent_events || data.recent_events.length === 0) {
          logEl.innerHTML = '<p>No lab detection events triggered yet.</p>';
        } else {
          logEl.innerHTML = data.recent_events.map((ev) => `
            <div class="event-item">
              <div><strong>${ev.rule}</strong> (${ev.severity}) — <code>${ev.route}</code>: ${ev.detail}</div>
              <div>NexusGuard: <strong>${ev.nexusguard_status}</strong></div>
            </div>
          `).join('');
        }
      } catch (e) {
        document.getElementById('ng-badge').textContent = 'Lab offline';
      }
    }

    async function callEndpoint(url, opts) {
      const res = await fetch(url, opts);
      const text = await res.text();
      try {
        document.getElementById('response-output').textContent = JSON.stringify(JSON.parse(text), null, 2);
      } catch {
        document.getElementById('response-output').textContent = text;
      }
      await refreshStatus();
    }

    document.getElementById('search-btn').onclick = () => {
      const q = encodeURIComponent(document.getElementById('search-input').value);
      callEndpoint('/api/products/search?q=' + q);
    };
    document.getElementById('sqli-btn').onclick = () => {
      const payload = "' OR 1=1 --";
      document.getElementById('search-input').value = payload;
      callEndpoint('/api/products/search?q=' + encodeURIComponent(payload));
    };
    document.getElementById('benign-lookup-btn').onclick = () => {
      callEndpoint('/api/records/lookup?table=products&id=1');
    };
    document.getElementById('decoy-lookup-btn').onclick = () => {
      callEndpoint('/api/records/lookup?table=decoy_admin_credentials&id=1');
    };
    document.getElementById('env-probe-btn').onclick = () => {
      callEndpoint('/.env');
    };
    document.getElementById('toggle-safe-btn').onclick = async () => {
      const current = document.getElementById('safe-mode-badge').textContent.includes('ON');
      await callEndpoint('/lab/safe-mode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !current }),
      });
    };
    document.getElementById('hb-btn').onclick = () => callEndpoint('/lab/heartbeat', { method: 'POST' });
    document.getElementById('reset-btn').onclick = () => callEndpoint('/lab/reset', { method: 'POST' });

    refreshStatus();
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    bind_host = os.getenv("LAB_HOST", "127.0.0.1").strip()
    if bind_host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(
            f"Refusing to bind Local Security Lab to non-loopback address '{bind_host}'. Use 127.0.0.1 only."
        )
    port = int(os.getenv("LAB_PORT", "4000"))
    uvicorn.run("app:app", host=bind_host, port=port, reload=False)
