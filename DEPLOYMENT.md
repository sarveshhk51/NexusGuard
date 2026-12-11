# NexusGuard — Production Deployment Guide (Render + Vercel)

This guide covers end-to-end production deployment of the **NexusGuard** platform using **Render** for the central Python FastAPI backend (+ Background Worker & Managed PostgreSQL) and **Vercel** for the three independently deployed portals.

---

## 1. Repository & Branch Structure

| Branch | Directory / Scope | Target Platform | Purpose |
|---|---|---|---|
| `main` | Full monorepo + `DEPLOYMENT.md` | Integration | Stable integrated codebase containing all services |
| `backend` | `backend/` | **Render** (Web + Worker + Postgres) | Central Python FastAPI API, RBAC, DB adapters, WebSocket SOC stream |
| `main-portal` | `frontend/` | **Vercel** | Main SOC Dashboard (React 18 + TypeScript + Vite) |
| `employee-portal` | `employee-portal/` | **Vercel** | Target Site #1 (Python FastAPI employee directory + NexusGuard middleware) |
| `attack-console` | `attack-console/` | **Vercel** | BLACKSHELL Security-Lab Console (Python FastAPI server-proxied UI) |

Non-deployed directories kept on `main`:
- `integrations/`: Customer server-side integration SDKs (`express-middleware/nexusguard.js`, `python-fastapi/nexusguard_client.py`, `schema_scanner.py`).
- `local-security-lab/`: Intentionally vulnerable **localhost-only** sandbox (`127.0.0.1`). **Never deploy publicly.**

---

## 2. Hosting Branch & Root Directory Selection

| Hosted Service | Platform | Git Branch | Root Directory Setting |
|---|---|---|---|
| **NexusGuard Backend API** | Render Web Service | `backend` | `backend` |
| **NexusGuard Monitor Worker** | Render Background Worker | `backend` | `backend` |
| **NexusGuard PostgreSQL** | Render PostgreSQL | — | — |
| **Main SOC Dashboard** | Vercel Project #1 | `main-portal` | `frontend` |
| **Employee Portal** | Vercel Project #2 | `employee-portal` | `employee-portal` |
| **Attack Console** | Vercel Project #3 | `attack-console` | `attack-console` |

---

## 3. Render Backend Configuration (`backend` branch)

### Runtime & Build Commands
- **Runtime**: Python `3.12.8` (`backend/.python-version`), single PostgreSQL driver `psycopg[binary]>=3.2.0` (`postgresql+psycopg://`)
- **Build Command**:
  ```bash
  pip install -r requirements.txt
  ```
  *(Test packages `pytest` / `pytest-asyncio` live in `requirements-dev.txt` and are excluded from production builds.)*
- **Pre-Deploy / Migration Command**:
  ```bash
  python -m app.compat.migrate
  ```
- **Web Service Start Command**:
  ```bash
  uvicorn app.main:app --host 0.0.0.0 --port $PORT
  ```
- **Health Check Path**: `/health` (probes PostgreSQL with `SELECT 1`; returns HTTP `200` when healthy or `503` if DB is unreachable).

> You can also provision the Web Service, Background Worker, and PostgreSQL instance together via [render.yaml](render.yaml) or [backend/render.yaml](backend/render.yaml).

### Required Backend Environment Variables

See [`backend/.env.example`](backend/.env.example) for the complete template:

| Variable | Description | Example / Notes |
|---|---|---|
| `ENVIRONMENT` | Enables strict production defaults | `production` |
| `LOG_LEVEL` | Application log verbosity | `INFO` |
| `ENABLE_API_DOCS` | Expose Swagger/ReDoc in prod (`false` recommended) | `false` |
| `METADATA_DATABASE_URL` | Render PostgreSQL Internal/External connection URL (`DATABASE_URL` / `METADATA_DB_URL` also accepted; normalized to `postgresql+psycopg://`) | `fromDatabase` (placeholder hostnames rejected; no SQLite fallback in prod) |
| `DB_SSL_MODE` | PostgreSQL TLS requirement | `require` |
| `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` | SQLAlchemy pool tuning | `10` / `20` |
| `AUTH_SESSION_SECRET` | Server secret for HMAC-SHA256 session token hashing | 64+ char random value (`generateValue: true` on Render) |
| `AUTH_COOKIE_NAME` | Session cookie name | `nexusguard_session` |
| `AUTH_SESSION_TTL_MINUTES` | Session timeout in minutes | `480` |
| `AUTH_COOKIE_SECURE` | Require HTTPS for session cookies | `true` |
| `AUTH_COOKIE_SAMESITE` | Cross-origin cookie policy (`none` for Vercel ↔ Render) | `none` |
| `CORS_ORIGINS` | Exact comma-separated Vercel frontend origins (no `*`, no trailing `/`) | `https://nexusguard-main.vercel.app,https://nexusguard-employee.vercel.app,https://nexusguard-attack.vercel.app` |
| `ALLOW_LOCAL_HTTP_ONBOARDING` | Block `http://` and raw IP site registration in production | `false` |
| `INGEST_RATE_LIMIT_PER_MIN` | Per-API-key ingest throttle | `120` |
| `ENABLE_IN_PROCESS_WORKER` | Disable in-API monitor loop when using dedicated worker | `false` |
| `NEXUSGUARD_BOOTSTRAP_ADMIN_EMAIL` | One-time first admin email (only runs when `nexusguard_users` is empty) | `admin@yourdomain.com` |
| `NEXUSGUARD_BOOTSTRAP_ADMIN_PASSWORD` | One-time initial admin password (min 10 chars) | Set securely in Render dashboard |

---

## 4. Background Worker Deployment (Render)

Continuous heartbeat-staleness (`Offline` / `Degraded`) evaluation and expired-session pruning are isolated in [`backend/app/worker.py`](backend/app/worker.py) so scaling Web Service instances never spawns duplicate loops.

- **Service Type**: Render Background Worker
- **Branch**: `backend` | **Root Directory**: `backend`
- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `python -m app.worker`
- **Environment Variables**: `ENVIRONMENT=production`, `LOG_LEVEL=INFO`, `WORKER_INTERVAL_SECONDS=30`, `METADATA_DATABASE_URL` (linked to the same Render PostgreSQL database).

---

## 5. Vercel Configuration for All Three Portals

> **Important Architectural Note:** Only `frontend/` (`main-portal`) is a static React/Vite SPA. Both `employee-portal/` and `attack-console/` are Python FastAPI web apps configured with Vercel's Python ASGI entrypoint (`vercel.json` → `api/index.py`), serving their own HTML/JS UI and communicating server-to-server with Render using `NEXUSGUARD_API_KEY`. Never expose `NEXUSGUARD_API_KEY` or DB credentials in `VITE_*` variables or HTML/JS.

### Portal 1: Main SOC Dashboard (`main-portal` → `frontend/`)
- **Framework Preset**: `Vite`
- **Install Command**: `npm ci`
- **Build Command**: `npm run build` (`tsc -b && vite build`)
- **Output Directory**: `dist`
- **SPA Routing**: Handled by [`frontend/vercel.json`](frontend/vercel.json) (`/(.*) -> /index.html` so nested route refreshes work cleanly).
- **Environment Variables** ([`frontend/.env.example`](frontend/.env.example)):
  - `VITE_API_BASE_URL` = `https://your-nexusguard-backend.onrender.com`
  - `VITE_WS_BASE_URL` *(optional)* = `wss://your-nexusguard-backend.onrender.com/ws` (auto-derived from `VITE_API_BASE_URL` when omitted)

### Portal 2: Employee Portal (`employee-portal` → `employee-portal/`)
- **Framework Preset**: `FastAPI` / `Other` (uses [`employee-portal/vercel.json`](employee-portal/vercel.json) + `api/index.py`)
- **Environment Variables** ([`employee-portal/.env.example`](employee-portal/.env.example)):
  - `ENVIRONMENT` = `production`
  - `NEXUSGUARD_INGEST_URL` = `https://your-nexusguard-backend.onrender.com`
  - `NEXUSGUARD_API_KEY` = `<api-key-generated-during-onboarding>`
  - `NEXUSGUARD_SITE_DOMAIN` = `your-employee-portal.vercel.app` (or custom domain)
  - `NEXUSGUARD_VERIFICATION_TOKEN` *(optional)* = Verification token for `/.well-known/nexusguard-verification.txt`
- **Serverless Caveat**: On Vercel (`VERCEL=1`), SQLite demo/state files reside in `/tmp/nexusguard-employee-portal` (ephemeral across cold starts) and continuous background loops are skipped; live HTTP requests emit throttled (`>= 5s`) non-blocking heartbeats to Render. For uninterrupted 20s idle heartbeats without traffic, host `employee-portal` on a persistent Python container/Render service.

### Portal 3: BLACKSHELL Attack Console (`attack-console` → `attack-console/`)
- **Framework Preset**: `FastAPI` / `Other` (uses [`attack-console/vercel.json`](attack-console/vercel.json) + `api/index.py`)
- **Environment Variables** ([`attack-console/.env.example`](attack-console/.env.example)):
  - `ENVIRONMENT` = `production`
  - `NEXUSGUARD_BACKEND_URL` = `https://your-nexusguard-backend.onrender.com`
  - `NEXUSGUARD_API_KEY` = `<same-site-api-key>`
  - `TARGET_PORTAL_URL` = `https://your-employee-portal.vercel.app`
  - `TARGET_SITE_DOMAIN` = `your-employee-portal.vercel.app`

---

## 6. Database Configuration & Persistence

- **Metadata Storage (Single Source of Truth)**: Render Managed PostgreSQL shared between **NexusGuard Web Service** and **NexusGuard Monitor Worker**. Stores tenants, users (3-tier RBAC: `admin`, `analyst`, `viewer`), sessions, monitored sites, API key hashes, events, alerts, blocked IPs, schema snapshots, and audit logs.
- **Target Database Adapters (`POSTGRES_TARGET_URL` / `MYSQL_TARGET_URL`)**: Configured via server-side environment variables only; SQLAlchemy enforces `pool_pre_ping=True`, configurable pool sizing, and `DB_SSL_MODE=require`. Target database ports should remain firewalled to allowlist only Render's outbound IPs rather than public `0.0.0.0/0` access.
- **Migrations**: Run `python -m app.compat.migrate` cleanly via Render's `preDeployCommand`; column migrations on PostgreSQL use `ADD COLUMN IF NOT EXISTS` for multi-worker concurrency safety.

---

## 7. CORS, WebSocket & Custom Domain Configuration

1. **CORS Configuration**: Set `CORS_ORIGINS` on Render to include the exact HTTPS origins of all deployed portals (comma-separated, no trailing slashes). Wildcard `*` is automatically rejected by NexusGuard when credentialed cookies are active.
2. **WebSocket Configuration**:
   - The frontend connects to `wss://<render-backend>/ws/events?site_id=<id>`.
   - `backend/app/websocket/router.py` validates both session auth **and** the browser `Origin` header against `CORS_ORIGINS` before accepting any socket in production.
3. **Custom Domains (Recommended for Cross-Browser Cookie Reliability)**:
   - Because `vercel.app` and `onrender.com` are on different root domains, privacy browsers with third-party cookie blocking (Safari ITP, Brave) may restrict cross-site `SameSite=None` cookies.
   - Bind custom subdomains under one root domain — e.g. `soc.yourdomain.com` (Vercel `main-portal`), `portal.yourdomain.com` (Vercel `employee-portal`), `lab.yourdomain.com` (Vercel `attack-console`), and `api.yourdomain.com` (Render `backend`) — and add all HTTPS origins to `CORS_ORIGINS`.

---

## 8. Post-Deployment Verification Checklist

1. **Backend Health**: `GET https://<render-backend>/health` returns `200` with `"status": "healthy"` and `"database": "connected"`.
2. **Admin Auth & RBAC**: Sign in at `main-portal` using the bootstrapped admin email/password, verify `GET /api/auth/users`, and confirm `viewer` / `analyst` accounts receive `HTTP 403` on admin-only routes.
3. **Domain Ownership & Onboarding**: Register `https://<employee-portal>` in NexusGuard, set `NEXUSGUARD_VERIFICATION_TOKEN` + `NEXUSGUARD_API_KEY` + `NEXUSGUARD_INGEST_URL` in Vercel `employee-portal`, verify domain (`/.well-known/nexusguard-verification.txt`), and confirm site status transitions to **`Online · Healthy`**.
4. **Live WebSocket & Containment Flow**: Confirm WebSocket status shows connected in header; open `attack-console`, attach `https://<employee-portal>`, trigger `critical_decoy_salary_access`, verify immediate `CRITICAL` alert popup on `main-portal`, click **Block IP & Revoke Session**, verify attacker gets HTTP `403`, unblock IP, and click **Mark as Healthy**.
