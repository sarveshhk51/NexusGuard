# NexusGuard — Backend API & Background Worker (Render Deployment)

Python FastAPI backend powering NexusGuard authentication, three-tier RBAC (`admin`, `analyst`, `viewer`), tenant-isolated website onboarding, ingestion, schema intelligence, deception DDL deployment, WebSocket SOC streaming, and dynamic IP containment.

---

## Architecture & Entrypoints

- **Web API ASGI App**: `app.main:app` ([app/main.py](app/main.py))
- **Central Infrastructure Config**: [app/compat/infrastructure.py](app/compat/infrastructure.py) (Render Service `srv-dce2fonavr4c738lsb40`, base URL `https://nexusguard-1.onrender.com`, outbound CIDR validation via `ipaddress`)
- **Background Monitor Worker**: `python -m app.worker` ([app/worker.py](app/worker.py))
- **Database Migration Runner**: `python -m app.compat.migrate` ([app/compat/migrate.py](app/compat/migrate.py))
- **Health Check Endpoints**: `GET /health` and `GET /api/health` (verifies database & Supabase `SELECT 1` without leaking secrets); admin diagnostics at `GET /api/system/infrastructure`

---

## Render Production Infrastructure & Outbound Networking

- **Render Service ID**: `srv-dce2fonavr4c738lsb40`
- **Production Base URL**: `https://nexusguard-1.onrender.com`
- **Database Provider**: External hosted Supabase PostgreSQL via IPv4 Supavisor Session Pooler (`sslmode=require`, `DB_POOL_SIZE=5`, `DB_MAX_OVERFLOW=5`)
- **Render Outbound Egress CIDRs (`RENDER_NETWORK_CIDRS`)**: `74.220.52.0/24,74.220.60.0/24` — Render Singapore shared outbound IPv4 ranges used when NexusGuard opens outgoing connections (e.g., to Supabase or external site verification targets). Never bind Uvicorn to these CIDRs (`uvicorn` must bind `0.0.0.0:$PORT`) and never restrict inbound end-user traffic to them. Keep `RENDER_API_KEY` strictly in Render server env vars if enabling live Render deploy status probes.

---

## Render Deployment Configuration

1. Push the `backend` branch to GitHub.
2. In Render, create a **Managed PostgreSQL** instance (`nexusguard-postgres`).
3. Create a **Web Service** from `backend` branch (`Root Directory`: `.` on the `backend` branch, or `backend` when deploying from `main`):
   - **Runtime**: Python `3.12.8` (`.python-version`) with single `psycopg[binary]` v3 PostgreSQL driver
   - **Build Command**: `pip install -r requirements.txt`
   - **Pre-Deploy Command**: `python -m app.compat.migrate`
   - **Start Command**: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path**: `/health` (returns `process: "ok"` and `database: "connected"` / `503` if DB unreachable)
4. Create a **Background Worker** from the same `backend` branch:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `python -m app.worker`
5. Set all required environment variables from [.env.example](.env.example).

> Note: Keep `ENABLE_IN_PROCESS_WORKER=false` on Web Service instances so only the dedicated Render Background Worker runs periodic health sweeps and expired session cleanup.

---

## Local Development & Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m app.compat.migrate
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
pytest -v
```
