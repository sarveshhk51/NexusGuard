# NexusGuard — Backend API & Background Worker (Render Deployment)

Python FastAPI backend powering NexusGuard authentication, three-tier RBAC (`admin`, `analyst`, `viewer`), tenant-isolated website onboarding, ingestion, schema intelligence, deception DDL deployment, WebSocket SOC streaming, and dynamic IP containment.

---

## Architecture & Entrypoints

- **Web API ASGI App**: `app.main:app` ([app/main.py](app/main.py))
- **Background Monitor Worker**: `python -m app.worker` ([app/worker.py](app/worker.py))
- **Database Migration Runner**: `python -m app.compat.migrate` ([app/compat/migrate.py](app/compat/migrate.py))
- **Health Check Endpoint**: `GET /health` and `GET /api/health` (verifies database `SELECT 1`)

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
