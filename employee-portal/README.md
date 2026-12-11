# NexusGuard — Employee Portal (`employee-portal`)

Standalone FastAPI employee directory & compensation portal (`api/index.py` → `app:app`) deployed independently on **Vercel** and monitored server-side by the central Python FastAPI backend on **Render**.

---

## Vercel Deployment Settings

- **Branch**: `employee-portal`
- **Root Directory**: `employee-portal` (required in Vercel Project Settings so `employee-portal/vercel.json` and `api/index.py` are used instead of the monorepo root)
- **Framework Preset**: `Other` / `FastAPI` (uses `vercel.json` rewrite `/api/index?__ng_path=/$1` → `api/index.py` → `app:app`)
- **Environment Variables**:

| Name | Example Value |
|---|---|
| `ENVIRONMENT` | `production` |
| `NEXUSGUARD_INGEST_URL` | `https://nexusguard-1.onrender.com` |
| `NEXUSGUARD_API_KEY` | `<target-site-api-key>` |
| `NEXUSGUARD_SITE_DOMAIN` | `your-employee-portal.vercel.app` |
| `NEXUSGUARD_VERIFICATION_TOKEN` *(optional)* | Token shown in NexusGuard Onboarding Step 1 (served at `/.well-known/nexusguard-verification.txt`) |

> Note on Vercel Serverless: On Vercel (`VERCEL=1`), the SQLite files (`employee_portal.db`, `employee_decoy.db`, `portal_state.db`) live in `/tmp/nexusguard-employee-portal` and periodic background tasks (`_background_heartbeat_loop`) do not run between requests; instead, startup and throttled live request middleware send real authenticated heartbeats to Render during traffic.

---

## Local Development & Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python app.py
pytest -v test_employee_portal.py
```
