# NexusGuard — BLACKSHELL Attack Console (`attack-console`)

Standalone FastAPI security-lab attacker terminal UI deployed independently on **Vercel** (`api/index.py` → `app:app`) and connected server-to-server to the central Python FastAPI backend on **Render**.

---

## Vercel Deployment Settings

- **Branch**: `attack-console`
- **Root Directory**: `attack-console` (or `.` when deploying standalone from the `attack-console` branch with root pointing at `attack-console`)
- **Framework Preset**: `FastAPI` / `Other` (uses `vercel.json` → `/api/index.py`)
- **Environment Variables**:

| Name | Example Value |
|---|---|
| `ENVIRONMENT` | `production` |
| `NEXUSGUARD_BACKEND_URL` | `https://your-nexusguard-backend.onrender.com` |
| `NEXUSGUARD_API_KEY` | `<target-site-api-key>` |
| `TARGET_PORTAL_URL` | `https://your-employee-portal.vercel.app` |
| `TARGET_SITE_DOMAIN` | `your-employee-portal.vercel.app` |

> Security: Browser JS in the Attack Console communicates only with relative `/api/console/*` routes on its own origin. `NEXUSGUARD_API_KEY` stays strictly server-side.

---

## Local Development & Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python app.py
pytest -v test_attack_console.py
```
