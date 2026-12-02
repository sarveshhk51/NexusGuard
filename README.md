# NexusGuard

Cyber-deception and threat-monitoring SOC platform built with FastAPI (Python) and React 18 + TypeScript + Vite.

## Authentication & First-User Provisioning

NexusGuard does **not** expose any public signup or self-registration endpoint. All workspace accounts must be provisioned by an administrator.

### 1. Local CLI Provisioning

From `backend/` (with your virtualenv active):

```bash
python -m app.auth.provision \
  --email admin@nexusguard.local \
  --name "SOC Admin" \
  --tenant-slug default \
  --tenant-name "NexusGuard Primary" \
  --role admin
```

You will be prompted securely for a password (minimum 10 characters). Pass `--password` only in automated/non-interactive scripts, and `--update-password` to rotate an existing user's password.

### 2. Deployment Bootstrap (Render / Container)

For headless deployments where no users exist yet, configure these server-side environment variables once:

- `NEXUSGUARD_BOOTSTRAP_ADMIN_EMAIL`
- `NEXUSGUARD_BOOTSTRAP_ADMIN_PASSWORD` (minimum 10 characters)
- `NEXUSGUARD_BOOTSTRAP_ADMIN_NAME` (optional, defaults to `SOC Administrator`)
- `NEXUSGUARD_BOOTSTRAP_TENANT_SLUG` (optional, defaults to `default`)
- `NEXUSGUARD_BOOTSTRAP_TENANT_NAME` (optional, defaults to `NexusGuard Primary`)

On startup, if the `nexusguard_users` table is empty, NexusGuard creates the initial admin user automatically and ignores the bootstrap variables on subsequent restarts.

### 3. Session & CORS Environment Variables

- `AUTH_SESSION_TTL_MINUTES`: Session lifetime in minutes (default `480`)
- `AUTH_COOKIE_SECURE`: Set `true` in HTTPS production deployments
- `AUTH_COOKIE_SAMESITE`: `lax` (same-origin / Vite proxy) or `none` (cross-origin HTTPS with `AUTH_COOKIE_SECURE=true`)
- `CORS_ORIGINS`: Comma-separated allowed frontend origins (default `http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173`)
- `ALLOW_LOCAL_HTTP_ONBOARDING`: `true` by default for `localhost`/`127.0.0.1` testing; set `false` in production to enforce HTTPS for all registrations
- `INGEST_RATE_LIMIT_PER_MIN`: Per-API-key ingestion rate limit per minute (default `120`)

### 4. Cleaning Up Previously Seeded Demo Data (Reversible)

Normal application startup no longer seeds demo events. To remove previously seeded demo records from an existing database while saving a reversible JSON backup:

```bash
cd backend
.venv/bin/python -m app.compat.cleanup_demo --apply
```

To restore from a backup if needed:

```bash
cd backend
.venv/bin/python -m app.compat.cleanup_demo --restore demo_cleanup_backup_<timestamp>.json
```

## Running Locally

### Backend (`http://127.0.0.1:8000`)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Frontend (`http://localhost:5173`)

```bash
cd frontend
npm ci
npm run dev
```

Vite proxies `/api` and `/ws` requests to `http://127.0.0.1:8000`.
