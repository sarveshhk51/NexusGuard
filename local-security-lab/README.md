# Local Security Lab (NexusGuard Controlled Target)

> **WARNING — INTENTIONALLY VULNERABLE APPLICATION (LOCALHOST ONLY)**
> This lab contains deliberate security vulnerabilities and synthetic decoy records for testing NexusGuard locally.
> - Bind **only** to `127.0.0.1` (`http://127.0.0.1:4000`).
> - **Never** expose this server to the public internet or deploy it to any public hosting provider.
> - All records in `lab_data.db` are fabricated. Do not store real credentials or production data here.

## Setup

From `local-security-lab/`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Or reuse the backend virtualenv (`../backend/.venv/bin/python`).

## Configuring NexusGuard Integration

1. Sign in to NexusGuard at `http://localhost:5173/`.
2. Register the lab site:
   - **Website name:** `Local Security Lab`
   - **Website URL:** `http://127.0.0.1:4000` (or `http://localhost:4000`)
   - **Runtime:** `Python / FastAPI`
3. Copy the generated `NEXUSGUARD_API_KEY` into `local-security-lab/.env`:

```env
LAB_HOST=127.0.0.1
LAB_PORT=4000
NEXUSGUARD_INGEST_URL=http://127.0.0.1:8000
NEXUSGUARD_SITE_DOMAIN=127.0.0.1
NEXUSGUARD_API_KEY=ng_live_paste_your_saved_key_here
```

If `NEXUSGUARD_API_KEY` is omitted, the lab still works locally and honestly displays **`NexusGuard not connected`** without generating substitute telemetry.

## Start, Stop, and Reset

- **Start (loopback only):**
  ```bash
  python app.py
  ```
  Open `http://127.0.0.1:4000/` in your browser.
- **Stop:** Press `Ctrl+C` in the terminal running `app.py`.
- **Reset lab database:** Deletes and recreates only `local-security-lab/lab_data.db` with clean synthetic fixtures:
  ```bash
  python reset_db.py
  ```
  (Or click **Reset Lab Database** in the lab UI.)

## Documented Lab Routes & Detection Rules

| Route | Behavior | Lab Detection Rule |
|---|---|---|
| `GET /api/products/search?q=...` | Searches synthetic `products` (uses unparameterized SQL when Safe Mode is OFF) | Matches SQLi patterns (`'`, `--`, `UNION SELECT`, `OR 1=1`, `information_schema`); returns synthetic `decoy_admin_credentials` rows and emits `CRITICAL` `DECOY_ACCESS` |
| `GET /api/records/lookup?table=...&id=...` | Looks up synthetic records (`products`, `users`, `orders`, or exposed `decoy_admin_credentials`) | Accessing `decoy_admin_credentials` (or admin/credential tables / SQLi input) returns decoy rows and emits `CRITICAL` `DECOY_ACCESS` |
| `GET /.env`, `/wp-login.php`, `/admin/backup.sql` | Honeypot trap routes | Returns clearly fake decoy content and emits `CRITICAL` `DECOY_ACCESS` |
| `POST /lab/safe-mode` | Toggles parameterized queries & table allowlist | Neutralizes SQLi search and blocks `decoy_admin_credentials` lookup (`403`) |
| `POST /lab/reset` | Restores `lab_data.db` cleanly | No external side effects |

## Local Test Workflow

Run the automated local test workflow:

```bash
pytest -v test_lab.py
```

Or run the live workflow against both running servers (`127.0.0.1:4000` and `127.0.0.1:8000`):

```bash
python test_lab.py --live --email admin@nexusguard.local --password <your_password>
```
