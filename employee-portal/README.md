# Employee Portal (Deployment Target 1)

Standalone employee directory and compensation demo web application. All records (`employees`, `departments`, `salaries`, `payroll_runs`) are strictly synthetic fixtures (`*.northstar-demo.invalid`) for authorized NexusGuard testing.

## Separation & Safety Boundaries
- Contains **no** hacking language, attack controls, or attacker terminal UI.
- Normal employee/HR authentication (`portal_state.db` with salted `scrypt` password hashes) restricts salary visibility by role.
- Server-side `NEXUSGUARD_API_KEY` stays strictly in environment variables (never in browser HTML or JS).
- Uses a short-lived read-only connection (`?mode=ro` or `PORTAL_READONLY_DATABASE_URL`) for local schema metadata introspection, and builds a physically isolated decoy SQLite database (`employee_decoy.db`) populated strictly with fabricated synthetic rows.

## Environment Variables
Copy `.env.example` to `.env`:
- `EMPLOYEE_PORTAL_HOST` (default `127.0.0.1`)
- `EMPLOYEE_PORTAL_PORT` (default `4000`)
- `NEXUSGUARD_API_KEY`
- `NEXUSGUARD_INGEST_URL` (e.g. `http://localhost:5173`)
- `NEXUSGUARD_SITE_DOMAIN` (registered domain in NexusGuard)
- `PORTAL_READONLY_DATABASE_URL` (optional read-only SQLAlchemy URL for PostgreSQL/MySQL metadata scanning)
- `LAB_CONSOLE_SHARED_SECRET` (optional shared HMAC secret with Attack Console; defaults to `SHA256(NEXUSGUARD_API_KEY)`)

## Run Locally
```bash
python app.py
```
