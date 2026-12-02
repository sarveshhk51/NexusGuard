# Security-Lab Attack Console (Deployment Target 2)

Separately deployable security-lab console for running fixed, allowlisted, non-destructive test scenarios against the authorized Employee Portal demo target.

## Guardrails
- Accepts **no** arbitrary URLs, hosts, SQL statements, or OS shell commands.
- Server-side HMAC signing uses `LAB_CONSOLE_SHARED_SECRET` or `SHA256(NEXUSGUARD_API_KEY)` stored strictly in environment variables (never in browser HTML/JS).
- Disables scenario actions honestly when the target readiness endpoint is unavailable or reports missing capabilities.
- Receives only schema metadata or fabricated decoy records from the target's isolated decoy DB.

## Environment Variables
- `ATTACK_CONSOLE_HOST` (default `127.0.0.1`)
- `ATTACK_CONSOLE_PORT` (default `4005`)
- `TARGET_PORTAL_URL` (default `http://127.0.0.1:4000`)
- `TARGET_SITE_DOMAIN` (registered target domain in NexusGuard)
- `NEXUSGUARD_API_KEY` or `LAB_CONSOLE_SHARED_SECRET`
