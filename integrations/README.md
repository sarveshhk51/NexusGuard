# NexusGuard Server-Side Integration

NexusGuard telemetry must be emitted from **server-side** code using an environment secret (`NEXUSGUARD_API_KEY`). Do not place `NEXUSGUARD_API_KEY` in frontend JavaScript, HTML, or `localStorage`.

## Supported Server Runtimes

- **Node.js / Express** (`integrations/express-middleware/nexusguard.js`)
- **Python / FastAPI** (`integrations/python-fastapi/nexusguard_client.py`)
- **Next.js App Router (Server Route Handlers / Middleware)** (using `process.env.NEXUSGUARD_API_KEY`)

## Required Environment Variables

```bash
NEXUSGUARD_API_KEY=ng_live_your_key_from_onboarding
NEXUSGUARD_INGEST_URL=https://your-nexusguard-backend.example.com
NEXUSGUARD_SITE_DOMAIN=app.example.com
```

## Capabilities & Scope

- **What this integration reports:**
  - Periodic server liveness heartbeats (`/api/ingest/heartbeat`)
  - Explicit server-observed security events (`/api/ingest/events`), such as decoy/honeypot path probes and unauthorized (`401`/`403`) request patterns
- **What NexusGuard detects:**
  - Heartbeat freshness (`Healthy`, `Degraded`, `Offline`), active attack elevation (`Under attack`), and escalated SOC alerts
- **What it cannot observe without additional instrumentation:**
  - Out-of-band host/SSH access, raw network packets, or database queries executed outside the instrumented application server (which require host/DB-level sensors)
