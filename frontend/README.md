# NexusGuard — Main SOC Portal (`main-portal`)

React 18 + TypeScript + Vite SOC dashboard deployed independently on **Vercel** and connected to the central Python FastAPI backend on **Render**.

---

## Vercel Deployment Settings

- **Branch**: `main-portal`
- **Root Directory**: `frontend` (or `.` if deploying standalone from the `main-portal` branch with root pointing at `frontend`)
- **Framework Preset**: `Vite`
- **Install Command**: `npm ci`
- **Build Command**: `npm run build`
- **Output Directory**: `dist`

### Required Vercel Environment Variables

| Name | Example Value |
|---|---|
| `VITE_API_BASE_URL` | `https://your-nexusguard-backend.onrender.com` |
| `VITE_WS_BASE_URL` *(optional)* | `wss://your-nexusguard-backend.onrender.com/ws` |

Ensure the Render backend includes this Vercel deployment origin (`https://your-main-portal.vercel.app`) in `CORS_ORIGINS` and sets `AUTH_COOKIE_SECURE=true`, `AUTH_COOKIE_SAMESITE=none`.

---

## Local Verification

```bash
npm ci
npm run typecheck
npm run build
```
