import React, { useState, useEffect } from 'react';
import {
  Globe,
  Key,
  Copy,
  Check,
  Download,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  Terminal,
  Loader2,
  Trash2,
  ArrowRight,
  Plus,
  Sparkles,
  Network,
  FlaskConical,
  ShieldCheck,
  ShieldAlert,
  X
} from 'lucide-react';
import { MonitoredSite } from '../../types/soc';
import { API_BASE_URL, apiFetch } from '../../utils/apiConfig';

interface ConnectWebsiteWizardProps {
  sites: MonitoredSite[];
  selectedSite: MonitoredSite | null;
  onSiteUpdated: (site: MonitoredSite) => void;
  onSiteCreated: (site: MonitoredSite) => void;
  onSiteDeleted?: (siteId: number) => void;
  onOpenDatabaseSchema?: () => void;
}

export const ConnectWebsiteWizard: React.FC<ConnectWebsiteWizardProps> = ({
  selectedSite,
  onSiteUpdated,
  onSiteCreated,
  onSiteDeleted,
  onOpenDatabaseSchema
}) => {
  const [siteName, setSiteName] = useState('');
  const [siteDescription, setSiteDescription] = useState('');
  const [siteUrl, setSiteUrl] = useState('');
  const [runtime, setRuntime] = useState('nodejs-express');
  const [showAddForm, setShowAddForm] = useState(false);
  const [copiedVerifyToken, setCopiedVerifyToken] = useState(false);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  // Plaintext key is held ONLY in transient React state upon creation/rotation and never persisted
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [revealedWarning, setRevealedWarning] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [copiedPrompt, setCopiedPrompt] = useState(false);
  const [integrationTab, setIntegrationTab] = useState<'code' | 'prompt'>('code');

  // Schema discovery authorization state
  const [schemaAuthChecked, setSchemaAuthChecked] = useState(false);
  const [schemaIntervalSeconds, setSchemaIntervalSeconds] = useState(300);

  // Authorized demo/lab test state
  const [demoBaseUrlInput, setDemoBaseUrlInput] = useState('');
  const [showTestConfirm, setShowTestConfirm] = useState(false);
  const [testConfirmDomain, setTestConfirmDomain] = useState('');

  // Two-step deployment deletion state
  const [deleteStep, setDeleteStep] = useState<0 | 1 | 2>(0);
  const [deleteConfirmDomain, setDeleteConfirmDomain] = useState('');

  // Scoped demo attack-data reset state
  const [showResetModal, setShowResetModal] = useState(false);
  const [resetConfirmDomain, setResetConfirmDomain] = useState('');

  useEffect(() => {
    setError(null);
    setStatusMessage(null);
    setSchemaAuthChecked(Boolean(selectedSite?.schema_scan_authorized));
    setSchemaIntervalSeconds(selectedSite?.schema_scan_interval_seconds || 300);
    setDemoBaseUrlInput(selectedSite?.demo_test_base_url || '');
    setShowTestConfirm(false);
    setTestConfirmDomain('');
    setDeleteStep(0);
    setDeleteConfirmDomain('');
    setShowResetModal(false);
    setResetConfirmDomain('');
  }, [selectedSite?.id, selectedSite?.schema_scan_authorized, selectedSite?.schema_scan_interval_seconds, selectedSite?.demo_test_base_url]);

  const handleRegisterSite = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMessage(null);
    setRevealedKey(null);
    setRevealedWarning(null);
    setBusyAction('register');

    try {
      const res = await apiFetch('/api/sites', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: siteName.trim(),
          description: siteDescription.trim() || null,
          url: siteUrl.trim(),
          runtime,
          verification_method: 'well_known',
        }),
      });
      const siteData = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(siteData.detail || 'Could not register website.');
      }

      // Automatically issue the active API key right after registering the site
      const keyRes = await apiFetch(`/api/sites/${siteData.id}/api-key`, {
        method: 'POST',
      });
      const keyData = await keyRes.json().catch(() => ({}));

      if (keyRes.ok) {
        setRevealedKey(keyData.api_key);
        setRevealedWarning(keyData.warning || 'This key will not be shown again. Save it now.');
        onSiteCreated(keyData.site || siteData);
        setStatusMessage('Website registered and API key generated. Follow the server integration instructions below.');
      } else {
        onSiteCreated(siteData);
        setStatusMessage('Website registered. Use Rotate key below if you want to move your active key to this site.');
      }

      setSiteName('');
      setSiteDescription('');
      setSiteUrl('');
      setShowAddForm(false);
    } catch (err: any) {
      setError(err?.message || 'Registration failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleIssueKey = async (rotate = false) => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction(rotate ? 'rotate' : 'issue');
    try {
      const endpoint = rotate
        ? `/api/sites/${selectedSite.id}/api-key/rotate`
        : `/api/sites/${selectedSite.id}/api-key`;
      const res = await apiFetch(endpoint, { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || 'Could not issue API key.');
      }
      setRevealedKey(data.api_key);
      setRevealedWarning(data.warning || 'This key will not be shown again. Save it now.');
      if (data.site) onSiteUpdated(data.site);
    } catch (err: any) {
      setError(err?.message || 'Key issuance failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRevokeKey = async () => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('revoke');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/api-key`, {
        method: 'DELETE',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || 'Failed to revoke key.');
      }
      setRevealedKey(null);
      setRevealedWarning(null);
      if (data.site) onSiteUpdated(data.site);
      setStatusMessage('Active API key revoked.');
    } catch (err: any) {
      setError(err?.message || 'Revoke failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmDeployment = async () => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('confirm');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/confirm-deployment`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || 'Could not confirm deployment.');
      }
      onSiteUpdated(data);
      setStatusMessage('Deployment confirmed. Waiting for your server to send its first heartbeat.');
    } catch (err: any) {
      setError(err?.message || 'Confirmation failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleTestConnection = async () => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('test');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/test-connection`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (data.site) onSiteUpdated(data.site);
      if (data.connected) {
        setStatusMessage(data.message || 'Live heartbeat verified.');
      } else {
        setError(data.message || 'No authenticated heartbeat received yet.');
      }
    } catch (err: any) {
      setError(err?.message || 'Connection verification failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleUpdateSchemaScan = async (authorized: boolean, intervalSec = schemaIntervalSeconds) => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('schema-auth');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/authorize-schema-scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          authorized,
          scan_interval_seconds: intervalSec,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || 'Failed to update metadata schema scan authorization.');
        return;
      }
      onSiteUpdated(data);
      setStatusMessage(
        authorized
          ? 'Read-only metadata schema discovery authorized.'
          : 'Metadata schema discovery paused for this deployment.'
      );
    } catch (err: any) {
      setError(err?.message || 'Unable to update schema discovery authorization.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleDemoLab = async (enabled: boolean) => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('demo-mode');
    try {
      const trimmedBase = demoBaseUrlInput.trim();
      const res = await apiFetch(`/api/sites/${selectedSite.id}/demo-lab-mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled,
          demo_test_base_url: trimmedBase || null,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || 'Unable to update authorized demo/lab testing mode.');
        return;
      }
      onSiteUpdated(data);
      setStatusMessage(
        enabled
          ? 'Deployment explicitly marked as an authorized demo/lab target.'
          : 'Authorized demo/lab testing mode disabled.'
      );
    } catch (err: any) {
      setError(err?.message || 'Unable to configure authorized demo/lab mode.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleInitiateSchemaEnumTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('schema-test');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/tests/schema-enumeration`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm_domain: testConfirmDomain.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || 'Authorized schema-enumeration test endpoint is unavailable.');
        setShowTestConfirm(false);
        return;
      }
      setShowTestConfirm(false);
      setTestConfirmDomain('');
      setStatusMessage(
        `Authorized demo test executed against ${selectedSite.domain}. Critical SCHEMA_ENUMERATION alert generated and streamed.`
      );
    } catch (err: any) {
      setError(err?.message || 'Authorized schema-enumeration test failed.');
      setShowTestConfirm(false);
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmDeleteDeployment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('delete-site');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm_domain: deleteConfirmDomain.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || 'Failed to permanently delete deployment.');
        return;
      }
      setRevealedKey(null);
      setRevealedWarning(null);
      setDeleteStep(0);
      setDeleteConfirmDomain('');
      onSiteDeleted?.(selectedSite.id);
    } catch (err: any) {
      setError(err?.message || 'Failed to delete deployment.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetAttackData = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('reset-attack-data');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/reset-attack-data`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm_domain: resetConfirmDomain.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || 'Failed to reset demo attack data.');
        setShowResetModal(false);
        return;
      }
      if (data.site) onSiteUpdated(data.site);
      setShowResetModal(false);
      setResetConfirmDomain('');
      const ng = data.nexusguard_reset || {};
      const amb = (ng.preserved_ambiguous_events || 0) + (ng.preserved_ambiguous_blocks || 0);
      setStatusMessage(
        `Reset demo attack data for ${selectedSite.domain}: removed ${ng.deleted_events || 0} test event(s), ${ng.deleted_alerts || 0} alert(s), and ${ng.deleted_test_blocks || 0} test block(s). Employee data, API keys, and baseline schemas preserved.${amb > 0 ? ` (${amb} non-test/ambiguous record(s) left untouched.)` : ''}`
      );
    } catch (err: any) {
      setError(err?.message || 'Unable to reset demo attack data.');
      setShowResetModal(false);
    } finally {
      setBusyAction(null);
    }
  };

  const handleVerifyDomain = async () => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('verify-domain');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/verify-domain`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || 'Domain ownership verification failed.');
      }
      if (data.site) onSiteUpdated(data.site);
      setStatusMessage(data.message || `Domain ${selectedSite.domain} ownership verified.`);
    } catch (err: any) {
      setError(err?.message || 'Domain ownership verification failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRegenerateVerificationToken = async () => {
    if (!selectedSite) return;
    setError(null);
    setStatusMessage(null);
    setBusyAction('regen-verify-token');
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/verification-token`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || 'Could not regenerate verification token.');
      }
      if (data.site) onSiteUpdated(data.site);
      setStatusMessage('Generated a fresh 24-hour domain verification token.');
    } catch (err: any) {
      setError(err?.message || 'Could not regenerate verification token.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleDownloadKeyEnv = () => {
    if (!revealedKey || !selectedSite) return;
    const ingestBase =
      API_BASE_URL || (typeof window !== 'undefined' ? window.location.origin : 'https://your-nexusguard-host');
    const content = [
      '# NexusGuard Server Environment Configuration',
      '# Store this securely in your server host environment variables. Never commit to git or expose to browsers.',
      `NEXUSGUARD_API_KEY=${revealedKey}`,
      `NEXUSGUARD_INGEST_URL=${ingestBase}`,
      `NEXUSGUARD_SITE_DOMAIN=${selectedSite.domain}`,
      '',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexusguard-${selectedSite.domain}.env.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getServerSnippet = (site: MonitoredSite) => {
    const ingestUrl =
      API_BASE_URL || (typeof window !== 'undefined' ? window.location.origin : 'https://nexusguard.example.com');

    if (site.runtime === 'python-fastapi') {
      return `# 1. Set environment variables on your server host (never in frontend/browser code):
# NEXUSGUARD_API_KEY=<your_api_key>
# NEXUSGUARD_INGEST_URL=${ingestUrl}
# NEXUSGUARD_SITE_DOMAIN=${site.domain}

# 2. Send heartbeats and server-side security events from FastAPI:
import os, uuid
from datetime import datetime, timezone
import httpx

NEXUSGUARD_API_KEY = os.environ["NEXUSGUARD_API_KEY"]
NEXUSGUARD_URL = os.environ.get("NEXUSGUARD_INGEST_URL", "${ingestUrl}")

async def send_nexusguard_heartbeat():
    async with httpx.AsyncClient(timeout=4.0) as client:
        await client.post(
            f"{NEXUSGUARD_URL}/api/ingest/heartbeat",
            headers={"X-NexusGuard-Key": NEXUSGUARD_API_KEY},
            json={"site_domain": "${site.domain}", "runtime": "python-fastapi", "status": "ok"},
        )

async def report_security_event(source_ip: str, path: str, reason: str, severity: str = "HIGH"):
    async with httpx.AsyncClient(timeout=4.0) as client:
        await client.post(
            f"{NEXUSGUARD_URL}/api/ingest/events",
            headers={"X-NexusGuard-Key": NEXUSGUARD_API_KEY},
            json={
                "site_domain": "${site.domain}",
                "event_type": "SUSPICIOUS_QUERY",
                "severity": severity,
                "source_ip": source_ip,
                "http_method": "GET",
                "request_path": path,
                "detection_reason": reason,
                "idempotency_key": str(uuid.uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )`;
    }

    if (site.runtime === 'nextjs') {
      return `// 1. Add to server environment variables (.env.local / host secrets — NEVER NEXT_PUBLIC_*):
// NEXUSGUARD_API_KEY=<your_api_key>
// NEXUSGUARD_INGEST_URL=${ingestUrl}
// NEXUSGUARD_SITE_DOMAIN=${site.domain}

// 2. Server-only Route Handler: app/api/internal/nexusguard-heartbeat/route.ts
export async function POST() {
  const res = await fetch(\`\${process.env.NEXUSGUARD_INGEST_URL || "${ingestUrl}"}/api/ingest/heartbeat\`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-NexusGuard-Key": process.env.NEXUSGUARD_API_KEY!,
    },
    body: JSON.stringify({ site_domain: "${site.domain}", runtime: "nextjs", status: "ok" }),
  });
  return Response.json({ ok: res.ok });
}`;
    }

    return `// 1. Add to server environment variables (never expose in browser JS or HTML):
// NEXUSGUARD_API_KEY=<your_api_key>
// NEXUSGUARD_INGEST_URL=${ingestUrl}
// NEXUSGUARD_SITE_DOMAIN=${site.domain}

// 2. Attach NexusGuard middleware on your Express server:
const { createNexusGuardMiddleware } = require("./integrations/express-middleware/nexusguard");

const ng = createNexusGuardMiddleware({
  ingestUrl: process.env.NEXUSGUARD_INGEST_URL || "${ingestUrl}",
  siteDomain: "${site.domain}",
});

app.use(ng.middleware);
ng.startHeartbeat(); // Sends authenticated heartbeat & security events via NEXUSGUARD_API_KEY`;
  };

  const getAiAgentPrompt = (site: MonitoredSite, codeBlock: string) => {
    const ingestUrl =
      API_BASE_URL || (typeof window !== 'undefined' ? window.location.origin : 'https://nexusguard.example.com');

    const runtimeGuidance =
      site.runtime === 'python-fastapi'
        ? 'Locate the FastAPI app entry point (e.g. main.py / app/main.py), wire the startup/lifespan heartbeat task and request middleware, and keep httpx calls async and non-blocking.'
        : site.runtime === 'nextjs'
        ? 'Locate the Next.js server layer (App Router route handlers, server middleware, or instrumentation.ts). Keep all NexusGuard calls strictly server-side and never use NEXT_PUBLIC_ for NEXUSGUARD_API_KEY.'
        : 'Locate the Express server entry point (e.g. server.js / app.js / index.ts), create a self-contained nexusguard middleware module (or integrate directly without requiring external local paths), register app.use(ng.middleware), and call ng.startHeartbeat() on boot.';

    return `Integrate NexusGuard server-side security monitoring into the backend of "${site.name}" (${site.domain}).

Target stack: ${site.runtime_label}
NexusGuard ingest base URL: ${ingestUrl}
Site domain identifier: ${site.domain}

Requirements:
1. ${runtimeGuidance}
2. Read configuration strictly from server environment variables (do NOT hardcode secrets or expose them in browser JS, HTML, or public env vars):
   - NEXUSGUARD_API_KEY=<set in server env / .env.local — I will paste my saved key myself>
   - NEXUSGUARD_INGEST_URL=${ingestUrl}
   - NEXUSGUARD_SITE_DOMAIN=${site.domain}
3. Send authenticated requests with header \`X-NexusGuard-Key: <NEXUSGUARD_API_KEY>\` to:
   - Heartbeat: \`POST ${ingestUrl}/api/ingest/heartbeat\` every 60s with JSON:
     \`{ "site_domain": "${site.domain}", "runtime": "${site.runtime}", "status": "ok" }\`
   - Security events: \`POST ${ingestUrl}/api/ingest/events\` with JSON:
     \`{ "site_domain": "${site.domain}", "event_type": "DECOY_ACCESS" | "AUTHENTICATION_ANOMALY" | "SUSPICIOUS_QUERY", "severity": "CRITICAL" | "HIGH" | "MEDIUM", "source_ip": "...", "http_method": "...", "request_path": "...", "status_code": 401|403|404, "detection_reason": "...", "idempotency_key": "<uuid>" }\`
4. Trigger security events non-blockingly when requests hit common decoy/probe paths (\`/.env\`, \`/.git/config\`, \`/wp-login.php\`, \`/phpmyadmin\`, \`/admin/backup.sql\`) as CRITICAL \`DECOY_ACCESS\`, and on unauthorized \`401\`/\`403\` responses as \`AUTHENTICATION_ANOMALY\`. Never block or fail customer requests if the telemetry call times out (use a <= 4s timeout).
5. Reference integration snippet to adapt cleanly to this codebase:
\`\`\`
${codeBlock}
\`\`\`
6. After making the edits, run the project's typecheck/build or startup check to verify there are no errors, and tell me the exact env file/host setting where I should paste my NEXUSGUARD_API_KEY before restarting.`;
  };

  if (!selectedSite || showAddForm) {
    return (
      <section
        aria-label="Connect your website"
        className="bg-soc-surface rounded-xl border border-blue-700/50 p-5 sm:p-6 space-y-5"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3.5">
            <div className="w-10 h-10 rounded-lg bg-blue-950/80 border border-blue-700/60 flex items-center justify-center text-blue-300 shrink-0">
              <Globe className="w-5 h-5" aria-hidden="true" />
            </div>
            <div className="space-y-1">
              <h2 className="soc-section-heading text-slate-50 text-lg">
                Connect your website
              </h2>
              <p className="text-sm text-slate-300 max-w-2xl">
                Add your website URL and server runtime to generate an ingestion API key and integration instructions.
              </p>
            </div>
          </div>

          {selectedSite && (
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-3 py-1.5 rounded-lg bg-soc-elevated hover:bg-slate-700 text-slate-200 border border-soc-border-strong text-xs font-medium cursor-pointer shrink-0"
            >
              Cancel
            </button>
          )}
        </div>

        {error && (
          <div role="alert" className="p-3 rounded-lg bg-red-950/50 border border-red-700/70 text-xs text-red-100">
            {error}
          </div>
        )}

        <form onSubmit={handleRegisterSite} className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="space-y-1.5">
            <label htmlFor="site-name" className="block text-xs font-medium text-slate-200">
              Website name
            </label>
            <input
              id="site-name"
              type="text"
              required
              value={siteName}
              onChange={(e) => setSiteName(e.target.value)}
              placeholder="Production Storefront"
              className="w-full rounded-lg bg-soc-canvas border border-soc-border-strong px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="site-url" className="block text-xs font-medium text-slate-200">
              Website URL (HTTPS outside localhost)
            </label>
            <input
              id="site-url"
              type="url"
              required
              value={siteUrl}
              onChange={(e) => setSiteUrl(e.target.value)}
              placeholder="https://app.example.com"
              className="w-full rounded-lg bg-soc-canvas border border-soc-border-strong px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="site-runtime" className="block text-xs font-medium text-slate-200">
              Server integration runtime
            </label>
            <select
              id="site-runtime"
              value={runtime}
              onChange={(e) => setRuntime(e.target.value)}
              className="w-full rounded-lg bg-soc-canvas border border-soc-border-strong px-3.5 py-2 text-sm text-slate-100 focus:border-blue-500"
            >
              <option value="nodejs-express">Node.js / Express</option>
              <option value="python-fastapi">Python / FastAPI</option>
              <option value="nextjs">Next.js App Router (Server)</option>
            </select>
          </div>

          <div className="md:col-span-3 space-y-1.5">
            <label htmlFor="site-description" className="block text-xs font-medium text-slate-200">
              Target description (optional)
            </label>
            <input
              id="site-description"
              type="text"
              maxLength={512}
              value={siteDescription}
              onChange={(e) => setSiteDescription(e.target.value)}
              placeholder="Employee Portal on Vercel with decoy database telemetry"
              className="w-full rounded-lg bg-soc-canvas border border-soc-border-strong px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500"
            />
          </div>

          <div className="md:col-span-3 flex flex-wrap items-center justify-between gap-3 pt-2">
            <span className="text-xs text-slate-400">
              API keys are stored hashed and never exposed in browser-side code.
            </span>
            <button
              type="submit"
              disabled={busyAction === 'register'}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium transition-colors cursor-pointer disabled:opacity-60"
            >
              {busyAction === 'register' ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  <span>Generating key...</span>
                </>
              ) : (
                <>
                  <span>Register site &amp; generate API key</span>
                  <ArrowRight className="w-4 h-4" aria-hidden="true" />
                </>
              )}
            </button>
          </div>
        </form>
      </section>
    );
  }

  const isSiteConnected =
    selectedSite.onboarding_state === 'connected' &&
    selectedSite.health_status !== 'Not connected';
  const showPreConnectionInfo = !isSiteConnected || Boolean(revealedKey);

  const snippet = getServerSnippet(selectedSite);
  const aiPrompt = getAiAgentPrompt(selectedSite, snippet);

  return (
    <section
      aria-label="Website integration setup"
      className="bg-soc-surface rounded-xl border border-soc-border-strong p-5 sm:p-6 space-y-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-4">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="soc-section-heading text-slate-50 text-lg">
              {selectedSite.name}
            </h2>
            <span className="soc-meta-mono text-blue-300">{selectedSite.domain}</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-soc-elevated border border-soc-border-strong text-slate-200">
              {selectedSite.onboarding_state}
            </span>
          </div>
          <p className="text-xs text-slate-300">
            Runtime: {selectedSite.runtime_label} · Health: {selectedSite.health_status}
          </p>
          {selectedSite.description && (
            <p className="text-xs text-slate-400">{selectedSite.description}</p>
          )}
        </div>

        <button
          type="button"
          onClick={() => setShowAddForm(true)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-elevated hover:bg-slate-700 text-slate-200 border border-soc-border-strong text-xs font-medium cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Add website</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-lg bg-red-950/50 border border-red-700/70 text-xs text-red-100 flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {statusMessage && (
        <div role="status" className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-700/70 text-xs text-emerald-100 flex items-start gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{statusMessage}</span>
        </div>
      )}

      {/* Onboarding Progress Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
        {[
          { label: '1. Target Registered', done: true },
          { label: '2. Domain Verified', done: Boolean(selectedSite.domain_verified) },
          { label: '3. Key Provisioned', done: Boolean(selectedSite.active_key) },
          { label: '4. Telemetry Live', done: isSiteConnected },
        ].map((step) => (
          <div
            key={step.label}
            className={`px-3 py-2 rounded-lg border flex items-center gap-2 ${
              step.done
                ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-200'
                : 'bg-soc-canvas/60 border-soc-border text-slate-400'
            }`}
          >
            <CheckCircle2
              className={`w-3.5 h-3.5 shrink-0 ${step.done ? 'text-emerald-400' : 'text-slate-600'}`}
              aria-hidden="true"
            />
            <span className="truncate font-medium">{step.label}</span>
          </div>
        ))}
      </div>

      {/* 0. Domain Ownership Verification */}
      <div className="rounded-lg bg-soc-canvas/70 border border-soc-border p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className={`w-4 h-4 ${selectedSite.domain_verified ? 'text-emerald-400' : 'text-amber-400'}`} aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Domain ownership verification
            </h3>
          </div>
          <span
            className={`text-xs font-mono px-2 py-0.5 rounded border ${
              selectedSite.domain_verified
                ? 'bg-emerald-950/70 border-emerald-800/70 text-emerald-200'
                : 'bg-amber-950/70 border-amber-700/70 text-amber-200'
            }`}
          >
            {selectedSite.domain_verified ? 'VERIFIED' : 'PENDING VERIFICATION'}
          </span>
        </div>

        {selectedSite.domain_verified ? (
          <p className="text-xs text-slate-300">
            Ownership for <span className="font-mono text-slate-100">{selectedSite.domain}</span> is verified
            {selectedSite.domain_verified_at ? ` (${new Date(selectedSite.domain_verified_at).toLocaleString()})` : ''}.
          </p>
        ) : (
          <div className="space-y-3 text-xs text-slate-300">
            <p>
              Set <code className="px-1 py-0.5 rounded bg-soc-sidebar text-slate-100">NEXUSGUARD_VERIFICATION_TOKEN</code> on your target host so{' '}
              <code className="px-1 py-0.5 rounded bg-soc-sidebar text-slate-100 break-all">{selectedSite.verification_record}</code> serves the challenge below, then click <strong>Verify Domain</strong>.
            </p>
            {selectedSite.verification_token && (
              <div className="flex flex-wrap items-center gap-2">
                <code className="flex-1 min-w-0 p-2 rounded bg-soc-sidebar border border-soc-border font-mono text-xs text-slate-100 break-all">
                  NEXUSGUARD_VERIFICATION_TOKEN={selectedSite.verification_token}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(selectedSite.verification_token || '');
                    setCopiedVerifyToken(true);
                    setTimeout(() => setCopiedVerifyToken(false), 2000);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs font-medium text-slate-100 cursor-pointer"
                >
                  {copiedVerifyToken ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedVerifyToken ? 'Copied token' : 'Copy token'}</span>
                </button>
              </div>
            )}
            {selectedSite.last_verification_error && (
              <p className="text-red-300">{selectedSite.last_verification_error}</p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleVerifyDomain}
                disabled={busyAction === 'verify-domain'}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium cursor-pointer disabled:opacity-60"
              >
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{busyAction === 'verify-domain' ? 'Verifying...' : 'Verify Domain'}</span>
              </button>
              <button
                type="button"
                onClick={handleRegenerateVerificationToken}
                disabled={busyAction === 'regen-verify-token'}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-soc-elevated hover:bg-slate-700 text-slate-200 border border-soc-border-strong text-xs font-medium cursor-pointer disabled:opacity-60"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{busyAction === 'regen-verify-token' ? 'Regenerating...' : 'New token'}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* 1. API Key Issuance & Management */}
      <div className="rounded-lg bg-soc-canvas/70 border border-soc-border p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Key className="w-4 h-4 text-blue-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              {showPreConnectionInfo
                ? '1. Server ingestion API key (1 active key per account)'
                : 'Server ingestion API key'}
            </h3>
          </div>
          {selectedSite.active_key && (
            <span className="soc-meta-mono text-emerald-200 bg-emerald-950/70 border border-emerald-800/70 px-2 py-0.5 rounded">
              Active prefix: {selectedSite.active_key.key_prefix}…
            </span>
          )}
        </div>

        {revealedKey && (
          <div className="p-3.5 rounded-lg bg-amber-950/35 border border-amber-600/70 space-y-2.5">
            <p className="text-xs font-semibold text-amber-100">
              {revealedWarning}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <code className="flex-1 min-w-0 p-2.5 rounded bg-soc-sidebar border border-soc-border font-mono text-xs text-slate-50 break-all">
                {revealedKey}
              </code>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(revealedKey);
                  setCopiedKey(true);
                  setTimeout(() => setCopiedKey(false), 2000);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs font-medium text-slate-100 cursor-pointer"
              >
                {copiedKey ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedKey ? 'Copied' : 'Copy'}</span>
              </button>
              <button
                type="button"
                onClick={handleDownloadKeyEnv}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs font-medium text-slate-100 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Download .env</span>
              </button>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2.5">
          {!selectedSite.active_key ? (
            <button
              type="button"
              onClick={() => handleIssueKey(false)}
              disabled={busyAction === 'issue'}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium cursor-pointer disabled:opacity-60"
            >
              <Key className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{busyAction === 'issue' ? 'Generating...' : 'Generate API key'}</span>
            </button>
          ) : (
            <>
              <button
                type="button"
                onClick={() => handleIssueKey(true)}
                disabled={busyAction === 'rotate'}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-amber-600/60 text-xs font-medium cursor-pointer disabled:opacity-60"
              >
                <RefreshCw className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
                <span>{busyAction === 'rotate' ? 'Rotating...' : 'Rotate key (revokes current)'}</span>
              </button>
              <button
                type="button"
                onClick={handleRevokeKey}
                disabled={busyAction === 'revoke'}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-red-950/50 hover:bg-red-900/60 text-red-200 border border-red-800/70 text-xs font-medium cursor-pointer disabled:opacity-60"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Revoke key</span>
              </button>
            </>
          )}
        </div>

        {selectedSite.active_key && !revealedKey && (
          <p className="text-xs text-slate-400">
            For security, the existing key value cannot be viewed again. Rotating issues a replacement and immediately revokes the previous integration key until redeployed.
          </p>
        )}
      </div>

      {/* 2. Server-Side Integration Instructions & Codeblock / AI Prompt (hidden once connected) */}
      {showPreConnectionInfo && (
      <div className="rounded-lg bg-soc-canvas/70 border border-soc-border p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-blue-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              2. Integration instructions ({selectedSite.runtime_label})
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              role="tablist"
              aria-label="Integration instruction format"
              className="inline-flex rounded-lg bg-soc-sidebar border border-soc-border p-0.5"
            >
              <button
                type="button"
                role="tab"
                aria-selected={integrationTab === 'code'}
                onClick={() => setIntegrationTab('code')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  integrationTab === 'code'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-300 hover:text-slate-100'
                }`}
              >
                <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Code snippet</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={integrationTab === 'prompt'}
                onClick={() => setIntegrationTab('prompt')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  integrationTab === 'prompt'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-300 hover:text-slate-100'
                }`}
              >
                <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                <span>AI Agent Prompt</span>
              </button>
            </div>

            {integrationTab === 'code' ? (
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(snippet);
                  setCopiedSnippet(true);
                  setTimeout(() => setCopiedSnippet(false), 2000);
                }}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs text-slate-200 cursor-pointer"
              >
                {copiedSnippet ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedSnippet ? 'Copied code' : 'Copy code'}</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(aiPrompt);
                  setCopiedPrompt(true);
                  setTimeout(() => setCopiedPrompt(false), 2000);
                }}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs text-slate-200 cursor-pointer"
              >
                {copiedPrompt ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedPrompt ? 'Copied prompt' : 'Copy prompt'}</span>
              </button>
            )}
          </div>
        </div>

        {integrationTab === 'code' ? (
          <>
            <p className="text-xs text-slate-300">
              Set <code className="text-blue-200">NEXUSGUARD_API_KEY</code> in your server host environment variables and deploy the snippet below. Never place the secret key in frontend JavaScript or HTML.
            </p>

            <pre className="p-3.5 rounded-lg bg-soc-sidebar border border-soc-border text-xs font-mono text-slate-100 overflow-x-auto">
              <code>{snippet}</code>
            </pre>
          </>
        ) : (
          <>
            <p className="text-xs text-slate-300">
              Paste this prompt into your AI coding assistant (Cursor, Antigravity, Claude Code, or Codex) inside your website repository. Your secret key is intentionally omitted—set <code className="text-blue-200">NEXUSGUARD_API_KEY</code> in your server environment separately.
            </p>

            <pre className="p-3.5 rounded-lg bg-soc-sidebar border border-soc-border text-xs font-mono text-slate-100 overflow-x-auto whitespace-pre-wrap">
              <code>{aiPrompt}</code>
            </pre>
          </>
        )}

        <div className="flex flex-wrap items-center gap-3 pt-2">
          <button
            type="button"
            onClick={handleConfirmDeployment}
            disabled={!selectedSite.active_key || busyAction === 'confirm' || selectedSite.deployment_confirmed}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors cursor-pointer disabled:opacity-50 ${
              selectedSite.deployment_confirmed
                ? 'bg-emerald-950/60 text-emerald-200 border-emerald-800/70 cursor-default'
                : 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border-soc-border-strong'
            }`}
          >
            {selectedSite.deployment_confirmed
              ? 'Deployment confirmed'
              : busyAction === 'confirm'
              ? 'Saving...'
              : 'I have deployed NEXUSGUARD_API_KEY on my server'}
          </button>

          <button
            type="button"
            onClick={handleTestConnection}
            disabled={!selectedSite.deployment_confirmed || busyAction === 'test'}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-slate-800 disabled:text-slate-500 disabled:cursor-not-allowed text-white text-xs font-semibold transition-colors cursor-pointer"
          >
            {busyAction === 'test' ? 'Checking heartbeat...' : 'Verify live connection'}
          </button>
        </div>
      </div>
      )}

      {/* Step 3: Read-only Metadata Schema Discovery */}
      <div className="soc-card p-5 space-y-3 border border-slate-800/80">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            <h4 className="text-sm font-semibold text-slate-100">
              3. Database schema discovery (read-only metadata)
            </h4>
          </div>
          {onOpenDatabaseSchema && (
            <button
              type="button"
              onClick={onOpenDatabaseSchema}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-xs font-medium text-cyan-300 cursor-pointer"
            >
              Open Database Schema
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
        <p className="text-xs text-slate-300 leading-relaxed">
          Optional read-only catalog inspection collects database, schema, table, column, primary key, and foreign key metadata from your website runtime—never table rows, values, or database credentials. Schema names may be sensitive and require explicit authorization.
        </p>
        <div className="flex flex-col sm:flex-row sm:items-center gap-3 pt-1">
          <label className="inline-flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={schemaAuthChecked}
              onChange={e => setSchemaAuthChecked(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 text-cyan-500"
            />
            <span>Authorize read-only, metadata-only schema discovery</span>
          </label>
          <select
            aria-label="Schema scan interval"
            value={schemaIntervalSeconds}
            onChange={e => setSchemaIntervalSeconds(Number(e.target.value))}
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value={60}>Every 60s</option>
            <option value={300}>Every 300s (5m)</option>
            <option value={900}>Every 900s (15m)</option>
            <option value={3600}>Every 3600s (1h)</option>
          </select>
          <button
            type="button"
            disabled={busyAction === 'schema-auth' || (!schemaAuthChecked && !selectedSite.schema_scan_authorized)}
            onClick={() => handleUpdateSchemaScan(schemaAuthChecked, schemaIntervalSeconds)}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-semibold cursor-pointer"
          >
            {busyAction === 'schema-auth'
              ? 'Saving...'
              : selectedSite.schema_scan_authorized
              ? schemaAuthChecked
                ? 'Update scan settings'
                : 'Pause schema scan'
              : 'Authorize schema scan'}
          </button>
        </div>
      </div>

      {/* Step 4: Authorized Demo / Lab Security Verification */}
      <div className="soc-card p-5 space-y-3 border border-indigo-500/25">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-indigo-400" />
            <h4 className="text-sm font-semibold text-slate-100">
              4. Authorized demo / lab test trigger
            </h4>
          </div>
          <span
            className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${
              selectedSite.is_authorized_demo_lab
                ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35'
                : 'bg-slate-900 text-slate-400 border-slate-700'
            }`}
          >
            {selectedSite.is_authorized_demo_lab ? 'Demo/Lab Mode Enabled' : 'Disabled (Production Safety)'}
          </span>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed">
          Triggers an authenticated, read-only metadata schema-enumeration test solely on deployments explicitly marked and connected as authorized demo/lab targets. Unavailable for unverified or ordinary production sites.
        </p>
        <div className="flex flex-col md:flex-row md:items-center gap-2.5">
          <input
            type="url"
            value={demoBaseUrlInput}
            onChange={e => setDemoBaseUrlInput(e.target.value)}
            placeholder="Optional demo endpoint URL (e.g. https://employee-portal.vercel.app)"
            aria-label="Optional demo endpoint URL"
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950/90 px-3 py-1.5 text-xs font-mono text-slate-100 placeholder:text-slate-500"
          />
          <button
            type="button"
            disabled={busyAction === 'demo-mode'}
            onClick={() => handleToggleDemoLab(!selectedSite.is_authorized_demo_lab)}
            className="px-3.5 py-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-200 text-xs font-medium cursor-pointer disabled:opacity-50"
          >
            {selectedSite.is_authorized_demo_lab ? 'Disable Demo/Lab Mode' : 'Save & Enable Demo/Lab Mode'}
          </button>
          <button
            type="button"
            disabled={
              !selectedSite.is_authorized_demo_lab ||
              selectedSite.onboarding_state !== 'connected' ||
              !selectedSite.active_key ||
              busyAction === 'schema-test'
            }
            onClick={() => {
              setTestConfirmDomain('');
              setShowTestConfirm(true);
            }}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:bg-slate-800 disabled:text-slate-500 disabled:cursor-not-allowed text-slate-950 text-xs font-semibold cursor-pointer"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            Initiate critical schema-enumeration test
          </button>
        </div>
        {(!selectedSite.is_authorized_demo_lab || selectedSite.onboarding_state !== 'connected') && (
          <p className="text-[11px] text-slate-400">
            Requires active connection (`connected`) and explicit Demo/Lab mode authorization.
          </p>
        )}

        {selectedSite.is_authorized_demo_lab && (
          <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-300">
              <span className="font-semibold text-slate-100">Scoped attack-data reset: </span>
              Clears only test attack events, lab sessions, decoy counters, and test blocks for this demo deployment; preserves employee records, API keys, and baseline schemas.
            </div>
            <button
              type="button"
              disabled={busyAction === 'reset-attack-data'}
              onClick={() => {
                setResetConfirmDomain('');
                setShowResetModal(true);
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-amber-500/45 bg-amber-500/15 hover:bg-amber-500/25 text-amber-200 text-xs font-semibold shrink-0 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Reset attack data
            </button>
          </div>
        )}
      </div>

      {/* Danger Zone: Two-Step Deployment Deletion */}
      <div className="rounded-xl border border-rose-500/35 bg-rose-950/15 p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h4 className="text-sm font-semibold text-rose-200 flex items-center gap-2">
            <Trash2 className="w-4 h-4 text-rose-400" />
            Danger zone — Delete deployment
          </h4>
          <p className="text-xs text-slate-300 mt-1 max-w-xl">
            Permanently remove {selectedSite.domain}, its API key hash, heartbeat records, schema snapshots, and site telemetry. Your user account and any other websites remain untouched.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            setDeleteConfirmDomain('');
            setDeleteStep(1);
          }}
          className="px-4 py-2 rounded-lg border border-rose-500/50 bg-rose-500/15 hover:bg-rose-500/25 text-rose-200 text-xs font-semibold shrink-0 cursor-pointer"
        >
          Delete deployment
        </button>
      </div>

      {/* Scoped Demo Attack-Data Reset Confirmation Dialog */}
      {showResetModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-attack-dialog-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
        >
          <form
            onSubmit={handleResetAttackData}
            className="w-full max-w-md rounded-2xl border border-amber-500/45 bg-[#0F172A] p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <RefreshCw className="w-5 h-5 text-amber-400" />
                <h3 id="reset-attack-dialog-title" className="text-sm font-semibold text-slate-100">
                  Reset Attack Data — {selectedSite.domain}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowResetModal(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="text-xs text-slate-300 space-y-2 leading-relaxed">
              <p>This resets only attack-generated records for <strong>{selectedSite.domain}</strong>:</p>
              <ul className="list-disc pl-5 space-y-1">
                <li>Deletes test attack events, linked alerts, lab sessions, decoy counters, and test blocks</li>
                <li>Preserves synthetic employee/salary records, user credentials, API key configuration, and baseline schemas</li>
                <li>Preserves and reports any ambiguous records not clearly flagged as test attack data</li>
              </ul>
            </div>
            <div>
              <label htmlFor="confirm-reset-domain" className="block text-xs text-slate-300 mb-1.5">
                Type <code className="text-amber-300">{selectedSite.domain}</code> to confirm scoped reset:
              </label>
              <input
                id="confirm-reset-domain"
                type="text"
                required
                value={resetConfirmDomain}
                onChange={e => setResetConfirmDomain(e.target.value)}
                placeholder={selectedSite.domain}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100"
              />
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setShowResetModal(false)}
                className="px-3.5 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  busyAction === 'reset-attack-data' ||
                  resetConfirmDomain.trim().toLowerCase() !== selectedSite.domain.toLowerCase()
                }
                className="px-4 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-40 text-slate-950 text-xs font-semibold"
              >
                {busyAction === 'reset-attack-data' ? 'Resetting…' : 'Reset attack data'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Authorized Test Confirmation Dialog */}
      {showTestConfirm && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="demo-test-dialog-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
        >
          <form
            onSubmit={handleInitiateSchemaEnumTest}
            className="w-full max-w-md rounded-2xl border border-amber-500/40 bg-[#0F172A] p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <FlaskConical className="w-5 h-5 text-amber-400" />
                <h3 id="demo-test-dialog-title" className="text-sm font-semibold text-slate-100">
                  Confirm Authorized Schema-Enumeration Test
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowTestConfirm(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              NexusGuard will send a signed, read-only metadata test request to{' '}
              <span className="font-mono text-amber-200">{selectedSite.demo_test_base_url || selectedSite.url}</span>{' '}
              for <strong className="text-slate-100">{selectedSite.domain}</strong>. Any generated event will be tagged as an authorized demo test.
            </p>
            <div>
              <label htmlFor="confirm-test-domain" className="block text-xs text-slate-300 mb-1.5">
                Type <code className="text-amber-300">{selectedSite.domain}</code> to confirm target:
              </label>
              <input
                id="confirm-test-domain"
                type="text"
                required
                value={testConfirmDomain}
                onChange={e => setTestConfirmDomain(e.target.value)}
                placeholder={selectedSite.domain}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100"
              />
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setShowTestConfirm(false)}
                className="px-3.5 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  busyAction === 'schema-test' ||
                  testConfirmDomain.trim().toLowerCase() !== selectedSite.domain.toLowerCase()
                }
                className="px-4 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-40 text-slate-950 text-xs font-semibold"
              >
                {busyAction === 'schema-test' ? 'Executing test…' : 'Run authorized test'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Two-Step Deletion Confirmation Dialogs */}
      {deleteStep > 0 && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-site-dialog-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4"
        >
          {deleteStep === 1 ? (
            <div className="w-full max-w-md rounded-2xl border border-rose-500/40 bg-[#0F172A] p-5 space-y-4 shadow-2xl">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <AlertTriangle className="w-5 h-5 text-rose-400" />
                  <h3 id="delete-site-dialog-title" className="text-sm font-semibold text-slate-100">
                    Delete deployment — {selectedSite.domain}?
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setDeleteStep(0)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="text-xs text-slate-300 space-y-2 leading-relaxed">
                <p>This action will permanently remove the following data for <strong>{selectedSite.domain}</strong>:</p>
                <ul className="list-disc pl-5 space-y-1 text-slate-300">
                  <li>Site integration configuration and demo/lab settings</li>
                  <li>Active and historical API key credentials/hashes</li>
                  <li>Domain verification, heartbeat, and health status records</li>
                  <li>Stored metadata schema snapshots</li>
                  <li>All security events, alerts, and telemetry scoped to this site</li>
                </ul>
                <p className="text-slate-400">
                  Your account, unrelated deployments, and a minimal non-secret audit record of this deletion are preserved.
                </p>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setDeleteStep(0)}
                  className="px-3.5 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => setDeleteStep(2)}
                  className="px-4 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold"
                >
                  Continue to final confirmation
                </button>
              </div>
            </div>
          ) : (
            <form
              onSubmit={handleConfirmDeleteDeployment}
              className="w-full max-w-md rounded-2xl border border-rose-500/60 bg-[#0F172A] p-5 space-y-4 shadow-2xl"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <Trash2 className="w-5 h-5 text-rose-400" />
                  <h3 id="delete-site-dialog-title" className="text-sm font-semibold text-rose-200">
                    Final confirmation — Permanently delete
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setDeleteStep(0)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                This cannot be undone. Re-enter <code className="text-rose-300">{selectedSite.domain}</code> below to permanently delete this deployment and close active telemetry streams.
              </p>
              <input
                type="text"
                required
                autoFocus
                value={deleteConfirmDomain}
                onChange={e => setDeleteConfirmDomain(e.target.value)}
                placeholder={selectedSite.domain}
                aria-label="Re-enter website domain to permanently delete"
                className="w-full rounded-lg border border-rose-500/40 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100"
              />
              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setDeleteStep(1)}
                  className="px-3.5 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Back
                </button>
                <button
                  type="submit"
                  disabled={
                    busyAction === 'delete-site' ||
                    deleteConfirmDomain.trim().toLowerCase() !== selectedSite.domain.toLowerCase()
                  }
                  className="px-4 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white text-xs font-semibold"
                >
                  {busyAction === 'delete-site' ? 'Deleting…' : 'Permanently delete'}
                </button>
              </div>
            </form>
          )}
        </div>
      )}
    </section>
  );
};
