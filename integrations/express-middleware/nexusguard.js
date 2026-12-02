/**
 * NexusGuard Server-Side Express Integration Middleware
 *
 * Reads NEXUSGUARD_API_KEY and NEXUSGUARD_INGEST_URL strictly from server environment variables.
 * Never expose NEXUSGUARD_API_KEY in client-side JS, HTML, or public bundles.
 */

const crypto = require('crypto');

const DEFAULT_DECOY_PATHS = new Set([
  '/wp-login.php',
  '/.env',
  '/.git/config',
  '/admin/backup.sql',
  '/phpmyadmin',
]);

function createNexusGuardMiddleware(options = {}) {
  const apiKey = process.env.NEXUSGUARD_API_KEY || '';
  const baseUrl = (process.env.NEXUSGUARD_INGEST_URL || options.ingestUrl || '').replace(/\/$/, '');
  const siteDomain = options.siteDomain || process.env.NEXUSGUARD_SITE_DOMAIN;
  const heartbeatIntervalMs = options.heartbeatIntervalMs || 60000;
  const decoyPaths = new Set(options.decoyPaths || DEFAULT_DECOY_PATHS);

  if (!apiKey || !baseUrl) {
    console.warn('[NexusGuard] Missing NEXUSGUARD_API_KEY or NEXUSGUARD_INGEST_URL; telemetry disabled.');
  }

  async function postJson(path, body) {
    if (!apiKey || !baseUrl) return;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    try {
      await fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-NexusGuard-Key': apiKey,
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } catch {
      // Non-blocking: never fail customer request handling if telemetry endpoint is unreachable
    } finally {
      clearTimeout(timer);
    }
  }

  function sendHeartbeat(status = 'ok') {
    return postJson('/api/ingest/heartbeat', {
      site_domain: siteDomain,
      runtime: 'nodejs-express',
      sdk_version: '1.0.0',
      status,
      uptime_seconds: Math.floor(process.uptime()),
    });
  }

  function reportEvent(event) {
    return postJson('/api/ingest/events', {
      site_domain: siteDomain,
      idempotency_key: event.idempotency_key || crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      ...event,
    });
  }

  let intervalHandle = null;
  function startHeartbeat() {
    sendHeartbeat('ok');
    intervalHandle = setInterval(() => sendHeartbeat('ok'), heartbeatIntervalMs);
    if (intervalHandle.unref) intervalHandle.unref();
    return () => {
      if (intervalHandle) clearInterval(intervalHandle);
    };
  }

  function middleware(req, res, next) {
    const reqPath = (req.path || '/').toLowerCase();
    const clientIp = (req.headers['x-forwarded-for'] || req.ip || '0.0.0.0')
      .toString()
      .split(',')[0]
      .trim();

    if (decoyPaths.has(reqPath)) {
      reportEvent({
        event_type: 'DECOY_ACCESS',
        severity: 'CRITICAL',
        source_ip: clientIp,
        http_method: req.method,
        request_path: req.originalUrl || reqPath,
        user_agent: String(req.headers['user-agent'] || '').slice(0, 250),
        detection_reason: `Server-side decoy route probe detected on ${reqPath}`,
      });
    }

    res.on('finish', () => {
      if (res.statusCode === 401 || res.statusCode === 403) {
        reportEvent({
          event_type: 'AUTHENTICATION_ANOMALY',
          severity: res.statusCode === 403 ? 'HIGH' : 'MEDIUM',
          source_ip: clientIp,
          http_method: req.method,
          request_path: req.originalUrl || reqPath,
          status_code: res.statusCode,
          user_agent: String(req.headers['user-agent'] || '').slice(0, 250),
          detection_reason: `Unauthorized HTTP ${res.statusCode} response on ${reqPath}`,
        });
      }
    });

    next();
  }

  return { middleware, startHeartbeat, sendHeartbeat, reportEvent };
}

module.exports = { createNexusGuardMiddleware };
