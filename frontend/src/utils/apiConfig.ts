/**
 * NexusGuard API & WebSocket Configuration + Centralized Request Layer.
 * - Resolves central FastAPI backend URL from VITE_API_BASE_URL / VITE_API_URL
 * - Sends credentialed HttpOnly cookies (+ tab-scoped Bearer fallback)
 * - Enforces request timeouts & external AbortSignal cancellation
 * - Deduplicates concurrent identical GET requests
 * - Retries safe transient GET failures (502/503/504/network) with backoff
 * - Provides short-lived in-memory SWR caching cleared on logout / 401 expiry
 */

const DEFAULT_PROD_API_BASE = 'https://nexusguard-1.onrender.com';

function resolveApiBaseUrl(): string {
  const configured = (
    import.meta.env.VITE_API_BASE_URL ||
    import.meta.env.VITE_API_URL ||
    ''
  ).trim().replace(/\/+$/, '');

  if (import.meta.env.PROD) {
    const isInvalidProdOverride =
      !configured ||
      configured === '/' ||
      configured.includes('localhost') ||
      configured.includes('127.0.0.1') ||
      configured.includes('nexusguard-main.vercel.app');
    return isInvalidProdOverride ? DEFAULT_PROD_API_BASE : configured;
  }

  return configured;
}

export const API_BASE_URL = resolveApiBaseUrl();

function resolveWsBaseUrl(): string {
  const explicitWs = (
    import.meta.env.VITE_WS_BASE_URL ||
    import.meta.env.VITE_WS_URL ||
    ''
  ).trim().replace(/\/+$/, '');

  if (explicitWs) {
    if (
      import.meta.env.PROD &&
      (explicitWs.includes('localhost') ||
        explicitWs.includes('127.0.0.1') ||
        explicitWs.includes('nexusguard-main.vercel.app'))
    ) {
      return `${DEFAULT_PROD_API_BASE.replace(/^https:\/\//i, 'wss://')}/ws`;
    }
    return explicitWs;
  }
  if (API_BASE_URL) {
    return `${API_BASE_URL.replace(/^http(s?):\/\//i, 'ws$1://')}/ws`;
  }
  if (typeof window !== 'undefined' && window.location?.host) {
    const proto = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
    return `${proto}${window.location.host}/ws`;
  }
  return '';
}

export const WS_BASE_URL = resolveWsBaseUrl();

export const SESSION_EXPIRED_EVENT = 'nexusguard:session-expired';
const SESSION_TOKEN_STORAGE_KEY = 'nexusguard_session_token';
const SESSION_HINT_KEY = 'nexusguard_has_session_hint';
const DEFAULT_REQUEST_TIMEOUT_MS = 12_000;
const TRANSIENT_STATUS_CODES = new Set([502, 503, 504]);

interface CacheEntry {
  data: unknown;
  expiresAt: number;
}

const inflightGetRequests = new Map<string, Promise<Response>>();
const swrCache = new Map<string, CacheEntry>();

export function getSessionToken(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.sessionStorage.getItem(SESSION_TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setSessionToken(token: string | null | undefined): void {
  if (typeof window === 'undefined') return;
  try {
    if (token && token.trim()) {
      window.sessionStorage.setItem(SESSION_TOKEN_STORAGE_KEY, token.trim());
      window.localStorage.setItem(SESSION_HINT_KEY, '1');
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
}

export function hasSessionHint(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return Boolean(getSessionToken() || window.localStorage.getItem(SESSION_HINT_KEY));
  } catch {
    return Boolean(getSessionToken());
  }
}

export function clearSessionHint(): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.removeItem(SESSION_HINT_KEY);
  } catch {
    // ignore storage errors
  }
}

export function clearSessionToken(): void {
  setSessionToken(null);
  clearSessionHint();
  invalidateApiCache();
}

export function getApiUrl(endpoint: string): string {
  if (endpoint.startsWith('http://') || endpoint.startsWith('https://')) {
    return endpoint;
  }
  const cleanEndpoint = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;
  return `${API_BASE_URL}${cleanEndpoint}`;
}

export function invalidateApiCache(prefix?: string): void {
  if (!prefix) {
    swrCache.clear();
    return;
  }
  for (const key of Array.from(swrCache.keys())) {
    if (key.startsWith(prefix)) {
      swrCache.delete(key);
    }
  }
}

export const SUPERSEDED_SESSION_MESSAGE =
  'Your account was signed in on another device. This session is no longer active.';

export interface SessionExpiredDetail {
  reason?: 'superseded' | 'account_disabled' | 'expired';
  message?: string;
}

export function notifySessionExpired(detail?: SessionExpiredDetail): void {
  clearSessionToken();
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent<SessionExpiredDetail>(SESSION_EXPIRED_EVENT, { detail }));
  }
}

export interface ApiFetchOptions extends RequestInit {
  timeoutMs?: number;
  retries?: number;
  deduplicate?: boolean;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const externalSignal = init.signal;
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      throw new DOMException('Aborted', 'AbortError');
    }
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }

  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

/**
 * Credentialed fetch wrapper with timeout, GET deduplication, safe transient retries,
 * and automatic 401 session-expiry notification.
 */
export async function apiFetch(endpoint: string, init: ApiFetchOptions = {}): Promise<Response> {
  const {
    timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    retries,
    deduplicate,
    ...fetchInit
  } = init;

  const method = (fetchInit.method || 'GET').toUpperCase();
  const isSafeRead = method === 'GET' || method === 'HEAD';
  const url = getApiUrl(endpoint);
  const headers = new Headers(fetchInit.headers || undefined);
  const fallbackToken = getSessionToken();
  if (fallbackToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${fallbackToken}`);
  }
  if (typeof window !== 'undefined' && !headers.has('X-Device-Id')) {
    try {
      const devId = window.localStorage.getItem('nexusguard_device_id');
      if (devId) headers.set('X-Device-Id', devId);
    } catch {
      // ignore storage read error
    }
  }

  const shouldDedupe = (deduplicate ?? isSafeRead) && !fetchInit.signal;
  const dedupeKey = shouldDedupe ? `${method}:${url}:${fallbackToken ? fallbackToken.slice(0, 12) : 'cookie'}` : '';

  if (shouldDedupe) {
    const existing = inflightGetRequests.get(dedupeKey);
    if (existing) {
      const resp = await existing;
      return resp.clone();
    }
  }

  const maxRetries = retries ?? (isSafeRead && !endpoint.startsWith('/api/auth/') ? 1 : 0);

  const runRequest = async (): Promise<Response> => {
    let lastError: unknown;
    let response: Response | null = null;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        response = await fetchWithTimeout(
          url,
          {
            ...fetchInit,
            method,
            headers,
            credentials: 'include',
          },
          timeoutMs
        );
        if (attempt < maxRetries && TRANSIENT_STATUS_CODES.has(response.status)) {
          await new Promise((r) => setTimeout(r, 600 * Math.pow(2, attempt)));
          continue;
        }
        break;
      } catch (err: any) {
        lastError = err;
        if (err?.name === 'AbortError' && fetchInit.signal?.aborted) {
          throw err;
        }
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, 600 * Math.pow(2, attempt)));
          continue;
        }
        throw lastError;
      }
    }

    if (!response) {
      throw lastError || new Error('Network request failed');
    }

    const isAuthCheck =
      endpoint.startsWith('/api/auth/login') ||
      endpoint.startsWith('/api/auth/me') ||
      endpoint.startsWith('/api/auth/logout');

    if (response.status === 401 && !isAuthCheck) {
      let reason: SessionExpiredDetail['reason'] = 'expired';
      let message = 'Your session has expired. Sign in again to continue.';
      const statusHdr = (response.headers.get('X-NexusGuard-Session-Status') || '').toLowerCase();
      if (statusHdr === 'superseded') {
        reason = 'superseded';
        message = SUPERSEDED_SESSION_MESSAGE;
      } else if (statusHdr === 'account_disabled') {
        reason = 'account_disabled';
        message = 'Your account has been disabled by an administrator.';
      } else {
        try {
          const cloneBody = await response.clone().json();
          const detailText = typeof cloneBody?.detail === 'string' ? cloneBody.detail : '';
          if (detailText.toLowerCase().includes('another device')) {
            reason = 'superseded';
            message = SUPERSEDED_SESSION_MESSAGE;
          } else if (detailText.toLowerCase().includes('disabled')) {
            reason = 'account_disabled';
            message = detailText;
          }
        } catch {
          // ignore non-JSON 401 body
        }
      }
      notifySessionExpired({ reason, message });
    }

    return response;
  };

  if (shouldDedupe) {
    const promise = runRequest().finally(() => {
      inflightGetRequests.delete(dedupeKey);
    });
    inflightGetRequests.set(dedupeKey, promise);
    const resp = await promise;
    return resp.clone();
  }

  return runRequest();
}

export function getCachedJson<T>(endpoint: string): T | null {
  const entry = swrCache.get(endpoint);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    swrCache.delete(endpoint);
    return null;
  }
  return entry.data as T;
}

export async function apiFetchCachedJson<T>(
  endpoint: string,
  options: { ttlMs?: number; forceRefresh?: boolean; timeoutMs?: number; signal?: AbortSignal } = {}
): Promise<T | null> {
  const { ttlMs = 15_000, forceRefresh = false, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS, signal } = options;
  if (!forceRefresh) {
    const cached = getCachedJson<T>(endpoint);
    if (cached !== null) {
      return cached;
    }
  }
  const res = await apiFetch(endpoint, { timeoutMs, signal });
  if (!res.ok) return null;
  const data = (await res.json()) as T;
  if (swrCache.size > 100) {
    const firstKey = swrCache.keys().next().value;
    if (firstKey) swrCache.delete(firstKey);
  }
  swrCache.set(endpoint, { data, expiresAt: Date.now() + ttlMs });
  return data;
}
