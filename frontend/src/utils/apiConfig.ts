/**
 * NexusGuard API & WebSocket Configuration.
 * Resolves the central FastAPI backend URL from VITE_API_BASE_URL (or VITE_API_URL)
 * and sends credentialed HttpOnly session cookies cleanly across environments.
 */

const DEFAULT_PROD_API_BASE = 'https://nexusguard-1.onrender.com';

const rawApiBase = (
  import.meta.env.VITE_API_BASE_URL ||
  import.meta.env.VITE_API_URL ||
  (import.meta.env.PROD ? DEFAULT_PROD_API_BASE : '')
).trim();

export const API_BASE_URL = rawApiBase.replace(/\/+$/, '');

function resolveWsBaseUrl(): string {
  const explicitWs = (
    import.meta.env.VITE_WS_BASE_URL ||
    import.meta.env.VITE_WS_URL ||
    ''
  ).trim();
  if (explicitWs) {
    return explicitWs.replace(/\/+$/, '');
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
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
}

export function clearSessionToken(): void {
  setSessionToken(null);
}

export function getApiUrl(endpoint: string): string {
  if (endpoint.startsWith('http://') || endpoint.startsWith('https://')) {
    return endpoint;
  }
  const cleanEndpoint = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;
  return `${API_BASE_URL}${cleanEndpoint}`;
}

export function notifySessionExpired(): void {
  clearSessionToken();
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent(SESSION_EXPIRED_EVENT));
  }
}

/**
 * Credentialed fetch wrapper that sends HttpOnly session cookies (plus tab-scoped Bearer fallback
 * when cross-site cookies are restricted) and notifies the auth context on HTTP 401 expiry.
 */
export async function apiFetch(endpoint: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers || undefined);
  const fallbackToken = getSessionToken();
  if (fallbackToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${fallbackToken}`);
  }

  const response = await fetch(getApiUrl(endpoint), {
    ...init,
    headers,
    credentials: 'include',
  });

  const isAuthCheck =
    endpoint.startsWith('/api/auth/login') ||
    endpoint.startsWith('/api/auth/me') ||
    endpoint.startsWith('/api/auth/logout');

  if (response.status === 401 && !isAuthCheck) {
    notifySessionExpired();
  }

  return response;
}
