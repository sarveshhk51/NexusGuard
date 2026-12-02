/**
 * NexusGuard API Configuration.
 * Handles environment-aware URL resolution and credentialed authenticated requests.
 */

export const API_BASE_URL = (import.meta.env.VITE_API_URL || '').replace(/\/$/, '');

export const WS_BASE_URL =
  import.meta.env.VITE_WS_URL ||
  (API_BASE_URL
    ? API_BASE_URL.replace(/^http/, 'ws') + '/ws'
    : typeof window !== 'undefined'
    ? (window.location.protocol === 'https:' ? 'wss://' : 'ws://') + window.location.host + '/ws'
    : 'ws://127.0.0.1:8000/ws');

export const SESSION_EXPIRED_EVENT = 'nexusguard:session-expired';

export function getApiUrl(endpoint: string): string {
  if (endpoint.startsWith('http://') || endpoint.startsWith('https://')) {
    return endpoint;
  }
  const cleanEndpoint = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;
  return `${API_BASE_URL}${cleanEndpoint}`;
}

export function notifySessionExpired(): void {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent(SESSION_EXPIRED_EVENT));
  }
}

/**
 * Credentialed fetch wrapper that sends HttpOnly session cookies and
 * notifies the auth context if an authenticated session expires (HTTP 401).
 */
export async function apiFetch(endpoint: string, init: RequestInit = {}): Promise<Response> {
  const response = await fetch(getApiUrl(endpoint), {
    ...init,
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
