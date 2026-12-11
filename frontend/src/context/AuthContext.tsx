import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import {
  apiFetch,
  clearSessionToken,
  getApiUrl,
  hasSessionHint,
  SESSION_EXPIRED_EVENT,
  SessionExpiredDetail,
  setSessionToken,
  SUPERSEDED_SESSION_MESSAGE,
} from '../utils/apiConfig';

export interface AuthenticatedUser {
  id: number;
  email: string;
  full_name: string;
  role: string;
  tenant_id: number;
  tenant_name: string;
}

export type AuthStatus = 'loading' | 'unauthenticated' | 'authenticated';

export interface SessionNotice {
  tone: 'info' | 'warning';
  message: string;
}

interface AuthContextValue {
  authStatus: AuthStatus;
  user: AuthenticatedUser | null;
  sessionNotice: SessionNotice | null;
  clearSessionNotice: () => void;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [authStatus, setAuthStatus] = useState<AuthStatus>(() => {
    if (typeof window !== 'undefined' && window.location.pathname === '/' && !hasSessionHint()) {
      return 'unauthenticated';
    }
    return 'loading';
  });
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [sessionNotice, setSessionNotice] = useState<SessionNotice | null>(null);

  const refreshSession = useCallback(async () => {
    try {
      const res = await apiFetch('/api/auth/me', { timeoutMs: 20_000, retries: 2 });
      if (res.ok) {
        const data = await res.json();
        if (data?.user) {
          setUser(data.user);
          setAuthStatus('authenticated');
          return;
        }
      }
      if (res.status === 401 || res.status === 403) {
        const hdr = (res.headers.get('X-NexusGuard-Session-Status') || '').toLowerCase();
        const body = await res.clone().json().catch(() => ({}));
        const detailText = typeof body?.detail === 'string' ? body.detail : '';
        const isSuperseded =
          hdr === 'superseded' || detailText.toLowerCase().includes('another device');
        const isDisabled =
          hdr === 'account_disabled' || detailText.toLowerCase().includes('disabled');
        setUser(null);
        clearSessionToken();
        if (isSuperseded) {
          setSessionNotice({ tone: 'warning', message: SUPERSEDED_SESSION_MESSAGE });
        } else if (isDisabled) {
          setSessionNotice({
            tone: 'warning',
            message: detailText || 'Your account has been disabled by an administrator.',
          });
        }
        setAuthStatus('unauthenticated');
        return;
      }
      // Transient 5xx/timeout during Render cold start: retry once before falling back
      if (hasSessionHint()) {
        await new Promise((r) => setTimeout(r, 1500));
        const retryRes = await apiFetch('/api/auth/me', { timeoutMs: 20_000, retries: 1 });
        if (retryRes.ok) {
          const data = await retryRes.json();
          if (data?.user) {
            setUser(data.user);
            setAuthStatus('authenticated');
            return;
          }
        }
        if (retryRes.status === 401 || retryRes.status === 403) {
          setUser(null);
          clearSessionToken();
          setAuthStatus('unauthenticated');
          return;
        }
      }
      setUser(null);
      setAuthStatus('unauthenticated');
    } catch {
      setUser(null);
      setAuthStatus('unauthenticated');
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  useEffect(() => {
    const handleExpired = (ev: Event) => {
      const customEv = ev as CustomEvent<SessionExpiredDetail | undefined>;
      const reason = customEv?.detail?.reason;
      const msg =
        customEv?.detail?.message ||
        (reason === 'superseded'
          ? SUPERSEDED_SESSION_MESSAGE
          : 'Your session has expired. Sign in again to continue.');
      setUser(null);
      setAuthStatus('unauthenticated');
      setSessionNotice({
        tone: 'warning',
        message: msg,
      });
    };

    window.addEventListener(SESSION_EXPIRED_EVENT, handleExpired);
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, handleExpired);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const attemptLogin = () =>
      apiFetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
        timeoutMs: 22000,
      });

    let res: Response;
    try {
      res = await attemptLogin();
    } catch {
      // Single retry for Render free-tier cold start / transient network blip
      await new Promise((r) => setTimeout(r, 1200));
      try {
        res = await attemptLogin();
      } catch {
        // Distinguish CORS origin block from backend unavailability
        try {
          await fetch(getApiUrl('/health'), { mode: 'no-cors' });
          const currentOrigin = typeof window !== 'undefined' ? window.location.origin : 'this domain';
          throw new Error(
            `Authentication request was blocked by CORS for ${currentOrigin}. Add this origin to CORS_ORIGINS on Render.`
          );
        } catch (probeErr: any) {
          if (probeErr?.message?.includes('blocked by CORS')) {
            throw probeErr;
          }
          throw new Error('Unable to reach authentication service. Please try again.');
        }
      }
    }

    if (!res.ok) {
      if (res.status === 401 || res.status === 422) {
        throw new Error('Invalid email or password.');
      }
      if (res.status >= 500) {
        throw new Error(`Authentication service unavailable (HTTP ${res.status}). Please try again later.`);
      }
      const isJson = (res.headers.get('content-type') || '').includes('application/json');
      if (!isJson) {
        throw new Error(`Authentication backend unavailable (HTTP ${res.status}).`);
      }
      const errBody = await res.json().catch(() => ({}));
      const detail = typeof errBody?.detail === 'string' ? errBody.detail : '';
      throw new Error(detail || `Sign in failed (HTTP ${res.status}). Please try again.`);
    }

    const data = await res.json();
    if (!data?.user) {
      throw new Error('Unexpected authentication response.');
    }

    setSessionToken(data.access_token || null);
    setUser(data.user);
    setSessionNotice(null);
    setAuthStatus('authenticated');
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Proceed with local session clear even if server is temporarily unreachable
    } finally {
      clearSessionToken();
      setUser(null);
      setAuthStatus('unauthenticated');
      setSessionNotice({
        tone: 'info',
        message: 'You have been signed out.',
      });
    }
  }, []);

  const clearSessionNotice = useCallback(() => {
    setSessionNotice(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        authStatus,
        user,
        sessionNotice,
        clearSessionNotice,
        login,
        logout,
        refreshSession,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
