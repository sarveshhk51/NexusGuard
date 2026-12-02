import React, { useState } from 'react';
import {
  ShieldAlert,
  ArrowLeft,
  Eye,
  EyeOff,
  AlertCircle,
  Info,
  Loader2,
  Lock
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';

interface LoginPageProps {
  onNavigateLanding: () => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ onNavigateLanding }) => {
  const { login, sessionNotice, clearSessionNotice } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    clearSessionNotice();

    if (!email.trim() || !password) {
      setErrorMessage('Enter your email address and password.');
      return;
    }

    setSubmitting(true);
    try {
      await login(email.trim(), password);
    } catch (err: any) {
      setErrorMessage(err?.message || 'Invalid email or password.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-soc-canvas text-slate-100 flex flex-col justify-center px-4 py-10 relative overflow-hidden">
      <div
        className="pointer-events-none absolute inset-0 opacity-35"
        aria-hidden="true"
        style={{
          backgroundImage:
            'radial-gradient(circle at 50% 15%, rgba(37, 99, 235, 0.16), transparent 45%)',
        }}
      />

      <div className="relative z-10 w-full max-w-md mx-auto space-y-6 animate-surface-enter">
        <div>
          <button
            type="button"
            onClick={onNavigateLanding}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-slate-100 transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Back to NexusGuard</span>
          </button>
        </div>

        <div className="rounded-2xl bg-soc-surface border border-soc-border-strong p-6 sm:p-8 shadow-2xl space-y-6">
          {/* Header */}
          <div className="space-y-2">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-blue-950/80 border border-blue-600/40 flex items-center justify-center text-blue-400">
                <ShieldAlert className="w-5 h-5" aria-hidden="true" />
              </div>
              <span className="font-display font-bold text-lg tracking-tight text-slate-50">
                NexusGuard
              </span>
            </div>
            <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-50 pt-1">
              Sign in to workspace
            </h1>
            <p className="text-sm text-slate-300">
              Use your administrator-provisioned credentials to access the SOC console.
            </p>
          </div>

          {/* Session Expired / Logout Notice */}
          {sessionNotice && !errorMessage && (
            <div
              role="status"
              className={`p-3 rounded-lg border text-xs flex items-start gap-2.5 ${
                sessionNotice.tone === 'warning'
                  ? 'bg-amber-950/40 border-amber-700/70 text-amber-100'
                  : 'bg-blue-950/40 border-blue-800/70 text-blue-100'
              }`}
            >
              <Info className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{sessionNotice.message}</span>
            </div>
          )}

          {/* Safe Authentication Failure Alert */}
          {errorMessage && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-red-950/50 border border-red-700/80 text-red-100 text-xs flex items-start gap-2.5"
            >
              <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* Login Form */}
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div className="space-y-1.5">
              <label htmlFor="login-email" className="block text-xs font-medium text-slate-200">
                Email address
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                required
                disabled={submitting}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@organization.com"
                className="w-full rounded-lg bg-soc-canvas border border-soc-border-strong px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 disabled:opacity-60"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="login-password" className="block text-xs font-medium text-slate-200">
                Password
              </label>
              <div className="relative">
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  disabled={submitting}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full rounded-lg bg-soc-canvas border border-soc-border-strong pl-3.5 pr-10 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 disabled:opacity-60"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(prev => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-slate-100 cursor-pointer"
                >
                  {showPassword ? (
                    <EyeOff className="w-4 h-4" aria-hidden="true" />
                  ) : (
                    <Eye className="w-4 h-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-blue-800 disabled:cursor-not-allowed text-white text-sm font-semibold flex items-center justify-center gap-2 transition-colors cursor-pointer mt-2"
            >
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  <span>Signing in...</span>
                </>
              ) : (
                <>
                  <Lock className="w-4 h-4" aria-hidden="true" />
                  <span>Log in</span>
                </>
              )}
            </button>
          </form>

          <div className="pt-3 border-t border-soc-border text-xs text-slate-400">
            Access is restricted to provisioned accounts. Contact your administrator if you need access.
          </div>
        </div>
      </div>
    </div>
  );
};
