import React, { useCallback, useEffect, useState } from 'react';
import { Users, ShieldCheck, KeyRound, UserPlus, Loader2 } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { MonitoredSite } from '../../types/soc';
import { apiFetch } from '../../utils/apiConfig';
import {
  ClientIdentityInfo,
  ensureBrowserDeviceId,
  fetchClientIdentity,
} from '../../utils/deviceIdentity';

interface UsersViewProps {
  sites?: MonitoredSite[];
}

interface WorkspaceUserItem {
  id: number;
  email: string;
  full_name: string;
  role: 'admin' | 'analyst' | 'viewer' | string;
  is_active: boolean;
  created_at?: string | null;
}

export const UsersView: React.FC<UsersViewProps> = ({ sites = [] }) => {
  const { user, logout } = useAuth();
  const isAdmin = (user?.role || '').toLowerCase() === 'admin';

  const [members, setMembers] = useState<WorkspaceUserItem[]>([]);
  const [loadingMembers, setLoadingMembers] = useState(false);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<'admin' | 'analyst' | 'viewer'>('analyst');
  const [creating, setCreating] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);
  const [clientIdentity, setClientIdentity] = useState<ClientIdentityInfo | null>(null);
  const browserUuid = ensureBrowserDeviceId();

  useEffect(() => {
    let active = true;
    fetchClientIdentity().then((info) => {
      if (active && info) setClientIdentity(info);
    }).catch(() => {});
    return () => { active = false; };
  }, []);

  const loadWorkspaceUsers = useCallback(async () => {
    if (!isAdmin) return;
    setLoadingMembers(true);
    try {
      const res = await apiFetch('/api/auth/users');
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) {
          setMembers(data);
        }
      }
    } finally {
      setLoadingMembers(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    loadWorkspaceUsers();
  }, [loadWorkspaceUsers]);

  const handleProvision = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin || creating) return;
    setCreating(true);
    setFeedback(null);
    try {
      const res = await apiFetch('/api/auth/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim(),
          full_name: fullName.trim(),
          password,
          role,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setFeedback({ ok: false, msg: data.detail || 'Unable to provision workspace user.' });
        return;
      }
      setEmail('');
      setFullName('');
      setPassword('');
      setRole('analyst');
      setFeedback({ ok: true, msg: `Provisioned ${data.email} (${data.role}).` });
      await loadWorkspaceUsers();
    } catch {
      setFeedback({ ok: false, msg: 'Backend unreachable while creating workspace user.' });
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="soc-section-heading text-slate-100">
          Account &amp; workspace authorization
        </h2>
        <p className="text-xs text-slate-300">
          Authenticated operator identity, three-tier RBAC permissions, and tenant workspace controls.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-soc-surface rounded-xl border border-soc-border p-5 space-y-3">
          <div className="flex items-center gap-2.5">
            <Users className="w-4 h-4 text-blue-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">Authenticated operator</h3>
          </div>

          <dl className="space-y-2 text-xs pt-2 border-t border-soc-border">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Name:</dt>
              <dd className="text-slate-100 font-medium">{user?.full_name || '—'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Email:</dt>
              <dd className="font-mono text-slate-200">{user?.email || '—'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Role tier:</dt>
              <dd className="font-mono text-blue-300 uppercase">{user?.role || '—'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Observed Client IP:</dt>
              <dd className="font-mono text-slate-200">
                {clientIdentity?.observed_ip
                  ? `${clientIdentity.observed_ip} (${clientIdentity.ip_type})`
                  : 'IP unavailable'}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Browser Installation UUID:</dt>
              <dd className="font-mono text-slate-300 truncate max-w-[230px]" title={browserUuid || undefined}>
                {browserUuid || 'Unavailable'}
              </dd>
            </div>
          </dl>
        </div>

        <div className="bg-soc-surface rounded-xl border border-soc-border p-5 space-y-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">Tenant workspace</h3>
          </div>

          <dl className="space-y-2 text-xs pt-2 border-t border-soc-border">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Workspace:</dt>
              <dd className="text-slate-100 font-medium">{user?.tenant_name || '—'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Tenant ID:</dt>
              <dd className="font-mono text-slate-200">{user?.tenant_id ?? '—'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Registered sites:</dt>
              <dd className="font-mono text-slate-200">{sites.length}</dd>
            </div>
          </dl>
        </div>
      </div>

      {isAdmin && (
        <div className="bg-soc-surface rounded-xl border border-soc-border p-5 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <UserPlus className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-100">
                Workspace operators (Admin RBAC Management)
              </h3>
            </div>
            {loadingMembers && <Loader2 className="w-4 h-4 animate-spin text-slate-400" />}
          </div>

          <form onSubmit={handleProvision} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
            <input
              type="text"
              required
              value={fullName}
              onChange={e => setFullName(e.target.value)}
              placeholder="Full name"
              className="rounded-lg border border-slate-700 bg-slate-950/90 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
            />
            <input
              type="email"
              required
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="operator@domain.com"
              className="rounded-lg border border-slate-700 bg-slate-950/90 px-3 py-1.5 text-xs font-mono text-slate-100 placeholder:text-slate-500"
            />
            <input
              type="password"
              required
              minLength={10}
              value={password}
              onChange={e => setPassword(e.target.value)}
              placeholder="Password (min 10 chars)"
              className="rounded-lg border border-slate-700 bg-slate-950/90 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
            />
            <select
              value={role}
              onChange={e => setRole(e.target.value as 'admin' | 'analyst' | 'viewer')}
              className="rounded-lg border border-slate-700 bg-slate-950/90 px-3 py-1.5 text-xs text-slate-100"
            >
              <option value="viewer">Viewer (Read-only)</option>
              <option value="analyst">Analyst (Triage &amp; Contain)</option>
              <option value="admin">Admin (Full Control)</option>
            </select>
            <button
              type="submit"
              disabled={creating}
              className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-medium cursor-pointer"
            >
              {creating ? 'Provisioning...' : 'Add operator'}
            </button>
          </form>

          {feedback && (
            <p className={`text-xs ${feedback.ok ? 'text-emerald-300' : 'text-red-300'}`}>
              {feedback.msg}
            </p>
          )}

          {members.length > 0 && (
            <div className="overflow-x-auto border-t border-soc-border pt-3">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400">
                  <tr>
                    <th className="py-1.5 pr-3">Name</th>
                    <th className="py-1.5 pr-3">Email</th>
                    <th className="py-1.5 pr-3">Role</th>
                    <th className="py-1.5 pr-3">Status</th>
                    <th className="py-1.5 text-right">Access</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border/60 text-slate-200">
                  {members.map(m => (
                    <tr key={m.id}>
                      <td className="py-2 pr-3">{m.full_name}</td>
                      <td className="py-2 pr-3 font-mono">{m.email}</td>
                      <td className="py-2 pr-3 font-mono uppercase text-blue-300">{m.role}</td>
                      <td className={`py-2 pr-3 ${m.is_active ? 'text-emerald-300' : 'text-rose-300'}`}>
                        {m.is_active ? 'Active' : 'Disabled'}
                      </td>
                      <td className="py-2 text-right">
                        {m.id !== user?.id && (
                          <button
                            type="button"
                            onClick={async () => {
                              const res = await apiFetch(`/api/auth/users/${m.id}/status`, {
                                method: 'PATCH',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({ is_active: !m.is_active }),
                              });
                              if (res.ok) {
                                await loadWorkspaceUsers();
                              }
                            }}
                            className="px-2 py-0.5 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 text-[11px] text-slate-200 cursor-pointer"
                          >
                            {m.is_active ? 'Disable' : 'Enable'}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <div className="bg-soc-surface rounded-xl border border-soc-border p-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-xs text-slate-300">
          <KeyRound className="w-4 h-4 text-slate-400" aria-hidden="true" />
          <span>
            RBAC enforces least-privilege permissions (`viewer`, `analyst`, `admin`) server-side on all API routes.
          </span>
        </div>
        <button
          type="button"
          onClick={() => logout()}
          className="px-3.5 py-2 rounded-lg bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong text-xs font-medium cursor-pointer"
        >
          Sign out of this session
        </button>
      </div>
    </div>
  );
};
