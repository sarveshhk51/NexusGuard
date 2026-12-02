import React from 'react';
import { Users, ShieldCheck, KeyRound } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { MonitoredSite } from '../../types/soc';

interface UsersViewProps {
  sites?: MonitoredSite[];
}

export const UsersView: React.FC<UsersViewProps> = ({ sites = [] }) => {
  const { user, logout } = useAuth();

  return (
    <div className="space-y-5">
      <div>
        <h2 className="soc-section-heading text-slate-100">
          Account &amp; workspace authorization
        </h2>
        <p className="text-xs text-slate-300">
          Authenticated operator identity, workspace tenant boundary, and active session controls.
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
              <dt className="text-slate-400">Role:</dt>
              <dd className="font-mono text-blue-300 uppercase">{user?.role || '—'}</dd>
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

      <div className="bg-soc-surface rounded-xl border border-soc-border p-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-xs text-slate-300">
          <KeyRound className="w-4 h-4 text-slate-400" aria-hidden="true" />
          <span>New accounts are provisioned by workspace administrators via the backend CLI.</span>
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
