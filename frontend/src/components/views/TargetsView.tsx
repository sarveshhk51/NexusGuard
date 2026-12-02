import React from 'react';
import { Globe, RefreshCw, PlusCircle } from 'lucide-react';
import { MonitoredSite } from '../../types/soc';
import { formatRelativeTime } from '../../utils/formatters';

interface TargetsViewProps {
  sites?: MonitoredSite[];
  selectedSiteId?: number | null;
  onSelectSite?: (siteId: number) => void;
  onRefreshSites?: () => void;
  onGoToSetup?: () => void;
}

export const TargetsView: React.FC<TargetsViewProps> = ({
  sites = [],
  selectedSiteId = null,
  onSelectSite,
  onRefreshSites,
  onGoToSetup
}) => {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="soc-section-heading text-slate-100">
            Registered websites &amp; monitored surfaces
          </h2>
          <p className="text-xs text-slate-300">
            Verified domains and server-side integrations belonging to your workspace.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {onRefreshSites && (
            <button
              type="button"
              onClick={onRefreshSites}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-soc-surface hover:bg-soc-elevated text-slate-200 rounded-lg border border-soc-border-strong cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Refresh</span>
            </button>
          )}
          {onGoToSetup && (
            <button
              type="button"
              onClick={onGoToSetup}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer"
            >
              <PlusCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Manage onboarding</span>
            </button>
          )}
        </div>
      </div>

      {sites.length === 0 ? (
        <div className="bg-soc-surface rounded-xl border border-soc-border p-8 text-center space-y-3">
          <Globe className="w-8 h-8 text-slate-400 mx-auto" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-slate-100">
            No websites registered yet
          </h3>
          <p className="text-xs text-slate-300 max-w-md mx-auto">
            Connect your website, verify domain ownership, and deploy your server-side API key to monitor live traffic.
          </p>
          {onGoToSetup && (
            <button
              type="button"
              onClick={onGoToSetup}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium cursor-pointer"
            >
              Connect your website
            </button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {sites.map((site) => {
            const isSelected = site.id === selectedSiteId;
            return (
              <div
                key={site.id}
                className={`p-5 rounded-xl border bg-soc-surface space-y-3 ${
                  isSelected ? 'border-blue-500/70' : 'border-soc-border'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="p-2 rounded-lg bg-blue-950/70 text-blue-300 border border-blue-800/70 shrink-0">
                      <Globe className="w-4 h-4" aria-hidden="true" />
                    </div>
                    <div className="min-w-0">
                      <h3 className="text-sm font-semibold text-slate-100 truncate">{site.name}</h3>
                      <span className="soc-meta-mono text-blue-300 truncate block">{site.domain}</span>
                    </div>
                  </div>
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-soc-elevated border border-soc-border-strong text-slate-200 shrink-0">
                    {site.health_status}
                  </span>
                </div>

                <dl className="space-y-1.5 text-xs bg-soc-canvas/60 p-3 rounded-lg border border-soc-border">
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-400">Runtime:</dt>
                    <dd className="text-slate-200">{site.runtime_label}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-400">Onboarding:</dt>
                    <dd className="font-mono text-slate-200">{site.onboarding_state}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-400">Active key prefix:</dt>
                    <dd className="font-mono text-slate-200">
                      {site.active_key ? `${site.active_key.key_prefix}…` : 'None'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-400">Last heartbeat:</dt>
                    <dd className="font-mono text-slate-200">
                      {site.last_heartbeat_at ? formatRelativeTime(site.last_heartbeat_at) : 'Waiting for connection'}
                    </dd>
                  </div>
                </dl>

                {onSelectSite && !isSelected && (
                  <button
                    type="button"
                    onClick={() => onSelectSite(site.id)}
                    className="w-full py-2 rounded-lg bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong text-xs font-medium cursor-pointer"
                  >
                    Select active dashboard view
                  </button>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
