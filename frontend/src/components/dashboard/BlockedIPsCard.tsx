import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  Unlock,
  CheckCircle2,
  RefreshCw,
  ChevronDown,
  ChevronRight
} from 'lucide-react';
import { apiFetch, apiFetchCachedJson, invalidateApiCache } from '../../utils/apiConfig';
import { formatRelativeTime, parseUtcDate } from '../../utils/formatters';

interface BlockedIPRecord {
  id: number;
  site_id?: number | null;
  ip_address: string;
  device_session_id?: string | null;
  reason: string;
  severity: string;
  query_snippet?: string;
  containment_scope?: string;
  containment_verified?: boolean;
  session_revoked?: boolean;
  verification_note?: string | null;
  is_active: boolean;
  blocked_at: string;
}

interface BlockedIPsCardProps {
  isSiteConnected?: boolean;
  refreshTrigger?: number;
  onUnblocked?: () => void;
}

export const BlockedIPsCard: React.FC<BlockedIPsCardProps> = React.memo(({
  isSiteConnected = false,
  refreshTrigger = 0,
  onUnblocked,
}) => {
  const [blockedIPs, setBlockedIPs] = useState<BlockedIPRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [unblockingIp, setUnblockingIp] = useState<string | null>(null);
  const [confirmingIp, setConfirmingIp] = useState<string | null>(null);
  const [showAllDetails, setShowAllDetails] = useState(false);

  const fetchBlockedIPs = useCallback(async (force = false) => {
    try {
      setLoading(true);
      const data = await apiFetchCachedJson<BlockedIPRecord[]>(
        '/api/defense/blocked-ips?active_only=true',
        { ttlMs: 8000, forceRefresh: force }
      );
      if (Array.isArray(data)) {
        setBlockedIPs(data);
      }
    } catch {
      // Preserve last fetched blocklist on transient failure
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchBlockedIPs(refreshTrigger > 0);
    const interval = setInterval(() => {
      if (document.visibilityState === 'visible') {
        fetchBlockedIPs(true);
      }
    }, 30000);
    return () => clearInterval(interval);
  }, [fetchBlockedIPs, refreshTrigger]);

  const handleUnblock = async (ip: string) => {
    try {
      setUnblockingIp(ip);
      const res = await apiFetch(`/api/defense/unblock/${encodeURIComponent(ip)}`, { method: 'POST' });
      if (res.ok) {
        invalidateApiCache('/api/defense/blocked-ips');
        setBlockedIPs(prev => prev.filter(item => item.ip_address !== ip));
        setConfirmingIp(null);
        onUnblocked?.();
      }
    } catch (e) {
      console.error(e);
    } finally {
      setUnblockingIp(null);
    }
  };

  const visibleRecords = showAllDetails ? blockedIPs : blockedIPs.slice(0, 3);

  return (
    <section
      aria-label="Active containment and IP blocklist"
      className="bg-soc-surface rounded-xl border border-soc-border overflow-hidden"
    >
      {/* Header */}
      <div className="px-4 sm:px-5 py-3.5 bg-soc-elevated/50 border-b border-soc-border flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <ShieldAlert
            className={`w-4 h-4 shrink-0 ${
              blockedIPs.length > 0 ? 'text-red-400' : 'text-emerald-400'
            }`}
            aria-hidden="true"
          />
          <h2 className="soc-section-heading text-slate-50 truncate">
            Active containment
          </h2>
          <span
            className={`px-2 py-0.5 rounded-md text-xs font-mono font-medium border shrink-0 ${
              blockedIPs.length > 0
                ? 'bg-red-950/75 text-red-200 border-red-800/70'
                : 'bg-emerald-950/70 text-emerald-200 border-emerald-800/70'
            }`}
          >
            {blockedIPs.length} {blockedIPs.length === 1 ? 'block' : 'blocks'}
          </span>
        </div>

        <button
          type="button"
          onClick={() => fetchBlockedIPs(true)}
          aria-label="Refresh blocked IP list"
          title="Refresh blocked IP list"
          className="p-1.5 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-slate-300 hover:text-slate-100 transition-colors cursor-pointer shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
        </button>
      </div>

      {/* Body */}
      <div className="p-4 sm:p-5">
        {blockedIPs.length === 0 ? (
          <div className="py-5 flex flex-col items-center justify-center text-center">
            <div className="w-10 h-10 rounded-lg bg-emerald-950/50 border border-emerald-800/60 flex items-center justify-center mb-2.5">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" aria-hidden="true" />
            </div>
            <p className="text-sm font-medium text-slate-100">
              {isSiteConnected ? 'No IPs currently contained' : 'Waiting for production connection'}
            </p>
            <p className="text-xs text-slate-300 mt-1 max-w-xs leading-relaxed">
              {isSiteConnected
                ? 'Source IPs contained during security incidents will appear here.'
                : 'Containment records appear once a connected site reports threats or manual blocks are added.'}
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="divide-y divide-soc-border">
              {visibleRecords.map((record) => {
                const isConfirming = confirmingIp === record.ip_address;
                const isBusy = unblockingIp === record.ip_address;

                return (
                  <div key={record.id} className="py-3 first:pt-0 last:pb-0 space-y-2">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="soc-meta-mono font-semibold text-red-200">
                            {record.ip_address}
                          </span>
                          <span className="px-1.5 py-0.5 rounded text-xs font-mono uppercase bg-red-950/80 text-red-200 border border-red-800/60 leading-none">
                            {record.severity}
                          </span>
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-200 border border-slate-700 leading-none">
                            {record.containment_scope === 'network_wide' ? 'Network' : 'App-level'}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-mono leading-none border ${
                              record.containment_verified
                                ? 'bg-emerald-950/70 text-emerald-200 border-emerald-700/70'
                                : 'bg-amber-950/70 text-amber-200 border-amber-700/70'
                            }`}
                          >
                            {record.containment_verified ? 'Verified' : 'Pending verification'}
                          </span>
                          <span
                            className="soc-meta-mono text-slate-400"
                            title={parseUtcDate(record.blocked_at).toLocaleString()}
                          >
                            {formatRelativeTime(record.blocked_at)}
                          </span>
                        </div>

                        <p className="text-xs text-slate-300 truncate" title={record.reason}>
                          {record.reason}
                        </p>
                        {record.device_session_id && (
                          <div className="text-[11px] font-mono text-slate-400">
                            Session/Device: <span className="text-slate-200">{record.device_session_id}</span>
                            {record.session_revoked ? ' (revoked)' : ''}
                          </div>
                        )}
                      </div>

                      {!isConfirming && (
                        <button
                          type="button"
                          onClick={() => setConfirmingIp(record.ip_address)}
                          disabled={isBusy}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong transition-colors cursor-pointer shrink-0"
                        >
                          <Unlock className="w-3.5 h-3.5 text-slate-300" aria-hidden="true" />
                          <span>Unblock</span>
                        </button>
                      )}
                    </div>

                    {/* Expanded forensic details when "View containment details" is active */}
                    {showAllDetails && (
                      <div className="space-y-1.5 pt-1">
                        <div className="text-xs font-mono text-slate-400">
                          Blocked at: {parseUtcDate(record.blocked_at).toLocaleString()}
                        </div>
                        {record.query_snippet && (
                          <div className="px-2.5 py-1.5 rounded-md bg-soc-sidebar border border-soc-border text-xs font-mono text-amber-200 overflow-x-auto">
                            <code>{record.query_snippet}</code>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Inline Unblock Confirmation Affordance */}
                    {isConfirming && (
                      <div
                        role="alertdialog"
                        aria-label={`Confirm unblocking ${record.ip_address}`}
                        className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg bg-amber-950/30 border border-amber-700/60"
                      >
                        <span className="text-xs text-amber-100">
                          Remove active block for <span className="font-mono font-semibold">{record.ip_address}</span>?
                        </span>
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => setConfirmingIp(null)}
                            disabled={isBusy}
                            className="px-2.5 py-1 rounded-md text-xs font-medium bg-soc-surface hover:bg-soc-elevated text-slate-200 border border-soc-border-strong cursor-pointer"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            onClick={() => handleUnblock(record.ip_address)}
                            disabled={isBusy}
                            className="px-2.5 py-1 rounded-md text-xs font-medium bg-red-600 hover:bg-red-500 text-white cursor-pointer disabled:opacity-60"
                          >
                            {isBusy ? 'Unblocking...' : 'Confirm unblock'}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Expandable Full Containment Details Toggle */}
            <div className="pt-2 border-t border-soc-border flex items-center justify-between">
              <span className="text-xs text-slate-400">
                Showing {visibleRecords.length} of {blockedIPs.length} active
              </span>
              <button
                type="button"
                onClick={() => setShowAllDetails(prev => !prev)}
                aria-expanded={showAllDetails}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-300 hover:text-blue-200 cursor-pointer"
              >
                <span>
                  {showAllDetails ? 'Hide containment details' : 'View containment details'}
                </span>
                {showAllDetails ? (
                  <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
});
