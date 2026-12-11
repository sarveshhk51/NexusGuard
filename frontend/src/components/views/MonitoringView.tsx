import React, { useState, useEffect } from 'react';
import { Server, Database, RefreshCw, Globe } from 'lucide-react';
import { MonitoredSite } from '../../types/soc';
import { WsConnectionStatus } from '../../hooks/useSimulatedWebSocket';
import { apiFetchCachedJson } from '../../utils/apiConfig';
import { evaluateHeartbeatState } from '../../utils/formatters';

interface MonitoringViewProps {
  selectedSite?: MonitoredSite | null;
  wsStatus?: WsConnectionStatus;
}

export const MonitoringView: React.FC<MonitoringViewProps> = ({
  selectedSite = null,
  wsStatus = 'DISCONNECTED',
}) => {
  const [health, setHealth] = useState<any>(null);
  const [metrics, setMetrics] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchSystemHealth = async (force = false) => {
    setLoading(true);
    setError(null);
    try {
      const [hData, mData] = await Promise.all([
        apiFetchCachedJson<any>('/api/health', { ttlMs: 8000, forceRefresh: force }),
        apiFetchCachedJson<any>('/api/events/metrics', { ttlMs: 8000, forceRefresh: force }),
      ]);
      setHealth(hData);
      if (mData) setMetrics(mData);
    } catch {
      setError('Unable to reach NexusGuard API.');
      setHealth(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSystemHealth(true);
    const interval = setInterval(() => {
      if (document.visibilityState === 'visible') {
        fetchSystemHealth(true);
      }
    }, 20000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="soc-section-heading text-slate-100">
            System &amp; integration telemetry
          </h2>
          <p className="text-xs text-slate-300">
            Real-time NexusGuard API reachability, WebSocket stream state, and external website heartbeat freshness.
          </p>
        </div>
        <button
          type="button"
          onClick={() => fetchSystemHealth(true)}
          className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-soc-surface hover:bg-soc-elevated text-slate-200 rounded-lg border border-soc-border-strong transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-lg bg-red-950/50 border border-red-800/70 text-xs text-red-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-soc-surface rounded-xl p-4 border border-soc-border">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-medium text-slate-300">
              NexusGuard API
            </span>
            <Server className={`w-4 h-4 ${health ? 'text-emerald-400' : 'text-red-400'}`} aria-hidden="true" />
          </div>
          <div className={`text-2xl font-display font-bold mb-1 ${health ? 'text-emerald-300' : 'text-red-300'}`}>
            {loading ? 'Checking...' : health ? 'Online' : 'Offline'}
          </div>
          <div className="text-xs text-slate-300 space-y-1.5 mt-3 pt-3 border-t border-soc-border">
            <div className="flex justify-between">
              <span className="text-slate-400">Version:</span>
              <span className="font-mono text-slate-200">{health?.version || '—'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">WebSocket:</span>
              <span className="font-mono text-slate-200">{wsStatus}</span>
            </div>
          </div>
        </div>

        <div className="bg-soc-surface rounded-xl p-4 border border-soc-border">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-medium text-slate-300">
              External website heartbeat
            </span>
            <Globe className="w-4 h-4 text-blue-400" aria-hidden="true" />
          </div>
          <div className="text-2xl font-display font-bold text-slate-100 mb-1">
            {selectedSite ? evaluateHeartbeatState(selectedSite).effectiveHealth : 'Not connected'}
          </div>
          <div className="text-xs text-slate-300 space-y-1.5 mt-3 pt-3 border-t border-soc-border">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">Domain:</span>
              <span className="font-mono text-slate-200 truncate">{selectedSite?.domain || 'None'}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">Last heartbeat:</span>
              <span
                className={`font-mono ${
                  evaluateHeartbeatState(selectedSite).isStaleHeartbeat ? 'text-amber-300' : 'text-slate-200'
                }`}
              >
                {evaluateHeartbeatState(selectedSite).ageLabel}
                {evaluateHeartbeatState(selectedSite).isExpired ? ' (stale / offline)' : ''}
              </span>
            </div>
          </div>
        </div>

        <div className="bg-soc-surface rounded-xl p-4 border border-soc-border">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-medium text-slate-300">
              Persisted event volume
            </span>
            <Database className="w-4 h-4 text-blue-400" aria-hidden="true" />
          </div>
          <div className="text-2xl font-display font-bold text-slate-100 mb-1">
            {metrics ? `${metrics.total_events} events` : '—'}
          </div>
          <div className="text-xs text-slate-300 space-y-1.5 mt-3 pt-3 border-t border-soc-border">
            <div className="flex justify-between">
              <span className="text-slate-400">Critical:</span>
              <span className="font-mono text-red-300">{metrics?.critical_count ?? '—'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">High:</span>
              <span className="font-mono text-amber-300">{metrics?.high_count ?? '—'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Active threats:</span>
              <span className="font-mono text-slate-200">{metrics?.active_threats_count ?? '—'}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
