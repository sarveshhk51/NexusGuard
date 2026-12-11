import React, { useState, useEffect, useCallback } from 'react';
import {
  Server,
  Database,
  RefreshCw,
  Globe,
  Laptop,
  Network,
  ShieldOff,
  RotateCcw,
  History,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { ActiveIncidentSummary, MonitoredSite } from '../../types/soc';
import { WsConnectionStatus } from '../../hooks/useSimulatedWebSocket';
import { useAuth } from '../../context/AuthContext';
import { apiFetchCachedJson } from '../../utils/apiConfig';
import { evaluateHeartbeatState, parseUtcDate } from '../../utils/formatters';

function formatTimestamp(isoString: string): string {
  const dt = parseUtcDate(isoString);
  return Number.isNaN(dt.getTime()) ? '—' : dt.toLocaleString();
}
import {
  ClientIdentityInfo,
  DeviceActivityResponse,
  IPObservationItem,
  RegisteredDeviceItem,
  ensureBrowserDeviceId,
  fetchClientIdentity,
  fetchDeviceActivity,
  fetchIpObservations,
  fetchRegisteredDevices,
  reenrollRegisteredDevice,
  revokeRegisteredDevice,
} from '../../utils/deviceIdentity';

interface MonitoringViewProps {
  selectedSite?: MonitoredSite | null;
  wsStatus?: WsConnectionStatus;
  clientIdentity?: ClientIdentityInfo | null;
  deviceVersion?: number;
  deviceRevokedMessage?: string | null;
  onDeviceChanged?: () => void;
}

const IP_TYPE_BADGE: Record<string, string> = {
  public: 'bg-emerald-950/60 border-emerald-700/70 text-emerald-300',
  private: 'bg-blue-950/60 border-blue-700/70 text-blue-300',
  unknown: 'bg-slate-800 border-slate-700 text-slate-300',
};

const DEVICE_STATUS_BADGE: Record<string, string> = {
  online: 'bg-emerald-950/70 border-emerald-700 text-emerald-300',
  offline: 'bg-slate-800 border-slate-600 text-slate-300',
  revoked: 'bg-rose-950/70 border-rose-700 text-rose-300',
};

export const MonitoringView: React.FC<MonitoringViewProps> = ({
  selectedSite = null,
  wsStatus = 'DISCONNECTED',
  clientIdentity: propIdentity = null,
  deviceVersion = 0,
  deviceRevokedMessage = null,
  onDeviceChanged,
}) => {
  const { user } = useAuth();
  const isAdmin = (user?.role || '').toLowerCase() === 'admin';
  const browserUuid = ensureBrowserDeviceId();

  const [health, setHealth] = useState<any>(null);
  const [metrics, setMetrics] = useState<any>(null);
  const [identity, setIdentity] = useState<ClientIdentityInfo | null>(propIdentity);
  const [devices, setDevices] = useState<RegisteredDeviceItem[]>([]);
  const [observations, setObservations] = useState<IPObservationItem[]>([]);
  const [incidents, setIncidents] = useState<ActiveIncidentSummary[]>([]);
  const [expandedDeviceId, setExpandedDeviceId] = useState<string | null>(null);
  const [activityMap, setActivityMap] = useState<Record<string, DeviceActivityResponse>>({});
  const [busyDeviceId, setBusyDeviceId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (propIdentity) setIdentity(propIdentity);
  }, [propIdentity]);

  const fetchAllTelemetry = useCallback(async (force = false) => {
    setLoading(true);
    setError(null);
    try {
      const [hData, mData, idData, devList, obsList, incData] = await Promise.all([
        apiFetchCachedJson<any>('/api/health', { ttlMs: 8000, forceRefresh: force }),
        apiFetchCachedJson<any>('/api/events/metrics', { ttlMs: 8000, forceRefresh: force }),
        fetchClientIdentity(),
        fetchRegisteredDevices({}),
        fetchIpObservations({ limit: 30 }),
        apiFetchCachedJson<{ incidents?: ActiveIncidentSummary[] }>('/api/incidents?limit=20', {
          ttlMs: 8000,
          forceRefresh: force,
        }),
      ]);
      setHealth(hData);
      if (mData) setMetrics(mData);
      if (idData) setIdentity(idData);
      setDevices(devList);
      setObservations(obsList);
      if (incData && Array.isArray(incData.incidents)) {
        setIncidents(incData.incidents);
      }
    } catch {
      setError('Unable to reach NexusGuard API.');
      setHealth(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAllTelemetry(true);
    const interval = setInterval(() => {
      if (document.visibilityState === 'visible') {
        fetchAllTelemetry(true);
      }
    }, 20000);
    return () => clearInterval(interval);
  }, [fetchAllTelemetry, deviceVersion]);

  const handleToggleActivity = async (deviceId: string) => {
    if (expandedDeviceId === deviceId) {
      setExpandedDeviceId(null);
      return;
    }
    setExpandedDeviceId(deviceId);
    const data = await fetchDeviceActivity(deviceId);
    if (data) {
      setActivityMap((prev) => ({ ...prev, [deviceId]: data }));
    }
  };

  const handleRevoke = async (deviceId: string) => {
    setBusyDeviceId(deviceId);
    try {
      const updated = await revokeRegisteredDevice(deviceId);
      if (updated) {
        setDevices((prev) => prev.map((d) => (d.device_id === deviceId ? updated : d)));
        onDeviceChanged?.();
      }
    } finally {
      setBusyDeviceId(null);
    }
  };

  const handleReenroll = async (deviceId: string) => {
    setBusyDeviceId(deviceId);
    try {
      const updated = await reenrollRegisteredDevice(deviceId);
      if (updated) {
        setDevices((prev) => prev.map((d) => (d.device_id === deviceId ? updated : d)));
        onDeviceChanged?.();
      }
    } finally {
      setBusyDeviceId(null);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="soc-section-heading text-slate-100">
            System, Device &amp; Network Identity Telemetry
          </h2>
          <p className="text-xs text-slate-300">
            Real-time NexusGuard API status, verified client IP observations, registered browser installations, and target endpoints.
          </p>
        </div>
        <button
          type="button"
          onClick={() => fetchAllTelemetry(true)}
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

      {deviceRevokedMessage && (
        <div role="alert" className="p-3 rounded-lg bg-rose-950/50 border border-rose-800/70 text-xs text-rose-200 flex items-center justify-between gap-3">
          <span>Device authorization revoked: {deviceRevokedMessage}</span>
          {isAdmin && browserUuid && (
            <button
              type="button"
              onClick={() => handleReenroll(browserUuid)}
              disabled={busyDeviceId === browserUuid}
              className="px-2.5 py-1 rounded bg-rose-700 hover:bg-rose-600 text-white font-medium cursor-pointer"
            >
              Re-enroll This Browser
            </button>
          )}
        </div>
      )}

      {/* Top health & metric summary cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-soc-surface rounded-xl p-4 border border-soc-border">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-medium text-slate-300">NexusGuard API</span>
            <Server className={`w-4 h-4 ${health ? 'text-emerald-400' : 'text-red-400'}`} aria-hidden="true" />
          </div>
          <div className={`text-2xl font-display font-bold mb-1 ${health ? 'text-emerald-300' : 'text-red-300'}`}>
            {loading && !health ? 'Checking...' : health ? 'Online' : 'Offline'}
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
            <span className="text-xs font-medium text-slate-300">External website heartbeat</span>
            <Globe className="w-4 h-4 text-blue-400" aria-hidden="true" />
          </div>
          <div className="text-2xl font-display font-bold text-slate-100 mb-1">
            {selectedSite ? evaluateHeartbeatState(selectedSite).effectiveHealth : 'Not connected'}
          </div>
          <div className="text-xs text-slate-300 space-y-1.5 mt-3 pt-3 border-t border-soc-border">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">Target Domain:</span>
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
            <span className="text-xs font-medium text-slate-300">Persisted event volume</span>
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

      {/* Live observed browser installation & client network identity */}
      <div className="bg-soc-surface rounded-xl p-4 border border-soc-border">
        <div className="flex items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <Laptop className="w-4 h-4 text-blue-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Current Client Session &amp; Browser Installation Identity
            </h3>
          </div>
          <span
            className={`px-2 py-0.5 rounded border text-[11px] font-mono ${
              IP_TYPE_BADGE[identity?.ip_type || 'unknown']
            }`}
          >
            {identity?.ip_type ? `${identity.ip_type.toUpperCase()} IP` : 'IP UNKNOWN'}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
          <div className="p-2.5 rounded-lg bg-slate-950/60 border border-soc-border">
            <div className="text-slate-400 text-[11px]">Public IP Address</div>
            <div className="font-mono text-slate-100 mt-0.5">
              {identity?.public_ip || 'IP unavailable'}
            </div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/60 border border-soc-border">
            <div className="text-slate-400 text-[11px]">Private IP Address</div>
            <div className="font-mono text-slate-100 mt-0.5">
              {identity?.private_ip || 'Unavailable (public/proxied route)'}
            </div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/60 border border-soc-border">
            <div className="text-slate-400 text-[11px]">
              Device UUID <span className="text-slate-500">(Browser Installation ID)</span>
            </div>
            <div className="font-mono text-slate-100 mt-0.5 break-all">
              {browserUuid || 'Unavailable'}
            </div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/60 border border-soc-border">
            <div className="text-slate-400 text-[11px]">Device Type</div>
            <div className="font-mono text-slate-200 mt-0.5">{identity?.device_type || 'browser'}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/60 border border-soc-border">
            <div className="text-slate-400 text-[11px]">Operating System</div>
            <div className="font-mono text-slate-200 mt-0.5">{identity?.operating_system || 'Unknown'}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/60 border border-soc-border">
            <div className="text-slate-400 text-[11px]">Browser</div>
            <div className="font-mono text-slate-200 mt-0.5">{identity?.browser || 'Unknown'}</div>
          </div>
        </div>
      </div>

      {/* Workspace Device Registry */}
      <div className="bg-soc-surface rounded-xl p-4 border border-soc-border space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Device Registry ({devices.length})
            </h3>
          </div>
          <span className="text-[11px] text-slate-400">
            Online requires an authenticated heartbeat within 90 seconds
          </span>
        </div>

        {devices.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400 border border-dashed border-soc-border rounded-lg">
            No devices registered
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-soc-border">
                <tr>
                  <th className="py-2 pr-3">Device &amp; UUID</th>
                  <th className="py-2 pr-3">Kind / OS / Browser</th>
                  <th className="py-2 pr-3">Observed IP</th>
                  <th className="py-2 pr-3">First / Last Seen</th>
                  <th className="py-2 pr-3">Connection Status</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border/60 text-slate-200">
                {devices.map((dev) => {
                  const isCurrentBrowser = browserUuid && dev.device_id === browserUuid;
                  const isEndpoint = dev.device_type === 'endpoint' || dev.registration_source === 'agent';
                  const isExpanded = expandedDeviceId === dev.device_id;
                  const activity = activityMap[dev.device_id];
                  return (
                    <React.Fragment key={dev.device_id}>
                      <tr className="align-top">
                        <td className="py-2.5 pr-3">
                          <div className="font-medium text-slate-100 flex items-center gap-1.5">
                            <span>{dev.device_name}</span>
                            {isCurrentBrowser && (
                              <span className="px-1.5 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-700/70 text-[10px]">
                                This Browser
                              </span>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-slate-400 break-all">{dev.device_id}</div>
                          {(dev.user_id || dev.target_id) && (
                            <div className="text-[11px] text-slate-400 mt-0.5">
                              {dev.user_id ? `User #${dev.user_id}` : ''}
                              {dev.user_id && dev.target_id ? ' · ' : ''}
                              {dev.target_id
                                ? `Target: ${selectedSite && selectedSite.id === dev.target_id ? selectedSite.domain : `#${dev.target_id}`}`
                                : ''}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="text-[11px] font-mono text-slate-200">
                            {isEndpoint ? 'Enrolled Endpoint Device' : 'Browser Installation'} ({dev.registration_source})
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {dev.operating_system} · {dev.browser}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="font-mono text-slate-100">
                            {dev.latest_ip || 'IP unavailable'}
                          </div>
                          <span
                            className={`inline-block mt-0.5 px-1.5 py-0.5 rounded border text-[10px] font-mono ${
                              IP_TYPE_BADGE[dev.latest_ip_type || 'unknown']
                            }`}
                          >
                            {dev.latest_ip_type || 'unknown'}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 text-[11px] font-mono text-slate-300">
                          <div>First: {dev.first_seen ? formatTimestamp(dev.first_seen) : '—'}</div>
                          <div>Last: {dev.last_seen ? formatTimestamp(dev.last_seen) : '—'}</div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`inline-block px-2 py-0.5 rounded border text-[11px] font-mono uppercase ${
                              DEVICE_STATUS_BADGE[dev.status] || DEVICE_STATUS_BADGE.offline
                            }`}
                          >
                            {dev.status}
                          </span>
                        </td>
                        <td className="py-2.5 text-right space-x-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => handleToggleActivity(dev.device_id)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[11px] cursor-pointer"
                          >
                            <History className="w-3 h-3" />
                            <span>History</span>
                            {isExpanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
                          </button>
                          {isAdmin && dev.status !== 'revoked' && (
                            <button
                              type="button"
                              disabled={busyDeviceId === dev.device_id}
                              onClick={() => handleRevoke(dev.device_id)}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-950/70 hover:bg-rose-900 text-rose-200 border border-rose-700/70 text-[11px] cursor-pointer disabled:opacity-50"
                            >
                              <ShieldOff className="w-3 h-3" />
                              <span>Revoke</span>
                            </button>
                          )}
                          {isAdmin && dev.status === 'revoked' && (
                            <button
                              type="button"
                              disabled={busyDeviceId === dev.device_id}
                              onClick={() => handleReenroll(dev.device_id)}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-950/70 hover:bg-emerald-900 text-emerald-200 border border-emerald-700/70 text-[11px] cursor-pointer disabled:opacity-50"
                            >
                              <RotateCcw className="w-3 h-3" />
                              <span>Re-enroll</span>
                            </button>
                          )}
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr>
                          <td colSpan={6} className="py-2 px-3 bg-slate-950/70">
                            {!activity ? (
                              <div className="text-[11px] text-slate-400">Loading device IP history…</div>
                            ) : (
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                                <div>
                                  <div className="font-semibold text-slate-300 mb-1">
                                    Preserved IP Observations ({activity.ip_observations.length})
                                  </div>
                                  {activity.ip_observations.length === 0 ? (
                                    <div className="text-slate-500">No IP observations recorded</div>
                                  ) : (
                                    <ul className="space-y-1 font-mono text-slate-300 max-h-36 overflow-y-auto">
                                      {activity.ip_observations.map((obs) => (
                                        <li key={obs.observation_id} className="flex justify-between gap-2">
                                          <span>
                                            {obs.observed_ip || 'IP unavailable'} ({obs.ip_type}) · {obs.source_context}
                                          </span>
                                          <span className="text-slate-400">
                                            {obs.observed_at ? formatTimestamp(obs.observed_at) : '—'}
                                          </span>
                                        </li>
                                      ))}
                                    </ul>
                                  )}
                                </div>
                                <div>
                                  <div className="font-semibold text-slate-300 mb-1">
                                    Recent Linked Security Events ({activity.security_events.length})
                                  </div>
                                  {activity.security_events.length === 0 ? (
                                    <div className="text-slate-500">No linked security events</div>
                                  ) : (
                                    <ul className="space-y-1 font-mono text-slate-300 max-h-36 overflow-y-auto">
                                      {activity.security_events.map((ev) => (
                                        <li key={ev.id} className="flex justify-between gap-2">
                                          <span>
                                            [{ev.severity}] {ev.event_type} from {ev.source_ip}
                                          </span>
                                          <span className="text-slate-400">
                                            {ev.timestamp ? formatTimestamp(ev.timestamp) : '—'}
                                          </span>
                                        </li>
                                      ))}
                                    </ul>
                                  )}
                                </div>
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Recent IP Observations Stream */}
      <div className="bg-soc-surface rounded-xl p-4 border border-soc-border space-y-2.5">
        <h3 className="text-sm font-semibold text-slate-100">
          Historical Client &amp; Event IP Observations
        </h3>
        {observations.length === 0 ? (
          <div className="py-5 text-center text-xs text-slate-400 border border-dashed border-soc-border rounded-lg">
            No IP observations recorded
          </div>
        ) : (
          <div className="overflow-x-auto max-h-60 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-soc-border">
                <tr>
                  <th className="py-1.5 pr-3">Observed IP</th>
                  <th className="py-1.5 pr-3">IP Type</th>
                  <th className="py-1.5 pr-3">Context</th>
                  <th className="py-1.5 pr-3">Device UUID</th>
                  <th className="py-1.5">Observed At</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border/50 font-mono text-[11px] text-slate-300">
                {observations.map((obs) => (
                  <tr key={obs.observation_id}>
                    <td className="py-1.5 pr-3 text-slate-100">{obs.observed_ip || 'IP unavailable'}</td>
                    <td className="py-1.5 pr-3">
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] ${IP_TYPE_BADGE[obs.ip_type]}`}>
                        {obs.ip_type}
                      </span>
                    </td>
                    <td className="py-1.5 pr-3">{obs.source_context}</td>
                    <td className="py-1.5 pr-3 text-slate-400">{obs.device_id || '—'}</td>
                    <td className="py-1.5 text-slate-400">
                      {obs.observed_at ? formatTimestamp(obs.observed_at) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Incident State History & Audit Trail */}
      <div className="bg-soc-surface rounded-xl p-4 border border-soc-border space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-100">
            Incident State History &amp; Control Audit ({incidents.length})
          </h3>
          <span className="text-[11px] text-slate-400">
            Historical resolved, safe, and controlled incidents preserve disabled controls
          </span>
        </div>

        {incidents.length === 0 ? (
          <div className="py-5 text-center text-xs text-slate-400 border border-dashed border-soc-border rounded-lg">
            No security incidents recorded
          </div>
        ) : (
          <div className="space-y-2.5">
            {incidents.map((inc) => (
              <div
                key={inc.id || inc.detected_at || inc.status}
                className="p-3 rounded-lg bg-slate-950/60 border border-soc-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-slate-100">{inc.status}</span>
                    {inc.severity && (
                      <span className="px-1.5 py-0.5 rounded bg-red-950/60 border border-red-800/70 text-[10px] font-mono text-red-200">
                        {inc.severity}
                      </span>
                    )}
                    <span className="text-slate-400 font-mono text-[11px]">
                      Detected: {inc.detected_at ? formatTimestamp(inc.detected_at) : '—'}
                    </span>
                  </div>
                  <div className="text-slate-300">{inc.summary || 'Security event cluster'}</div>
                  <div className="text-[11px] text-slate-400 font-mono">
                    {inc.confirmed_by_email
                      ? `Confirmed by ${inc.confirmed_by_email} (${inc.confirmed_at ? formatTimestamp(inc.confirmed_at) : '—'})`
                      : 'Not confirmed'}
                    {inc.resolved_by_email
                      ? ` · Resolved by ${inc.resolved_by_email} (${inc.resolved_at ? formatTimestamp(inc.resolved_at) : '—'})`
                      : ''}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={!inc.controls?.enable_confirm_incident}
                    className="px-2.5 py-1 rounded border border-slate-700 bg-slate-900 text-slate-300 text-[11px] disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    Confirm Incident
                  </button>
                  <button
                    type="button"
                    disabled={!inc.controls?.enable_check_integration}
                    className="px-2.5 py-1 rounded border border-slate-700 bg-slate-900 text-slate-300 text-[11px] disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    Check Integration Setup
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
