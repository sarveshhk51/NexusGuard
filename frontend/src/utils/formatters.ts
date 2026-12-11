import { MonitoredSite, SeverityLevel, SiteHealthStatus, TargetConnectionStatus } from '../types/soc';

export function getSeverityClasses(severity: SeverityLevel): {
  badge: string;
  dot: string;
  border: string;
  glow: string;
} {
  switch (severity) {
    case 'CRITICAL':
      return {
        badge: 'bg-red-950/75 text-red-200 border-red-700/80 hover:bg-red-900/70',
        dot: 'bg-red-400',
        border: 'border-l-red-500',
        glow: ''
      };
    case 'HIGH':
      return {
        badge: 'bg-amber-950/75 text-amber-200 border-amber-700/80 hover:bg-amber-900/70',
        dot: 'bg-amber-400',
        border: 'border-l-amber-500',
        glow: ''
      };
    case 'MEDIUM':
      return {
        badge: 'bg-blue-950/70 text-blue-200 border-blue-700/70 hover:bg-blue-900/70',
        dot: 'bg-blue-400',
        border: 'border-l-blue-500',
        glow: ''
      };
    case 'LOW':
    default:
      return {
        badge: 'bg-slate-800 text-slate-200 border-slate-600 hover:bg-slate-700',
        dot: 'bg-slate-400',
        border: 'border-l-slate-600',
        glow: ''
      };
  }
}

export function parseUtcDate(isoString: string): Date {
  const trimmed = (isoString || '').trim();
  if (!trimmed) return new Date(NaN);
  const hasTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  const normalized = hasTz ? trimmed : `${trimmed.includes('T') ? trimmed : trimmed.replace(' ', 'T')}Z`;
  return new Date(normalized);
}

export function formatRelativeTime(isoString: string): string {
  const date = parseUtcDate(isoString);
  const now = new Date();
  const diffInSeconds = Math.max(0, Math.floor((now.getTime() - date.getTime()) / 1000));

  if (diffInSeconds < 5) return 'Just now';
  if (diffInSeconds < 60) return `${diffInSeconds}s ago`;
  const diffInMinutes = Math.floor(diffInSeconds / 60);
  if (diffInMinutes < 60) return `${diffInMinutes}m ago`;
  const diffInHours = Math.floor(diffInMinutes / 60);
  if (diffInHours < 24) return `${diffInHours}h ago`;
  return `${Math.floor(diffInHours / 24)}d ago`;
}

export interface HeartbeatEvaluation {
  effectiveHealth: SiteHealthStatus;
  connectionStatus: TargetConnectionStatus;
  ageSeconds: number | null;
  ageLabel: string;
  isStaleHeartbeat: boolean;
  isExpired: boolean;
}

export function evaluateHeartbeatState(
  site: MonitoredSite | null,
  options?: { isLoading?: boolean; apiOnline?: boolean }
): HeartbeatEvaluation {
  if (options?.isLoading) {
    return {
      effectiveHealth: 'Initializing',
      connectionStatus: 'Initializing',
      ageSeconds: null,
      ageLabel: 'Checking...',
      isStaleHeartbeat: false,
      isExpired: false,
    };
  }
  if (options?.apiOnline === false) {
    return {
      effectiveHealth: site?.health_status || 'Not connected',
      connectionStatus: 'Unknown',
      ageSeconds: null,
      ageLabel: site?.last_heartbeat_at ? formatRelativeTime(site.last_heartbeat_at) : 'Unavailable',
      isStaleHeartbeat: false,
      isExpired: false,
    };
  }
  if (!site || !site.last_heartbeat_at) {
    return {
      effectiveHealth: site?.health_status || 'Not connected',
      connectionStatus: site ? 'Initializing' : 'Unknown',
      ageSeconds: null,
      ageLabel: 'Never',
      isStaleHeartbeat: false,
      isExpired: false,
    };
  }
  const ts = parseUtcDate(site.last_heartbeat_at).getTime();
  const ageSeconds = Number.isNaN(ts) ? null : Math.max(0, Math.floor((Date.now() - ts) / 1000));
  const interval = Math.max(15, site.heartbeat_interval_seconds || 60);
  const isExpired = ageSeconds !== null && ageSeconds > interval * 3;
  const isDelayed = ageSeconds !== null && ageSeconds > interval * 1.5;

  let connectionStatus: TargetConnectionStatus = 'Online';
  if (isExpired) {
    connectionStatus = 'Offline';
  } else if (isDelayed || site.health_status === 'Degraded') {
    connectionStatus = 'Degraded';
  }

  let effectiveHealth: SiteHealthStatus = site.health_status;
  if (site.incident_confirmed) {
    effectiveHealth = 'Incident confirmed';
  } else if (isExpired && (site.health_status === 'Healthy' || site.health_status === 'Degraded')) {
    effectiveHealth = 'Offline';
  } else if (isDelayed && site.health_status === 'Healthy') {
    effectiveHealth = 'Degraded';
  }

  return {
    effectiveHealth,
    connectionStatus,
    ageSeconds,
    ageLabel: formatRelativeTime(site.last_heartbeat_at),
    isStaleHeartbeat: isExpired || isDelayed,
    isExpired,
  };
}
