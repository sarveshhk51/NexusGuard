import React, { useState, useRef, useEffect } from 'react';
import {
  Wifi,
  Server,
  Globe,
  RefreshCw,
  Menu,
  ChevronDown,
  Clock
} from 'lucide-react';
import { MonitoredSite, NavigationTab } from '../../types/soc';
import { WsConnectionStatus } from '../../hooks/useSimulatedWebSocket';
import { evaluateHeartbeatState, formatRelativeTime } from '../../utils/formatters';

interface HeaderProps {
  currentTab: NavigationTab;
  onRefresh?: () => void;
  wsStatus?: WsConnectionStatus;
  isStale?: boolean;
  apiOnline?: boolean;
  sitesLoading?: boolean;
  selectedSite?: MonitoredSite | null;
  lastUpdatedAt?: string | null;
  onOpenMobileMenu?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  currentTab,
  onRefresh,
  wsStatus = 'RECONNECTING',
  isStale = false,
  apiOnline = false,
  sitesLoading = false,
  selectedSite = null,
  lastUpdatedAt = null,
  onOpenMobileMenu
}) => {
  const [isStatusOpen, setIsStatusOpen] = useState(false);
  const [freshnessLabel, setFreshnessLabel] = useState('awaiting telemetry');
  const statusPopoverRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const updateLabel = () => {
      if (!lastUpdatedAt) {
        setFreshnessLabel('awaiting telemetry');
        return;
      }
      const rel = formatRelativeTime(lastUpdatedAt);
      setFreshnessLabel(rel === 'Just now' ? 'updated now' : `updated ${rel}`);
    };

    updateLabel();
    const timer = setInterval(updateLabel, 5000);
    return () => clearInterval(timer);
  }, [lastUpdatedAt]);

  useEffect(() => {
    if (!isStatusOpen) return;
    const handleClickOutside = (event: MouseEvent) => {
      if (statusPopoverRef.current && !statusPopoverRef.current.contains(event.target as Node)) {
        setIsStatusOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setIsStatusOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isStatusOpen]);

  const getTabTitle = (tab: NavigationTab): string => {
    switch (tab) {
      case 'dashboard':
        return 'Security overview';
      case 'database-schema':
        return 'Database schema';
      case 'targets':
        return 'Monitored sites & targets';
      case 'schema-intelligence':
        return 'Schema intelligence';
      case 'deception':
        return 'Deception assets';
      case 'alerts':
        return 'Threat alerts';
      case 'events':
        return 'Security event ledger';
      case 'monitoring':
        return 'System telemetry';
      case 'users':
        return 'Account & workspace';
      case 'settings':
        return 'Integration settings';
      default:
        return 'Security overview';
    }
  };

  const hbEval = evaluateHeartbeatState(selectedSite, { isLoading: sitesLoading, apiOnline });
  const siteHealth = hbEval.effectiveHealth;
  const isWsLive = wsStatus === 'CONNECTED';
  const effectiveStale = isStale || !isWsLive || hbEval.isStaleHeartbeat || hbEval.connectionStatus === 'Offline' || hbEval.connectionStatus === 'Degraded';

  const getStatusIndicator = () => {
    if (sitesLoading) {
      return { dot: 'bg-blue-400', text: 'Initializing telemetry...' };
    }
    if (!apiOnline) {
      return { dot: 'bg-amber-400', text: 'API unreachable · Unknown' };
    }
    if (siteHealth === 'Under attack' || siteHealth === 'Incident confirmed') {
      return {
        dot: 'bg-red-400',
        text: isWsLive ? siteHealth : `${siteHealth} (WS ${wsStatus.toLowerCase()})`,
      };
    }
    if (!isWsLive) {
      return {
        dot: wsStatus === 'DISCONNECTED' ? 'bg-red-400' : 'bg-amber-400',
        text:
          wsStatus === 'RECONNECTING'
            ? 'WS reconnecting (stale)'
            : wsStatus === 'PAUSED'
            ? 'Stream paused'
            : 'WS disconnected (stale)',
      };
    }
    if (hbEval.connectionStatus === 'Offline' || hbEval.isExpired) {
      return {
        dot: 'bg-amber-400',
        text: `Offline · ${hbEval.ageLabel}`,
      };
    }
    if (hbEval.connectionStatus === 'Degraded' || hbEval.isStaleHeartbeat || isStale) {
      return {
        dot: 'bg-amber-400',
        text: `${hbEval.connectionStatus} · ${hbEval.ageLabel}`,
      };
    }
    if (hbEval.connectionStatus === 'Online') {
      return { dot: 'bg-emerald-400', text: 'Online · Healthy' };
    }
    return { dot: 'bg-blue-400', text: hbEval.connectionStatus };
  };

  const indicator = getStatusIndicator();

  return (
    <header className="bg-soc-canvas/95 backdrop-blur border-b border-soc-border px-4 md:px-6 py-3 flex items-center justify-between gap-4 shrink-0">
      <div className="flex items-center gap-3 min-w-0">
        {onOpenMobileMenu && (
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="md:hidden p-2 rounded-lg bg-soc-surface border border-soc-border-strong text-slate-200 hover:bg-soc-elevated transition-colors cursor-pointer shrink-0"
          >
            <Menu className="w-5 h-5" aria-hidden="true" />
          </button>
        )}

        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
            <h1 className="soc-page-title text-slate-50 truncate">
              {getTabTitle(currentTab)}
            </h1>
            <div className="flex items-center gap-1.5 text-xs text-slate-300">
              <span className={`w-2 h-2 rounded-full shrink-0 ${indicator.dot}`} aria-hidden="true" />
              <span>
                {selectedSite ? `${selectedSite.domain} · ${freshnessLabel}` : freshnessLabel}
              </span>
            </div>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        {/* Compact Connection & Health Popover */}
        <div className="relative" ref={statusPopoverRef}>
          <button
            type="button"
            onClick={() => setIsStatusOpen(prev => !prev)}
            aria-expanded={isStatusOpen}
            aria-haspopup="dialog"
            aria-label="Connection and telemetry status"
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs font-medium text-slate-200 transition-colors cursor-pointer"
          >
            <span className={`w-2 h-2 rounded-full shrink-0 ${indicator.dot}`} aria-hidden="true" />
            <span className="hidden sm:inline">{indicator.text}</span>
            <ChevronDown
              className={`w-3.5 h-3.5 text-slate-400 transition-transform ${isStatusOpen ? 'rotate-180' : ''}`}
              aria-hidden="true"
            />
          </button>

          {isStatusOpen && (
            <div
              role="dialog"
              aria-label="Connection telemetry details"
              className="absolute right-0 mt-2 w-72 rounded-lg bg-soc-surface border border-soc-border-strong shadow-2xl p-3.5 z-40 space-y-3"
            >
              <div className="flex items-center justify-between border-b border-soc-border pb-2">
                <span className="text-xs font-semibold text-slate-100">
                  Telemetry status
                </span>
                <span className={`soc-meta-mono ${effectiveStale ? 'text-amber-300' : 'text-emerald-300'}`}>
                  {effectiveStale ? 'Stale' : 'Current'}
                </span>
              </div>

              <dl className="space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <dt className="flex items-center gap-2 text-slate-300">
                    <Server className="w-3.5 h-3.5 text-blue-400" aria-hidden="true" />
                    <span>NexusGuard API</span>
                  </dt>
                  <dd className={`soc-meta-mono ${apiOnline ? 'text-emerald-300' : 'text-red-300'}`}>
                    {apiOnline ? 'Online' : 'Offline'}
                  </dd>
                </div>

                <div className="flex items-center justify-between">
                  <dt className="flex items-center gap-2 text-slate-300">
                    <Wifi className="w-3.5 h-3.5 text-blue-400" aria-hidden="true" />
                    <span>WebSocket stream</span>
                  </dt>
                  <dd
                    className={`soc-meta-mono ${
                      wsStatus === 'CONNECTED'
                        ? 'text-emerald-300'
                        : wsStatus === 'DISCONNECTED'
                        ? 'text-red-300'
                        : 'text-amber-300'
                    }`}
                  >
                    {wsStatus}
                  </dd>
                </div>

                <div className="flex items-center justify-between pt-1.5 border-t border-soc-border">
                  <dt className="flex items-center gap-2 text-slate-300">
                    <Globe className="w-3.5 h-3.5 text-blue-400" aria-hidden="true" />
                    <span>External site</span>
                  </dt>
                  <dd className="soc-meta-mono text-slate-200">{siteHealth}</dd>
                </div>

                <div className="flex items-center justify-between">
                  <dt className="flex items-center gap-2 text-slate-400">
                    <Clock className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                    <span>Last heartbeat</span>
                  </dt>
                  <dd className={`soc-meta-mono ${hbEval.isStaleHeartbeat ? 'text-amber-300' : 'text-slate-300'}`}>
                    {hbEval.ageLabel}{hbEval.isExpired ? ' (expired)' : ''}
                  </dd>
                </div>
              </dl>
            </div>
          )}
        </div>

        {onRefresh && (
          <button
            type="button"
            onClick={onRefresh}
            aria-label="Refresh telemetry"
            title="Refresh telemetry"
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-elevated text-slate-200 border border-soc-border-strong text-xs font-medium transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5 text-slate-300" aria-hidden="true" />
            <span className="hidden sm:inline">Refresh</span>
          </button>
        )}
      </div>
    </header>
  );
};
