import React, { useState, useMemo, useRef, useEffect } from 'react';
import {
  Play,
  Pause,
  Trash2,
  Search,
  Database,
  Terminal,
  Globe,
  Copy,
  Check,
  ShieldAlert,
  ChevronDown,
  ChevronRight,
  MoreHorizontal,
  ArrowRight,
  X
} from 'lucide-react';
import { SecurityEvent, SeverityLevel } from '../../types/soc';
import { WsConnectionStatus } from '../../hooks/useSimulatedWebSocket';
import { SeverityBadge } from '../common/SeverityBadge';
import { EmptyState } from '../common/EmptyState';
import { formatRelativeTime } from '../../utils/formatters';

interface LiveWebSocketStreamProps {
  events: SecurityEvent[];
  isPaused: boolean;
  connectionStatus: WsConnectionStatus;
  isStale?: boolean;
  lastUpdatedAt?: string | null;
  isSiteConnected?: boolean;
  filterSeverity: SeverityLevel | 'ALL';
  searchQuery: string;
  onTogglePause: () => void;
  onClearEvents: () => void;
  onSetFilterSeverity: (severity: SeverityLevel | 'ALL') => void;
  onSetSearchQuery: (query: string) => void;
  onViewAllEvents?: () => void;
  maxItems?: number;
}

export const LiveWebSocketStream: React.FC<LiveWebSocketStreamProps> = React.memo(({
  events,
  isPaused,
  connectionStatus,
  isStale = false,
  lastUpdatedAt = null,
  isSiteConnected = false,
  filterSeverity,
  searchQuery,
  onTogglePause,
  onClearEvents,
  onSetFilterSeverity,
  onSetSearchQuery,
  onViewAllEvents,
  maxItems = 5
}) => {
  const [copiedQueryId, setCopiedQueryId] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [isMenuOpen, setIsMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!isMenuOpen) return;
    const handleOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setIsMenuOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsMenuOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [isMenuOpen]);

  const handleCopyQuery = (id: string, query: string) => {
    navigator.clipboard.writeText(query);
    setCopiedQueryId(id);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedQueryId(null), 2000);
  };

  const toggleExpand = (id: string) => {
    setExpandedIds(prev => ({ ...prev, [id]: !prev[id] }));
  };

  const prioritizedEvents = useMemo(() => {
    if (filterSeverity !== 'ALL') {
      return events.slice(0, maxItems);
    }
    const newlyArrived = events.filter(e => e.isNew);
    const criticalAndHigh = events.filter(
      e => !e.isNew && (e.severity === 'CRITICAL' || e.severity === 'HIGH')
    );
    const remaining = events.filter(
      e => !e.isNew && e.severity !== 'CRITICAL' && e.severity !== 'HIGH'
    );
    return [...newlyArrived, ...criticalAndHigh, ...remaining].slice(0, maxItems);
  }, [events, filterSeverity, maxItems]);

  const statusMeta = {
    CONNECTED: {
      dot: 'bg-emerald-400',
      label: 'Live',
      badge: 'bg-emerald-950/70 text-emerald-200 border-emerald-800/70'
    },
    RECONNECTING: {
      dot: 'bg-amber-400',
      label: 'Reconnecting',
      badge: 'bg-amber-950/70 text-amber-200 border-amber-800/70'
    },
    DISCONNECTED: {
      dot: 'bg-red-400',
      label: 'Disconnected',
      badge: 'bg-red-950/70 text-red-200 border-red-800/70'
    },
    PAUSED: {
      dot: 'bg-amber-400',
      label: 'Paused',
      badge: 'bg-amber-950/70 text-amber-200 border-amber-800/70'
    }
  }[connectionStatus];

  const severityFilters: Array<{ value: SeverityLevel | 'ALL'; label: string }> = [
    { value: 'ALL', label: 'Priority' },
    { value: 'CRITICAL', label: 'Critical' },
    { value: 'HIGH', label: 'High' },
    { value: 'MEDIUM', label: 'Medium' },
    { value: 'LOW', label: 'Low' }
  ];

  return (
    <section
      aria-label="Priority investigation queue"
      className="bg-soc-surface rounded-xl border border-soc-border flex flex-col overflow-hidden"
    >
      <div className="px-4 sm:px-5 py-3.5 border-b border-soc-border bg-soc-elevated/50 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <h2 className="soc-section-heading text-slate-50">
            Priority investigation queue
          </h2>

          <span className={`inline-flex items-center gap-1.5 text-xs font-medium px-2 py-0.5 rounded-md border ${statusMeta.badge}`}>
            <span className={`w-2 h-2 rounded-full ${statusMeta.dot}`} aria-hidden="true" />
            <span>{statusMeta.label}</span>
          </span>

          {isStale && (
            <span className="text-xs font-medium px-2 py-0.5 rounded-md bg-amber-950/60 text-amber-200 border border-amber-800/70">
              Stale{lastUpdatedAt ? ` · last updated ${formatRelativeTime(lastUpdatedAt)}` : ''}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onTogglePause}
            aria-label={isPaused ? 'Resume live event stream' : 'Pause live event stream'}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
              isPaused
                ? 'bg-emerald-950/70 text-emerald-200 border-emerald-700/80 hover:bg-emerald-900/70'
                : 'bg-soc-surface text-slate-200 border-soc-border-strong hover:bg-soc-elevated'
            }`}
          >
            {isPaused ? (
              <Play className="w-3.5 h-3.5 text-emerald-300" aria-hidden="true" />
            ) : (
              <Pause className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
            )}
            <span>{isPaused ? 'Resume' : 'Pause'}</span>
          </button>

          {onViewAllEvents && (
            <button
              type="button"
              onClick={onViewAllEvents}
              className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg bg-soc-surface hover:bg-soc-elevated text-blue-200 border border-soc-border-strong transition-colors cursor-pointer"
            >
              <span>View all events</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}

          <div className="relative" ref={menuRef}>
            <button
              type="button"
              onClick={() => setIsMenuOpen(prev => !prev)}
              aria-expanded={isMenuOpen}
              aria-haspopup="menu"
              aria-label="Queue actions"
              title="Queue actions"
              className="p-1.5 rounded-lg bg-soc-surface hover:bg-soc-elevated text-slate-200 border border-soc-border-strong transition-colors cursor-pointer"
            >
              <MoreHorizontal className="w-4 h-4" aria-hidden="true" />
            </button>

            {isMenuOpen && (
              <div
                role="menu"
                aria-label="Queue actions menu"
                className="absolute right-0 mt-1.5 w-52 rounded-lg bg-soc-elevated border border-soc-border-strong shadow-2xl py-1.5 z-30"
              >
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    onClearEvents();
                    setIsMenuOpen(false);
                  }}
                  className="w-full px-3 py-2 text-left text-xs font-medium text-red-300 hover:bg-soc-surface flex items-center gap-2 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5 text-red-400" aria-hidden="true" />
                  <span>Clear stream view</span>
                </button>

                {onViewAllEvents && (
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onViewAllEvents();
                      setIsMenuOpen(false);
                    }}
                    className="sm:hidden w-full px-3 py-2 text-left text-xs font-medium text-blue-200 hover:bg-soc-surface flex items-center gap-2 border-t border-soc-border mt-1 pt-2 cursor-pointer"
                  >
                    <ArrowRight className="w-3.5 h-3.5 text-blue-400" aria-hidden="true" />
                    <span>View all events</span>
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="px-4 sm:px-5 py-2.5 border-b border-soc-border bg-soc-canvas/40 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by severity">
          {severityFilters.map((sev) => {
            const active = filterSeverity === sev.value;
            return (
              <button
                key={sev.value}
                type="button"
                onClick={() => onSetFilterSeverity(sev.value)}
                aria-pressed={active}
                className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-blue-600 text-white'
                    : 'bg-soc-surface text-slate-300 hover:text-slate-100 hover:bg-soc-elevated border border-soc-border-strong'
                }`}
              >
                {sev.label}
              </button>
            );
          })}
        </div>

        <div className="relative w-full sm:w-64">
          <Search
            className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search events by IP, path, query, or type"
            placeholder="Search IP, path, or event..."
            value={searchQuery}
            onChange={(e) => onSetSearchQuery(e.target.value)}
            className="w-full bg-soc-canvas border border-soc-border-strong rounded-lg pl-8 pr-8 py-1.5 text-xs text-slate-100 placeholder:text-slate-400 focus:border-blue-500"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => onSetSearchQuery('')}
              aria-label="Clear search"
              className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 text-slate-400 hover:text-slate-100 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {/* Queue Body */}
      <div className="divide-y divide-soc-border">
        {prioritizedEvents.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={ShieldAlert}
              title={
                !isSiteConnected
                  ? 'Waiting for production connection'
                  : filterSeverity !== 'ALL' || searchQuery
                  ? 'No matching events'
                  : 'No production events received'
              }
              description={
                !isSiteConnected
                  ? 'Complete website onboarding and send a real authenticated server heartbeat or security event to populate this queue.'
                  : filterSeverity !== 'ALL' || searchQuery
                  ? 'Clear active severity filters or search terms to view incoming events.'
                  : 'Your site heartbeat is connected. Security events emitted by your server integration will appear here in real time.'
              }
              actionText={
                filterSeverity !== 'ALL' || searchQuery || isPaused
                  ? 'Reset filters'
                  : undefined
              }
              onAction={
                filterSeverity !== 'ALL' || searchQuery || isPaused
                  ? () => {
                      if (isPaused) onTogglePause();
                      onSetFilterSeverity('ALL');
                      onSetSearchQuery('');
                    }
                  : undefined
              }
            />
          </div>
        ) : (
          prioritizedEvents.map((evt) => {
            const isExpanded = !!expandedIds[evt.id];
            const isCritical = evt.severity === 'CRITICAL';
            const summaryText =
              evt.detectionReason ||
              evt.responseAction ||
              evt.attackVector ||
              'Security rule triggered';

            return (
              <div
                key={evt.id}
                className={`transition-colors ${
                  evt.isNew
                    ? 'animate-event-pulse bg-blue-950/20'
                    : isExpanded
                    ? 'bg-soc-elevated/40'
                    : 'hover:bg-soc-elevated/30'
                } ${isCritical ? 'border-l-2 border-l-red-500' : 'border-l-2 border-l-transparent'}`}
              >
                <button
                  type="button"
                  onClick={() => toggleExpand(evt.id)}
                  aria-expanded={isExpanded}
                  className="w-full text-left px-4 sm:px-5 py-3.5 flex items-start justify-between gap-3 cursor-pointer"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={evt.severity} size="sm" />
                      <span className="soc-meta-mono font-semibold text-slate-100">
                        {evt.eventType}
                      </span>
                      {evt.isNew && (
                        <span className="text-xs font-mono px-1.5 py-0.5 rounded bg-blue-600/30 text-blue-200 border border-blue-500/50 leading-none">
                          New
                        </span>
                      )}
                      <span className="text-slate-500 hidden sm:inline" aria-hidden="true">·</span>
                      <span className="soc-meta-mono text-blue-300" title={`Source IP: ${evt.sourceIp}`}>
                        {evt.sourceIp}
                      </span>
                      <span className="text-slate-500 hidden sm:inline" aria-hidden="true">→</span>
                      <span
                        className="soc-meta-mono text-slate-300 truncate max-w-[220px] sm:max-w-[260px]"
                        title={`Affected target: ${evt.targetDatabase}`}
                      >
                        {evt.targetDatabase}
                      </span>
                    </div>

                    <p className="text-sm text-slate-300 truncate" title={summaryText}>
                      {summaryText}
                    </p>
                  </div>

                  <div className="flex items-center gap-2.5 shrink-0 pt-0.5">
                    <span className="soc-meta-mono text-slate-300 whitespace-nowrap">
                      {evt.relativeTime}
                    </span>
                    {isExpanded ? (
                      <ChevronDown className="w-4 h-4 text-slate-300" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="w-4 h-4 text-slate-400" aria-hidden="true" />
                    )}
                  </div>
                </button>

                {isExpanded && (
                  <div className="px-4 sm:px-5 pb-4 pt-1 space-y-3 border-t border-soc-border/70 bg-soc-canvas/50">
                    <dl className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs pt-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-hidden="true" />
                        <dt className="text-slate-400 shrink-0">Source IP:</dt>
                        <dd className="soc-meta-mono text-blue-200 truncate">{evt.sourceIp}</dd>
                      </div>

                      <div className="flex items-center gap-2 min-w-0">
                        <Database className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-hidden="true" />
                        <dt className="text-slate-400 shrink-0">Target:</dt>
                        <dd className="soc-meta-mono text-slate-200 truncate">{evt.targetDatabase}</dd>
                      </div>

                      <div className="flex items-center gap-2 min-w-0">
                        <dt className="text-slate-400 shrink-0">Timestamp:</dt>
                        <dd className="soc-meta-mono text-slate-300 truncate">{evt.timestamp}</dd>
                      </div>

                      {evt.deviceSessionId && (
                        <div className="flex items-center gap-2 min-w-0">
                          <dt className="text-slate-400 shrink-0">Session/Device ID:</dt>
                          <dd className="soc-meta-mono text-slate-200 truncate">{evt.deviceSessionId}</dd>
                        </div>
                      )}

                      {evt.containmentStatus && evt.containmentStatus !== 'NONE' && (
                        <div className="flex items-center gap-2 min-w-0">
                          <dt className="text-slate-400 shrink-0">Containment:</dt>
                          <dd className={`soc-meta-mono truncate ${evt.containmentVerified ? 'text-emerald-300' : 'text-amber-300'}`}>
                            {evt.containmentVerified ? 'Contained (App-level verified)' : 'Pending verification'}
                          </dd>
                        </div>
                      )}

                      <div className="flex items-center gap-2 min-w-0">
                        <dt className="text-slate-400 shrink-0">Event ID:</dt>
                        <dd className="soc-meta-mono text-slate-300 truncate">{evt.id}</dd>
                      </div>
                    </dl>

                    <div>
                      <div className="flex items-center justify-between text-xs text-slate-300 mb-1.5">
                        <div className="flex items-center gap-1.5 font-medium">
                          <Terminal className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                          <span>Captured payload / request</span>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleCopyQuery(evt.id, evt.query)}
                          className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs text-slate-200 transition-colors cursor-pointer"
                        >
                          {copiedQueryId === evt.id ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                              <span className="text-emerald-300">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5 text-slate-300" aria-hidden="true" />
                              <span>Copy payload</span>
                            </>
                          )}
                        </button>
                      </div>

                      <pre className="p-3 rounded-lg bg-soc-sidebar border border-soc-border text-xs font-mono text-slate-100 overflow-x-auto whitespace-pre-wrap break-all">
                        <code>{evt.query}</code>
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      <div className="px-4 sm:px-5 py-2.5 bg-soc-canvas/60 border-t border-soc-border text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
        <span>
          Showing {prioritizedEvents.length} of {events.length} persisted events
        </span>
        {onViewAllEvents && (
          <button
            type="button"
            onClick={onViewAllEvents}
            className="inline-flex items-center gap-1 text-blue-300 hover:text-blue-200 font-medium cursor-pointer"
          >
            <span>Open full event ledger</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        )}
      </div>
    </section>
  );
});
