import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { Download, RefreshCw, Search, ChevronLeft, ChevronRight } from 'lucide-react';
import { SecurityEvent, SeverityLevel } from '../../types/soc';
import { SeverityBadge } from '../common/SeverityBadge';
import { apiFetch } from '../../utils/apiConfig';

interface EventsViewProps {
  events: SecurityEvent[];
  siteId?: number | null;
}

const PAGE_SIZE = 25;

export const EventsView: React.FC<EventsViewProps> = ({ events: propEvents, siteId = null }) => {
  const [events, setEvents] = useState<SecurityEvent[]>(() => propEvents.slice(0, PAGE_SIZE));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(propEvents.length);
  const [totalPages, setTotalPages] = useState(1);
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | 'ALL'>('ALL');
  const [searchInput, setSearchInput] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(searchInput.trim().toLowerCase()), 220);
    return () => clearTimeout(t);
  }, [searchInput]);

  useEffect(() => {
    setPage(1);
  }, [siteId, severityFilter]);

  const fetchEvents = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: String(PAGE_SIZE),
      });
      if (siteId) params.set('site_id', String(siteId));
      if (severityFilter !== 'ALL') params.set('severity', severityFilter);

      const res = await apiFetch(`/api/events?${params.toString()}`, {
        signal: controller.signal,
      });
      if (!res.ok) {
        setError(`Unable to fetch event ledger (HTTP ${res.status}).`);
        return;
      }
      const data = await res.json();
      if (data && Array.isArray(data.items)) {
        const mapped: SecurityEvent[] = data.items.map((item: any) => ({
          id: `evt-${item.id}`,
          timestamp: item.timestamp,
          relativeTime: '',
          sourceIp: item.source_ip,
          targetDatabase: `${item.database_name || 'target'}${item.request_path ? ` (${item.request_path})` : item.schema_name ? ` (${item.schema_name})` : ''}`,
          eventType: item.event_type,
          query: item.query,
          severity: item.severity,
          detectionReason: item.detection_reason,
          isNew: false,
        }));
        setEvents(mapped);
        setTotal(data.total ?? mapped.length);
        setTotalPages(Math.max(1, data.total_pages ?? 1));
      }
    } catch (err: any) {
      if (err?.name !== 'AbortError') {
        setError('Unable to reach NexusGuard event ledger.');
        setEvents(propEvents.slice(0, PAGE_SIZE));
      }
    } finally {
      if (abortRef.current === controller) {
        setLoading(false);
      }
    }
  }, [page, siteId, severityFilter]);

  useEffect(() => {
    fetchEvents();
    return () => abortRef.current?.abort();
  }, [fetchEvents]);

  // Merge new live WebSocket head event cleanly when viewing page 1
  useEffect(() => {
    if (page === 1 && propEvents.length > 0 && severityFilter === 'ALL') {
      const newest = propEvents[0];
      setEvents((prev) => {
        if (prev.some((e) => e.id === newest.id)) return prev;
        return [newest, ...prev.slice(0, PAGE_SIZE - 1)];
      });
      setTotal((t) => Math.max(t, propEvents.length));
    }
  }, [propEvents, page, severityFilter]);

  const visibleEvents = useMemo(() => {
    if (!debouncedQuery) return events;
    return events.filter(
      (evt) =>
        evt.sourceIp.toLowerCase().includes(debouncedQuery) ||
        evt.eventType.toLowerCase().includes(debouncedQuery) ||
        evt.targetDatabase.toLowerCase().includes(debouncedQuery) ||
        evt.query.toLowerCase().includes(debouncedQuery)
    );
  }, [events, debouncedQuery]);

  const handleExportCSV = () => {
    const header = 'Severity,Timestamp,Event Type,Source IP,Target DB,Query\n';
    const rows = visibleEvents
      .map(
        (evt) =>
          `${evt.severity},"${evt.timestamp}","${evt.eventType}","${evt.sourceIp}","${evt.targetDatabase}","${evt.query.replace(/"/g, '""')}"`
      )
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexusguard_events_${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-mono font-bold uppercase tracking-wider text-slate-100">
            Real-time Security Event Ledger
          </h2>
          <p className="text-xs text-slate-400">
            Comprehensive audit log from the NexusGuard detection engine — {total > 0 ? `${total} events recorded` : 'no events recorded'}.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
            <input
              type="search"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Filter IP, query, type..."
              className="pl-8 pr-3 py-1.5 text-xs bg-slate-900 border border-slate-700 rounded text-slate-100 placeholder:text-slate-500 focus:border-blue-500"
            />
          </div>
          <select
            aria-label="Filter severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as SeverityLevel | 'ALL')}
            className="px-2.5 py-1.5 text-xs font-mono bg-slate-900 border border-slate-700 rounded text-slate-200"
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <button
            type="button"
            onClick={fetchEvents}
            className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={handleExportCSV}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export Audit CSV</span>
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-lg bg-red-950/50 border border-red-700/70 text-xs text-red-100">
          {error}
        </div>
      )}

      <div className="bg-slate-800 rounded-md border border-slate-700 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-soc-elevated text-slate-400 uppercase tracking-wider border-b border-slate-700">
              <tr>
                <th className="p-3">Severity</th>
                <th className="p-3">Timestamp (UTC)</th>
                <th className="p-3">Event Type</th>
                <th className="p-3">Source IP</th>
                <th className="p-3">Target DB</th>
                <th className="p-3">SQL Query Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-300">
              {visibleEvents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="p-8 text-center font-sans text-xs text-slate-300">
                    {loading
                      ? 'Loading production security events...'
                      : 'No matching production events recorded yet.'}
                  </td>
                </tr>
              ) : (
                visibleEvents.map((evt) => (
                  <tr key={evt.id} className="hover:bg-slate-700/30 transition-colors">
                    <td className="p-3">
                      <SeverityBadge severity={evt.severity} size="sm" />
                    </td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(evt.timestamp).toLocaleString()}
                    </td>
                    <td className="p-3 font-semibold text-slate-200 whitespace-nowrap">
                      {evt.eventType}
                    </td>
                    <td className="p-3 font-semibold text-blue-400 whitespace-nowrap">
                      {evt.sourceIp}
                    </td>
                    <td className="p-3 text-amber-300 whitespace-nowrap">
                      {evt.targetDatabase}
                    </td>
                    <td className="p-3 max-w-md truncate font-mono text-slate-300" title={evt.query}>
                      <code>{evt.query}</code>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="px-4 py-2.5 bg-soc-elevated/60 border-t border-slate-700 flex items-center justify-between text-xs text-slate-300">
            <span>
              Page {page} of {totalPages} ({total} total)
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={page <= 1 || loading}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 cursor-pointer"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Prev</span>
              </button>
              <button
                type="button"
                disabled={page >= totalPages || loading}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 cursor-pointer"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
