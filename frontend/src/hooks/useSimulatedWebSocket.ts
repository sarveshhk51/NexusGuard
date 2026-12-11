import { useState, useEffect, useCallback, useRef } from 'react';
import { MonitoredSite, SecurityEvent, SeverityLevel } from '../types/soc';
import { formatRelativeTime } from '../utils/formatters';
import {
  WS_BASE_URL,
  apiFetch,
  getSessionToken,
  notifySessionExpired,
  SUPERSEDED_SESSION_MESSAGE,
} from '../utils/apiConfig';

export type WsConnectionStatus = 'CONNECTED' | 'RECONNECTING' | 'DISCONNECTED' | 'PAUSED';

interface UseLiveTelemetryOptions {
  enabled?: boolean;
  siteId?: number | null;
  onSiteStatusUpdate?: (site: MonitoredSite) => void;
  onEventReceived?: () => void;
  onSecurityEvent?: (event: SecurityEvent) => void;
  onSchemaUpdated?: (payload: { site_id: number; changed: boolean; site: MonitoredSite }) => void;
  onSiteDeleted?: (deletedSiteId: number) => void;
  onDeviceUpdated?: () => void;
  onIncidentUpdated?: () => void;
}

export function mapApiEventToSecurityEvent(item: any, isNew = false): SecurityEvent {
  return {
    id: `evt-${item.id}`,
    timestamp: item.timestamp,
    relativeTime: formatRelativeTime(item.timestamp),
    sourceIp: item.source_ip,
    targetDatabase:
      item.source_type === 'website'
        ? `${item.database_name}${item.request_path ? ` (${item.request_path})` : ''}`
        : `${item.database_name || 'target'}${item.schema_name ? ` (${item.schema_name})` : ''}`,
    eventType: item.event_type,
    query: item.query,
    severity: item.severity,
    detectionReason: item.detection_reason,
    attackVector: item.detection_reason,
    eventStatus: item.status,
    schemaName: item.schema_name ?? undefined,
    tableName: item.table_name ?? undefined,
    siteId: item.site_id ?? null,
    sourceType: item.source_type || 'database',
    httpMethod: item.http_method ?? null,
    requestPath: item.request_path ?? null,
    statusCode: item.status_code ?? null,
    userAgent: item.user_agent ?? null,
    deviceSessionId: item.device_session_id ?? item.metadata_json?.device_session_id ?? null,
    alertId: item.alert_id ?? null,
    isAuthorizedTest: Boolean(item.is_authorized_test),
    containmentStatus: item.containment_status || item.metadata_json?.containment_status || 'NONE',
    containmentScope: item.containment_scope || item.metadata_json?.containment_scope || null,
    containmentVerified: Boolean(item.containment_verified ?? item.metadata_json?.containment_verified),
    isNew,
  };
}

export function useSimulatedWebSocket(options: UseLiveTelemetryOptions = {}) {
  const {
    enabled = true,
    siteId = null,
    onSiteStatusUpdate,
    onEventReceived,
    onSecurityEvent,
    onSchemaUpdated,
    onSiteDeleted,
    onDeviceUpdated,
    onIncidentUpdated,
  } = options;

  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const [connectionStatus, setConnectionStatus] = useState<WsConnectionStatus>('RECONNECTING');
  const [isStale, setIsStale] = useState<boolean>(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);
  const [filterSeverity, setFilterSeverity] = useState<SeverityLevel | 'ALL'>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [error, setError] = useState<string | null>(null);

  const onSiteStatusRef = useRef(onSiteStatusUpdate);
  const onEventReceivedRef = useRef(onEventReceived);
  const onSecurityEventRef = useRef(onSecurityEvent);
  const onSchemaUpdatedRef = useRef(onSchemaUpdated);
  const onSiteDeletedRef = useRef(onSiteDeleted);
  const onDeviceUpdatedRef = useRef(onDeviceUpdated);
  const onIncidentUpdatedRef = useRef(onIncidentUpdated);
  const wsOpenRef = useRef(false);
  const knownEventIdsRef = useRef<Set<string>>(new Set());
  const initialLoadedRef = useRef(false);
  const fetchAbortRef = useRef<AbortController | null>(null);
  const flashTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());
  onSiteStatusRef.current = onSiteStatusUpdate;
  onEventReceivedRef.current = onEventReceived;
  onSecurityEventRef.current = onSecurityEvent;
  onSchemaUpdatedRef.current = onSchemaUpdated;
  onSiteDeletedRef.current = onSiteDeleted;
  onDeviceUpdatedRef.current = onDeviceUpdated;
  onIncidentUpdatedRef.current = onIncidentUpdated;

  const fetchRealEvents = useCallback(async () => {
    if (!enabled) return;
    fetchAbortRef.current?.abort();
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    try {
      const siteParam = siteId ? `&site_id=${siteId}` : '';
      const response = await apiFetch(`/api/events?page=1&page_size=50${siteParam}`, {
        signal: controller.signal,
      });
      if (!response.ok) {
        setIsStale(true);
        setError('Unable to fetch event history from NexusGuard API.');
        return;
      }
      const data = await response.json();
      if (data && Array.isArray(data.items)) {
        const mapped: SecurityEvent[] = data.items.map((item: any) => mapApiEventToSecurityEvent(item, false));
        const newlyObserved = initialLoadedRef.current
          ? mapped.filter(evt => !knownEventIdsRef.current.has(evt.id))
          : [];
        knownEventIdsRef.current = new Set(mapped.map(evt => evt.id));
        initialLoadedRef.current = true;

        setEvents(mapped);
        if (mapped.length > 0 && mapped[0].timestamp) {
          setLastUpdatedAt(mapped[0].timestamp);
        }
        // Only treat telemetry stream as current if the live WebSocket is actually open
        setIsStale(!wsOpenRef.current);
        setError(null);

        if (newlyObserved.length > 0) {
          onEventReceivedRef.current?.();
          onSecurityEventRef.current?.(newlyObserved[0]);
        }
      }
    } catch (err: any) {
      if (err?.name !== 'AbortError') {
        setIsStale(true);
        setError('NexusGuard API unreachable. Showing last received telemetry.');
      }
    }
  }, [enabled, siteId]);

  useEffect(() => {
    initialLoadedRef.current = false;
    knownEventIdsRef.current.clear();
    fetchRealEvents();
    return () => {
      fetchAbortRef.current?.abort();
    };
  }, [fetchRealEvents]);

  // Fallback polling only when WebSocket is unavailable and tab is visible
  useEffect(() => {
    if (!enabled || isPaused) return;
    const pollTimer = setInterval(() => {
      if (!wsOpenRef.current && document.visibilityState === 'visible') {
        fetchRealEvents();
      }
    }, 5000);
    return () => clearInterval(pollTimer);
  }, [enabled, isPaused, fetchRealEvents]);

  // Real authenticated WebSocket connection (no random or simulated fallback events)
  useEffect(() => {
    if (!enabled) {
      wsOpenRef.current = false;
      setConnectionStatus('DISCONNECTED');
      setIsStale(true);
      return;
    }

    if (isPaused) {
      wsOpenRef.current = false;
      setConnectionStatus('PAUSED');
      return;
    }

    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
    let isDisposed = false;
    let deletedByServer = false;
    let attempt = 0;

    const clearTimers = () => {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (keepaliveTimer) {
        clearInterval(keepaliveTimer);
        keepaliveTimer = null;
      }
    };

    const connect = () => {
      if (isDisposed || deletedByServer) return;
      setConnectionStatus('RECONNECTING');

      try {
        const baseWsUrl = WS_BASE_URL.replace(/\/ws\/?$/, '') + '/ws/events';
        const params = new URLSearchParams();
        if (siteId) params.set('site_id', String(siteId));
        const fallbackToken = getSessionToken();
        if (fallbackToken) params.set('token', fallbackToken);
        const qs = params.toString();
        const liveWsUrl = qs ? `${baseWsUrl}?${qs}` : baseWsUrl;
        ws = new WebSocket(liveWsUrl);

        ws.onopen = () => {
          attempt = 0;
          wsOpenRef.current = true;
          setConnectionStatus('CONNECTED');
          setIsStale(false);
          setError(null);
          if (keepaliveTimer) clearInterval(keepaliveTimer);
          keepaliveTimer = setInterval(() => {
            if (ws && ws.readyState === WebSocket.OPEN) {
              try {
                ws.send('ping');
              } catch {
                // handled by onerror/onclose
              }
            }
          }, 25000);
        };

        ws.onmessage = (msgEvent) => {
          if (msgEvent.data === 'pong') {
            return;
          }
          try {
            const parsed = JSON.parse(msgEvent.data);
            if (parsed.type === 'security_event' && parsed.event) {
              const incoming = mapApiEventToSecurityEvent(parsed.event, true);
              if (siteId && incoming.siteId && incoming.siteId !== siteId) {
                return;
              }
              knownEventIdsRef.current.add(incoming.id);
              setEvents(prev => {
                const deduped = prev.filter(e => e.id !== incoming.id);
                return [incoming, ...deduped.slice(0, 49)];
              });
              setLastUpdatedAt(new Date().toISOString());
              setIsStale(false);
              onEventReceivedRef.current?.();
              onSecurityEventRef.current?.(incoming);

              const flashTimer = setTimeout(() => {
                flashTimersRef.current.delete(flashTimer);
                setEvents(curr =>
                  curr.map(evt => (evt.id === incoming.id ? { ...evt, isNew: false } : evt))
                );
              }, 2400);
              flashTimersRef.current.add(flashTimer);
            } else if (parsed.type === 'site_status' && parsed.site) {
              setLastUpdatedAt(new Date().toISOString());
              onSiteStatusRef.current?.(parsed.site);
            } else if (parsed.type === 'site_schema_updated' && parsed.site_id) {
              setLastUpdatedAt(new Date().toISOString());
              if (parsed.site) {
                onSiteStatusRef.current?.(parsed.site);
              }
              onSchemaUpdatedRef.current?.({
                site_id: Number(parsed.site_id),
                changed: Boolean(parsed.changed),
                site: parsed.site,
              });
            } else if (parsed.type === 'containment_updated' && parsed.event_id) {
              setEvents(prev =>
                prev.map(evt =>
                  evt.id === `evt-${parsed.event_id}`
                    ? {
                        ...evt,
                        containmentStatus: parsed.containment_status,
                        containmentScope: parsed.containment_scope,
                        containmentVerified: Boolean(parsed.containment_verified),
                      }
                    : evt
                )
              );
              setLastUpdatedAt(new Date().toISOString());
              onEventReceivedRef.current?.();
            } else if (parsed.type === 'site_attack_data_reset' && parsed.site_id) {
              fetchRealEvents();
              onEventReceivedRef.current?.();
            } else if (parsed.type === 'site_deleted' && parsed.site_id) {
              const deletedId = Number(parsed.site_id);
              setEvents(prev => prev.filter(e => e.siteId !== deletedId));
              if (siteId && siteId === deletedId) {
                deletedByServer = true;
                ws?.close();
              }
              onSiteDeletedRef.current?.(deletedId);
            } else if (
              parsed.type === 'device_registered' ||
              parsed.type === 'device_updated' ||
              parsed.type === 'device_revoked'
            ) {
              setLastUpdatedAt(new Date().toISOString());
              onDeviceUpdatedRef.current?.();
            } else if (parsed.type === 'incident_updated') {
              setLastUpdatedAt(new Date().toISOString());
              if (parsed.site) {
                onSiteStatusRef.current?.(parsed.site);
              }
              onIncidentUpdatedRef.current?.();
            } else if (parsed.type === 'session_revoked') {
              deletedByServer = true;
              ws?.close();
              const isSuperseded = parsed.reason === 'superseded';
              notifySessionExpired({
                reason: isSuperseded ? 'superseded' : 'account_disabled',
                message: parsed.detail || SUPERSEDED_SESSION_MESSAGE,
              });
            }
          } catch {
            // ignore non-JSON heartbeat pongs
          }
        };

        ws.onerror = () => {
          wsOpenRef.current = false;
          setIsStale(true);
        };

        ws.onclose = (closeEvent) => {
          wsOpenRef.current = false;
          if (keepaliveTimer) {
            clearInterval(keepaliveTimer);
            keepaliveTimer = null;
          }
          if (isDisposed || deletedByServer) return;
          if (closeEvent.code === 1008) {
            setConnectionStatus('DISCONNECTED');
            setIsStale(true);
            const reason = (closeEvent.reason || '').toLowerCase();
            if (reason.includes('superseded')) {
              notifySessionExpired({ reason: 'superseded', message: SUPERSEDED_SESSION_MESSAGE });
            } else if (!reason || reason.includes('auth')) {
              notifySessionExpired();
            }
            return;
          }
          setConnectionStatus('DISCONNECTED');
          setIsStale(true);
          attempt += 1;
          const delayMs = Math.min(15000, 2000 * attempt);
          reconnectTimer = setTimeout(connect, delayMs);
        };
      } catch {
        wsOpenRef.current = false;
        setConnectionStatus('DISCONNECTED');
        setIsStale(true);
      }
    };

    connect();

    return () => {
      isDisposed = true;
      wsOpenRef.current = false;
      clearTimers();
      for (const ft of flashTimersRef.current) {
        clearTimeout(ft);
      }
      flashTimersRef.current.clear();
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        ws.close();
      }
    };
  }, [enabled, isPaused, siteId]);

  // Refresh relative timestamps cleanly
  useEffect(() => {
    if (!enabled) return;
    const timer = setInterval(() => {
      setEvents(currentEvents =>
        currentEvents.map(e => ({
          ...e,
          relativeTime: formatRelativeTime(e.timestamp)
        }))
      );
    }, 10000);

    return () => clearInterval(timer);
  }, [enabled]);

  const togglePause = useCallback(() => {
    setIsPaused(prev => !prev);
  }, []);

  const clearEvents = useCallback(() => {
    setEvents([]);
  }, []);

  const filteredEvents = events.filter(e => {
    const matchesSeverity = filterSeverity === 'ALL' || e.severity === filterSeverity;
    const matchesSearch =
      searchQuery === '' ||
      e.sourceIp.toLowerCase().includes(searchQuery.toLowerCase()) ||
      e.eventType.toLowerCase().includes(searchQuery.toLowerCase()) ||
      e.query.toLowerCase().includes(searchQuery.toLowerCase()) ||
      e.targetDatabase.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesSeverity && matchesSearch;
  });

  return {
    events: filteredEvents,
    rawEvents: events,
    isPaused,
    connectionStatus,
    isStale,
    lastUpdatedAt,
    error,
    filterSeverity,
    searchQuery,
    refreshEvents: fetchRealEvents,
    togglePause,
    clearEvents,
    setFilterSeverity,
    setSearchQuery
  };
}
