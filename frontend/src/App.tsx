import React, { Suspense, lazy, useState, useEffect, useCallback, useRef } from 'react';
import { Loader2, ShieldAlert } from 'lucide-react';
import { Sidebar } from './components/layout/Sidebar';
import { Header } from './components/layout/Header';
import { ErrorBoundary } from './components/common/ErrorBoundary';
import { ViewSkeleton } from './components/common/ViewSkeleton';
import { AuthProvider, useAuth } from './context/AuthContext';
import { useSimulatedWebSocket } from './hooks/useSimulatedWebSocket';
import {
  AlertTimeSeriesPoint,
  MetricCardData,
  MonitoredSite,
  NavigationTab,
  SecurityEvent,
  SourceBreakdownPoint,
} from './types/soc';
import { apiFetch, apiFetchCachedJson, invalidateApiCache } from './utils/apiConfig';
import {
  ClientIdentityInfo,
  ensureBrowserDeviceId,
  fetchClientIdentity,
  registerCurrentDevice,
  sendCurrentDeviceHeartbeat,
} from './utils/deviceIdentity';

const DashboardView = lazy(() =>
  import('./components/views/DashboardView').then((m) => ({ default: m.DashboardView }))
);
const DatabaseSchemaView = lazy(() =>
  import('./components/views/DatabaseSchemaView').then((m) => ({ default: m.DatabaseSchemaView }))
);
const TargetsView = lazy(() =>
  import('./components/views/TargetsView').then((m) => ({ default: m.TargetsView }))
);
const SchemaIntelligenceView = lazy(() =>
  import('./components/views/SchemaIntelligenceView').then((m) => ({ default: m.SchemaIntelligenceView }))
);
const DeceptionView = lazy(() =>
  import('./components/views/DeceptionView').then((m) => ({ default: m.DeceptionView }))
);
const AlertsView = lazy(() =>
  import('./components/views/AlertsView').then((m) => ({ default: m.AlertsView }))
);
const EventsView = lazy(() =>
  import('./components/views/EventsView').then((m) => ({ default: m.EventsView }))
);
const MonitoringView = lazy(() =>
  import('./components/views/MonitoringView').then((m) => ({ default: m.MonitoringView }))
);
const UsersView = lazy(() =>
  import('./components/views/UsersView').then((m) => ({ default: m.UsersView }))
);
const SettingsView = lazy(() =>
  import('./components/views/SettingsView').then((m) => ({ default: m.SettingsView }))
);
const CriticalAlertModal = lazy(() =>
  import('./components/modals/CriticalAlertModal').then((m) => ({ default: m.CriticalAlertModal }))
);
const LandingPage = lazy(() =>
  import('./components/auth/LandingPage').then((m) => ({ default: m.LandingPage }))
);
const LoginPage = lazy(() =>
  import('./components/auth/LoginPage').then((m) => ({ default: m.LoginPage }))
);

const VALID_TABS: readonly NavigationTab[] = [
  'dashboard',
  'database-schema',
  'targets',
  'schema-intelligence',
  'deception',
  'alerts',
  'events',
  'monitoring',
  'users',
  'settings',
];

function parseTabFromPathname(): NavigationTab {
  if (typeof window === 'undefined') return 'dashboard';
  const seg = window.location.pathname.replace(/^\/+|\/+$/g, '').split('/')[0] as NavigationTab;
  return VALID_TABS.includes(seg) ? seg : 'dashboard';
}

const EMPTY_METRICS: MetricCardData[] = [
  {
    id: 'active-threats',
    title: 'Active threats',
    value: '—',
    description: 'Distinct unresolved threat events',
  },
  {
    id: 'critical-alerts',
    title: 'Critical alerts',
    value: '—',
    description: 'Escalated critical detections requiring review',
  },
  {
    id: 'decoy-interactions',
    title: 'Decoy interactions',
    value: '—',
    description: 'Probes hitting decoy routes or synthetic assets',
  },
];

const POLL_INTERVAL_MS = 30_000;

const AuthenticatedAppShell: React.FC = () => {
  const { user, logout } = useAuth();
  const [currentTab, setCurrentTab] = useState<NavigationTab>(() => parseTabFromPathname());
  const [sites, setSites] = useState<MonitoredSite[]>([]);
  const [sitesLoaded, setSitesLoaded] = useState(false);
  const [sitesLoading, setSitesLoading] = useState(true);
  const [selectedSiteId, setSelectedSiteId] = useState<number | null>(null);
  const [metrics, setMetrics] = useState<MetricCardData[]>(EMPTY_METRICS);
  const [alertsTimeseries, setAlertsTimeseries] = useState<AlertTimeSeriesPoint[]>([]);
  const [sourceBreakdown, setSourceBreakdown] = useState<SourceBreakdownPoint[]>([]);
  const [apiOnline, setApiOnline] = useState<boolean>(true);
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);
  const [schemaVersion, setSchemaVersion] = useState(0);
  const [eventVersion, setEventVersion] = useState(0);
  const [deviceVersion, setDeviceVersion] = useState(0);
  const [clientIdentity, setClientIdentity] = useState<ClientIdentityInfo | null>(null);
  const [deviceRevokedMessage, setDeviceRevokedMessage] = useState<string | null>(null);
  const [activeBlockedCount, setActiveBlockedCount] = useState(0);
  const [criticalAlertModalEvent, setCriticalAlertModalEvent] = useState<SecurityEvent | null>(null);
  const [markingHealthy, setMarkingHealthy] = useState(false);
  const seenCriticalEventIdsRef = useRef<Set<string>>(new Set());
  const telemetryDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const selectedSite = sites.find((s) => s.id === selectedSiteId) || sites[0] || null;

  const navigateTab = useCallback((tab: NavigationTab) => {
    setCurrentTab(tab);
    if (typeof window !== 'undefined') {
      const targetPath = `/${tab}`;
      if (window.location.pathname !== targetPath) {
        window.history.pushState({ tab }, '', targetPath);
      }
    }
  }, []);

  useEffect(() => {
    if (typeof window !== 'undefined' && (window.location.pathname === '/' || window.location.pathname === '/login')) {
      window.history.replaceState({ tab: currentTab }, '', `/${currentTab}`);
    }
    const handlePopState = () => {
      setCurrentTab(parseTabFromPathname());
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const loadSites = useCallback(async (force = false) => {
    try {
      const [healthRes, list] = await Promise.all([
        apiFetch('/api/health', { timeoutMs: 15_000, retries: 1 }),
        apiFetchCachedJson<MonitoredSite[]>('/api/sites', { ttlMs: 10_000, forceRefresh: force, timeoutMs: 15_000 }),
      ]);
      setApiOnline(healthRes.ok);
      if (Array.isArray(list)) {
        setSites(list);
        if (list.length > 0) {
          setSelectedSiteId((prev) =>
            prev && list.some((s) => s.id === prev) ? prev : list[0].id
          );
        } else {
          setSelectedSiteId(null);
        }
      }
    } catch {
      setApiOnline(false);
    } finally {
      setSitesLoaded(true);
      setSitesLoading(false);
    }
  }, []);

  const loadTelemetryAggregates = useCallback(async (force = false) => {
    try {
      const siteQuery = selectedSiteId ? `site_id=${selectedSiteId}` : '';
      const metricsPath = siteQuery ? `/api/events/metrics?${siteQuery}` : '/api/events/metrics';
      const tsPath = siteQuery
        ? `/api/events/timeseries?days=7&${siteQuery}`
        : '/api/events/timeseries?days=7';
      const srcPath = siteQuery ? `/api/events/by-source?${siteQuery}` : '/api/events/by-source';

      const [mData, tsData, srcData] = await Promise.all([
        apiFetchCachedJson<any>(metricsPath, { ttlMs: 8_000, forceRefresh: force }),
        apiFetchCachedJson<AlertTimeSeriesPoint[]>(tsPath, { ttlMs: 8_000, forceRefresh: force }),
        apiFetchCachedJson<SourceBreakdownPoint[]>(srcPath, { ttlMs: 8_000, forceRefresh: force }),
      ]);

      if (mData) {
        setMetrics([
          {
            id: 'active-threats',
            title: 'Active threats',
            value: mData.active_threats_count ?? 0,
            description: 'Events with NEW or INVESTIGATING status',
          },
          {
            id: 'critical-alerts',
            title: 'Critical alerts',
            value: mData.critical_count ?? 0,
            description: 'Critical detections requiring SOC review',
          },
          {
            id: 'decoy-interactions',
            title: 'Decoy interactions',
            value: mData.decoy_interactions_count ?? 0,
            description: 'Probes directed to synthetic traps or decoy paths',
          },
        ]);
      }

      if (tsData) setAlertsTimeseries(tsData);
      if (srcData) setSourceBreakdown(srcData);
    } catch {
      // Preserve last loaded aggregates with stale marker handled by stream hook
    }
  }, [selectedSiteId]);

  const scheduleTelemetryRefresh = useCallback(() => {
    if (telemetryDebounceRef.current) {
      clearTimeout(telemetryDebounceRef.current);
    }
    telemetryDebounceRef.current = setTimeout(() => {
      invalidateApiCache('/api/events');
      loadTelemetryAggregates(true);
    }, 750);
  }, [loadTelemetryAggregates]);

  const loadActiveBlockedCount = useCallback(async (force = false) => {
    try {
      const data = await apiFetchCachedJson<any[]>('/api/defense/blocked-ips?active_only=true', {
        ttlMs: 8_000,
        forceRefresh: force,
      });
      if (Array.isArray(data)) {
        setActiveBlockedCount(data.length);
      }
    } catch {
      // Non-fatal
    }
  }, []);

  useEffect(() => {
    loadSites(true);
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') {
        loadSites(true);
      }
    }, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [loadSites]);

  useEffect(() => {
    loadTelemetryAggregates(true);
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') {
        loadTelemetryAggregates(true);
      }
    }, POLL_INTERVAL_MS);
    return () => {
      clearInterval(timer);
      if (telemetryDebounceRef.current) {
        clearTimeout(telemetryDebounceRef.current);
      }
    };
  }, [loadTelemetryAggregates]);

  useEffect(() => {
    loadActiveBlockedCount(eventVersion > 0);
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') {
        loadActiveBlockedCount(true);
      }
    }, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [loadActiveBlockedCount, eventVersion, selectedSiteId]);

  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState === 'visible') {
        loadSites(true);
        loadTelemetryAggregates(true);
        loadActiveBlockedCount(true);
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, [loadSites, loadTelemetryAggregates, loadActiveBlockedCount]);

  useEffect(() => {
    let active = true;
    const devId = ensureBrowserDeviceId();

    const syncIdentityAndDevice = async () => {
      try {
        const [ident, regRes] = await Promise.all([
          fetchClientIdentity(),
          registerCurrentDevice({
            device_id: devId,
            target_id: selectedSiteId,
            device_name: user?.full_name ? `${user.full_name} Browser` : 'NexusGuard SOC Browser',
          }),
        ]);
        if (!active) return;
        if (ident) setClientIdentity(ident);
        if (regRes && 'revoked' in regRes) {
          setDeviceRevokedMessage(regRes.detail);
        } else if (regRes) {
          setDeviceRevokedMessage(null);
          setDeviceVersion((v) => v + 1);
        }
      } catch {
        // handled cleanly via unavailable state
      }
    };

    syncIdentityAndDevice();

    const hbTimer = setInterval(async () => {
      if (document.visibilityState !== 'visible') return;
      try {
        const hb = await sendCurrentDeviceHeartbeat({
          device_id: devId,
          target_id: selectedSiteId,
        });
        if (!active) return;
        if (hb && 'revoked' in hb) {
          setDeviceRevokedMessage(hb.detail);
        } else if (hb && hb.ip_changed) {
          const ident = await fetchClientIdentity();
          if (active && ident) setClientIdentity(ident);
          setDeviceVersion((v) => v + 1);
        }
      } catch {
        // non-fatal heartbeat error
      }
    }, 45_000);

    return () => {
      active = false;
      clearInterval(hbTimer);
    };
  }, [selectedSiteId, user?.full_name]);

  const handleDeviceUpdated = useCallback(() => {
    setDeviceVersion((v) => v + 1);
  }, []);

  const handleSiteUpdated = useCallback((updated: MonitoredSite) => {
    invalidateApiCache('/api/sites');
    setSites((prev) => {
      const exists = prev.some((s) => s.id === updated.id);
      if (!exists) return [updated, ...prev];
      return prev.map((s) => (s.id === updated.id ? updated : s));
    });
  }, []);

  const handleSiteCreated = useCallback((created: MonitoredSite) => {
    invalidateApiCache('/api/sites');
    setSites((prev) => [created, ...prev.filter((s) => s.id !== created.id)]);
    setSelectedSiteId(created.id);
  }, []);

  const handleSecurityEvent = useCallback((incoming: SecurityEvent) => {
    setEventVersion((v) => v + 1);
    if (!seenCriticalEventIdsRef.current.has(incoming.id)) {
      seenCriticalEventIdsRef.current.add(incoming.id);
      setCriticalAlertModalEvent(incoming);
    }
  }, []);

  const handleSchemaUpdated = useCallback(() => {
    setSchemaVersion((v) => v + 1);
  }, []);

  const clearEventsRef = useRef<() => void>(() => {});

  const handleSiteDeleted = useCallback((deletedSiteId: number) => {
    invalidateApiCache('/api/');
    setSites((prev) => {
      const remaining = prev.filter((s) => s.id !== deletedSiteId);
      setSelectedSiteId((curr) =>
        curr === deletedSiteId ? (remaining[0]?.id ?? null) : curr
      );
      if (remaining.length === 0) {
        setMetrics(EMPTY_METRICS);
        setAlertsTimeseries([]);
        setSourceBreakdown([]);
      }
      return remaining;
    });
    setCriticalAlertModalEvent((prev) => (prev?.siteId === deletedSiteId ? null : prev));
    clearEventsRef.current();
    setEventVersion((v) => v + 1);
    setSchemaVersion((v) => v + 1);
    navigateTab('dashboard');
    loadSites(true);
    loadTelemetryAggregates(true);
  }, [loadSites, loadTelemetryAggregates, navigateTab]);

  const {
    events,
    rawEvents,
    isPaused,
    connectionStatus,
    isStale,
    lastUpdatedAt,
    filterSeverity,
    searchQuery,
    refreshEvents,
    togglePause,
    clearEvents,
    setFilterSeverity,
    setSearchQuery,
  } = useSimulatedWebSocket({
    enabled: true,
    siteId: selectedSite?.id ?? null,
    onSiteStatusUpdate: handleSiteUpdated,
    onEventReceived: scheduleTelemetryRefresh,
    onSecurityEvent: handleSecurityEvent,
    onSchemaUpdated: handleSchemaUpdated,
    onSiteDeleted: handleSiteDeleted,
    onDeviceUpdated: handleDeviceUpdated,
    onIncidentUpdated: () => {
      invalidateApiCache('/api/sites');
      loadSites(true);
      loadTelemetryAggregates(true);
    },
  });

  clearEventsRef.current = clearEvents;

  const handleSelectMetric = useCallback((metricId: string) => {
    if (metricId === 'critical-alerts') {
      navigateTab('alerts');
    } else if (metricId === 'decoy-interactions') {
      navigateTab('events');
    } else if (metricId === 'active-threats') {
      setFilterSeverity('CRITICAL');
      navigateTab('dashboard');
    }
  }, [navigateTab, setFilterSeverity]);

  const handleRefresh = useCallback(() => {
    invalidateApiCache('/api/');
    loadSites(true);
    loadTelemetryAggregates(true);
    loadActiveBlockedCount(true);
    refreshEvents();
  }, [loadSites, loadTelemetryAggregates, loadActiveBlockedCount, refreshEvents]);

  const handleToggleIncident = useCallback(async (confirmed: boolean) => {
    if (!selectedSite) return;
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/incident`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmed }),
      });
      if (res.ok) {
        handleSiteUpdated(await res.json());
      }
    } catch {
      // handled gracefully
    }
  }, [selectedSite, handleSiteUpdated]);

  const handleTransitionIncident = useCallback(async (incidentId: string, targetStatus: string, note?: string) => {
    try {
      const res = await apiFetch(`/api/incidents/${encodeURIComponent(incidentId)}/transition`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_status: targetStatus, note }),
      });
      if (res.ok) {
        const data = await res.json();
        if (data.site) {
          handleSiteUpdated(data.site);
        }
        invalidateApiCache('/api/');
        setEventVersion((v) => v + 1);
        await Promise.all([loadSites(true), loadTelemetryAggregates(true)]);
      }
    } catch {
      // handled cleanly via backend state
    }
  }, [handleSiteUpdated, loadSites, loadTelemetryAggregates]);

  const handleRunDiagnostic = useCallback(async (siteId: number) => {
    try {
      const res = await apiFetch(`/api/sites/${siteId}/integration-diagnostic`, {
        method: 'POST',
      });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  }, []);

  const handleMarkSiteHealthy = useCallback(async (explicitSiteId?: number) => {
    const targetId = explicitSiteId || selectedSite?.id;
    if (!targetId) return;
    setMarkingHealthy(true);
    try {
      const res = await apiFetch(`/api/sites/${targetId}/mark-healthy`, {
        method: 'POST',
      });
      if (res.ok) {
        const data = await res.json();
        if (data.site) {
          handleSiteUpdated(data.site);
        }
        invalidateApiCache('/api/');
        setEventVersion((v) => v + 1);
        await Promise.all([loadSites(true), loadTelemetryAggregates(true), refreshEvents()]);
      }
    } finally {
      setMarkingHealthy(false);
    }
  }, [selectedSite?.id, handleSiteUpdated, loadSites, loadTelemetryAggregates, refreshEvents]);

  const criticalAlertCount =
    selectedSite?.health_status && selectedSite.health_status !== 'Not connected'
      ? Number(metrics.find((m) => m.id === 'critical-alerts')?.value ?? 0)
      : 0;

  const renderContent = () => {
    switch (currentTab) {
      case 'dashboard':
        if (!sitesLoaded) {
          return <ViewSkeleton />;
        }
        return (
          <DashboardView
            metrics={metrics}
            alertsData={alertsTimeseries}
            sourceBreakdownData={sourceBreakdown}
            sites={sites}
            selectedSite={selectedSite}
            sitesLoading={!sitesLoaded && sitesLoading}
            apiOnline={apiOnline}
            events={events}
            isPaused={isPaused}
            connectionStatus={connectionStatus}
            isStale={isStale}
            lastUpdatedAt={lastUpdatedAt}
            filterSeverity={filterSeverity}
            searchQuery={searchQuery}
            onTogglePause={togglePause}
            onClearEvents={clearEvents}
            onSetFilterSeverity={setFilterSeverity}
            onSetSearchQuery={setSearchQuery}
            onSelectMetric={handleSelectMetric}
            onNavigateTab={navigateTab}
            onSelectSite={setSelectedSiteId}
            onSiteUpdated={handleSiteUpdated}
            onSiteCreated={handleSiteCreated}
            onSiteDeleted={handleSiteDeleted}
            onToggleIncident={handleToggleIncident}
            onTransitionIncident={handleTransitionIncident}
            onRunDiagnostic={handleRunDiagnostic}
            onMarkHealthy={() => handleMarkSiteHealthy()}
            markingHealthy={markingHealthy}
            activeBlockedCount={activeBlockedCount}
            eventVersion={eventVersion}
            onIpUnblocked={() => {
              invalidateApiCache('/api/');
              setEventVersion((v) => v + 1);
              loadTelemetryAggregates(true);
              refreshEvents();
            }}
          />
        );
      case 'database-schema':
        return (
          <DatabaseSchemaView
            selectedSite={selectedSite}
            schemaVersion={schemaVersion}
            eventVersion={eventVersion}
            onSiteUpdated={handleSiteUpdated}
            onOpenSettings={() => navigateTab('settings')}
            onOpenAlerts={() => navigateTab('alerts')}
          />
        );
      case 'targets':
        return (
          <TargetsView
            sites={sites}
            selectedSiteId={selectedSite?.id ?? null}
            onSelectSite={(id) => {
              setSelectedSiteId(id);
              navigateTab('dashboard');
            }}
            onRefreshSites={() => loadSites(true)}
            onGoToSetup={() => navigateTab('settings')}
          />
        );
      case 'schema-intelligence':
        return <SchemaIntelligenceView selectedSite={selectedSite} />;
      case 'deception':
        return (
          <DeceptionView
            selectedSite={selectedSite}
            onGoToSettings={() => navigateTab('settings')}
          />
        );
      case 'alerts':
        return (
          <AlertsView
            onAlertStatusChanged={() => {
              invalidateApiCache('/api/events');
              setEventVersion((v) => v + 1);
            }}
          />
        );
      case 'events':
        return <EventsView events={rawEvents} siteId={selectedSite?.id ?? null} />;
      case 'monitoring':
        return (
          <MonitoringView
            selectedSite={selectedSite}
            wsStatus={connectionStatus}
            clientIdentity={clientIdentity}
            deviceVersion={deviceVersion}
            deviceRevokedMessage={deviceRevokedMessage}
            onDeviceChanged={handleDeviceUpdated}
          />
        );
      case 'users':
        return <UsersView sites={sites} />;
      case 'settings':
        return (
          <SettingsView
            sites={sites}
            selectedSite={selectedSite}
            onSiteUpdated={handleSiteUpdated}
            onSiteCreated={handleSiteCreated}
            onSiteDeleted={handleSiteDeleted}
            onOpenDatabaseSchema={() => navigateTab('database-schema')}
          />
        );
      default:
        return null;
    }
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-soc-canvas text-slate-100 font-sans">
      <Sidebar
        currentTab={currentTab}
        onSelectTab={navigateTab}
        unresolvedAlertCount={criticalAlertCount}
        selectedSite={selectedSite}
        sitesLoading={!sitesLoaded && sitesLoading}
        apiOnline={apiOnline}
        isMobileOpen={isMobileNavOpen}
        onCloseMobile={() => setIsMobileNavOpen(false)}
        userName={user?.full_name || user?.email || 'Analyst'}
        userRole={user?.role || 'analyst'}
        tenantName={user?.tenant_name}
        onLogout={logout}
      />

      <div className="flex-1 flex flex-col h-full min-w-0 overflow-hidden">
        <Header
          currentTab={currentTab}
          onRefresh={handleRefresh}
          wsStatus={connectionStatus}
          isStale={isStale}
          apiOnline={apiOnline}
          sitesLoading={!sitesLoaded && sitesLoading}
          selectedSite={selectedSite}
          lastUpdatedAt={lastUpdatedAt}
          onOpenMobileMenu={() => setIsMobileNavOpen(true)}
        />

        <main className="flex-1 overflow-y-auto overflow-x-hidden p-4 md:p-6 bg-soc-canvas">
          <div className="max-w-7xl mx-auto space-y-6">
            <ErrorBoundary key={currentTab} moduleName={currentTab}>
              <Suspense fallback={<ViewSkeleton />}>{renderContent()}</Suspense>
            </ErrorBoundary>
          </div>
        </main>
      </div>

      {criticalAlertModalEvent && (
        <ErrorBoundary moduleName="Alert Modal">
          <Suspense fallback={null}>
            <CriticalAlertModal
              event={criticalAlertModalEvent}
              site={sites.find((s) => s.id === criticalAlertModalEvent?.siteId) || selectedSite}
              onClose={() => setCriticalAlertModalEvent(null)}
              onAcknowledged={() => {
                invalidateApiCache('/api/');
                setEventVersion((v) => v + 1);
                loadTelemetryAggregates(true);
              }}
              onContained={() => {
                invalidateApiCache('/api/');
                setEventVersion((v) => v + 1);
                loadSites(true);
                loadTelemetryAggregates(true);
                refreshEvents();
              }}
              onUnblocked={() => {
                invalidateApiCache('/api/');
                setEventVersion((v) => v + 1);
                loadSites(true);
                loadTelemetryAggregates(true);
                refreshEvents();
              }}
              onMarkHealthy={handleMarkSiteHealthy}
              onViewDatabaseSchema={() => {
                if (criticalAlertModalEvent?.siteId) {
                  setSelectedSiteId(criticalAlertModalEvent.siteId);
                }
                setCriticalAlertModalEvent(null);
                navigateTab('database-schema');
              }}
            />
          </Suspense>
        </ErrorBoundary>
      )}
    </div>
  );
};

const RootRouter: React.FC = () => {
  const { authStatus, sessionNotice } = useAuth();
  const [publicView, setPublicView] = useState<'landing' | 'login'>(() => {
    if (typeof window !== 'undefined' && window.location.pathname === '/login') {
      return 'login';
    }
    return 'landing';
  });

  useEffect(() => {
    if (sessionNotice) {
      setPublicView('login');
    }
  }, [sessionNotice]);

  if (authStatus === 'loading') {
    return (
      <div className="min-h-screen bg-soc-canvas text-slate-100 flex items-center justify-center p-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <div className="w-10 h-10 rounded-lg bg-blue-950/80 border border-blue-600/40 flex items-center justify-center text-blue-400">
            <ShieldAlert className="w-5 h-5" aria-hidden="true" />
          </div>
          <div className="flex items-center gap-2 text-sm text-slate-300">
            <Loader2 className="w-4 h-4 animate-spin text-blue-400" aria-hidden="true" />
            <span>Verifying session...</span>
          </div>
        </div>
      </div>
    );
  }

  if (authStatus === 'authenticated') {
    return (
      <ErrorBoundary moduleName="SOC Workspace">
        <AuthenticatedAppShell />
      </ErrorBoundary>
    );
  }

  if (publicView === 'login') {
    return (
      <Suspense fallback={<div className="min-h-screen bg-soc-canvas" />}>
        <LoginPage
          onNavigateLanding={() => {
            if (typeof window !== 'undefined' && window.location.pathname !== '/') {
              window.history.pushState({}, '', '/');
            }
            setPublicView('landing');
          }}
        />
      </Suspense>
    );
  }

  return (
    <Suspense fallback={<div className="min-h-screen bg-soc-canvas" />}>
      <LandingPage
        onNavigateLogin={() => {
          if (typeof window !== 'undefined' && window.location.pathname !== '/login') {
            window.history.pushState({}, '', '/login');
          }
          setPublicView('login');
        }}
      />
    </Suspense>
  );
};

export const App: React.FC = () => (
  <AuthProvider>
    <RootRouter />
  </AuthProvider>
);

export default App;
