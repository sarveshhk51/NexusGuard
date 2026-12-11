import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Loader2, ShieldAlert } from 'lucide-react';
import { Sidebar } from './components/layout/Sidebar';
import { Header } from './components/layout/Header';
import { DashboardView } from './components/views/DashboardView';
import { DatabaseSchemaView } from './components/views/DatabaseSchemaView';
import { TargetsView } from './components/views/TargetsView';
import { SchemaIntelligenceView } from './components/views/SchemaIntelligenceView';
import { DeceptionView } from './components/views/DeceptionView';
import { AlertsView } from './components/views/AlertsView';
import { EventsView } from './components/views/EventsView';
import { MonitoringView } from './components/views/MonitoringView';
import { UsersView } from './components/views/UsersView';
import { SettingsView } from './components/views/SettingsView';
import { CriticalAlertModal } from './components/modals/CriticalAlertModal';
import { LandingPage } from './components/auth/LandingPage';
import { LoginPage } from './components/auth/LoginPage';
import { AuthProvider, useAuth } from './context/AuthContext';
import { useSimulatedWebSocket } from './hooks/useSimulatedWebSocket';
import {
  AlertTimeSeriesPoint,
  MetricCardData,
  MonitoredSite,
  NavigationTab,
  SecurityEvent,
  SourceBreakdownPoint
} from './types/soc';
import { apiFetch } from './utils/apiConfig';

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

const AuthenticatedAppShell: React.FC = () => {
  const { user, logout } = useAuth();
  const [currentTab, setCurrentTab] = useState<NavigationTab>('dashboard');
  const [sites, setSites] = useState<MonitoredSite[]>([]);
  const [selectedSiteId, setSelectedSiteId] = useState<number | null>(null);
  const [metrics, setMetrics] = useState<MetricCardData[]>(EMPTY_METRICS);
  const [alertsTimeseries, setAlertsTimeseries] = useState<AlertTimeSeriesPoint[]>([]);
  const [sourceBreakdown, setSourceBreakdown] = useState<SourceBreakdownPoint[]>([]);
  const [apiOnline, setApiOnline] = useState<boolean>(false);
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);
  const [schemaVersion, setSchemaVersion] = useState(0);
  const [eventVersion, setEventVersion] = useState(0);
  const [activeBlockedCount, setActiveBlockedCount] = useState(0);
  const [criticalAlertModalEvent, setCriticalAlertModalEvent] = useState<SecurityEvent | null>(null);
  const [markingHealthy, setMarkingHealthy] = useState(false);
  const seenCriticalEventIdsRef = useRef<Set<string>>(new Set());

  const selectedSite = sites.find(s => s.id === selectedSiteId) || sites[0] || null;

  const loadSites = useCallback(async () => {
    try {
      const [healthRes, sitesRes] = await Promise.all([
        apiFetch('/api/health'),
        apiFetch('/api/sites'),
      ]);
      setApiOnline(healthRes.ok);
      if (sitesRes.ok) {
        const list: MonitoredSite[] = await sitesRes.json();
        setSites(list);
        if (list.length > 0) {
          setSelectedSiteId(prev =>
            prev && list.some(s => s.id === prev) ? prev : list[0].id
          );
        } else {
          setSelectedSiteId(null);
        }
      }
    } catch {
      setApiOnline(false);
    }
  }, []);

  const loadTelemetryAggregates = useCallback(async () => {
    try {
      const siteQuery = selectedSiteId ? `site_id=${selectedSiteId}` : '';
      const metricsPath = siteQuery ? `/api/events/metrics?${siteQuery}` : '/api/events/metrics';
      const tsPath = siteQuery
        ? `/api/events/timeseries?days=7&${siteQuery}`
        : '/api/events/timeseries?days=7';
      const srcPath = siteQuery ? `/api/events/by-source?${siteQuery}` : '/api/events/by-source';

      const [mRes, tsRes, srcRes] = await Promise.all([
        apiFetch(metricsPath),
        apiFetch(tsPath),
        apiFetch(srcPath),
      ]);

      if (mRes.ok) {
        const data = await mRes.json();
        setMetrics([
          {
            id: 'active-threats',
            title: 'Active threats',
            value: data.active_threats_count ?? 0,
            description: 'Events with NEW or INVESTIGATING status',
          },
          {
            id: 'critical-alerts',
            title: 'Critical alerts',
            value: data.critical_count ?? 0,
            description: 'Critical detections requiring SOC review',
          },
          {
            id: 'decoy-interactions',
            title: 'Decoy interactions',
            value: data.decoy_interactions_count ?? 0,
            description: 'Probes directed to synthetic traps or decoy paths',
          },
        ]);
      }

      if (tsRes.ok) {
        setAlertsTimeseries(await tsRes.json());
      }
      if (srcRes.ok) {
        setSourceBreakdown(await srcRes.json());
      }
    } catch {
      // Preserve last loaded aggregates with stale marker handled by stream hook
    }
  }, [selectedSiteId]);

  const loadActiveBlockedCount = useCallback(async () => {
    try {
      const res = await apiFetch('/api/defense/blocked-ips?active_only=true');
      if (res.ok) {
        const data = await res.json();
        setActiveBlockedCount(Array.isArray(data) ? data.length : 0);
      }
    } catch {
      // Non-fatal
    }
  }, []);

  useEffect(() => {
    loadSites();
    const timer = setInterval(loadSites, 8000);
    return () => clearInterval(timer);
  }, [loadSites]);

  useEffect(() => {
    loadTelemetryAggregates();
    const timer = setInterval(loadTelemetryAggregates, 8000);
    return () => clearInterval(timer);
  }, [loadTelemetryAggregates]);

  useEffect(() => {
    loadActiveBlockedCount();
    const timer = setInterval(loadActiveBlockedCount, 8000);
    return () => clearInterval(timer);
  }, [loadActiveBlockedCount, eventVersion, selectedSiteId]);

  const handleSiteUpdated = useCallback((updated: MonitoredSite) => {
    setSites(prev => {
      const exists = prev.some(s => s.id === updated.id);
      if (!exists) return [updated, ...prev];
      return prev.map(s => (s.id === updated.id ? updated : s));
    });
  }, []);

  const handleSiteCreated = useCallback((created: MonitoredSite) => {
    setSites(prev => [created, ...prev.filter(s => s.id !== created.id)]);
    setSelectedSiteId(created.id);
  }, []);

  const handleSecurityEvent = useCallback((incoming: SecurityEvent) => {
    setEventVersion(v => v + 1);
    if (!seenCriticalEventIdsRef.current.has(incoming.id)) {
      seenCriticalEventIdsRef.current.add(incoming.id);
      setCriticalAlertModalEvent(incoming);
    }
  }, []);

  const handleSchemaUpdated = useCallback(() => {
    setSchemaVersion(v => v + 1);
  }, []);

  const clearEventsRef = useRef<() => void>(() => {});

  const handleSiteDeleted = useCallback((deletedSiteId: number) => {
    setSites(prev => {
      const remaining = prev.filter(s => s.id !== deletedSiteId);
      setSelectedSiteId(curr =>
        curr === deletedSiteId ? (remaining[0]?.id ?? null) : curr
      );
      if (remaining.length === 0) {
        setMetrics(EMPTY_METRICS);
        setAlertsTimeseries([]);
        setSourceBreakdown([]);
      }
      return remaining;
    });
    setCriticalAlertModalEvent(prev => (prev?.siteId === deletedSiteId ? null : prev));
    clearEventsRef.current();
    setEventVersion(v => v + 1);
    setSchemaVersion(v => v + 1);
    setCurrentTab('dashboard');
    loadSites();
    loadTelemetryAggregates();
  }, [loadSites, loadTelemetryAggregates]);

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
    setSearchQuery
  } = useSimulatedWebSocket({
    enabled: true,
    siteId: selectedSite?.id ?? null,
    onSiteStatusUpdate: handleSiteUpdated,
    onEventReceived: loadTelemetryAggregates,
    onSecurityEvent: handleSecurityEvent,
    onSchemaUpdated: handleSchemaUpdated,
    onSiteDeleted: handleSiteDeleted,
  });

  clearEventsRef.current = clearEvents;

  const handleSelectMetric = (metricId: string) => {
    if (metricId === 'critical-alerts') {
      setCurrentTab('alerts');
    } else if (metricId === 'decoy-interactions') {
      setCurrentTab('events');
    } else if (metricId === 'active-threats') {
      setFilterSeverity('CRITICAL');
      setCurrentTab('dashboard');
    }
  };

  const handleRefresh = () => {
    loadSites();
    loadTelemetryAggregates();
    loadActiveBlockedCount();
    refreshEvents();
  };

  const handleToggleIncident = async (confirmed: boolean) => {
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
  };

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
        setEventVersion(v => v + 1);
        await Promise.all([loadSites(), loadTelemetryAggregates(), refreshEvents()]);
      }
    } finally {
      setMarkingHealthy(false);
    }
  }, [selectedSite?.id, handleSiteUpdated, loadSites, loadTelemetryAggregates, refreshEvents]);

  const criticalAlertCount =
    selectedSite?.health_status && selectedSite.health_status !== 'Not connected'
      ? Number(metrics.find(m => m.id === 'critical-alerts')?.value ?? 0)
      : 0;

  const renderContent = () => {
    switch (currentTab) {
      case 'dashboard':
        return (
          <DashboardView
            metrics={metrics}
            alertsData={alertsTimeseries}
            sourceBreakdownData={sourceBreakdown}
            sites={sites}
            selectedSite={selectedSite}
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
            onNavigateTab={setCurrentTab}
            onSelectSite={setSelectedSiteId}
            onSiteUpdated={handleSiteUpdated}
            onSiteCreated={handleSiteCreated}
            onSiteDeleted={handleSiteDeleted}
            onToggleIncident={handleToggleIncident}
            onMarkHealthy={() => handleMarkSiteHealthy()}
            markingHealthy={markingHealthy}
            activeBlockedCount={activeBlockedCount}
            eventVersion={eventVersion}
            onIpUnblocked={() => {
              setEventVersion(v => v + 1);
              loadTelemetryAggregates();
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
            onOpenSettings={() => setCurrentTab('settings')}
            onOpenAlerts={() => setCurrentTab('alerts')}
          />
        );
      case 'targets':
        return (
          <TargetsView
            sites={sites}
            selectedSiteId={selectedSite?.id ?? null}
            onSelectSite={(id) => {
              setSelectedSiteId(id);
              setCurrentTab('dashboard');
            }}
            onRefreshSites={loadSites}
            onGoToSetup={() => setCurrentTab('settings')}
          />
        );
      case 'schema-intelligence':
        return <SchemaIntelligenceView selectedSite={selectedSite} />;
      case 'deception':
        return (
          <DeceptionView
            selectedSite={selectedSite}
            onGoToSettings={() => setCurrentTab('settings')}
          />
        );
      case 'alerts':
        return <AlertsView onAlertStatusChanged={() => setEventVersion(v => v + 1)} />;
      case 'events':
        return <EventsView events={rawEvents} />;
      case 'monitoring':
        return <MonitoringView selectedSite={selectedSite} wsStatus={connectionStatus} />;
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
            onOpenDatabaseSchema={() => setCurrentTab('database-schema')}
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
        onSelectTab={setCurrentTab}
        unresolvedAlertCount={criticalAlertCount}
        selectedSite={selectedSite}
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
          selectedSite={selectedSite}
          lastUpdatedAt={lastUpdatedAt}
          onOpenMobileMenu={() => setIsMobileNavOpen(true)}
        />

        <main className="flex-1 overflow-y-auto overflow-x-hidden p-4 md:p-6 bg-soc-canvas">
          <div className="max-w-7xl mx-auto space-y-6">
            {renderContent()}
          </div>
        </main>
      </div>

      <CriticalAlertModal
        event={criticalAlertModalEvent}
        site={sites.find(s => s.id === criticalAlertModalEvent?.siteId) || selectedSite}
        onClose={() => setCriticalAlertModalEvent(null)}
        onAcknowledged={() => {
          setEventVersion(v => v + 1);
          loadTelemetryAggregates();
        }}
        onContained={() => {
          setEventVersion(v => v + 1);
          loadSites();
          loadTelemetryAggregates();
          refreshEvents();
        }}
        onUnblocked={() => {
          setEventVersion(v => v + 1);
          loadSites();
          loadTelemetryAggregates();
          refreshEvents();
        }}
        onMarkHealthy={handleMarkSiteHealthy}
        onViewDatabaseSchema={() => {
          if (criticalAlertModalEvent?.siteId) {
            setSelectedSiteId(criticalAlertModalEvent.siteId);
          }
          setCriticalAlertModalEvent(null);
          setCurrentTab('database-schema');
        }}
      />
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
    return <AuthenticatedAppShell />;
  }

  if (publicView === 'login') {
    return <LoginPage onNavigateLanding={() => setPublicView('landing')} />;
  }

  return <LandingPage onNavigateLogin={() => setPublicView('login')} />;
};

export const App: React.FC = () => (
  <AuthProvider>
    <RootRouter />
  </AuthProvider>
);

export default App;
