import React, { Suspense, lazy, useEffect, useRef, useState } from 'react';
import { SecurityPostureCard } from '../dashboard/SecurityPostureCard';
import { MetricCards } from '../dashboard/MetricCards';
import { LiveWebSocketStream } from '../dashboard/LiveWebSocketStream';
import { BlockedIPsCard } from '../dashboard/BlockedIPsCard';
import { ErrorBoundary } from '../common/ErrorBoundary';
import { ChartSkeleton } from '../common/ViewSkeleton';
import { WsConnectionStatus } from '../../hooks/useSimulatedWebSocket';

const AlertsChart = lazy(() =>
  import('../dashboard/AlertsChart').then((m) => ({ default: m.AlertsChart }))
);
const DatabaseEventsChart = lazy(() =>
  import('../dashboard/DatabaseEventsChart').then((m) => ({ default: m.DatabaseEventsChart }))
);
const ConnectWebsiteWizard = lazy(() =>
  import('../onboarding/ConnectWebsiteWizard').then((m) => ({ default: m.ConnectWebsiteWizard }))
);
import {
  MetricCardData,
  AlertTimeSeriesPoint,
  SourceBreakdownPoint,
  SecurityEvent,
  SeverityLevel,
  NavigationTab,
  MonitoredSite
} from '../../types/soc';

interface DashboardViewProps {
  metrics: MetricCardData[];
  alertsData: AlertTimeSeriesPoint[];
  sourceBreakdownData: SourceBreakdownPoint[];
  sites: MonitoredSite[];
  selectedSite: MonitoredSite | null;
  sitesLoading?: boolean;
  apiOnline?: boolean;
  events: SecurityEvent[];
  isPaused: boolean;
  connectionStatus: WsConnectionStatus;
  isStale: boolean;
  lastUpdatedAt: string | null;
  filterSeverity: SeverityLevel | 'ALL';
  searchQuery: string;
  onTogglePause: () => void;
  onClearEvents: () => void;
  onSetFilterSeverity: (sev: SeverityLevel | 'ALL') => void;
  onSetSearchQuery: (query: string) => void;
  onSelectMetric: (metricId: string) => void;
  onNavigateTab: (tab: NavigationTab) => void;
  onSelectSite: (siteId: number) => void;
  onSiteUpdated: (site: MonitoredSite) => void;
  onSiteCreated: (site: MonitoredSite) => void;
  onSiteDeleted?: (siteId: number) => void;
  onToggleIncident: (confirmed: boolean) => void;
  onTransitionIncident?: (incidentId: string, targetStatus: string, note?: string) => Promise<void>;
  onRunDiagnostic?: (siteId: number) => Promise<any>;
  onMarkHealthy?: () => void;
  markingHealthy?: boolean;
  activeBlockedCount?: number;
  eventVersion?: number;
  onIpUnblocked?: () => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  metrics,
  alertsData,
  sourceBreakdownData,
  sites,
  selectedSite,
  sitesLoading = false,
  apiOnline = true,
  events,
  isPaused,
  connectionStatus,
  isStale,
  lastUpdatedAt,
  filterSeverity,
  searchQuery,
  onTogglePause,
  onClearEvents,
  onSetFilterSeverity,
  onSetSearchQuery,
  onSelectMetric,
  onNavigateTab,
  onSelectSite,
  onSiteUpdated,
  onSiteCreated,
  onSiteDeleted,
  onToggleIncident,
  onTransitionIncident,
  onRunDiagnostic,
  onMarkHealthy,
  markingHealthy = false,
  activeBlockedCount = 0,
  eventVersion = 0,
  onIpUnblocked,
}) => {
  const onboardingRef = useRef<HTMLDivElement>(null);
  const [showSetupWizard, setShowSetupWizard] = useState(false);

  const isSiteConnected =
    selectedSite !== null &&
    !sitesLoading &&
    selectedSite.health_status !== 'Not connected' &&
    selectedSite.onboarding_state === 'connected';

  useEffect(() => {
    if (isSiteConnected) {
      setShowSetupWizard(false);
    }
  }, [isSiteConnected, selectedSite?.id]);

  const shouldShowOnboarding = !sitesLoading && (!isSiteConnected || showSetupWizard);

  const handleOpenOnboarding = () => {
    setShowSetupWizard(true);
    setTimeout(() => {
      onboardingRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 50);
  };

  return (
    <div className="space-y-6">
      <SecurityPostureCard
        metrics={metrics}
        sites={sites}
        selectedSite={selectedSite}
        sitesLoading={sitesLoading}
        apiOnline={apiOnline}
        onSelectSite={onSelectSite}
        onReviewCriticalAlerts={() => onSelectMetric('critical-alerts')}
        onOpenOnboarding={handleOpenOnboarding}
        onInspectTargets={() => onNavigateTab('targets')}
        onToggleIncident={onToggleIncident}
        onTransitionIncident={onTransitionIncident}
        onRunDiagnostic={onRunDiagnostic}
        onMarkHealthy={onMarkHealthy}
        markingHealthy={markingHealthy}
        activeBlockedCount={activeBlockedCount}
      />

      {shouldShowOnboarding && (
        <div ref={onboardingRef}>
          <ErrorBoundary moduleName="Website Onboarding">
            <Suspense fallback={<ChartSkeleton heightClass="h-44" />}>
              <ConnectWebsiteWizard
                sites={sites}
                selectedSite={selectedSite}
                onSiteUpdated={onSiteUpdated}
                onSiteCreated={onSiteCreated}
                onSiteDeleted={onSiteDeleted}
                onOpenDatabaseSchema={() => onNavigateTab('database-schema')}
              />
            </Suspense>
          </ErrorBoundary>
        </div>
      )}

      <section aria-label="Key security metrics">
        <MetricCards
          metrics={metrics}
          isConnected={isSiteConnected}
          onSelectMetric={onSelectMetric}
        />
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-7 xl:col-span-8 space-y-5 min-w-0">
          <LiveWebSocketStream
            events={events}
            isPaused={isPaused}
            connectionStatus={connectionStatus}
            isStale={isStale}
            lastUpdatedAt={lastUpdatedAt}
            isSiteConnected={isSiteConnected}
            filterSeverity={filterSeverity}
            searchQuery={searchQuery}
            onTogglePause={onTogglePause}
            onClearEvents={onClearEvents}
            onSetFilterSeverity={onSetFilterSeverity}
            onSetSearchQuery={onSetSearchQuery}
            onViewAllEvents={() => onNavigateTab('events')}
            maxItems={5}
          />

          <ErrorBoundary moduleName="Alerts Chart">
            <Suspense fallback={<ChartSkeleton />}>
              <AlertsChart data={alertsData} isConnected={isSiteConnected} />
            </Suspense>
          </ErrorBoundary>
        </div>

        <div className="lg:col-span-5 xl:col-span-4 space-y-5 min-w-0">
          <BlockedIPsCard
            isSiteConnected={isSiteConnected}
            refreshTrigger={eventVersion}
            onUnblocked={onIpUnblocked}
          />
          <ErrorBoundary moduleName="Exposure Chart">
            <Suspense fallback={<ChartSkeleton heightClass="h-48" />}>
              <DatabaseEventsChart data={sourceBreakdownData} isConnected={isSiteConnected} />
            </Suspense>
          </ErrorBoundary>
        </div>
      </div>
    </div>
  );
};
