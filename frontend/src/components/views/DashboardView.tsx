import React, { useRef, useState } from 'react';
import { SecurityPostureCard } from '../dashboard/SecurityPostureCard';
import { MetricCards } from '../dashboard/MetricCards';
import { AlertsChart } from '../dashboard/AlertsChart';
import { DatabaseEventsChart } from '../dashboard/DatabaseEventsChart';
import { LiveWebSocketStream } from '../dashboard/LiveWebSocketStream';
import { BlockedIPsCard } from '../dashboard/BlockedIPsCard';
import { ConnectWebsiteWizard } from '../onboarding/ConnectWebsiteWizard';
import { WsConnectionStatus } from '../../hooks/useSimulatedWebSocket';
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
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  metrics,
  alertsData,
  sourceBreakdownData,
  sites,
  selectedSite,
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
  onToggleIncident
}) => {
  const onboardingRef = useRef<HTMLDivElement>(null);
  const [showSetupWizard, setShowSetupWizard] = useState(false);

  const isSiteConnected =
    selectedSite !== null &&
    selectedSite.health_status !== 'Not connected' &&
    selectedSite.onboarding_state === 'connected';

  const shouldShowOnboarding = !isSiteConnected || showSetupWizard;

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
        onSelectSite={onSelectSite}
        onReviewCriticalAlerts={() => onSelectMetric('critical-alerts')}
        onOpenOnboarding={handleOpenOnboarding}
        onInspectTargets={() => onNavigateTab('targets')}
        onToggleIncident={onToggleIncident}
      />

      {shouldShowOnboarding && (
        <div ref={onboardingRef}>
          <ConnectWebsiteWizard
            sites={sites}
            selectedSite={selectedSite}
            onSiteUpdated={onSiteUpdated}
            onSiteCreated={onSiteCreated}
            onSiteDeleted={onSiteDeleted}
            onOpenDatabaseSchema={() => onNavigateTab('database-schema')}
          />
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

          <AlertsChart data={alertsData} isConnected={isSiteConnected} />
        </div>

        <div className="lg:col-span-5 xl:col-span-4 space-y-5 min-w-0">
          <BlockedIPsCard isSiteConnected={isSiteConnected} />
          <DatabaseEventsChart data={sourceBreakdownData} isConnected={isSiteConnected} />
        </div>
      </div>
    </div>
  );
};
