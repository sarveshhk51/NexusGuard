import React from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  WifiOff,
  Clock,
  ArrowRight,
  Globe,
  CheckCircle2
} from 'lucide-react';
import { MetricCardData, MonitoredSite } from '../../types/soc';
import { evaluateHeartbeatState, formatRelativeTime, parseUtcDate } from '../../utils/formatters';

interface SecurityPostureCardProps {
  metrics: MetricCardData[];
  sites: MonitoredSite[];
  selectedSite: MonitoredSite | null;
  onSelectSite: (siteId: number) => void;
  onReviewCriticalAlerts: () => void;
  onOpenOnboarding: () => void;
  onInspectTargets: () => void;
  onToggleIncident?: (confirmed: boolean) => void;
  onMarkHealthy?: () => void;
  markingHealthy?: boolean;
  activeBlockedCount?: number;
}

export const SecurityPostureCard: React.FC<SecurityPostureCardProps> = ({
  metrics,
  sites,
  selectedSite,
  onSelectSite,
  onReviewCriticalAlerts,
  onOpenOnboarding,
  onInspectTargets,
  onToggleIncident,
  onMarkHealthy,
  markingHealthy = false,
  activeBlockedCount = 0,
}) => {
  const activeThreats = Number(metrics.find(m => m.id === 'active-threats')?.value ?? 0);
  const criticalAlerts = Number(metrics.find(m => m.id === 'critical-alerts')?.value ?? 0);
  const hbEval = evaluateHeartbeatState(selectedSite);
  const health = hbEval.effectiveHealth;
  const isConnected = selectedSite !== null && health !== 'Not connected';

  const getPostureConfig = () => {
    switch (health) {
      case 'Incident confirmed':
        return {
          container: 'bg-red-950/25 border-red-700/80 border-l-4 border-l-red-500',
          iconWrap: 'bg-red-950/90 border-red-700 text-red-300',
          icon: ShieldAlert,
          pill: 'bg-red-950/90 text-red-200 border-red-700/80',
          title: 'Incident confirmed',
          summary:
            selectedSite?.incident_note ||
            `Confirmed security incident active for ${selectedSite?.domain}. Review alerts and containment immediately.`,
          ctaLabel: 'Review critical alerts',
          ctaClass: 'bg-red-600 hover:bg-red-500 text-white border border-red-500/70',
          onCta: onReviewCriticalAlerts
        };
      case 'Under attack':
        return {
          container: 'bg-red-950/20 border-red-800/70 border-l-4 border-l-red-500',
          iconWrap: 'bg-red-950/80 border-red-800/80 text-red-300',
          icon: ShieldAlert,
          pill: 'bg-red-950/90 text-red-200 border-red-700/80',
          title: 'Under attack',
          summary: `Active high-severity events detected on ${selectedSite?.domain}. Investigate alerts or confirm incident status.`,
          ctaLabel: 'Review critical alerts',
          ctaClass: 'bg-red-600 hover:bg-red-500 text-white border border-red-500/70',
          onCta: onReviewCriticalAlerts
        };
      case 'Offline':
        return {
          container: 'bg-amber-950/20 border-amber-800/60 border-l-4 border-l-amber-500',
          iconWrap: 'bg-amber-950/75 border-amber-700 text-amber-300',
          icon: WifiOff,
          pill: 'bg-amber-950/80 text-amber-200 border-amber-700/70',
          title: 'Offline',
          summary: `No heartbeat received from ${selectedSite?.domain} within the expected timeout window (outage does not imply compromise).`,
          ctaLabel: 'Check integration setup',
          ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
          onCta: onOpenOnboarding
        };
      case 'Degraded':
        return {
          container: 'bg-amber-950/15 border-amber-800/50 border-l-4 border-l-amber-500',
          iconWrap: 'bg-amber-950/70 border-amber-800/70 text-amber-300',
          icon: AlertTriangle,
          pill: 'bg-amber-950/80 text-amber-200 border-amber-700/70',
          title: 'Degraded',
          summary: `Telemetry from ${selectedSite?.domain} is delayed or reporting degraded server checks.`,
          ctaLabel: 'Inspect integration',
          ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
          onCta: onOpenOnboarding
        };
      case 'Healthy':
        return {
          container: 'bg-soc-surface border-soc-border border-l-4 border-l-emerald-500/80',
          iconWrap: 'bg-emerald-950/60 border-emerald-800/60 text-emerald-300',
          icon: ShieldCheck,
          pill: 'bg-emerald-950/70 text-emerald-200 border-emerald-800/70',
          title: 'Online · Healthy',
          summary: `Verified heartbeat active for ${selectedSite?.domain}. No active attack conditions detected.`,
          ctaLabel: 'View site details',
          ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
          onCta: onInspectTargets
        };
      case 'Not connected':
      default:
        return {
          container: 'bg-soc-surface border-soc-border border-l-4 border-l-blue-500/70',
          iconWrap: 'bg-blue-950/60 border-blue-800/70 text-blue-300',
          icon: Clock,
          pill: 'bg-soc-elevated text-slate-200 border-soc-border-strong',
          title: 'Not connected',
          summary: selectedSite
            ? `Waiting for first authenticated server heartbeat from ${selectedSite.domain}.`
            : 'No production website connected yet. Complete onboarding to start receiving live telemetry.',
          ctaLabel: selectedSite ? 'Complete integration setup' : 'Connect your website',
          ctaClass: 'bg-blue-600 hover:bg-blue-500 text-white border border-blue-500/70',
          onCta: onOpenOnboarding
        };
    }
  };

  const config = getPostureConfig();
  const PostureIcon = config.icon;

  return (
    <section
      aria-label="Website security posture"
      className={`rounded-xl border p-4 sm:p-5 transition-colors ${config.container}`}
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-3.5 min-w-0">
          <div className={`w-10 h-10 rounded-lg border flex items-center justify-center shrink-0 mt-0.5 ${config.iconWrap}`}>
            <PostureIcon className="w-5 h-5" aria-hidden="true" />
          </div>

          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="soc-section-heading text-slate-50 text-lg sm:text-xl">
                {config.title}
              </h2>

              {selectedSite && (
                <span className={`inline-flex items-center gap-1.5 text-xs font-medium px-2 py-0.5 rounded-md border ${config.pill}`}>
                  <Globe className="w-3 h-3" aria-hidden="true" />
                  <span>{selectedSite.name} ({selectedSite.domain})</span>
                </span>
              )}

              {sites.length > 1 && (
                <select
                  aria-label="Select monitored website"
                  value={selectedSite?.id ?? ''}
                  onChange={(e) => onSelectSite(Number(e.target.value))}
                  className="bg-soc-canvas border border-soc-border-strong rounded-md px-2 py-0.5 text-xs text-slate-200"
                >
                  {sites.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.domain})
                    </option>
                  ))}
                </select>
              )}
            </div>

            <p className="soc-body text-slate-200 max-w-2xl">
              {config.summary}
            </p>

            {selectedSite && (
              <p className="text-xs text-slate-400 font-mono">
                Last heartbeat:{' '}
                {selectedSite.last_heartbeat_at
                  ? `${formatRelativeTime(selectedSite.last_heartbeat_at)} (${parseUtcDate(
                      selectedSite.last_heartbeat_at
                    ).toLocaleTimeString()})`
                  : 'Waiting for production connection'}
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 lg:gap-5 shrink-0 pt-2 lg:pt-0 border-t lg:border-t-0 border-soc-border/70">
          <div className="flex items-center gap-5">
            <div>
              <div className="text-xs text-slate-300">Critical alerts</div>
              <div className="font-display text-2xl font-bold tabular-nums text-slate-50 leading-tight">
                {isConnected ? criticalAlerts : '—'}
              </div>
            </div>

            <div className="h-8 w-px bg-soc-border-strong" aria-hidden="true" />

            <div>
              <div className="text-xs text-slate-300">Active threats</div>
              <div className="font-display text-2xl font-bold tabular-nums text-slate-50 leading-tight">
                {isConnected ? activeThreats : '—'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {selectedSite &&
              isConnected &&
              onMarkHealthy &&
              activeBlockedCount > 0 &&
              (health === 'Under attack' ||
                health === 'Incident confirmed' ||
                health === 'Degraded' ||
                activeThreats > 0 ||
                criticalAlerts > 0) && (
                <button
                  type="button"
                  disabled={markingHealthy}
                  onClick={onMarkHealthy}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white border border-emerald-400/60 cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{markingHealthy ? 'Restoring Healthy...' : 'Mark as Healthy'}</span>
                </button>
              )}

            {selectedSite && isConnected && onToggleIncident && (
              <button
                type="button"
                onClick={() => onToggleIncident(!selectedSite.incident_confirmed)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-soc-surface hover:bg-soc-elevated text-slate-200 border border-soc-border-strong cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5 text-slate-300" aria-hidden="true" />
                <span>
                  {selectedSite.incident_confirmed ? 'Clear incident' : 'Confirm incident'}
                </span>
              </button>
            )}

            <button
              type="button"
              onClick={config.onCta}
              className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer shrink-0 ${config.ctaClass}`}
            >
              <span>{config.ctaLabel}</span>
              <ArrowRight className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};
