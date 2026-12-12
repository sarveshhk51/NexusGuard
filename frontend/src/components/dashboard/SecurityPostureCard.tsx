import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  WifiOff,
  Clock,
  ArrowRight,
  Globe,
  CheckCircle2,
  Wrench,
  Loader2,
  Shield,
} from 'lucide-react';
import { MetricCardData, MonitoredSite } from '../../types/soc';
import { evaluateHeartbeatState, formatRelativeTime, parseUtcDate } from '../../utils/formatters';

interface DiagnosticCheck {
  check: string;
  ok: boolean;
  detail: string;
}

interface SecurityPostureCardProps {
  metrics: MetricCardData[];
  sites: MonitoredSite[];
  selectedSite: MonitoredSite | null;
  sitesLoading?: boolean;
  apiOnline?: boolean;
  onSelectSite: (siteId: number) => void;
  onReviewCriticalAlerts: () => void;
  onOpenOnboarding: () => void;
  onInspectTargets: () => void;
  onToggleIncident?: (confirmed: boolean) => void;
  onTransitionIncident?: (incidentId: string, targetStatus: string, note?: string) => Promise<void>;
  onRunDiagnostic?: (siteId: number) => Promise<{ checks: DiagnosticCheck[] } | null>;
  onMarkHealthy?: () => void;
  markingHealthy?: boolean;
  activeBlockedCount?: number;
}

const CONNECTION_BADGE_CLASSES: Record<string, string> = {
  Online: 'bg-emerald-950/70 text-emerald-200 border-emerald-700/70',
  Initializing: 'bg-blue-950/70 text-blue-200 border-blue-700/70',
  Degraded: 'bg-amber-950/70 text-amber-200 border-amber-700/70',
  Offline: 'bg-amber-950/80 text-amber-200 border-amber-700/70',
  Unknown: 'bg-slate-800 text-slate-300 border-slate-600',
};

export const SecurityPostureCard: React.FC<SecurityPostureCardProps> = ({
  metrics,
  sites,
  selectedSite,
  sitesLoading = false,
  apiOnline = true,
  onSelectSite,
  onReviewCriticalAlerts,
  onOpenOnboarding,
  onInspectTargets,
  onToggleIncident,
  onTransitionIncident,
  onRunDiagnostic,
  onMarkHealthy,
  markingHealthy = false,
  activeBlockedCount = 0,
}) => {
  const [diagBusy, setDiagBusy] = useState(false);
  const [transitionBusy, setTransitionBusy] = useState(false);
  const [diagResult, setDiagResult] = useState<{ siteId: number; checks: DiagnosticCheck[] } | null>(null);

  const activeThreats = Number(metrics.find((m) => m.id === 'active-threats')?.value ?? 0);
  const criticalAlerts = Number(metrics.find((m) => m.id === 'critical-alerts')?.value ?? 0);

  const hbEval = evaluateHeartbeatState(selectedSite, { isLoading: sitesLoading, apiOnline });
  const health = hbEval.effectiveHealth;
  const connStatus = hbEval.connectionStatus;
  const isConnected = selectedSite !== null && connStatus !== 'Initializing' && health !== 'Not connected';

  const inc = selectedSite?.active_incident ?? null;
  const incStatus = inc?.status || 'No Incident';
  const controls = inc?.controls ?? {
    show_confirm_incident: false,
    enable_confirm_incident: false,
    show_check_integration: false,
    enable_check_integration: false,
    hide_on_dashboard: true,
  };
  const showAttackActions =
    Boolean(selectedSite) &&
    apiOnline &&
    !sitesLoading &&
    !controls.hide_on_dashboard &&
    incStatus !== 'No Incident' &&
    incStatus !== 'Safe' &&
    incStatus !== 'Resolved';

  const handleConfirmIncident = async () => {
    if (!selectedSite || transitionBusy) return;
    setTransitionBusy(true);
    try {
      if (inc?.id && onTransitionIncident) {
        await onTransitionIncident(inc.id, 'Confirmed', `Incident confirmed for ${selectedSite.domain}`);
      } else if (onToggleIncident) {
        await onToggleIncident(true);
      }
    } finally {
      setTransitionBusy(false);
    }
  };

  const handleTransition = async (targetStatus: string) => {
    if (!inc?.id || !onTransitionIncident || transitionBusy) return;
    setTransitionBusy(true);
    try {
      await onTransitionIncident(inc.id, targetStatus);
    } finally {
      setTransitionBusy(false);
    }
  };

  const handleDiagnostic = async () => {
    if (!selectedSite || !onRunDiagnostic || diagBusy) return;
    setDiagBusy(true);
    try {
      const res = await onRunDiagnostic(selectedSite.id);
      if (res?.checks) {
        setDiagResult({ siteId: selectedSite.id, checks: res.checks });
      }
    } finally {
      setDiagBusy(false);
    }
  };

  const getPostureConfig = () => {
    if (sitesLoading) {
      return {
        container: 'bg-soc-surface border-soc-border border-l-4 border-l-blue-500/70',
        iconWrap: 'bg-blue-950/60 border-blue-800/70 text-blue-300',
        icon: Loader2,
        iconSpin: true,
        pill: 'bg-blue-950/70 text-blue-200 border-blue-800/70',
        title: 'Initializing target telemetry...',
        summary: 'Verifying authenticated workspace session and loading latest target heartbeat state.',
        ctaLabel: 'View targets',
        ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
        onCta: onInspectTargets,
      };
    }

    if (!apiOnline) {
      return {
        container: 'bg-soc-surface border-soc-border border-l-4 border-l-slate-500',
        iconWrap: 'bg-slate-800 border-slate-700 text-slate-300',
        icon: Clock,
        iconSpin: false,
        pill: 'bg-slate-800 text-slate-200 border-slate-600',
        title: 'Target status: Unknown (API unreachable)',
        summary: 'NexusGuard backend API is temporarily unavailable or waking up. Last recorded target states are preserved without marking targets offline.',
        ctaLabel: 'View site details',
        ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
        onCta: onInspectTargets,
      };
    }

    switch (health) {
      case 'Incident confirmed':
        return {
          container: 'bg-red-950/25 border-red-700/80 border-l-4 border-l-red-500',
          iconWrap: 'bg-red-950/90 border-red-700 text-red-300',
          icon: ShieldAlert,
          iconSpin: false,
          pill: 'bg-red-950/90 text-red-200 border-red-700/80',
          title: `Incident ${incStatus === 'Confirmed' ? 'confirmed' : incStatus.toLowerCase()}`,
          summary:
            inc?.summary ||
            selectedSite?.incident_note ||
            `Confirmed security incident active for ${selectedSite?.domain}. Review alerts and containment immediately.`,
          ctaLabel: 'Review critical alerts',
          ctaClass: 'bg-red-600 hover:bg-red-500 text-white border border-red-500/70',
          onCta: onReviewCriticalAlerts,
        };
      case 'Under attack':
        return {
          container: 'bg-red-950/20 border-red-800/70 border-l-4 border-l-red-500',
          iconWrap: 'bg-red-950/80 border-red-800/80 text-red-300',
          icon: ShieldAlert,
          iconSpin: false,
          pill: 'bg-red-950/90 text-red-200 border-red-700/80',
          title: `Under attack · ${incStatus}`,
          summary:
            inc?.summary ||
            `Active high-severity events detected on ${selectedSite?.domain}. Investigate alerts or confirm incident status.`,
          ctaLabel: 'Review critical alerts',
          ctaClass: 'bg-red-600 hover:bg-red-500 text-white border border-red-500/70',
          onCta: onReviewCriticalAlerts,
        };
      case 'Offline':
        return {
          container: 'bg-amber-950/20 border-amber-800/60 border-l-4 border-l-amber-500',
          iconWrap: 'bg-amber-950/75 border-amber-700 text-amber-300',
          icon: WifiOff,
          iconSpin: false,
          pill: 'bg-amber-950/80 text-amber-200 border-amber-700/70',
          title: 'Target Offline (No active attack)',
          summary: `No heartbeat received from ${selectedSite?.domain} within the expected timeout window (outage does not imply compromise).`,
          ctaLabel: 'View site details',
          ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
          onCta: onInspectTargets,
        };
      case 'Degraded':
        return {
          container: 'bg-amber-950/15 border-amber-800/50 border-l-4 border-l-amber-500',
          iconWrap: 'bg-amber-950/70 border-amber-800/70 text-amber-300',
          icon: AlertTriangle,
          iconSpin: false,
          pill: 'bg-amber-950/80 text-amber-200 border-amber-700/70',
          title: 'Target Degraded',
          summary: `Telemetry from ${selectedSite?.domain} is delayed or reporting degraded server checks.`,
          ctaLabel: 'View site details',
          ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
          onCta: onInspectTargets,
        };
      case 'Healthy':
        return {
          container: 'bg-soc-surface border-soc-border border-l-4 border-l-emerald-500/80',
          iconWrap: 'bg-emerald-950/60 border-emerald-800/60 text-emerald-300',
          icon: ShieldCheck,
          iconSpin: false,
          pill: 'bg-emerald-950/70 text-emerald-200 border-emerald-800/70',
          title: 'Online · Healthy',
          summary: `Verified heartbeat active for ${selectedSite?.domain}. No active attack conditions detected.`,
          ctaLabel: 'View site details',
          ctaClass: 'bg-soc-elevated hover:bg-slate-700 text-slate-100 border border-soc-border-strong',
          onCta: onInspectTargets,
        };
      case 'Not connected':
      default:
        return {
          container: 'bg-soc-surface border-soc-border border-l-4 border-l-blue-500/70',
          iconWrap: 'bg-blue-950/60 border-blue-800/70 text-blue-300',
          icon: Clock,
          iconSpin: false,
          pill: 'bg-soc-elevated text-slate-200 border-soc-border-strong',
          title: selectedSite ? 'Initializing connection' : 'No target registered',
          summary: selectedSite
            ? `Waiting for first authenticated server heartbeat from ${selectedSite.domain}.`
            : 'No production website connected yet. Complete onboarding to start receiving live telemetry.',
          ctaLabel: selectedSite ? 'Complete integration setup' : 'Connect your website',
          ctaClass: 'bg-blue-600 hover:bg-blue-500 text-white border border-blue-500/70',
          onCta: onOpenOnboarding,
        };
    }
  };

  const config = getPostureConfig();
  const PostureIcon = config.icon;

  const hasAttackButtons =
    showAttackActions &&
    (controls.show_confirm_incident ||
      (controls.show_check_integration && Boolean(onRunDiagnostic)) ||
      Boolean(inc?.allowed_transitions?.includes('Controlled')) ||
      Boolean(
        selectedSite &&
          onMarkHealthy &&
          (activeBlockedCount > 0 || inc?.allowed_transitions?.includes('Safe'))
      ));

  return (
    <section
      aria-label="Website security posture"
      className={`rounded-xl border p-4 sm:p-5 transition-colors space-y-3 ${config.container}`}
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 lg:gap-6">
        <div className="flex items-start gap-3.5 flex-1 min-w-0">
          <div className={`w-10 h-10 rounded-lg border flex items-center justify-center shrink-0 mt-0.5 ${config.iconWrap}`}>
            <PostureIcon className={`w-5 h-5 ${config.iconSpin ? 'animate-spin' : ''}`} aria-hidden="true" />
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

              {selectedSite && (
                <span
                  className={`inline-flex items-center text-[11px] font-mono px-2 py-0.5 rounded border ${
                    CONNECTION_BADGE_CLASSES[connStatus] || CONNECTION_BADGE_CLASSES.Unknown
                  }`}
                >
                  Connection: {connStatus}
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
                  : 'Waiting for initial heartbeat'}
                {inc?.confirmed_by_email && inc?.confirmed_at
                  ? ` · Confirmed by ${inc.confirmed_by_email} at ${parseUtcDate(inc.confirmed_at).toLocaleTimeString()}`
                  : ''}
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between lg:justify-end gap-x-5 gap-y-2.5 w-full lg:w-[390px] xl:w-[440px] shrink-0 pt-2 lg:pt-0 border-t lg:border-t-0 border-soc-border/70">
          <div className="flex items-center gap-5 shrink-0">
            <div>
              <div className="text-xs text-slate-300 whitespace-nowrap">Critical alerts</div>
              <div className="font-display text-2xl font-bold tabular-nums text-slate-50 leading-tight">
                {isConnected ? criticalAlerts : '—'}
              </div>
            </div>

            <div className="h-8 w-px bg-soc-border-strong" aria-hidden="true" />

            <div>
              <div className="text-xs text-slate-300 whitespace-nowrap">Active threats</div>
              <div className="font-display text-2xl font-bold tabular-nums text-slate-50 leading-tight">
                {isConnected ? activeThreats : '—'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-start lg:justify-end gap-2 max-w-full">
            {/* Attack-state-gated Confirm Incident & Check Integration Setup buttons */}
            {showAttackActions && controls.show_confirm_incident && (
              <button
                type="button"
                disabled={!controls.enable_confirm_incident || transitionBusy}
                onClick={handleConfirmIncident}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 bg-red-950/70 hover:bg-red-900 disabled:opacity-50 disabled:cursor-not-allowed text-red-100 border border-red-700/80 cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5 text-red-300" aria-hidden="true" />
                <span>
                  {incStatus === 'Confirmed' || incStatus === 'Contained' || incStatus === 'Controlled'
                    ? 'Incident Confirmed'
                    : transitionBusy
                    ? 'Confirming...'
                    : 'Confirm Incident'}
                </span>
              </button>
            )}

            {showAttackActions && controls.show_check_integration && onRunDiagnostic && (
              <button
                type="button"
                disabled={!controls.enable_check_integration || diagBusy}
                onClick={handleDiagnostic}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 bg-soc-surface hover:bg-soc-elevated disabled:opacity-50 disabled:cursor-not-allowed text-slate-200 border border-soc-border-strong cursor-pointer"
              >
                <Wrench className="w-3.5 h-3.5 text-blue-300" aria-hidden="true" />
                <span>{diagBusy ? 'Running diagnostic...' : 'Check Integration Setup'}</span>
              </button>
            )}

            {showAttackActions && inc?.allowed_transitions?.includes('Controlled') && (
              <button
                type="button"
                disabled={transitionBusy}
                onClick={() => handleTransition('Controlled')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 bg-amber-950/70 hover:bg-amber-900 disabled:opacity-50 text-amber-200 border border-amber-700/70 cursor-pointer"
              >
                <Shield className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Mark Controlled</span>
              </button>
            )}

            {showAttackActions &&
              selectedSite &&
              onMarkHealthy &&
              (activeBlockedCount > 0 || inc?.allowed_transitions?.includes('Safe')) && (
                <button
                  type="button"
                  disabled={markingHealthy || transitionBusy}
                  onClick={onMarkHealthy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white border border-emerald-400/60 cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{markingHealthy ? 'Declaring Safe...' : 'Declare Safe & Healthy'}</span>
                </button>
              )}

            <button
              type="button"
              onClick={config.onCta}
              className={`inline-flex items-center gap-2 rounded-lg font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                hasAttackButtons ? 'px-3 py-1.5 text-xs font-semibold' : 'px-4 py-2.5 text-sm'
              } ${config.ctaClass}`}
            >
              <span>{config.ctaLabel}</span>
              <ArrowRight className={hasAttackButtons ? 'w-3.5 h-3.5' : 'w-4 h-4'} aria-hidden="true" />
            </button>
          </div>
        </div>
      </div>

      {diagResult && diagResult.siteId === selectedSite?.id && showAttackActions && (
        <div className="pt-3 border-t border-soc-border/70 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs">
          {diagResult.checks.map((chk) => (
            <div
              key={chk.check}
              className={`p-2.5 rounded-lg border ${
                chk.ok
                  ? 'bg-emerald-950/30 border-emerald-800/60 text-emerald-200'
                  : 'bg-amber-950/30 border-amber-800/60 text-amber-200'
              }`}
            >
              <div className="font-mono font-semibold text-[11px] uppercase">{chk.check.replace(/_/g, ' ')}</div>
              <div className="text-[11px] mt-0.5 text-slate-300">{chk.detail}</div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
