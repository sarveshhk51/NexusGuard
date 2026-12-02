import React from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Layers,
  Shield,
  ArrowUpRight
} from 'lucide-react';
import { MetricCardData } from '../../types/soc';

interface MetricCardsProps {
  metrics: MetricCardData[];
  isConnected?: boolean;
  onSelectMetric?: (metricId: string) => void;
}

export const MetricCards: React.FC<MetricCardsProps> = ({
  metrics,
  isConnected = false,
  onSelectMetric
}) => {
  const priorityMetrics = metrics.filter(m => m.id !== 'monitored-databases');

  const getCardVisuals = (metric: MetricCardData) => {
    const numericVal = Number(metric.value ?? 0);

    switch (metric.id) {
      case 'active-threats':
        return {
          icon: ShieldAlert,
          iconClass: !isConnected
            ? 'text-slate-400'
            : numericVal > 0
            ? 'text-amber-400'
            : 'text-emerald-400',
          iconWrap: !isConnected
            ? 'bg-soc-elevated border-soc-border-strong'
            : numericVal > 0
            ? 'bg-amber-950/60 border-amber-800/70'
            : 'bg-emerald-950/50 border-emerald-800/60',
          accent: !isConnected
            ? 'border-t-2 border-t-slate-700'
            : numericVal > 0
            ? 'border-t-2 border-t-amber-500/80'
            : 'border-t-2 border-t-emerald-500/70',
          statusLabel: !isConnected ? 'Awaiting site' : numericVal > 0 ? 'Elevated' : 'Clear',
          statusClass: !isConnected
            ? 'bg-soc-elevated text-slate-300 border-soc-border-strong'
            : numericVal > 0
            ? 'bg-amber-950/75 text-amber-200 border-amber-700/70'
            : 'bg-emerald-950/70 text-emerald-200 border-emerald-800/70',
          readableTitle: 'Active threats',
          hint: 'Filter threat queue'
        };
      case 'critical-alerts':
        return {
          icon: AlertTriangle,
          iconClass: !isConnected
            ? 'text-slate-400'
            : numericVal > 0
            ? 'text-red-400'
            : 'text-emerald-400',
          iconWrap: !isConnected
            ? 'bg-soc-elevated border-soc-border-strong'
            : numericVal > 0
            ? 'bg-red-950/70 border-red-800/80'
            : 'bg-emerald-950/50 border-emerald-800/60',
          accent: !isConnected
            ? 'border-t-2 border-t-slate-700'
            : numericVal > 0
            ? 'border-t-2 border-t-red-500'
            : 'border-t-2 border-t-emerald-500/70',
          statusLabel: !isConnected ? 'Awaiting site' : numericVal > 0 ? 'Immediate' : 'Clear',
          statusClass: !isConnected
            ? 'bg-soc-elevated text-slate-300 border-soc-border-strong'
            : numericVal > 0
            ? 'bg-red-950/80 text-red-200 border-red-700/80'
            : 'bg-emerald-950/70 text-emerald-200 border-emerald-800/70',
          readableTitle: 'Critical alerts',
          hint: 'Open alerts'
        };
      case 'decoy-interactions':
        return {
          icon: Layers,
          iconClass: isConnected ? 'text-blue-400' : 'text-slate-400',
          iconWrap: isConnected
            ? 'bg-blue-950/60 border-blue-800/70'
            : 'bg-soc-elevated border-soc-border-strong',
          accent: isConnected ? 'border-t-2 border-t-blue-500/80' : 'border-t-2 border-t-slate-700',
          statusLabel: !isConnected ? 'Awaiting site' : numericVal > 0 ? 'Recorded' : 'None yet',
          statusClass: isConnected
            ? 'bg-blue-950/70 text-blue-200 border-blue-800/70'
            : 'bg-soc-elevated text-slate-300 border-soc-border-strong',
          readableTitle: 'Decoy interactions',
          hint: 'View events'
        };
      default:
        return {
          icon: Shield,
          iconClass: 'text-slate-300',
          iconWrap: 'bg-slate-800 border-slate-700',
          accent: 'border-t-2 border-t-slate-600',
          statusLabel: 'Active',
          statusClass: 'bg-slate-800 text-slate-200 border-slate-700',
          readableTitle: metric.title,
          hint: 'Inspect'
        };
    }
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
      {priorityMetrics.map((metric) => {
        const visuals = getCardVisuals(metric);
        const Icon = visuals.icon;

        return (
          <button
            key={metric.id}
            type="button"
            onClick={() => onSelectMetric?.(metric.id)}
            className={`group text-left bg-soc-surface rounded-xl p-4 sm:p-5 border border-soc-border hover:border-soc-border-strong hover:bg-soc-elevated/60 transition-colors cursor-pointer flex flex-col justify-between gap-3 ${visuals.accent}`}
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <div className="flex items-center gap-2.5 min-w-0">
                <div className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${visuals.iconWrap}`}>
                  <Icon className={`w-4 h-4 ${visuals.iconClass}`} aria-hidden="true" />
                </div>
                <span className="text-sm font-medium text-slate-200 truncate">
                  {visuals.readableTitle}
                </span>
              </div>

              <span className={`inline-flex items-center gap-1 text-xs font-medium px-2 py-0.5 rounded-md border shrink-0 ${visuals.statusClass}`}>
                {visuals.statusLabel}
              </span>
            </div>

            <div className="flex items-baseline justify-between gap-2">
              <span className="soc-metric-value text-slate-50">
                {isConnected ? metric.value : '—'}
              </span>
              {isConnected && (
                <span className="inline-flex items-center gap-1 text-xs font-medium text-blue-300 opacity-80 group-hover:opacity-100 transition-opacity">
                  <span>{visuals.hint}</span>
                  <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                </span>
              )}
            </div>

            <p className="text-xs text-slate-300 leading-relaxed border-t border-soc-border pt-2.5">
              {isConnected
                ? metric.description
                : 'Waiting for production connection'}
            </p>
          </button>
        );
      })}
    </div>
  );
};
