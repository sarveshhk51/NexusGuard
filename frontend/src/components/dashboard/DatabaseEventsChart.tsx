import React, { useMemo, useState } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer
} from 'recharts';
import { ChevronDown, ChevronRight, Globe } from 'lucide-react';
import { SourceBreakdownPoint } from '../../types/soc';

interface DatabaseEventsChartProps {
  data: SourceBreakdownPoint[];
  isConnected?: boolean;
}

export const DatabaseEventsChart: React.FC<DatabaseEventsChartProps> = React.memo(({
  data,
  isConnected = false
}) => {
  const [isExpanded, setIsExpanded] = useState(false);

  const { totalHighCritical, totalOther } = useMemo(() => ({
    totalHighCritical: data.reduce((sum, item) => sum + item.high_or_critical, 0),
    totalOther: data.reduce((sum, item) => sum + item.other_events, 0),
  }), [data]);

  return (
    <section
      aria-label="Exposure by source"
      className="bg-soc-surface rounded-xl border border-soc-border overflow-hidden"
    >
      <div className="px-4 sm:px-5 py-3.5 flex items-center justify-between gap-3 border-b border-soc-border bg-soc-elevated/40">
        <div className="flex items-center gap-2 min-w-0">
          <Globe className="w-4 h-4 text-blue-400 shrink-0" aria-hidden="true" />
          <h2 className="soc-section-heading text-slate-50 truncate">
            Exposure by source
          </h2>
        </div>

        {data.length > 0 && (
          <button
            type="button"
            onClick={() => setIsExpanded(prev => !prev)}
            aria-expanded={isExpanded}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-soc-surface hover:bg-soc-elevated border border-soc-border-strong text-xs font-medium text-slate-200 transition-colors cursor-pointer shrink-0"
          >
            <span>{isExpanded ? 'Hide chart' : 'Show chart'}</span>
            {isExpanded ? (
              <ChevronDown className="w-3.5 h-3.5 text-slate-300" aria-hidden="true" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5 text-slate-300" aria-hidden="true" />
            )}
          </button>
        )}
      </div>

      <div className="p-4 sm:px-5 space-y-3">
        {data.length === 0 ? (
          <div className="py-5 text-center text-xs text-slate-300">
            {isConnected
              ? 'No production events received'
              : 'Waiting for production connection'}
          </div>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-3">
              <div className="p-3 rounded-lg bg-soc-canvas/60 border border-soc-border">
                <div className="text-xs text-slate-300">Low / Medium</div>
                <div className="font-display text-xl font-bold tabular-nums text-slate-50 mt-0.5">
                  {totalOther.toLocaleString()}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-soc-canvas/60 border border-soc-border">
                <div className="text-xs text-slate-300">High / Critical</div>
                <div className="font-display text-xl font-bold tabular-nums text-red-300 mt-0.5">
                  {totalHighCritical.toLocaleString()}
                </div>
              </div>
            </div>

            <div className="space-y-2">
              {data.map((row) => (
                <div
                  key={row.source}
                  className="flex items-center justify-between gap-2 text-xs py-1.5 border-b last:border-b-0 border-soc-border/70"
                >
                  <span className="soc-meta-mono text-slate-200 truncate" title={row.source}>
                    {row.source}
                  </span>
                  <span className="soc-meta-mono text-slate-300 shrink-0">
                    {row.events_count.toLocaleString()} events ({row.high_or_critical} high/crit)
                  </span>
                </div>
              ))}
            </div>

            {isExpanded && (
              <div className="pt-3 border-t border-soc-border space-y-3">
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-300">
                  <div className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-xs bg-blue-500 shrink-0" aria-hidden="true" />
                    <span>Low / Medium</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-xs bg-red-500 shrink-0" aria-hidden="true" />
                    <span>High / Critical</span>
                  </div>
                </div>

                <div className="w-full h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                      <CartesianGrid stroke="#1e293b" vertical={false} />
                      <XAxis
                        dataKey="source"
                        stroke="#334155"
                        tick={{ fill: '#cbd5e1', fontSize: 12, fontFamily: 'JetBrains Mono, monospace' }}
                        tickLine={false}
                        axisLine={{ stroke: '#334155' }}
                      />
                      <YAxis
                        stroke="#334155"
                        tick={{ fill: '#cbd5e1', fontSize: 12, fontFamily: 'JetBrains Mono, monospace' }}
                        tickLine={false}
                        axisLine={false}
                        allowDecimals={false}
                      />
                      <Tooltip
                        content={({ active, payload, label }) => {
                          if (active && payload && payload.length) {
                            return (
                              <div className="bg-soc-sidebar border border-soc-border-strong p-3 rounded-lg shadow-2xl text-xs">
                                <p className="text-slate-100 font-semibold mb-2 border-b border-soc-border pb-1.5">
                                  {label}
                                </p>
                                <div className="space-y-1">
                                  {payload.map((entry, index) => (
                                    <div key={`tooltip-${index}`} className="flex items-center justify-between gap-4">
                                      <span className="text-slate-300">{entry.name}</span>
                                      <span className="font-mono font-semibold text-slate-100">
                                        {Number(entry.value).toLocaleString()}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            );
                          }
                          return null;
                        }}
                      />
                      <Bar
                        dataKey="other_events"
                        name="Low / Medium"
                        fill="#3b82f6"
                        radius={[4, 4, 0, 0]}
                        maxBarSize={42}
                        isAnimationActive={false}
                      />
                      <Bar
                        dataKey="high_or_critical"
                        name="High / Critical"
                        fill="#ef4444"
                        radius={[4, 4, 0, 0]}
                        maxBarSize={42}
                        isAnimationActive={false}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
});
