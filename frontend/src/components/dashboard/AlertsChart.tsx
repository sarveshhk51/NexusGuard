import React from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer
} from 'recharts';
import { BarChart3 } from 'lucide-react';
import { AlertTimeSeriesPoint } from '../../types/soc';

interface AlertsChartProps {
  data: AlertTimeSeriesPoint[];
  isConnected?: boolean;
}

export const AlertsChart: React.FC<AlertsChartProps> = React.memo(({ data, isConnected = false }) => {
  const legendItems = [
    { label: 'Critical', colorClass: 'bg-red-500' },
    { label: 'High', colorClass: 'bg-amber-500' },
    { label: 'Medium', colorClass: 'bg-blue-500' },
    { label: 'Low', colorClass: 'bg-slate-400' }
  ];

  return (
    <section
      aria-label="Alerts over time"
      className="bg-soc-surface rounded-xl p-4 sm:p-5 border border-soc-border flex flex-col"
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-3.5 border-b border-soc-border mb-4">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h2 className="soc-section-heading text-slate-50">
            Alerts over time
          </h2>
          <span className="text-xs font-medium px-2 py-0.5 rounded-md bg-soc-elevated text-slate-300 border border-soc-border-strong">
            Last 7 days
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-300">
          {legendItems.map((item) => (
            <div key={item.label} className="flex items-center gap-1.5">
              <span className={`w-2.5 h-2.5 rounded-full shrink-0 ${item.colorClass}`} aria-hidden="true" />
              <span>{item.label}</span>
            </div>
          ))}
        </div>
      </div>

      {data.length === 0 ? (
        <div className="h-64 flex flex-col items-center justify-center text-center px-4 rounded-lg bg-soc-canvas/40 border border-dashed border-soc-border-strong">
          <BarChart3 className="w-7 h-7 text-slate-400 mb-2" aria-hidden="true" />
          <p className="text-sm font-medium text-slate-200">
            {isConnected ? 'No production events received' : 'Waiting for production connection'}
          </p>
          <p className="text-xs text-slate-400 mt-1 max-w-sm">
            {isConnected
              ? 'Time-series severity trends appear automatically as real security events are ingested.'
              : 'Connect your website and verify the first server heartbeat to populate live alert trends.'}
          </p>
        </div>
      ) : (
        <div className="w-full h-64 sm:h-72">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={data}
              margin={{ top: 8, right: 8, left: -18, bottom: 0 }}
            >
              <defs>
                <linearGradient id="colorCritical" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#ef4444" stopOpacity={0.45} />
                  <stop offset="95%" stopColor="#ef4444" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="colorHigh" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.4} />
                  <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="colorMedium" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="colorLow" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#94a3b8" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#94a3b8" stopOpacity={0.02} />
                </linearGradient>
              </defs>

              <CartesianGrid stroke="#1e293b" vertical={false} />
              <XAxis
                dataKey="date"
                stroke="#334155"
                tick={{ fill: '#cbd5e1', fontSize: 12, fontFamily: 'Inter, sans-serif' }}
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
                            <div key={`tooltip-${index}`} className="flex items-center justify-between gap-5">
                              <span className="text-slate-300 flex items-center gap-1.5">
                                <span
                                  className="w-2 h-2 rounded-full"
                                  style={{ backgroundColor: entry.color }}
                                  aria-hidden="true"
                                />
                                {entry.name}
                              </span>
                              <span className="font-mono font-semibold text-slate-100">
                                {entry.value}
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

              <Area
                type="monotone"
                dataKey="critical"
                name="Critical"
                stackId="1"
                stroke="#ef4444"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#colorCritical)"
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="high"
                name="High"
                stackId="1"
                stroke="#f59e0b"
                strokeWidth={1.75}
                fillOpacity={1}
                fill="url(#colorHigh)"
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="medium"
                name="Medium"
                stackId="1"
                stroke="#3b82f6"
                strokeWidth={1.5}
                fillOpacity={1}
                fill="url(#colorMedium)"
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="low"
                name="Low"
                stackId="1"
                stroke="#94a3b8"
                strokeWidth={1.25}
                fillOpacity={1}
                fill="url(#colorLow)"
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
});
