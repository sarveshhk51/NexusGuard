import React from 'react';

export const ChartSkeleton: React.FC<{ heightClass?: string }> = ({ heightClass = 'h-64' }) => (
  <div className="bg-soc-surface rounded-xl p-4 sm:p-5 border border-soc-border space-y-4 animate-pulse">
    <div className="flex items-center justify-between border-b border-soc-border pb-3">
      <div className="h-4 w-36 rounded bg-soc-elevated" />
      <div className="h-4 w-24 rounded bg-soc-elevated" />
    </div>
    <div className={`${heightClass} rounded-lg bg-soc-canvas/60`} />
  </div>
);

export const ViewSkeleton: React.FC = () => (
  <div className="space-y-5 animate-pulse" aria-busy="true" aria-label="Loading module">
    <div className="h-28 rounded-xl bg-soc-surface border border-soc-border" />
    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
      <div className="h-24 rounded-xl bg-soc-surface border border-soc-border" />
      <div className="h-24 rounded-xl bg-soc-surface border border-soc-border" />
      <div className="h-24 rounded-xl bg-soc-surface border border-soc-border" />
    </div>
    <ChartSkeleton />
  </div>
);
