import React from 'react';
import { LucideIcon, ShieldCheck } from 'lucide-react';

interface EmptyStateProps {
  icon?: LucideIcon;
  title: string;
  description: string;
  actionText?: string;
  onAction?: () => void;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon: Icon = ShieldCheck,
  title,
  description,
  actionText,
  onAction
}) => {
  return (
    <div className="flex flex-col items-center justify-center p-8 text-center bg-soc-surface/60 rounded-lg border border-dashed border-soc-border-strong my-2">
      <div className="w-11 h-11 rounded-lg bg-slate-800/90 border border-slate-700 flex items-center justify-center text-slate-300 mb-3">
        <Icon className="w-5 h-5 text-slate-300" aria-hidden="true" />
      </div>
      <h3 className="text-sm font-semibold text-slate-100 mb-1">{title}</h3>
      <p className="text-xs text-slate-300 max-w-sm mb-4 leading-relaxed">{description}</p>
      {actionText && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="text-xs font-medium px-3.5 py-2 bg-blue-600/20 hover:bg-blue-600/30 text-blue-200 border border-blue-500/40 rounded-md transition-colors cursor-pointer"
        >
          {actionText}
        </button>
      )}
    </div>
  );
};
