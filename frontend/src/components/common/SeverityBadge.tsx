import React from 'react';
import { AlertOctagon, AlertTriangle, Info, MinusCircle } from 'lucide-react';
import { SeverityLevel } from '../../types/soc';

interface SeverityBadgeProps {
  severity: SeverityLevel;
  size?: 'sm' | 'md' | 'lg';
  showDot?: boolean;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({
  severity,
  size = 'md',
  showDot = true
}) => {
  const getConfig = () => {
    switch (severity) {
      case 'CRITICAL':
        return {
          wrapper: 'bg-red-950/80 text-red-200 border border-red-700/80',
          icon: AlertOctagon,
          iconColor: 'text-red-400',
          label: 'CRITICAL'
        };
      case 'HIGH':
        return {
          wrapper: 'bg-amber-950/80 text-amber-200 border border-amber-700/80',
          icon: AlertTriangle,
          iconColor: 'text-amber-400',
          label: 'HIGH'
        };
      case 'MEDIUM':
        return {
          wrapper: 'bg-blue-950/75 text-blue-200 border border-blue-700/75',
          icon: Info,
          iconColor: 'text-blue-400',
          label: 'MEDIUM'
        };
      case 'LOW':
      default:
        return {
          wrapper: 'bg-slate-800 text-slate-200 border border-slate-600',
          icon: MinusCircle,
          iconColor: 'text-slate-400',
          label: 'LOW'
        };
    }
  };

  const { wrapper, icon: Icon, iconColor, label } = getConfig();

  const sizeStyles = {
    sm: 'text-xs px-2 py-0.5 font-medium tracking-wide',
    md: 'text-xs px-2.5 py-1 font-semibold tracking-wide',
    lg: 'text-sm px-3 py-1.5 font-semibold tracking-wide'
  }[size];

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded font-mono ${sizeStyles} ${wrapper}`}
      aria-label={`Severity: ${label}`}
    >
      {showDot && <Icon className={`w-3.5 h-3.5 shrink-0 ${iconColor}`} aria-hidden="true" />}
      <span>{label}</span>
    </span>
  );
};
