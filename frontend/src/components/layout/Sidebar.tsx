import React, { useEffect } from 'react';
import {
  ShieldAlert,
  LayoutDashboard,
  Network,
  Database,
  Binary,
  Layers,
  AlertTriangle,
  Activity,
  Cpu,
  Users,
  Settings,
  LogOut,
  ChevronRight,
  Radio,
  X
} from 'lucide-react';
import { MonitoredSite, NavigationTab } from '../../types/soc';

interface SidebarProps {
  currentTab: NavigationTab;
  onSelectTab: (tab: NavigationTab) => void;
  unresolvedAlertCount?: number;
  selectedSite?: MonitoredSite | null;
  sitesLoading?: boolean;
  apiOnline?: boolean;
  isMobileOpen?: boolean;
  onCloseMobile?: () => void;
  userName?: string;
  userRole?: string;
  tenantName?: string;
  onLogout?: () => void;
}

interface NavItem {
  id: NavigationTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: number;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentTab,
  onSelectTab,
  unresolvedAlertCount = 0,
  selectedSite = null,
  sitesLoading = false,
  apiOnline = true,
  isMobileOpen = false,
  onCloseMobile,
  userName = 'SOC Analyst',
  userRole = 'analyst',
  tenantName,
  onLogout
}) => {
  const initials =
    userName
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map(part => part[0]?.toUpperCase() || '')
      .join('') || 'NG';

  useEffect(() => {
    if (!isMobileOpen || !onCloseMobile) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCloseMobile();
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [isMobileOpen, onCloseMobile]);

  const navGroups: NavGroup[] = [
    {
      label: 'Operations',
      items: [
        { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
        { id: 'database-schema', label: 'Database Schema', icon: Network },
        {
          id: 'alerts',
          label: 'Alerts',
          icon: AlertTriangle,
          badge: unresolvedAlertCount > 0 ? unresolvedAlertCount : undefined
        },
        { id: 'targets', label: 'Sites & Targets', icon: Database },
        { id: 'deception', label: 'Deception', icon: Layers }
      ]
    },
    {
      label: 'Investigate',
      items: [
        { id: 'events', label: 'Events', icon: Activity },
        { id: 'schema-intelligence', label: 'Schema Intelligence', icon: Binary },
        { id: 'monitoring', label: 'Monitoring', icon: Cpu }
      ]
    },
    {
      label: 'Administration',
      items: [
        { id: 'users', label: 'Account & Workspace', icon: Users },
        { id: 'settings', label: 'Integration Settings', icon: Settings }
      ]
    }
  ];

  const handleSelect = (tab: NavigationTab) => {
    onSelectTab(tab);
    onCloseMobile?.();
  };

  const siteHealth = selectedSite?.health_status || 'Not connected';
  const connStatus = selectedSite?.connection_status || (selectedSite ? 'Initializing' : 'Unknown');
  const displayStatus = sitesLoading
    ? 'Initializing'
    : !apiOnline
    ? 'Unknown'
    : siteHealth === 'Under attack' || siteHealth === 'Incident confirmed'
    ? siteHealth
    : connStatus;
  const badgeTone =
    displayStatus === 'Online'
      ? 'bg-emerald-950/70 text-emerald-300 border-emerald-800/70'
      : displayStatus === 'Under attack' || displayStatus === 'Incident confirmed'
      ? 'bg-red-950/80 text-red-200 border-red-800/70'
      : displayStatus === 'Degraded' || displayStatus === 'Offline'
      ? 'bg-amber-950/70 text-amber-200 border-amber-800/70'
      : 'bg-soc-elevated text-slate-300 border-soc-border-strong';

  const sidebarContent = (
    <aside
      aria-label="Primary navigation"
      className="w-64 bg-soc-sidebar border-r border-soc-border flex flex-col h-full shrink-0 select-none"
    >
      <div className="px-4 py-3.5 border-b border-soc-border flex items-center justify-between gap-2">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-blue-950/80 border border-blue-600/40 flex items-center justify-center text-blue-400 shrink-0">
            <ShieldAlert className="w-5 h-5 text-blue-400" aria-hidden="true" />
          </div>
          <div className="flex flex-col min-w-0">
            <div className="flex items-center gap-2">
              <span className="font-display font-bold tracking-tight text-base text-slate-50 truncate">
                NexusGuard
              </span>
              <span className="text-xs font-mono px-1.5 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800/80 leading-none">
                SOC
              </span>
            </div>
            <span className="text-xs text-slate-400 truncate">
              Threat Monitoring
            </span>
          </div>
        </div>

        {onCloseMobile && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="md:hidden p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-soc-surface cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        )}
      </div>

      {/* Honest Site Telemetry Indicator */}
      <div className="mx-3 mt-3 mb-1 px-3 py-2 bg-soc-surface/80 rounded-lg border border-soc-border flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <Radio
            className={`w-3.5 h-3.5 shrink-0 ${
              displayStatus === 'Online'
                ? 'text-emerald-400'
                : displayStatus === 'Under attack' || displayStatus === 'Incident confirmed'
                ? 'text-red-400'
                : 'text-slate-400'
            }`}
            aria-hidden="true"
          />
          <span className="text-xs font-medium text-slate-200 truncate">
            {selectedSite ? selectedSite.domain : 'Integration'}
          </span>
        </div>
        <span className={`text-xs font-mono px-2 py-0.5 rounded border shrink-0 ${badgeTone}`}>
          {displayStatus}
        </span>
      </div>

      <nav className="flex-1 px-3 py-3 space-y-5 overflow-y-auto">
        {navGroups.map((group) => (
          <div key={group.label} className="space-y-1">
            <div className="px-2.5 pb-1 text-xs font-semibold tracking-wide text-slate-400">
              {group.label}
            </div>

            {group.items.map((item) => {
              const Icon = item.icon;
              const isActive = currentTab === item.id;

              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelect(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-[13px] font-medium transition-colors cursor-pointer min-h-[38px] ${
                    isActive
                      ? 'bg-blue-600/15 text-blue-200 border border-blue-500/40 font-semibold'
                      : 'text-slate-300 hover:text-slate-50 hover:bg-soc-surface border border-transparent'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon
                      className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-400' : 'text-slate-400'}`}
                      aria-hidden="true"
                    />
                    <span className="truncate">{item.label}</span>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    {item.badge !== undefined && (
                      <span className="text-xs font-mono px-1.5 py-0.5 rounded border leading-none bg-red-950/80 text-red-200 border-red-800/80">
                        {item.badge}
                      </span>
                    )}
                    {isActive && <ChevronRight className="w-3.5 h-3.5 text-blue-400" aria-hidden="true" />}
                  </div>
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="p-3 border-t border-soc-border bg-soc-sidebar">
        <div className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-soc-surface border border-soc-border">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-md bg-soc-elevated border border-soc-border-strong flex items-center justify-center text-xs font-mono font-semibold text-slate-200 shrink-0">
              {initials}
            </div>
            <div className="flex flex-col min-w-0">
              <span className="text-xs font-semibold text-slate-100 truncate">{userName}</span>
              <span className="text-xs text-slate-400 truncate capitalize">
                {tenantName ? `${userRole} · ${tenantName}` : userRole}
              </span>
            </div>
          </div>
          <button
            type="button"
            title="Log out"
            aria-label="Log out"
            onClick={() => onLogout?.()}
            className="p-1.5 rounded-md text-slate-400 hover:text-red-300 hover:bg-soc-elevated transition-colors cursor-pointer"
          >
            <LogOut className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden md:block h-screen shrink-0">{sidebarContent}</div>

      {isMobileOpen && (
        <div className="fixed inset-0 z-50 md:hidden flex" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{sidebarContent}</div>
        </div>
      )}
    </>
  );
};
