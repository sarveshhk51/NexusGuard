import React from 'react';
import { ShieldAlert, ArrowRight, Globe, Activity, Search } from 'lucide-react';

interface LandingPageProps {
  onNavigateLogin: () => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({ onNavigateLogin }) => {
  const pillars = [
    {
      icon: Globe,
      title: 'Monitor protected websites',
      detail: 'Maintain continuous visibility across registered web properties and data surfaces.',
    },
    {
      icon: Activity,
      title: 'Surface security events',
      detail: 'Capture suspicious queries and unauthorized probes as structured, prioritized alerts.',
    },
    {
      icon: Search,
      title: 'Investigate threats faster',
      detail: 'Review source activity, payloads, and containment actions from a focused workspace.',
    },
  ];

  return (
    <div className="min-h-screen bg-soc-canvas text-slate-100 flex flex-col relative overflow-hidden">
      {/* Subtle architectural midnight backdrop */}
      <div
        className="pointer-events-none absolute inset-0 opacity-40"
        aria-hidden="true"
        style={{
          backgroundImage:
            'radial-gradient(circle at 75% 20%, rgba(37, 99, 235, 0.16), transparent 45%), radial-gradient(circle at 20% 80%, rgba(16, 185, 129, 0.08), transparent 40%)',
        }}
      />

      {/* Top Navigation */}
      <header className="relative z-10 border-b border-soc-border/80 bg-soc-canvas/85 backdrop-blur">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-blue-950/80 border border-blue-600/40 flex items-center justify-center text-blue-400">
              <ShieldAlert className="w-5 h-5" aria-hidden="true" />
            </div>
            <div className="flex items-center gap-2">
              <span className="font-display font-bold text-lg tracking-tight text-slate-50">
                NexusGuard
              </span>
              <span className="text-xs font-mono px-1.5 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800/80 leading-none">
                SOC
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={onNavigateLogin}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium transition-colors cursor-pointer"
          >
            <span>Log in</span>
            <ArrowRight className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </header>

      {/* Main Hero */}
      <main className="relative z-10 flex-1 flex items-center">
        <div className="max-w-6xl mx-auto w-full px-4 sm:px-6 py-12 sm:py-16">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
            <div className="lg:col-span-7 space-y-6 animate-surface-enter">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-soc-surface border border-soc-border-strong text-xs font-medium text-blue-200">
                <span className="w-2 h-2 rounded-full bg-blue-400" aria-hidden="true" />
                <span>Security operations &amp; threat monitoring</span>
              </div>

              <h1 className="font-display text-3xl sm:text-5xl font-semibold tracking-tight text-slate-50 leading-[1.12]">
                Protect critical web surfaces and investigate threats with clarity.
              </h1>

              <p className="text-base sm:text-lg text-slate-300 leading-relaxed max-w-xl">
                NexusGuard helps security teams monitor protected websites, surface actionable security events, and investigate anomalous activity from a calm, unified console.
              </p>

              <div className="flex flex-wrap items-center gap-4 pt-1">
                <button
                  type="button"
                  onClick={onNavigateLogin}
                  className="inline-flex items-center gap-2.5 px-6 py-3 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold transition-colors cursor-pointer"
                >
                  <span>Log in</span>
                  <ArrowRight className="w-4 h-4" aria-hidden="true" />
                </button>
                <span className="text-xs text-slate-400">
                  Authorized analyst and administrator access only
                </span>
              </div>
            </div>

            {/* Restrained Architectural Visual Panel (No fake telemetry) */}
            <div className="lg:col-span-5 animate-surface-enter-delayed">
              <div className="rounded-2xl bg-soc-surface/90 border border-soc-border-strong p-6 space-y-4">
                <div className="flex items-center justify-between border-b border-soc-border pb-3">
                  <span className="text-xs font-semibold tracking-wide text-slate-200">
                    Core workspace capabilities
                  </span>
                  <span className="text-xs font-mono text-slate-400">
                    Private console
                  </span>
                </div>

                <ul className="space-y-4">
                  {pillars.map((item) => {
                    const Icon = item.icon;
                    return (
                      <li key={item.title} className="flex items-start gap-3.5">
                        <div className="w-9 h-9 rounded-lg bg-soc-elevated border border-soc-border-strong flex items-center justify-center text-blue-400 shrink-0 mt-0.5">
                          <Icon className="w-4 h-4" aria-hidden="true" />
                        </div>
                        <div className="space-y-0.5">
                          <h2 className="text-sm font-semibold text-slate-100">
                            {item.title}
                          </h2>
                          <p className="text-xs text-slate-300 leading-relaxed">
                            {item.detail}
                          </p>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            </div>
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="relative z-10 border-t border-soc-border/80 py-5 px-4 sm:px-6">
        <div className="max-w-6xl mx-auto flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span>NexusGuard Cyber-Deception Platform</span>
          <span>Provisioned accounts only · No public registration</span>
        </div>
      </footer>
    </div>
  );
};
