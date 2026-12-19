import {
  Activity,
  AlertTriangle,
  Bot,
  Brain,
  CheckCircle2,
  Clock,
  Database,
  FileText,
  FlaskConical,
  Gauge,
  GitBranch,
  Layers,
  LayoutDashboard,
  Menu,
  Network,
  Play,
  Radar,
  Settings,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { useState } from 'react';

export type NavPageId =
  | 'overview'
  | 'detection'
  | 'verification'
  | 'agents'
  | 'investigation'
  | 'timeline'
  | 'intelligence'
  | 'memory'
  | 'correlation'
  | 'attack-path'
  | 'digital-twin'
  | 'simulation'
  | 'risk'
  | 'approvals'
  | 'reports'
  | 'data-sources'
  | 'evaluation'
  | 'settings';

export interface NavItem {
  id: NavPageId;
  label: string;
  section: string;
  icon: typeof LayoutDashboard;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview Dashboard', section: 'Monitoring', icon: LayoutDashboard },
  { id: 'detection', label: 'Threat Detection', section: 'Monitoring', icon: Radar },
  { id: 'verification', label: 'Alert Verification', section: 'Monitoring', icon: ShieldCheck },
  { id: 'agents', label: 'AI Agent Center', section: 'Investigation', icon: Bot },
  { id: 'investigation', label: 'Incident Investigation', section: 'Investigation', icon: AlertTriangle },
  { id: 'timeline', label: 'Incident Timeline', section: 'Investigation', icon: Clock },
  { id: 'intelligence', label: 'Threat Intelligence', section: 'Intelligence', icon: Activity },
  { id: 'memory', label: 'Hindsight Memory', section: 'Intelligence', icon: Brain },
  { id: 'correlation', label: 'Cross-Event Correlation', section: 'Intelligence', icon: Layers },
  { id: 'attack-path', label: 'Attack Path Reconstruction', section: 'Intelligence', icon: GitBranch },
  { id: 'digital-twin', label: 'Cybersecurity Digital Twin', section: 'Response & Sim', icon: Network },
  { id: 'simulation', label: 'What-If Simulation', section: 'Response & Sim', icon: SlidersHorizontal },
  { id: 'risk', label: 'Risk Analysis', section: 'Response & Sim', icon: Gauge },
  { id: 'approvals', label: 'Response Approval', section: 'Response & Sim', icon: CheckCircle2 },
  { id: 'reports', label: 'Incident Reports', section: 'Governance', icon: FileText },
  { id: 'data-sources', label: 'Data Sources', section: 'Governance', icon: Database },
  { id: 'evaluation', label: 'Testing and Evaluation', section: 'Governance', icon: FlaskConical },
  { id: 'settings', label: 'Settings', section: 'Governance', icon: Settings },
];

const SECTIONS = ['Monitoring', 'Investigation', 'Intelligence', 'Response & Sim', 'Governance'];

export function SidebarShell({
  activePage,
  onSelectPage,
  onRunDemo,
  demoRunning,
  pendingApprovalsCount,
  children,
}: {
  activePage: NavPageId;
  onSelectPage: (page: NavPageId) => void;
  onRunDemo: () => void;
  demoRunning: boolean;
  pendingApprovalsCount: number;
  children: ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const currentItem = NAV_ITEMS.find((n) => n.id === activePage) ?? NAV_ITEMS[0];

  const handleNav = (id: NavPageId) => {
    onSelectPage(id);
    setMobileOpen(false);
  };

  const renderSidebarContent = () => (
    <div className="flex h-full flex-col bg-[#080f1c] border-r border-[#1b2a45]">
      <div className="flex items-center justify-between px-5 py-4 border-b border-[#1b2a45]">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-sky-500/15 border border-sky-400/30 text-sky-400">
            <Shield className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-wide text-slate-100 leading-none">AEGIS</div>
            <div className="mt-1 text-[11px] text-slate-400 truncate">SOC Intelligence</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100"
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-4" aria-label="AEGIS Navigation">
        {SECTIONS.map((section) => (
          <div key={section}>
            <div className="px-2.5 mb-1 text-[11px] font-medium text-slate-500">{section}</div>
            <div className="space-y-0.5">
              {NAV_ITEMS.filter((item) => item.section === section).map((item) => {
                const Icon = item.icon;
                const active = item.id === activePage;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNav(item.id)}
                    className={`w-full flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-[13px] transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-sky-500/15 text-sky-300 font-medium'
                        : 'text-slate-300 hover:bg-[#111c32] hover:text-slate-100'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-sky-400' : 'text-slate-500'}`} />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.id === 'approvals' && pendingApprovalsCount > 0 && (
                      <span className="font-mono tabular-nums text-[11px] text-amber-300">
                        {pendingApprovalsCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-[#1b2a45] px-4 py-3 text-[11px] text-slate-500">
        Controlled Demo Environment · Simulated Actions Only
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#060b14] text-slate-100">
      {/* Desktop permanent sidebar */}
      <aside className="hidden lg:block w-[264px] shrink-0 sticky top-0 h-screen">
        {renderSidebarContent()}
      </aside>

      {/* Mobile slide-over sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-[268px] max-w-[85vw] h-full shadow-2xl">{renderSidebarContent()}</div>
          <button
            type="button"
            aria-label="Close overlay"
            className="flex-1 bg-black/60"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      )}

      {/* Main Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-[#1b2a45] bg-[#060b14]/95 backdrop-blur-md px-4 sm:px-6 h-14">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-md text-slate-300 hover:bg-[#111c32]"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400 min-w-0">
              <span className="hidden sm:inline whitespace-nowrap">AEGIS</span>
              <span className="hidden sm:inline text-slate-600" aria-hidden="true">/</span>
              <span className="text-slate-100 font-medium truncate">{currentItem.label}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={onRunDemo}
            disabled={demoRunning}
            className="inline-flex items-center gap-2 rounded-md bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
          >
            <Play className="h-3.5 w-3.5 fill-current" />
            {demoRunning ? 'Running Demo…' : 'RUN AEGIS DEMO'}
          </button>
        </header>

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
