import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, RefreshCw } from 'lucide-react';
import type { DashboardSummary } from '../../shared/types.ts';
import type { NavPageId } from '../components/SidebarShell.tsx';
import {
  MetricBlock,
  PageIntro,
  SectionHeading,
  formatShortTime,
  outcomeTextClass,
  severityDotColor,
  severityTextClass,
} from '../components/ui.tsx';

export function OverviewDashboard({
  summary,
  onRefresh,
  onNavigate,
  onOpenIncident,
  onRunBenignDemo,
  demoRunning,
}: {
  summary: DashboardSummary | null;
  onRefresh: () => void;
  onNavigate: (page: NavPageId) => void;
  onOpenIncident: (incidentId: string) => void;
  onRunBenignDemo: () => void;
  demoRunning: boolean;
}) {
  if (!summary) {
    return (
      <div className="space-y-4">
        <div className="h-14 rounded-lg bg-[#0c1424] border border-[#1b2a45] animate-pulse" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {Array.from({ length: 8 }).map((_, i) => (
            <div key={i} className="h-24 rounded-lg bg-[#0c1424] border border-[#1b2a45] animate-pulse" />
          ))}
        </div>
      </div>
    );
  }

  const m = summary.metrics;

  return (
    <div>
      <PageIntro
        title="Overview Dashboard"
        description="Detect. Investigate. Predict. Simulate. Respond. Learn. Metrics below are computed directly from stored uploaded and synthetic security records — no live production traffic is claimed."
        actions={
          <>
            <button
              type="button"
              onClick={onRunBenignDemo}
              disabled={demoRunning}
              className="rounded-md border border-[#26395c] bg-[#0c1424] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-[#111c32] disabled:opacity-60 whitespace-nowrap"
            >
              Run Benign Login Demo
            </button>
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#26395c] bg-[#0c1424] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-[#111c32] whitespace-nowrap"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh Data
            </button>
          </>
        }
      />

      {/* Primary KPI Grid — 8 real DB metrics */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-6">
        <MetricBlock label="Total Security Events" value={m.totalEvents} hint="Ingested & synthetic logs" tone="accent" />
        <MetricBlock label="Active Incidents" value={m.activeIncidents} hint="Open or awaiting approval" />
        <MetricBlock label="Critical Incidents" value={m.criticalIncidents} hint="Risk score 75–100" tone={m.criticalIncidents > 0 ? 'critical' : 'safe'} />
        <MetricBlock label="Unverified Alerts" value={m.unverifiedAlerts} hint="Awaiting analyst TP/FP label" tone={m.unverifiedAlerts > 0 ? 'warning' : 'default'} />
        <MetricBlock label="False Positives" value={m.falsePositives} hint="Verified or likely benign" tone="safe" />
        <MetricBlock label="Under Investigation" value={m.investigatingIncidents} hint="Active analyst triage" />
        <MetricBlock label="Pending Approvals" value={m.pendingApprovals} hint="Human-in-the-loop queue" tone={m.pendingApprovals > 0 ? 'warning' : 'default'} />
        <MetricBlock label="Resolved / Contained" value={m.resolvedIncidents} hint={`${m.memoryCount} verified memory cases`} tone="safe" />
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-6">
        <div className="lg:col-span-2 rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
          <SectionHeading
            title="Events & Incidents Over Time"
            meta="Aggregated hourly UTC buckets from uploaded/synthetic records"
          />
          <div className="h-[240px]">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={summary.incidentsOverTime} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="eventsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="incGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f87171" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#f87171" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" />
                <XAxis dataKey="bucket" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }}
                  labelStyle={{ color: '#e2e8f0' }}
                />
                <Area type="monotone" dataKey="events" name="Security Events" stroke="#38bdf8" fill="url(#eventsGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="incidents" name="Incidents" stroke="#f87171" fill="url(#incGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
          <SectionHeading title="Severity Distribution" meta="Grouped by transparent 0–100 risk band" />
          <div className="h-[240px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.severityDistribution} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" vertical={false} />
                <XAxis dataKey="severity" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }} />
                <Bar dataKey="count" name="Incidents" radius={[4, 4, 0, 0]}>
                  {summary.severityDistribution.map((entry) => (
                    <Cell key={entry.severity} fill={severityDotColor(entry.severity)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-6">
        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
          <SectionHeading title="Incident Categories" meta="Derived from correlated event sequences" />
          <div className="h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.categoryDistribution} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" horizontal={false} />
                <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <YAxis type="category" dataKey="category" stroke="#94a3b8" tick={{ fontSize: 11 }} width={165} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }} />
                <Bar dataKey="count" name="Count" fill="#0ea5e9" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
          <SectionHeading title="Response Status" meta="Workflow progression across stored incidents" />
          <div className="h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.responseStatus} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" vertical={false} />
                <XAxis dataKey="status" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }} />
                <Bar dataKey="count" name="Incidents" fill="#34d399" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Priority Queue & Audit Trail */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-hidden">
          <div className="px-4 py-3.5 border-b border-[#1b2a45] flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Prioritized Incident Queue</h2>
              <p className="text-xs text-slate-400">Ranked by transparent risk score and pending approval urgency</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('investigation')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap"
            >
              View All <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1b2a45] text-slate-400">
                  <th className="px-4 py-2.5 font-medium">Incident</th>
                  <th className="px-4 py-2.5 font-medium">Verification</th>
                  <th className="px-4 py-2.5 font-medium text-right">Risk</th>
                  <th className="px-4 py-2.5 font-medium text-right">Conf.</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15223a]">
                {summary.priorityIncidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => onOpenIncident(inc.id)}
                    className="hover:bg-[#111c32] cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-100">{inc.title}</div>
                      <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                        {inc.id} · {inc.category} · {inc.eventIds.length} events
                      </div>
                    </td>
                    <td className={`px-4 py-3 font-medium whitespace-nowrap ${outcomeTextClass(inc.verificationOutcome)}`}>
                      {inc.verificationOutcome}
                    </td>
                    <td className={`px-4 py-3 text-right font-mono tabular-nums font-semibold whitespace-nowrap ${severityTextClass(inc.severity)}`}>
                      {inc.riskScore} · {inc.severity}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-300 whitespace-nowrap">
                      {Math.round(inc.confidence * 100)}%
                    </td>
                    <td className="px-4 py-3 text-slate-300 whitespace-nowrap">{inc.status}</td>
                  </tr>
                ))}
                {summary.priorityIncidents.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                      No incidents detected yet. Upload CSV/JSON logs or run the AEGIS demo.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
          <SectionHeading
            title="Recent Audit Trail"
            meta="Recorded actions & human decisions"
            actions={
              <button
                type="button"
                onClick={() => onNavigate('settings')}
                className="text-xs text-sky-400 hover:text-sky-300"
              >
                Full Log
              </button>
            }
          />
          <div className="divide-y divide-[#15223a]">
            {summary.recentAuditLogs.map((log) => (
              <div key={log.id} className="py-2.5">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-xs font-medium text-slate-200">{log.action.replace(/_/g, ' ')}</span>
                  <span className="text-[11px] font-mono text-slate-500">{log.actor}</span>
                </div>
                <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{log.details}</p>
                <div className="text-[10px] font-mono text-slate-500 mt-0.5">{formatShortTime(log.timestamp)}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
