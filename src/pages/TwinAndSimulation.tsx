import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight } from 'lucide-react';
import type {
  DigitalTwinSnapshot,
  IncidentRecord,
  ResponseSimulation,
} from '../../shared/types.ts';
import { api } from '../lib/api.ts';
import {
  EmptyNotice,
  IncidentSelector,
  MetricBlock,
  PageIntro,
  SectionHeading,
} from '../components/ui.tsx';

const STRATEGIES = [
  { id: 'restrict_access', label: 'Restrict access to sensitive resources' },
  { id: 'password_reset', label: 'Require password reset' },
  { id: 'mfa_step_up', label: 'Require additional MFA verification' },
  { id: 'disable_account', label: 'Temporarily disable account' },
  { id: 'monitor_activity', label: 'Monitor account activity' },
];

export function DigitalTwinPage({
  incidents,
  selectedIncidentId,
  onSelectIncident,
}: {
  incidents: IncidentRecord[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
}) {
  const [strategyId, setStrategyId] = useState('restrict_access');
  const [snapshot, setSnapshot] = useState<DigitalTwinSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);

  const effectiveId = selectedIncidentId === 'All' ? incidents[0]?.id ?? '' : selectedIncidentId;

  useEffect(() => {
    if (!effectiveId) return;
    let active = true;
    setError(null);
    api
      .getDigitalTwin(effectiveId, strategyId)
      .then((res) => {
        if (active) setSnapshot(res);
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load digital twin.');
      });
    return () => {
      active = false;
    };
  }, [effectiveId, strategyId]);

  const statusTone = (status: string) => {
    if (status.includes('Compromised')) return 'text-red-400';
    if (status.includes('Suspicious')) return 'text-amber-300';
    if (status.includes('Protected') || status.includes('Normal')) return 'text-emerald-400';
    return 'text-sky-300';
  };

  return (
    <div>
      <PageIntro
        title="Cybersecurity Digital Twin"
        description="Isolated, simulated representation of monitored users, identity controls, servers, and data assets. Compare system exposure before and after a defensive choice — never connected to live production systems."
        actions={
          incidents.length > 0 && (
            <IncidentSelector
              incidents={incidents}
              selectedId={effectiveId}
              onSelect={onSelectIncident}
            />
          )
        }
      />

      <div className="flex flex-wrap items-center gap-2 mb-5">
        <span className="text-xs text-slate-400 mr-1">Simulated Control:</span>
        {STRATEGIES.map((s) => (
          <button
            key={s.id}
            type="button"
            onClick={() => setStrategyId(s.id)}
            className={`px-3 py-1.5 rounded-md border text-xs font-medium transition-colors whitespace-nowrap ${
              strategyId === s.id
                ? 'border-sky-400 bg-sky-500/15 text-sky-300'
                : 'border-[#243656] bg-[#0c1424] text-slate-300 hover:bg-[#111c32]'
            }`}
          >
            {s.label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-md border border-red-400/40 bg-red-500/10 px-4 py-3 text-xs text-red-300 mb-4">
          {error}
        </div>
      )}

      {!snapshot ? (
        <EmptyNotice
          title="No incident loaded for Digital Twin"
          description="Run the AEGIS demo or upload logs to inspect the simulated before/after environment."
        />
      ) : (
        <div className="space-y-6">
          <div className="rounded-md border border-sky-400/30 bg-sky-500/5 px-4 py-2.5 text-xs text-sky-200">
            Simulated Result Only — No live accounts, firewalls, or IAM policies were modified. {snapshot.comparison.recoverySummary}
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <MetricBlock label="Exposure Before" value={`${snapshot.comparison.exposureBefore}/100`} tone="critical" />
            <MetricBlock label="Exposure After (Sim)" value={`${snapshot.comparison.exposureAfter}/100`} tone="safe" />
            <MetricBlock label="Security Gain" value={`-${snapshot.comparison.securityGain} pts`} tone="accent" />
            <MetricBlock label="Operational Disruption" value={`${snapshot.comparison.operationalDisruption}%`} tone={snapshot.comparison.operationalDisruption >= 50 ? 'warning' : 'safe'} />
          </div>

          {/* Topology Comparison Flow */}
          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 overflow-x-auto">
            <SectionHeading
              title={`Simulated Topology · ${snapshot.selectedStrategyName}`}
              meta="Before vs After node state across identity, workstation, server, and data tiers"
            />
            <div className="flex items-stretch gap-3 min-w-[820px] pt-2">
              {snapshot.nodes.map((node, idx) => (
                <div key={node.id} className="flex items-center gap-3 flex-1">
                  <div className="flex-1 rounded-md border border-[#243656] bg-[#080f1c] p-3.5 space-y-2 text-xs">
                    <div className="text-[10px] font-mono text-slate-500">{node.zone} · {node.kind}</div>
                    <div className="text-sm font-semibold text-slate-100 leading-tight">{node.label}</div>
                    <div className="border-t border-[#15223a] pt-2 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-500">Before</span>
                        <span className={`font-medium ${statusTone(node.statusBefore)}`}>{node.statusBefore}</span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-500">After</span>
                        <span className={`font-medium ${statusTone(node.statusAfter)}`}>{node.statusAfter}</span>
                      </div>
                      <div className="flex items-center justify-between gap-2 font-mono tabular-nums text-[11px] pt-1">
                        <span className="text-slate-500">Exposure</span>
                        <span className="text-slate-200">{node.exposureBefore} → {node.exposureAfter}</span>
                      </div>
                    </div>
                  </div>
                  {idx < snapshot.nodes.length - 1 && (
                    <div className="flex flex-col items-center shrink-0 text-[10px] text-slate-500">
                      <ArrowRight className="h-4 w-4 text-sky-400" />
                      <span className="mt-1 text-center whitespace-nowrap">
                        {snapshot.links[idx]?.stateAfter ?? 'Active'}
                      </span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function WhatIfSimulationPage({
  incidents,
  simulations,
  selectedIncidentId,
  onSelectIncident,
  onRunSimulation,
}: {
  incidents: IncidentRecord[];
  simulations: ResponseSimulation[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
  onRunSimulation: (incidentId: string, selectedIds: string[]) => Promise<void>;
}) {
  const effectiveId = selectedIncidentId === 'All' ? incidents[0]?.id ?? '' : selectedIncidentId;
  const activeSim = simulations.find((s) => s.incidentId === effectiveId);
  const [selectedIds, setSelectedIds] = useState<string[]>(STRATEGIES.map((s) => s.id));
  const [running, setRunning] = useState(false);

  const toggleStrategy = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id)
        ? prev.length > 1
          ? prev.filter((x) => x !== id)
          : prev
        : [...prev, id],
    );
  };

  const handleRun = async () => {
    if (!effectiveId) return;
    setRunning(true);
    try {
      await onRunSimulation(effectiveId, selectedIds);
    } finally {
      setRunning(false);
    }
  };

  const visibleStrategies =
    activeSim?.strategies.filter((s) => selectedIds.includes(s.strategyId)) ?? [];

  return (
    <div>
      <PageIntro
        title="What-If Incident Simulation"
        description="Compare multiple defensive strategies side by side using transparent rule-based estimates of security impact, response effectiveness, business disruption, and recovery complexity."
        actions={
          incidents.length > 0 && (
            <IncidentSelector
              incidents={incidents}
              selectedId={effectiveId}
              onSelect={onSelectIncident}
            />
          )
        }
      />

      <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4 mb-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          {STRATEGIES.map((s) => (
            <label key={s.id} className="inline-flex items-center gap-1.5 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={selectedIds.includes(s.id)}
                onChange={() => toggleStrategy(s.id)}
                className="rounded border-[#243656]"
              />
              <span>{s.label}</span>
            </label>
          ))}
        </div>
        <button
          type="button"
          onClick={handleRun}
          disabled={running || !effectiveId}
          className="rounded-md bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 whitespace-nowrap shrink-0"
        >
          {running ? 'Simulating…' : 'Run Simulation'}
        </button>
      </div>

      {!activeSim ? (
        <EmptyNotice
          title="No simulation available"
          description="Select an incident and click Run Simulation to compare defensive strategies."
        />
      ) : (
        <div className="space-y-6">
          <div className="rounded-md border border-[#243656] bg-[#0c1424] px-4 py-3 text-xs text-slate-200">
            <span className="font-semibold text-sky-400">{activeSim.label}:</span> {activeSim.summary}
          </div>

          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
            <SectionHeading
              title="Security Impact vs Business Disruption"
              meta="Higher security impact and lower disruption indicate stronger balanced containment"
            />
            <div className="h-[260px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={visibleStrategies} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" vertical={false} />
                  <XAxis dataKey="strategyName" stroke="#64748b" tick={{ fontSize: 10 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 11 }} domain={[0, 100]} />
                  <Tooltip contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="securityImpact" name="Security Impact %" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="businessDisruption" name="Business Disruption %" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="projectedRiskAfter" name="Projected Risk After" fill="#34d399" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1b2a45] text-slate-400">
                  <th className="px-4 py-2.5 font-medium">Strategy</th>
                  <th className="px-4 py-2.5 font-medium text-right">Sec. Impact</th>
                  <th className="px-4 py-2.5 font-medium text-right">Effectiveness</th>
                  <th className="px-4 py-2.5 font-medium text-right">Disruption</th>
                  <th className="px-4 py-2.5 font-medium text-right">Risk After</th>
                  <th className="px-4 py-2.5 font-medium">Recovery</th>
                  <th className="px-4 py-2.5 font-medium">Simulated Outcome &amp; Assumptions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15223a]">
                {visibleStrategies.map((s) => (
                  <tr key={s.strategyId} className={s.isRecommended ? 'bg-sky-500/5' : 'hover:bg-[#111c32]'}>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-100">
                        {s.strategyName}
                        {s.isRecommended && <span className="ml-2 text-[11px] font-medium text-sky-400">Recommended</span>}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{s.description}</div>
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-sky-300">{s.securityImpact}%</td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-200">{s.responseEffectiveness}%</td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-amber-300">{s.businessDisruption}%</td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-emerald-400">{s.projectedRiskAfter}/100</td>
                    <td className="px-4 py-3 whitespace-nowrap text-slate-300">
                      {s.recoveryComplexity} · {s.estimatedRecoveryHours}h
                    </td>
                    <td className="px-4 py-3 text-slate-300 max-w-xs">
                      <div>{s.digitalTwinOutcome}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{s.assumptions[0]}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
