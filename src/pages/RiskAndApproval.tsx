import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  ApprovalDecision,
  ApprovalRecord,
  IncidentRecord,
  RiskAssessment,
} from '../../shared/types.ts';
import {
  EmptyNotice,
  IncidentSelector,
  MetricBlock,
  PageIntro,
  SectionHeading,
  formatShortTime,
  severityTextClass,
} from '../components/ui.tsx';

export function RiskAnalysisPage({
  incidents,
  riskAssessments,
  selectedIncidentId,
  onSelectIncident,
}: {
  incidents: IncidentRecord[];
  riskAssessments: RiskAssessment[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
}) {
  const effectiveId = selectedIncidentId === 'All' ? incidents[0]?.id ?? '' : selectedIncidentId;
  const inc = incidents.find((i) => i.id === effectiveId) ?? incidents[0];
  const assessment = riskAssessments.find((r) => r.incidentId === inc?.id);

  return (
    <div>
      <PageIntro
        title="Transparent Risk Analysis"
        description="Explainable 0–100 scoring across event severity, frequency, account privilege, suspicious patterns, historical memory, and business impact. Risk severity is strictly separated from model confidence."
        actions={
          incidents.length > 0 && (
            <IncidentSelector
              incidents={incidents}
              selectedId={inc?.id ?? ''}
              onSelect={onSelectIncident}
            />
          )
        }
      />

      {!inc || !assessment ? (
        <EmptyNotice
          title="No risk assessment found"
          description="Ingest logs or run the AEGIS demo to generate transparent risk score breakdowns."
        />
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <MetricBlock
              label="Composite Risk Score"
              value={`${assessment.riskScore}/100`}
              hint="0–24 Low · 25–49 Med · 50–74 High · 75+ Crit"
              tone={assessment.severity === 'Critical' ? 'critical' : assessment.severity === 'High' ? 'warning' : 'safe'}
            />
            <MetricBlock label="Severity Classification" value={assessment.severity} hint={inc.category} />
            <MetricBlock label="Model Confidence" value={`${Math.round(assessment.modelConfidence * 100)}%`} hint="Kept separate from risk score" tone="accent" />
            <MetricBlock label="Business Impact Score" value={`${assessment.businessImpactScore}/100`} hint={inc.affectedHosts.join(', ')} />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
              <SectionHeading title="Contributing Factor Points" meta="Weighted additive contribution to composite risk score" />
              <div className="h-[260px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={assessment.factors} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" horizontal={false} />
                    <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} />
                    <YAxis type="category" dataKey="factor" stroke="#94a3b8" tick={{ fontSize: 11 }} width={155} />
                    <Tooltip contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }} />
                    <Bar dataKey="contribution" name="Points" fill="#38bdf8" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4 overflow-x-auto">
              <SectionHeading title="Factor Breakdown Table" meta={assessment.uncertaintyNote} />
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1b2a45] text-slate-400">
                    <th className="py-2 pr-3 font-medium">Factor</th>
                    <th className="py-2 pr-3 font-medium">Observed Input</th>
                    <th className="py-2 font-medium text-right">Pts</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#15223a]">
                  {assessment.factors.map((f) => (
                    <tr key={f.factor}>
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-slate-100">{f.factor}</div>
                        <div className="text-[11px] text-slate-500">{f.rationale}</div>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300">{f.rawValue}</td>
                      <td className={`py-2.5 text-right font-mono tabular-nums font-semibold ${f.contribution < 0 ? 'text-emerald-400' : 'text-sky-300'}`}>
                        {f.contribution > 0 ? `+${f.contribution}` : f.contribution}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function ResponseApprovalPage({
  approvals,
  incidents,
  onDecide,
}: {
  approvals: ApprovalRecord[];
  incidents: IncidentRecord[];
  onDecide: (id: string, decision: Exclude<ApprovalDecision, 'Pending'>, notes?: string) => Promise<void>;
}) {
  const [notesMap, setNotesMap] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const incMap = new Map(incidents.map((i) => [i.id, i]));

  const handleDecision = async (id: string, decision: Exclude<ApprovalDecision, 'Pending'>) => {
    setBusyId(id);
    try {
      await onDecide(id, decision, notesMap[id] ?? '');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <PageIntro
        title="Response Approval Center"
        description="Human-in-the-loop gate for consequential actions recommended by the Response Agent. All approvals authorize simulated actions only and are permanently recorded in the audit log."
      />

      {approvals.length === 0 ? (
        <EmptyNotice
          title="No pending or historical approvals"
          description="Run the AEGIS account compromise demo to generate a human approval package."
        />
      ) : (
        <div className="space-y-4">
          {approvals.map((apr) => {
            const inc = incMap.get(apr.incidentId);
            const decisionTone =
              apr.decision === 'Approved'
                ? 'text-emerald-400'
                : apr.decision === 'Rejected'
                  ? 'text-red-400'
                  : apr.decision === 'More Investigation Requested'
                    ? 'text-amber-300'
                    : 'text-sky-300';

            return (
              <div key={apr.id} className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 space-y-4">
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3 border-b border-[#1b2a45] pb-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span>{apr.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{apr.incidentId}</span>
                      <span aria-hidden="true">·</span>
                      {inc && <span className={severityTextClass(inc.severity)}>{inc.severity} ({inc.riskScore}/100)</span>}
                      <span aria-hidden="true">·</span>
                      <span>{apr.executionMode}</span>
                    </div>
                    <h3 className="mt-1.5 text-base font-semibold text-slate-100">
                      Proposed Action: {apr.proposedAction}
                    </h3>
                    <p className="mt-1 text-xs text-slate-300 leading-relaxed max-w-3xl">{apr.reason}</p>
                  </div>
                  <div className={`text-xs font-semibold whitespace-nowrap ${decisionTone}`}>
                    {apr.decision}
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                  <div>
                    <div className="text-slate-400 font-medium mb-1">Supporting Evidence</div>
                    <p className="text-slate-200 leading-relaxed">{apr.supportingEvidenceSummary || 'Correlated incident indicators.'}</p>
                    <div className="mt-1 font-mono text-[11px] text-slate-500">
                      Events: {apr.supportingEventIds.slice(0, 6).join(', ')}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400 font-medium mb-1">Estimated Impact</div>
                    <div className="font-mono tabular-nums text-sky-300">Security Impact: {apr.securityImpactScore}%</div>
                    <div className="font-mono tabular-nums text-amber-300 mt-0.5">Business Disruption: {apr.businessDisruptionScore}%</div>
                  </div>
                  <div>
                    <div className="text-slate-400 font-medium mb-1">Recommended By</div>
                    <div className="text-slate-200">{apr.recommendedByAgent}</div>
                    <div className="text-[11px] font-mono text-slate-500 mt-0.5">{formatShortTime(apr.createdAt)}</div>
                  </div>
                </div>

                <div className="flex flex-col sm:flex-row sm:items-center gap-3 pt-2 border-t border-[#15223a]">
                  <input
                    type="text"
                    value={notesMap[apr.id] ?? apr.analystNotes ?? ''}
                    onChange={(e) => setNotesMap((prev) => ({ ...prev, [apr.id]: e.target.value }))}
                    placeholder="Optional analyst rationale or verification note…"
                    className="flex-1 rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
                  />
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={busyId === apr.id}
                      onClick={() => handleDecision(apr.id, 'Approved')}
                      className="rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 whitespace-nowrap"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      disabled={busyId === apr.id}
                      onClick={() => handleDecision(apr.id, 'Rejected')}
                      className="rounded-md border border-red-400/50 bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-red-300 hover:bg-red-500/25 disabled:opacity-60 whitespace-nowrap"
                    >
                      Reject
                    </button>
                    <button
                      type="button"
                      disabled={busyId === apr.id}
                      onClick={() => handleDecision(apr.id, 'More Investigation Requested')}
                      className="rounded-md border border-[#26395c] bg-[#111c32] px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-[#162440] disabled:opacity-60 whitespace-nowrap"
                    >
                      Request More Investigation
                    </button>
                  </div>
                </div>

                {apr.decidedAt && (
                  <div className="text-[11px] font-mono text-slate-500">
                    Recorded decision by {apr.decidedBy} at {formatShortTime(apr.decidedAt)}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
