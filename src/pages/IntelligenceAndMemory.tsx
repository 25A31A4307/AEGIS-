import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useState } from 'react';
import type {
  EvaluationMetrics,
  HistoricalMemoryRecord,
  IncidentRecord,
  SecurityEvent,
} from '../../shared/types.ts';
import {
  MetricBlock,
  PageIntro,
  SectionHeading,
  formatShortTime,
  severityTextClass,
} from '../components/ui.tsx';

export function ThreatIntelligencePage({
  incidents,
  events,
  evaluation,
}: {
  incidents: IncidentRecord[];
  events: SecurityEvent[];
  evaluation: EvaluationMetrics | null;
}) {
  const highAnomalyEvents = [...events]
    .filter((e) => (e.anomalyScore ?? 0) >= 0.5)
    .sort((a, b) => (b.anomalyScore ?? 0) - (a.anomalyScore ?? 0))
    .slice(0, 8);

  return (
    <div>
      <PageIntro
        title="Threat Intelligence & Predictive ML"
        description="Combines Isolation Forest outlier detection, Random Forest classification, and historical pattern analysis. Anomaly scores indicate relative isolation distance — they are NOT calibrated attack probabilities."
      />

      <div className="rounded-md border border-[#243656] bg-[#0c1424] px-4 py-3 text-xs text-slate-300 mb-6">
        Runtime substitution notice: In-process TypeScript Random Forest &amp; Isolation Forest ensembles are executed on the Node.js backend because Python scikit-learn is unavailable in this container.
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-6">
        <MetricBlock
          label="Random Forest F1"
          value={evaluation ? `${Math.round(evaluation.randomForest.f1 * 100)}%` : '—'}
          hint={evaluation ? `${evaluation.randomForest.trees} trees · ${evaluation.testCount} held-out` : 'Not evaluated'}
          tone="accent"
        />
        <MetricBlock
          label="ISO Forest Flagged"
          value={evaluation ? evaluation.isolationForest.flaggedCount : highAnomalyEvents.length}
          hint={evaluation ? `Threshold ${evaluation.isolationForest.threshold}` : 'Anomaly score >= 0.56'}
          tone="warning"
        />
        <MetricBlock
          label="Malicious Mean Score"
          value={evaluation ? evaluation.isolationForest.avgScoreMalicious.toFixed(3) : '—'}
          hint="Isolation score (0–1)"
        />
        <MetricBlock
          label="Benign Mean Score"
          value={evaluation ? evaluation.isolationForest.avgScoreBenign.toFixed(3) : '—'}
          hint={evaluation ? `Separation gap +${evaluation.isolationForest.separationGap}` : 'Pending run'}
          tone="safe"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-6">
        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
          <SectionHeading
            title="Random Forest Feature Importances"
            meta="Contribution to Gini impurity reduction on synthetic training split"
          />
          <div className="h-[260px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={evaluation?.randomForest.featureImportances ?? []}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" horizontal={false} />
                <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis type="category" dataKey="feature" stroke="#94a3b8" tick={{ fontSize: 11 }} width={145} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }} />
                <Bar dataKey="importance" name="Importance" fill="#38bdf8" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
          <SectionHeading
            title="Early-Warning Risk Forecasts"
            meta="Pattern-based forward horizon with explicit uncertainty"
          />
          <div className="space-y-3 max-h-[260px] overflow-y-auto pr-1">
            {incidents.map((inc) => (
              <div key={inc.id} className="border-b border-[#15223a] pb-3 last:border-b-0">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-sky-300">{inc.id}</span>
                  <span className={`font-semibold ${severityTextClass(inc.severity)}`}>
                    {inc.severity} · {inc.futureRiskHorizon}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-200 leading-relaxed">{inc.predictiveWarning}</p>
                <div className="mt-1 text-[11px] text-slate-500">
                  Category: {inc.category} · Confidence: {Math.round(inc.confidence * 100)}% (not a certainty claim)
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-hidden">
        <div className="px-4 py-3.5 border-b border-[#1b2a45]">
          <SectionHeading
            title="Highest Isolation Forest Outlier Events"
            meta="Events ranked by unsupervised isolation anomaly score and Random Forest classification"
          />
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1b2a45] text-slate-400">
                <th className="px-4 py-2.5 font-medium">Event ID</th>
                <th className="px-4 py-2.5 font-medium">Type</th>
                <th className="px-4 py-2.5 font-medium">User · Host</th>
                <th className="px-4 py-2.5 font-medium text-right">ISO Score</th>
                <th className="px-4 py-2.5 font-medium">RF Label</th>
                <th className="px-4 py-2.5 font-medium text-right">RF Votes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#15223a]">
              {highAnomalyEvents.map((ev) => (
                <tr key={ev.id} className="hover:bg-[#111c32]">
                  <td className="px-4 py-2.5 font-mono text-sky-300">{ev.id}</td>
                  <td className="px-4 py-2.5 text-slate-200">{ev.eventType.replace(/_/g, ' ')}</td>
                  <td className="px-4 py-2.5 text-slate-300">{ev.userId} · {ev.hostname}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-amber-300">
                    {(ev.anomalyScore ?? 0).toFixed(3)}
                  </td>
                  <td className={`px-4 py-2.5 font-medium ${ev.mlPredictedLabel === 'malicious' ? 'text-red-400' : 'text-emerald-400'}`}>
                    {ev.mlPredictedLabel ?? '—'}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-300">
                    {ev.mlConfidence !== undefined ? `${Math.round(ev.mlConfidence * 100)}%` : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function HindsightMemoryPage({
  memories,
  incidents,
  onSaveMemory,
}: {
  memories: HistoricalMemoryRecord[];
  incidents: IncidentRecord[];
  onSaveMemory: (payload: {
    incidentId: string;
    verifiedOutcome: HistoricalMemoryRecord['verifiedOutcome'];
    actualResponse: string;
    lessonsLearned: string;
    wasInitialAssumptionWrong?: boolean;
    incorrectAssumptionNote?: string;
  }) => Promise<void>;
}) {
  const [incidentId, setIncidentId] = useState(incidents[0]?.id ?? '');
  const [outcome, setOutcome] = useState<HistoricalMemoryRecord['verifiedOutcome']>('Confirmed Threat — Contained');
  const [actualResponse, setActualResponse] = useState('Restricted export access and required step-up MFA.');
  const [lessons, setLessons] = useState('');
  const [wrongAssumption, setWrongAssumption] = useState(false);
  const [assumptionNote, setAssumptionNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const wrongCount = memories.filter((m) => m.wasInitialAssumptionWrong).length;
  const containedCount = memories.filter((m) => m.verifiedOutcome === 'Confirmed Threat — Contained').length;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!incidentId || lessons.trim().length < 5) {
      setFormError('Select an incident and enter verified lessons learned (at least 5 characters).');
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      await onSaveMemory({
        incidentId,
        verifiedOutcome: outcome,
        actualResponse,
        lessonsLearned: lessons.trim(),
        wasInitialAssumptionWrong: wrongAssumption,
        incorrectAssumptionNote: wrongAssumption ? assumptionNote.trim() : undefined,
      });
      setLessons('');
      setAssumptionNote('');
      setWrongAssumption(false);
    } catch (err: unknown) {
      setFormError(err instanceof Error ? err.message : 'Failed to save verified lesson.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <PageIntro
        title="Hindsight Memory & Adaptive Learning"
        description="Persistent memory storing ONLY analyst-verified incident outcomes and lessons learned. Unverified AI conclusions are never treated as verified memory or automatically used to retrain ML models."
      />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-6">
        <MetricBlock label="Total Verified Incidents" value={memories.length} hint="Stored in persistent memory" tone="accent" />
        <MetricBlock label="Contained Threats" value={containedCount} hint="Verified true-positive playbooks" tone="safe" />
        <MetricBlock label="Corrected Assumptions" value={wrongCount} hint="False positives or rule refinements" tone="warning" />
        <MetricBlock label="Retrieval Engine" value="Overlap" hint="Keyword & category match (local)" />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 space-y-4">
          {memories.map((mem) => (
            <div key={mem.id} className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-slate-400">
                  {mem.id} · {mem.category} · Risk {mem.riskScore}/100
                </div>
                <span className={mem.verifiedOutcome.includes('Benign') ? 'text-emerald-400 font-medium' : 'text-amber-300 font-medium'}>
                  {mem.verifiedOutcome}
                </span>
              </div>
              <h3 className="text-sm font-semibold text-slate-100">{mem.title}</h3>
              <p className="text-slate-300 leading-relaxed"><span className="text-slate-400">Root Cause:</span> {mem.rootCause}</p>
              <p className="text-slate-300 leading-relaxed"><span className="text-slate-400">Actual Response:</span> {mem.actualResponse}</p>
              <p className="text-sky-200 leading-relaxed"><span className="text-sky-400 font-medium">Verified Lesson:</span> {mem.lessonsLearned}</p>
              {mem.wasInitialAssumptionWrong && mem.incorrectAssumptionNote && (
                <p className="text-amber-300 leading-relaxed">
                  Incorrect initial assumption recorded: {mem.incorrectAssumptionNote}
                </p>
              )}
              <div className="text-[11px] font-mono text-slate-500 pt-1">
                Verified by {mem.verifiedByAnalyst} · {formatShortTime(mem.recordedAt)}
              </div>
            </div>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 h-fit space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Verify &amp; Store Lesson</h2>
            <p className="text-xs text-slate-400 mt-0.5">Promote a human-verified outcome into Hindsight Memory for future investigations.</p>
          </div>

          <label className="block text-xs">
            <span className="text-slate-300 block mb-1">Incident</span>
            <select
              value={incidentId}
              onChange={(e) => setIncidentId(e.target.value)}
              className="w-full rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs text-slate-100"
            >
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>{inc.id} · {inc.title.slice(0, 40)}</option>
              ))}
            </select>
          </label>

          <label className="block text-xs">
            <span className="text-slate-300 block mb-1">Verified Outcome</span>
            <select
              value={outcome}
              onChange={(e) => setOutcome(e.target.value as HistoricalMemoryRecord['verifiedOutcome'])}
              className="w-full rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs text-slate-100"
            >
              <option value="Confirmed Threat — Contained">Confirmed Threat — Contained</option>
              <option value="False Positive — Benign Activity">False Positive — Benign Activity</option>
              <option value="Inconclusive — Monitoring">Inconclusive — Monitoring</option>
              <option value="Escalated">Escalated</option>
            </select>
          </label>

          <label className="block text-xs">
            <span className="text-slate-300 block mb-1">Actual Response Taken</span>
            <input
              type="text"
              value={actualResponse}
              onChange={(e) => setActualResponse(e.target.value)}
              className="w-full rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs text-slate-100"
            />
          </label>

          <label className="block text-xs">
            <span className="text-slate-300 block mb-1">Verified Lessons Learned</span>
            <textarea
              rows={3}
              value={lessons}
              onChange={(e) => setLessons(e.target.value)}
              placeholder="Summarize what future investigations should check earlier…"
              className="w-full rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
            />
          </label>

          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={wrongAssumption}
              onChange={(e) => setWrongAssumption(e.target.checked)}
              className="rounded border-[#243656]"
            />
            Initial automated assumption was incorrect
          </label>

          {wrongAssumption && (
            <input
              type="text"
              value={assumptionNote}
              onChange={(e) => setAssumptionNote(e.target.value)}
              placeholder="Briefly describe the incorrect assumption…"
              className="w-full rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
            />
          )}

          {formError && <p className="text-xs text-red-400">{formError}</p>}

          <button
            type="submit"
            disabled={saving}
            className="w-full rounded-md bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
          >
            {saving ? 'Saving Verified Lesson…' : 'Save to Hindsight Memory'}
          </button>
        </form>
      </div>
    </div>
  );
}
