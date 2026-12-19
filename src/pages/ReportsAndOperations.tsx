import { Download, Printer, Upload } from 'lucide-react';
import { useState } from 'react';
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
import type {
  AppSettings,
  AuditLogRecord,
  DataSourceRecord,
  EvaluationMetrics,
  IncidentRecord,
  IncidentReport,
} from '../../shared/types.ts';
import type { ScenarioMeta } from '../lib/api.ts';
import {
  EmptyNotice,
  IncidentSelector,
  MetricBlock,
  PageIntro,
  SectionHeading,
  formatShortTime,
  severityTextClass,
} from '../components/ui.tsx';

export function IncidentReportsPage({
  incidents,
  reports,
  selectedIncidentId,
  onSelectIncident,
  onGenerateReport,
}: {
  incidents: IncidentRecord[];
  reports: IncidentReport[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
  onGenerateReport: (incidentId: string) => Promise<void>;
}) {
  const effectiveId = selectedIncidentId === 'All' ? incidents[0]?.id ?? '' : selectedIncidentId;
  const [selectedReportId, setSelectedReportId] = useState(reports[0]?.id ?? '');
  const [generating, setGenerating] = useState(false);

  const activeReport =
    reports.find((r) => r.id === selectedReportId) ??
    reports.find((r) => r.incidentId === effectiveId) ??
    reports[0];

  const handleGenerate = async () => {
    if (!effectiveId) return;
    setGenerating(true);
    try {
      await onGenerateReport(effectiveId);
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div>
      <PageIntro
        title="Automated Incident Reports"
        description="Structured, evidence-bound incident reports built strictly from persisted records. Export as CSV or print directly to PDF."
        actions={
          <div className="flex flex-wrap items-center gap-2 no-print">
            {incidents.length > 0 && (
              <IncidentSelector incidents={incidents} selectedId={effectiveId} onSelect={onSelectIncident} />
            )}
            <button
              type="button"
              onClick={handleGenerate}
              disabled={generating || !effectiveId}
              className="rounded-md bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 whitespace-nowrap"
            >
              {generating ? 'Generating…' : 'Generate Report'}
            </button>
          </div>
        }
      />

      {reports.length === 0 || !activeReport ? (
        <EmptyNotice
          title="No incident reports generated yet"
          description="Select an incident above and click Generate Report to build a complete downloadable report."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-4 gap-5">
          <div className="space-y-2 no-print">
            <div className="text-xs font-medium text-slate-400 mb-2">Stored Reports ({reports.length})</div>
            {reports.map((r) => (
              <button
                key={r.id}
                type="button"
                onClick={() => setSelectedReportId(r.id)}
                className={`w-full rounded-md border p-3 text-left text-xs transition-colors ${
                  activeReport.id === r.id
                    ? 'border-sky-400 bg-sky-500/10 text-slate-100'
                    : 'border-[#1b2a45] bg-[#0c1424] text-slate-300 hover:bg-[#111c32]'
                }`}
              >
                <div className="font-mono text-[11px] text-sky-300">{r.id}</div>
                <div className="font-medium mt-0.5 line-clamp-2">{r.title}</div>
                <div className="text-[11px] text-slate-500 mt-1">
                  {r.incidentId} · {r.severity} · {r.riskScore}/100
                </div>
              </button>
            ))}
          </div>

          <div className="xl:col-span-3 rounded-lg bg-[#0c1424] border border-[#1b2a45] p-6 space-y-5 print-report-sheet">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#1b2a45] pb-4">
              <div>
                <div className="font-mono text-xs text-slate-400">
                  {activeReport.id} · Incident {activeReport.incidentId} · Generated {formatShortTime(activeReport.generatedAt)}
                </div>
                <h2 className="mt-1 text-lg font-semibold text-slate-100">{activeReport.title}</h2>
                <div className="mt-1 text-xs text-slate-400">
                  {activeReport.category} · <span className={severityTextClass(activeReport.severity)}>Severity {activeReport.severity} ({activeReport.riskScore}/100)</span> · Confidence {Math.round(activeReport.modelConfidence * 100)}%
                </div>
              </div>
              <div className="flex items-center gap-2 no-print">
                <a
                  href={`/api/reports/${encodeURIComponent(activeReport.id)}/csv`}
                  download
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#26395c] bg-[#111c32] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#162440] whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download CSV
                </a>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#26395c] bg-[#111c32] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#162440] whitespace-nowrap"
                >
                  <Printer className="h-3.5 w-3.5" />
                  Print / Save PDF
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div>
                <div className="font-semibold text-slate-200 mb-1">1. Incident Overview</div>
                <p className="text-slate-300 leading-relaxed">{activeReport.summary}</p>
              </div>
              <div>
                <div className="font-semibold text-slate-200 mb-1">2. Possible Root Cause</div>
                <p className="text-slate-300 leading-relaxed">{activeReport.possibleRootCause}</p>
              </div>
              <div>
                <div className="font-semibold text-slate-200 mb-1">3. Affected Users &amp; Assets</div>
                <p className="text-slate-300">Users: {activeReport.affectedUsers.join(', ')}</p>
                <p className="text-slate-300 font-mono text-[11px] mt-0.5">Hosts: {activeReport.affectedAssets.join(', ')}</p>
              </div>
              <div>
                <div className="font-semibold text-slate-200 mb-1">4. Approval &amp; Outcome</div>
                <p className="text-slate-300">Human Approval: {activeReport.humanApprovalStatus}</p>
                <p className="text-slate-300 mt-0.5">Outcome: {activeReport.finalOutcome}</p>
              </div>
            </div>

            <div className="border-t border-[#1b2a45] pt-4 text-xs">
              <div className="font-semibold text-slate-200 mb-2">5. Multi-Agent Investigation Findings</div>
              <div className="space-y-1.5">
                {activeReport.agentFindings.map((af) => (
                  <div key={af.agentName} className="flex flex-col sm:flex-row sm:gap-3">
                    <span className="sm:w-48 shrink-0 font-medium text-sky-300">{af.agentName}</span>
                    <span className="text-slate-300">{af.conclusion}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 border-t border-[#1b2a45] pt-4 text-xs">
              <div>
                <div className="font-semibold text-slate-200 mb-1">6. Predictive Risk Information</div>
                <p className="text-slate-300 leading-relaxed">{activeReport.predictiveRiskInfo}</p>
              </div>
              <div>
                <div className="font-semibold text-slate-200 mb-1">7. Recommended Actions (Simulated)</div>
                <ul className="list-disc list-inside space-y-1 text-slate-300">
                  {activeReport.recommendedActions.map((act, idx) => (
                    <li key={idx}>{act}</li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="border-t border-[#1b2a45] pt-4 text-xs">
              <div className="font-semibold text-slate-200 mb-1">8. Lessons Learned &amp; Limitations</div>
              <p className="text-sky-200 mb-2">{activeReport.lessonsLearned}</p>
              <ul className="list-disc list-inside text-[11px] text-slate-400 space-y-0.5">
                {activeReport.limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function DataSourcesPage({
  dataSources,
  scenarios,
  onUploadLogs,
  onLoadScenario,
}: {
  dataSources: DataSourceRecord[];
  scenarios: ScenarioMeta[];
  onUploadLogs: (payload: { fileName: string; format: 'csv' | 'json'; content: string; synthetic?: boolean }) => Promise<void>;
  onLoadScenario: (key: string) => Promise<void>;
}) {
  const [format, setFormat] = useState<'csv' | 'json'>('csv');
  const [fileName, setFileName] = useState('custom_security_logs.csv');
  const [content, setContent] = useState(
    'timestamp,eventType,userId,sourceIp,deviceId,hostname,country,bytesTransferred,authResult,description\n' +
      '2026-12-19T02:10:00Z,login_failed,a.sharma,198.51.100.45,DEV-UNK-501,auth-gw-01.corp.internal,RU,4800,failure,Repeated failed sign-in outside business hours\n' +
      '2026-12-19T02:11:00Z,login_failed,a.sharma,198.51.100.45,DEV-UNK-501,auth-gw-01.corp.internal,RU,4900,failure,Second failed sign-in attempt\n' +
      '2026-12-19T02:12:00Z,login_failed,a.sharma,198.51.100.45,DEV-UNK-501,auth-gw-01.corp.internal,RU,4700,failure,Third failed sign-in attempt\n' +
      '2026-12-19T02:14:00Z,login_success,a.sharma,198.51.100.45,DEV-UNK-501,auth-gw-01.corp.internal,RU,12000,success,Successful sign-in after repeated failures\n' +
      '2026-12-19T02:18:00Z,data_export,a.sharma,198.51.100.45,DEV-UNK-501,fin-db-01.corp.internal,RU,420000000,success,Large finance export to external endpoint',
  );
  const [busy, setBusy] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const ext = file.name.toLowerCase().endsWith('.json') ? 'json' : file.name.toLowerCase().endsWith('.csv') ? 'csv' : null;
    if (!ext) {
      setUploadError('Unsupported file format. Upload a .csv or .json security log file.');
      return;
    }
    setUploadError(null);
    setFormat(ext);
    setFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      setContent(typeof reader.result === 'string' ? reader.result : '');
    };
    reader.readAsText(file);
  };

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setUploadError(null);
    try {
      await onUploadLogs({ fileName, format, content, synthetic: false });
    } catch (err: unknown) {
      setUploadError(err instanceof Error ? err.message : 'Upload failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <PageIntro
        title="Data Sources & Log Ingestion"
        description="Upload validated CSV or JSON security logs or load clearly labelled synthetic scenarios. Missing fields, invalid timestamps, and prompt-like strings inside logs are safely detected and flagged."
      />

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 mb-6">
        <form onSubmit={handleIngest} className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 space-y-4">
          <SectionHeading title="Upload CSV / JSON Security Logs" meta="Runs validation, sanitization, ML scoring, and the 9-agent pipeline" />

          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-2 rounded-md border border-[#26395c] bg-[#111c32] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-[#162440] cursor-pointer">
              <Upload className="h-3.5 w-3.5" />
              Choose File (.csv / .json)
              <input type="file" accept=".csv,.json,text/csv,application/json" onChange={handleFileChange} className="sr-only" />
            </label>
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as 'csv' | 'json')}
              className="rounded-md border border-[#243656] bg-[#080f1c] px-2.5 py-2 text-xs text-slate-100"
            >
              <option value="csv">CSV Format</option>
              <option value="json">JSON Format</option>
            </select>
            <input
              type="text"
              value={fileName}
              onChange={(e) => setFileName(e.target.value)}
              className="flex-1 min-w-[160px] rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs font-mono text-slate-100"
            />
          </div>

          <textarea
            rows={8}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            className="w-full rounded-md border border-[#243656] bg-[#080f1c] p-3 text-xs font-mono text-slate-200 focus:outline-none focus:border-sky-400"
          />

          {uploadError && (
            <div className="rounded-md border border-red-400/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {uploadError}
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="rounded-md bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
          >
            {busy ? 'Ingesting & Analyzing…' : 'Validate, Ingest & Run 9 Agents'}
          </button>
        </form>

        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 space-y-3">
          <SectionHeading title="Synthetic Scenario Library" meta="Clearly labelled synthetic logs — no live attack payloads" />
          {scenarios.map((sc) => (
            <div key={sc.key} className="rounded-md border border-[#1b2a45] bg-[#080f1c] p-3.5 flex items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-slate-100">{sc.label}</div>
                <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{sc.description}</p>
                <div className="text-[10px] font-mono text-slate-500 mt-1">{sc.eventCount} synthetic events</div>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => onLoadScenario(sc.key)}
                className="rounded-md border border-[#26395c] bg-[#111c32] px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-[#162440] disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                Load Scenario
              </button>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-[#1b2a45] text-slate-400">
              <th className="px-4 py-2.5 font-medium">Source</th>
              <th className="px-4 py-2.5 font-medium">Type</th>
              <th className="px-4 py-2.5 font-medium text-right">Accepted / Total</th>
              <th className="px-4 py-2.5 font-medium">Warnings</th>
              <th className="px-4 py-2.5 font-medium">Ingested</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#15223a]">
            {dataSources.map((ds) => (
              <tr key={ds.id} className="hover:bg-[#111c32]">
                <td className="px-4 py-3">
                  <div className="font-medium text-slate-100">{ds.name}</div>
                  <div className="text-[11px] font-mono text-slate-500">{ds.id} {ds.synthetic ? '· Synthetic' : '· Uploaded'}</div>
                </td>
                <td className="px-4 py-3 text-slate-300">{ds.type}</td>
                <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-200">
                  {ds.acceptedRows} / {ds.totalRows}
                  {ds.rejectedRows > 0 && <span className="text-amber-300 ml-1">({ds.rejectedRows} rej)</span>}
                </td>
                <td className="px-4 py-3 text-amber-300 max-w-sm text-[11px]">
                  {ds.warnings.length > 0 ? ds.warnings[0] : <span className="text-emerald-400">None</span>}
                </td>
                <td className="px-4 py-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">{formatShortTime(ds.ingestedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function TestingEvaluationPage({
  evaluation,
  onRunEvaluation,
}: {
  evaluation: EvaluationMetrics | null;
  onRunEvaluation: () => Promise<void>;
}) {
  const [running, setRunning] = useState(false);

  const handleRun = async () => {
    setRunning(true);
    try {
      await onRunEvaluation();
    } finally {
      setRunning(false);
    }
  };

  const chartData = evaluation
    ? [
        {
          metric: 'Precision',
          Baseline: Math.round(evaluation.baseline.precision * 100),
          Verified: Math.round(evaluation.verifiedPipeline.precision * 100),
          RandomForest: Math.round(evaluation.randomForest.precision * 100),
        },
        {
          metric: 'Recall',
          Baseline: Math.round(evaluation.baseline.recall * 100),
          Verified: Math.round(evaluation.verifiedPipeline.recall * 100),
          RandomForest: Math.round(evaluation.randomForest.recall * 100),
        },
        {
          metric: 'F1-Score',
          Baseline: Math.round(evaluation.baseline.f1 * 100),
          Verified: Math.round(evaluation.verifiedPipeline.f1 * 100),
          RandomForest: Math.round(evaluation.randomForest.f1 * 100),
        },
        {
          metric: 'False Pos. Rate',
          Baseline: Math.round(evaluation.baseline.fpr * 100),
          Verified: Math.round(evaluation.verifiedPipeline.fpr * 100),
          RandomForest: Math.round(evaluation.randomForest.fpr * 100),
        },
      ]
    : [];

  return (
    <div>
      <PageIntro
        title="Testing and Performance Evaluation"
        description="Real metrics calculated live against a deterministic 60/40 held-out labelled benchmark split. Compares the detection-only baseline, AEGIS verification pipeline, and in-process Random Forest classifier."
        actions={
          <button
            type="button"
            onClick={handleRun}
            disabled={running}
            className="rounded-md bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 whitespace-nowrap"
          >
            {running ? 'Evaluating…' : 'Re-Run Evaluation Suite'}
          </button>
        }
      />

      {!evaluation ? (
        <EmptyNotice
          title="No evaluation results yet"
          description="Click Re-Run Evaluation Suite to compute real precision, recall, F1, and false-positive metrics."
        />
      ) : (
        <div className="space-y-6">
          <div className="rounded-md border border-[#243656] bg-[#0c1424] px-4 py-3 text-xs text-slate-300">
            {evaluation.datasetDescription} Last run: <span className="font-mono">{formatShortTime(evaluation.evaluatedAt)}</span>.
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <MetricBlock label="Baseline F1" value={`${Math.round(evaluation.baseline.f1 * 100)}%`} hint={`FPR ${Math.round(evaluation.baseline.fpr * 100)}%`} tone="warning" />
            <MetricBlock label="AEGIS Verified F1" value={`${Math.round(evaluation.verifiedPipeline.f1 * 100)}%`} hint={`FPR ${Math.round(evaluation.verifiedPipeline.fpr * 100)}%`} tone="safe" />
            <MetricBlock label="Random Forest F1" value={`${Math.round(evaluation.randomForest.f1 * 100)}%`} hint={`Acc ${Math.round(evaluation.randomForest.accuracy * 100)}%`} tone="accent" />
            <MetricBlock label="Simulation Consistency" value={`${Math.round(evaluation.additionalMetrics.simulationRuleConsistency * 100)}%`} hint={`Timeline ${Math.round(evaluation.additionalMetrics.timelineOrderingAccuracy * 100)}% valid`} />
          </div>

          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4">
            <SectionHeading title="Baseline vs Verified Pipeline vs Random Forest (%)" meta="Held-out test split performance" />
            <div className="h-[260px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1b2a45" vertical={false} />
                  <XAxis dataKey="metric" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 11 }} domain={[0, 100]} />
                  <Tooltip contentStyle={{ backgroundColor: '#0c1424', border: '1px solid #26395c', fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="Baseline" name="Detection-Only Baseline" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Verified" name="AEGIS Verified Pipeline" fill="#34d399" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="RandomForest" name="Random Forest (TS)" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1b2a45] text-slate-400">
                  <th className="px-4 py-2.5 font-medium">Workflow / Model</th>
                  <th className="px-4 py-2.5 font-medium text-right">TP / FP / TN / FN</th>
                  <th className="px-4 py-2.5 font-medium text-right">Precision</th>
                  <th className="px-4 py-2.5 font-medium text-right">Recall</th>
                  <th className="px-4 py-2.5 font-medium text-right">F1</th>
                  <th className="px-4 py-2.5 font-medium text-right">FPR</th>
                  <th className="px-4 py-2.5 font-medium text-right">FNR</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15223a] font-mono tabular-nums">
                {[evaluation.baseline, evaluation.verifiedPipeline, { name: evaluation.randomForest.modelType, ...evaluation.randomForest }].map((row) => (
                  <tr key={row.name}>
                    <td className="px-4 py-3 font-sans font-medium text-slate-100">{row.name}</td>
                    <td className="px-4 py-3 text-right text-slate-300">{row.tp} / {row.fp} / {row.tn} / {row.fn}</td>
                    <td className="px-4 py-3 text-right text-sky-300">{(row.precision * 100).toFixed(1)}%</td>
                    <td className="px-4 py-3 text-right text-slate-200">{(row.recall * 100).toFixed(1)}%</td>
                    <td className="px-4 py-3 text-right text-emerald-400">{(row.f1 * 100).toFixed(1)}%</td>
                    <td className="px-4 py-3 text-right text-amber-300">{(row.fpr * 100).toFixed(1)}%</td>
                    <td className="px-4 py-3 text-right text-slate-400">{(row.fnr * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4 text-xs space-y-1.5">
            <div className="font-semibold text-slate-200">Documented Limitations</div>
            <ul className="list-disc list-inside text-slate-400 space-y-1">
              {evaluation.limitations.map((l, i) => (
                <li key={i}>{l}</li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

export function SettingsAndAuditPage({
  settings,
  auditLogs,
  geminiConfigured,
  onSaveSettings,
  onResetWorkspace,
}: {
  settings: AppSettings;
  auditLogs: AuditLogRecord[];
  geminiConfigured: boolean;
  onSaveSettings: (payload: Partial<AppSettings>) => Promise<void>;
  onResetWorkspace: () => Promise<void>;
}) {
  const [displayName, setDisplayName] = useState(settings.analystDisplayName);
  const [escalationThreshold, setEscalationThreshold] = useState(settings.escalationConfidenceThreshold);
  const [saving, setSaving] = useState(false);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSaveSettings({
        analystDisplayName: displayName,
        escalationConfidenceThreshold: escalationThreshold,
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <PageIntro
        title="Settings & Audit Logs"
        description="Configure analyst thresholds, review honest architecture substitutions, and inspect the complete audit log of actions and human decisions."
      />

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 mb-6">
        <form onSubmit={handleSave} className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 space-y-4">
          <SectionHeading title="Analyst & Workflow Settings" />
          <label className="block text-xs">
            <span className="text-slate-300 block mb-1">Analyst Display Name</span>
            <input
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full rounded-md border border-[#243656] bg-[#080f1c] px-3 py-2 text-xs text-slate-100"
            />
          </label>
          <label className="block text-xs">
            <span className="text-slate-300 block mb-1">
              Human Review Confidence Threshold ({Math.round(escalationThreshold * 100)}%)
            </span>
            <input
              type="range"
              min={0.35}
              max={0.85}
              step={0.05}
              value={escalationThreshold}
              onChange={(e) => setEscalationThreshold(Number(e.target.value))}
              className="w-full accent-sky-400"
            />
          </label>
          <div className="flex items-center gap-2 pt-2">
            <button
              type="submit"
              disabled={saving}
              className="rounded-md bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
            >
              {saving ? 'Saving…' : 'Save Settings'}
            </button>
            <button
              type="button"
              onClick={onResetWorkspace}
              className="rounded-md border border-[#26395c] bg-[#111c32] px-3 py-2 text-xs font-medium text-slate-300 hover:bg-[#162440]"
            >
              Reset Demo Workspace
            </button>
          </div>
        </form>

        <div className="xl:col-span-2 rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5 text-xs space-y-2.5">
          <SectionHeading title="Runtime Configuration & Architecture Notes" />
          <div className="flex flex-col sm:flex-row sm:justify-between border-b border-[#15223a] pb-2">
            <span className="text-slate-400">Operating Mode</span>
            <span className="text-slate-100">{settings.deploymentMode}</span>
          </div>
          <div className="flex flex-col sm:flex-row sm:justify-between border-b border-[#15223a] pb-2">
            <span className="text-slate-400">Server-Side Gemini API</span>
            <span className={geminiConfigured ? 'text-emerald-400 font-medium' : 'text-amber-300 font-medium'}>
              {geminiConfigured ? 'Configured via GEMINI_API_KEY' : 'Not configured (rule/ML engine active)'}
            </span>
          </div>
          <div className="flex flex-col sm:flex-row sm:justify-between border-b border-[#15223a] pb-2">
            <span className="text-slate-400">ML Runtime</span>
            <span className="text-slate-200 max-w-md sm:text-right">{settings.mlRuntimeNote}</span>
          </div>
          <div className="flex flex-col sm:flex-row sm:justify-between">
            <span className="text-slate-400">Persistence Store</span>
            <span className="text-slate-200 font-mono">data/aegis-db.json (atomic server file)</span>
          </div>
        </div>
      </div>

      <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-x-auto">
        <div className="px-4 py-3.5 border-b border-[#1b2a45]">
          <SectionHeading title="Audit Logs" meta={`${auditLogs.length} recorded actions`} />
        </div>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-[#1b2a45] text-slate-400">
              <th className="px-4 py-2.5 font-medium">Timestamp</th>
              <th className="px-4 py-2.5 font-medium">Actor</th>
              <th className="px-4 py-2.5 font-medium">Action</th>
              <th className="px-4 py-2.5 font-medium">Entity</th>
              <th className="px-4 py-2.5 font-medium">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#15223a]">
            {auditLogs.slice(0, 60).map((log) => (
              <tr key={log.id} className="hover:bg-[#111c32]">
                <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400 whitespace-nowrap">{formatShortTime(log.timestamp)}</td>
                <td className="px-4 py-2.5 text-slate-200 whitespace-nowrap">{log.actor}</td>
                <td className="px-4 py-2.5 font-mono text-[11px] text-sky-300 whitespace-nowrap">{log.action}</td>
                <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400 whitespace-nowrap">{log.entityType} · {log.entityId}</td>
                <td className="px-4 py-2.5 text-slate-300">{log.details}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
