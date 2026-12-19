import { useMemo, useState } from 'react';
import { Check, Search, X } from 'lucide-react';
import type { AlertRecord, SecurityEvent } from '../../shared/types.ts';
import {
  EmptyNotice,
  PageIntro,
  formatBytes,
  formatShortTime,
  outcomeTextClass,
  severityTextClass,
} from '../components/ui.tsx';

export function ThreatDetectionPage({
  alerts,
  events,
  onOpenIncident,
}: {
  alerts: AlertRecord[];
  events: SecurityEvent[];
  onOpenIncident: (incidentId: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [sevFilter, setSevFilter] = useState<string>('All');
  const [tab, setTab] = useState<'alerts' | 'events'>('alerts');

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (sevFilter !== 'All' && a.severity !== sevFilter) return false;
      if (!query.trim()) return true;
      const q = query.toLowerCase();
      return (
        a.id.toLowerCase().includes(q) ||
        a.title.toLowerCase().includes(q) ||
        a.affectedUser.toLowerCase().includes(q) ||
        a.affectedHost.toLowerCase().includes(q) ||
        a.sourceIp.toLowerCase().includes(q)
      );
    });
  }, [alerts, query, sevFilter]);

  const filteredEvents = useMemo(() => {
    return events.filter((e) => {
      if (!query.trim()) return true;
      const q = query.toLowerCase();
      return (
        e.id.toLowerCase().includes(q) ||
        e.userId.toLowerCase().includes(q) ||
        e.eventType.toLowerCase().includes(q) ||
        e.hostname.toLowerCase().includes(q) ||
        e.sourceIp.toLowerCase().includes(q)
      );
    });
  }, [events, query]);

  return (
    <div>
      <PageIntro
        title="Threat Detection"
        description="Deterministic security detection rules paired with Isolation Forest anomaly scores. Review generated alerts alongside underlying uploaded or synthetic security events."
      />

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
        <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-[#0c1424] border border-[#1b2a45] self-start">
          <button
            type="button"
            onClick={() => setTab('alerts')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'alerts' ? 'bg-sky-500/20 text-sky-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Prioritized Alerts ({alerts.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('events')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'events' ? 'bg-sky-500/20 text-sky-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Security Events ({events.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search user, IP, host, ID…"
              className="rounded-md border border-[#243656] bg-[#0c1424] pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400 w-56"
            />
          </div>
          {tab === 'alerts' && (
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="rounded-md border border-[#243656] bg-[#0c1424] px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-sky-400"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          )}
        </div>
      </div>

      {tab === 'alerts' ? (
        filteredAlerts.length === 0 ? (
          <EmptyNotice
            title="No alerts match current filter"
            description="Adjust your search query or upload new security logs from Data Sources."
          />
        ) : (
          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1b2a45] text-slate-400">
                  <th className="px-4 py-2.5 font-medium">Alert / Rule</th>
                  <th className="px-4 py-2.5 font-medium">User · Host</th>
                  <th className="px-4 py-2.5 font-medium">Verification</th>
                  <th className="px-4 py-2.5 font-medium text-right">Risk</th>
                  <th className="px-4 py-2.5 font-medium text-right">Conf.</th>
                  <th className="px-4 py-2.5 font-medium">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15223a]">
                {filteredAlerts.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => a.incidentId && onOpenIncident(a.incidentId)}
                    className="hover:bg-[#111c32] cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-100">{a.title}</div>
                      <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                        {a.id} · {a.ruleId} · {a.eventIds.join(', ')}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="text-slate-200">{a.affectedUser}</div>
                      <div className="text-[11px] text-slate-400 font-mono">{a.affectedHost} · {a.sourceIp}</div>
                    </td>
                    <td className={`px-4 py-3 font-medium whitespace-nowrap ${outcomeTextClass(a.verificationOutcome)}`}>
                      {a.verificationOutcome}
                    </td>
                    <td className={`px-4 py-3 text-right font-mono tabular-nums font-semibold whitespace-nowrap ${severityTextClass(a.severity)}`}>
                      {a.riskScore} · {a.severity}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-300">
                      {Math.round(a.confidence * 100)}%
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {formatShortTime(a.detectedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : (
        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1b2a45] text-slate-400">
                <th className="px-4 py-2.5 font-medium">Event ID / Type</th>
                <th className="px-4 py-2.5 font-medium">User · Device</th>
                <th className="px-4 py-2.5 font-medium">Source IP · Host</th>
                <th className="px-4 py-2.5 font-medium text-right">Volume</th>
                <th className="px-4 py-2.5 font-medium text-right">ISO Score</th>
                <th className="px-4 py-2.5 font-medium">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#15223a]">
              {filteredEvents.map((ev) => (
                <tr key={ev.id} className="hover:bg-[#111c32] transition-colors">
                  <td className="px-4 py-2.5">
                    <div className="font-mono text-slate-200">{ev.id}</div>
                    <div className="text-[11px] text-slate-400">
                      {ev.eventType.replace(/_/g, ' ')} {ev.synthetic ? '· synthetic' : '· uploaded'}
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="text-slate-200">{ev.userId}</div>
                    <div className="text-[11px] font-mono text-slate-400">{ev.deviceId}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-mono text-slate-200">{ev.sourceIp}</div>
                    <div className="text-[11px] font-mono text-slate-400">{ev.hostname}</div>
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-300">
                    {formatBytes(ev.bytesTransferred)}
                  </td>
                  <td className={`px-4 py-2.5 text-right font-mono tabular-nums ${(ev.anomalyScore ?? 0) >= 0.56 ? 'text-amber-300' : 'text-slate-400'}`}>
                    {ev.anomalyScore !== undefined ? ev.anomalyScore.toFixed(3) : '—'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                    {formatShortTime(ev.timestamp)}
                    {ev.timestampUncertain && <span className="ml-1 text-amber-300">(uncertain)</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function AlertVerificationPage({
  alerts,
  onLabelAlert,
}: {
  alerts: AlertRecord[];
  onLabelAlert: (alertId: string, label: 'True Positive' | 'False Positive' | 'Unlabeled', notes?: string) => Promise<void>;
}) {
  const [filter, setFilter] = useState<'All' | 'Likely Malicious' | 'Likely Benign' | 'Requires Human Review'>('All');
  const [busyId, setBusyId] = useState<string | null>(null);

  const filtered = alerts.filter((a) => filter === 'All' || a.verificationOutcome === filter);

  const handleLabel = async (id: string, label: 'True Positive' | 'False Positive') => {
    setBusyId(id);
    try {
      await onLabelAlert(id, label);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <PageIntro
        title="Alert Verification & False-Positive Reduction"
        description="Every detected alert is cross-checked against supporting and contradictory indicators. Risk severity and model confidence are tracked separately, and analysts can record True Positive or False Positive labels for future evaluation."
      />

      <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0c1424] border border-[#1b2a45] mb-5 w-fit">
        {(['All', 'Likely Malicious', 'Likely Benign', 'Requires Human Review'] as const).map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => setFilter(item)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              filter === item ? 'bg-sky-500/20 text-sky-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {item}
          </button>
        ))}
      </div>

      <div className="space-y-4">
        {filtered.map((alert) => (
          <div key={alert.id} className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5">
            <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 border-b border-[#1b2a45] pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
                  <span>{alert.id}</span>
                  <span aria-hidden="true">·</span>
                  <span>{alert.ruleId}</span>
                  <span aria-hidden="true">·</span>
                  <span className={severityTextClass(alert.severity)}>Risk {alert.riskScore}/100 ({alert.severity})</span>
                  <span aria-hidden="true">·</span>
                  <span>Confidence {Math.round(alert.confidence * 100)}%</span>
                </div>
                <h3 className="mt-1.5 text-base font-semibold text-slate-100">{alert.title}</h3>
                <p className="mt-1 text-xs text-slate-300 leading-relaxed max-w-3xl">{alert.explanation}</p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  disabled={busyId === alert.id}
                  onClick={() => handleLabel(alert.id, 'True Positive')}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    alert.analystLabel === 'True Positive'
                      ? 'border-red-400/50 bg-red-500/20 text-red-300'
                      : 'border-[#26395c] bg-[#111c32] text-slate-200 hover:border-red-400/40'
                  }`}
                >
                  <Check className="h-3.5 w-3.5" />
                  True Positive
                </button>
                <button
                  type="button"
                  disabled={busyId === alert.id}
                  onClick={() => handleLabel(alert.id, 'False Positive')}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    alert.analystLabel === 'False Positive'
                      ? 'border-emerald-400/50 bg-emerald-500/20 text-emerald-300'
                      : 'border-[#26395c] bg-[#111c32] text-slate-200 hover:border-emerald-400/40'
                  }`}
                >
                  <X className="h-3.5 w-3.5" />
                  False Positive
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-5 pt-4 text-xs">
              <div>
                <div className="font-semibold text-slate-200 mb-1.5">Supporting Indicators</div>
                {alert.supportingIndicators.length > 0 ? (
                  <ul className="space-y-1 text-slate-300 list-disc list-inside">
                    {alert.supportingIndicators.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-slate-500">None recorded.</p>
                )}
              </div>

              <div>
                <div className="font-semibold text-slate-200 mb-1.5">Contradictory Evidence</div>
                {alert.contradictoryIndicators.length > 0 ? (
                  <ul className="space-y-1 text-emerald-300 list-disc list-inside">
                    {alert.contradictoryIndicators.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-slate-500">No contradictory benign evidence found.</p>
                )}
              </div>

              <div>
                <div className="font-semibold text-slate-200 mb-1.5">Classification & Alternative Hypothesis</div>
                <div className={`font-semibold ${outcomeTextClass(alert.verificationOutcome)}`}>
                  {alert.verificationOutcome}
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Analyst Label: <span className="text-slate-200">{alert.analystLabel}</span>
                </div>
                {alert.alternativeExplanations.length > 0 && (
                  <p className="text-[11px] text-slate-400 mt-2 leading-relaxed">
                    Alternative: {alert.alternativeExplanations[0]}
                  </p>
                )}
              </div>
            </div>
          </div>
        ))}
        {filtered.length === 0 && (
          <EmptyNotice
            title="No alerts in this verification bucket"
            description="Choose another classification tab or run the demo scenarios to populate verified alerts."
          />
        )}
      </div>
    </div>
  );
}
