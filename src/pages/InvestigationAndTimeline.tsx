import { Sparkles } from 'lucide-react';
import { useMemo, useState } from 'react';
import type {
  EvidenceRecord,
  IncidentRecord,
  TimelineEntry,
} from '../../shared/types.ts';
import type { GeminiBriefResponse } from '../lib/api.ts';
import {
  EmptyNotice,
  IncidentSelector,
  PageIntro,
  SectionHeading,
  formatShortTime,
  outcomeTextClass,
  severityTextClass,
} from '../components/ui.tsx';

export function IncidentInvestigationPage({
  incidents,
  evidenceRecords,
  selectedIncidentId,
  onSelectIncident,
  onGeminiAnalyze,
  geminiConfigured,
}: {
  incidents: IncidentRecord[];
  evidenceRecords: EvidenceRecord[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
  onGeminiAnalyze: (incidentId: string) => Promise<GeminiBriefResponse | null>;
  geminiConfigured: boolean;
}) {
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [brief, setBrief] = useState<GeminiBriefResponse['brief'] | null>(null);

  const activeIncident = incidents.find((i) => i.id === selectedIncidentId) ?? incidents[0];
  const incEvidence = evidenceRecords.filter((e) => e.incidentId === activeIncident?.id);

  const handleRunGemini = async () => {
    if (!activeIncident) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await onGeminiAnalyze(activeIncident.id);
      if (res) setBrief(res.brief);
    } catch (err: unknown) {
      setAiError(err instanceof Error ? err.message : 'Gemini narrative generation failed.');
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div>
      <PageIntro
        title="Incident Investigation & Explainable AI"
        description="Inspect evidence-backed conclusions, supporting and contradictory log excerpts, missing information, and optional server-side Gemini narrative synthesis bound strictly to verified event IDs."
        actions={
          incidents.length > 0 && (
            <IncidentSelector
              incidents={incidents}
              selectedId={activeIncident?.id ?? ''}
              onSelect={(id) => {
                onSelectIncident(id);
                setBrief(null);
                setAiError(null);
              }}
            />
          )
        }
      />

      {!activeIncident ? (
        <EmptyNotice
          title="No incidents selected"
          description="Upload logs or run the AEGIS demo to start investigating correlated incidents."
        />
      ) : (
        <div className="space-y-6">
          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-5">
            <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 border-b border-[#1b2a45] pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span>{activeIncident.id}</span>
                  <span aria-hidden="true">·</span>
                  <span>{activeIncident.category}</span>
                  <span aria-hidden="true">·</span>
                  <span className={severityTextClass(activeIncident.severity)}>
                    Risk {activeIncident.riskScore}/100 ({activeIncident.severity})
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>Confidence {Math.round(activeIncident.confidence * 100)}%</span>
                </div>
                <h2 className="mt-1.5 text-lg font-semibold text-slate-100">{activeIncident.title}</h2>
                <div className="mt-1 text-xs text-slate-400">
                  Affected Users: <span className="text-slate-200">{activeIncident.affectedUsers.join(', ')}</span>
                  {' · '}Hosts: <span className="font-mono text-slate-200">{activeIncident.affectedHosts.join(', ')}</span>
                </div>
              </div>

              <button
                type="button"
                onClick={handleRunGemini}
                disabled={aiLoading}
                className="inline-flex items-center gap-2 rounded-md bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <Sparkles className="h-3.5 w-3.5" />
                {aiLoading ? 'Generating Brief…' : 'Generate Gemini Analysis'}
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-5 pt-4 text-xs">
              <div>
                <div className="text-slate-400 font-medium mb-1">Verification Outcome</div>
                <div className={`text-sm font-semibold ${outcomeTextClass(activeIncident.verificationOutcome)}`}>
                  {activeIncident.verificationOutcome}
                </div>
                <div className="text-slate-400 mt-1">Status: {activeIncident.status}</div>
              </div>
              <div>
                <div className="text-slate-400 font-medium mb-1">Root-Cause Hypothesis</div>
                <p className="text-slate-200 leading-relaxed">{activeIncident.rootCauseHypothesis}</p>
              </div>
              <div>
                <div className="text-slate-400 font-medium mb-1">Missing Information / Uncertainty</div>
                {activeIncident.missingEvidenceNotes.length > 0 ? (
                  <ul className="space-y-1 text-amber-300 list-disc list-inside">
                    {activeIncident.missingEvidenceNotes.map((note, idx) => (
                      <li key={idx}>{note}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-emerald-300">All correlated events contained complete core fields.</p>
                )}
              </div>
            </div>

            {aiError && (
              <div className="mt-4 rounded-md border border-amber-400/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
                {aiError}
              </div>
            )}

            {!geminiConfigured && !brief && !aiError && (
              <div className="mt-4 rounded-md border border-[#243656] bg-[#080f1c] px-4 py-3 text-xs text-slate-400">
                Gemini server key is not currently set in the environment. Deterministic multi-agent analysis above is active and complete; click the button once GEMINI_API_KEY is configured in Settings &gt; Secrets to add a live Gemini narrative.
              </div>
            )}

            {(brief || activeIncident.geminiSummary) && (
              <div className="mt-4 rounded-md border border-sky-400/30 bg-sky-500/5 p-4 text-xs space-y-2">
                <div className="font-semibold text-sky-300">Gemini Evidence-Bound Investigation Brief</div>
                <p className="text-slate-100 leading-relaxed">
                  {brief?.executiveSummary ?? activeIncident.geminiSummary}
                </p>
                {brief && (
                  <>
                    <p className="text-slate-300 leading-relaxed">
                      <span className="text-slate-400">Root Cause Narrative:</span> {brief.rootCauseNarrative}
                    </p>
                    <p className="text-slate-400 font-mono text-[11px]">
                      Cited Event IDs: {brief.citedEventIds.join(', ') || 'None'}
                    </p>
                    <p className="text-slate-400">
                      Uncertainty: {brief.uncertaintyStatement}
                    </p>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Evidence Traceability Table */}
          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-hidden">
            <div className="px-4 py-3.5 border-b border-[#1b2a45]">
              <SectionHeading
                title="Traceable Evidence Records"
                meta="Original sanitized log excerpts linked directly to this incident — untrusted log text is isolated from AI instructions"
              />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1b2a45] text-slate-400">
                    <th className="px-4 py-2.5 font-medium">Event ID</th>
                    <th className="px-4 py-2.5 font-medium">Polarity</th>
                    <th className="px-4 py-2.5 font-medium">Summary</th>
                    <th className="px-4 py-2.5 font-medium">Raw Excerpt</th>
                    <th className="px-4 py-2.5 font-medium">Agent</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#15223a]">
                  {incEvidence.map((ev) => (
                    <tr key={ev.id} className="hover:bg-[#111c32]">
                      <td className="px-4 py-3 font-mono text-sky-300 whitespace-nowrap">{ev.eventId}</td>
                      <td className={`px-4 py-3 font-medium whitespace-nowrap ${ev.polarity === 'Contradictory' ? 'text-emerald-400' : 'text-amber-300'}`}>
                        {ev.polarity}
                      </td>
                      <td className="px-4 py-3 text-slate-200 max-w-xs">{ev.summary}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-400 max-w-md break-all">{ev.excerpt}</td>
                      <td className="px-4 py-3 text-slate-400 whitespace-nowrap">{ev.agentResponsible}</td>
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

export function IncidentTimelinePage({
  incidents,
  timeline,
  selectedIncidentId,
  onSelectIncident,
}: {
  incidents: IncidentRecord[];
  timeline: TimelineEntry[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
}) {
  const [severityFilter, setSeverityFilter] = useState('All');
  const [categoryFilter, setCategoryFilter] = useState('All');
  const [userFilter, setUserFilter] = useState('');

  const categories = useMemo(
    () => Array.from(new Set(timeline.map((t) => t.eventCategory))),
    [timeline],
  );

  const filtered = useMemo(() => {
    return timeline
      .filter((t) => selectedIncidentId === 'All' || t.incidentId === selectedIncidentId)
      .filter((t) => severityFilter === 'All' || t.severity === severityFilter)
      .filter((t) => categoryFilter === 'All' || t.eventCategory === categoryFilter)
      .filter((t) => !userFilter.trim() || t.affectedUser.toLowerCase().includes(userFilter.toLowerCase()))
      .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
  }, [timeline, selectedIncidentId, severityFilter, categoryFilter, userFilter]);

  return (
    <div>
      <PageIntro
        title="Incident Timeline Reconstruction"
        description="Interactive chronological progression of security events, detections, agent findings, and human approval decisions. Uncertain or clock-skewed timestamps are explicitly highlighted."
        actions={
          <IncidentSelector
            incidents={incidents}
            selectedId={selectedIncidentId}
            onSelect={onSelectIncident}
            includeAll
          />
        }
      />

      <div className="flex flex-wrap items-center gap-2 mb-5">
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-md border border-[#243656] bg-[#0c1424] px-3 py-1.5 text-xs text-slate-100"
        >
          <option value="All">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="rounded-md border border-[#243656] bg-[#0c1424] px-3 py-1.5 text-xs text-slate-100"
        >
          <option value="All">All Categories</option>
          {categories.map((cat) => (
            <option key={cat} value={cat}>{cat.replace(/_/g, ' ')}</option>
          ))}
        </select>

        <input
          type="text"
          value={userFilter}
          onChange={(e) => setUserFilter(e.target.value)}
          placeholder="Filter by user…"
          className="rounded-md border border-[#243656] bg-[#0c1424] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 w-44"
        />
      </div>

      {filtered.length === 0 ? (
        <EmptyNotice
          title="No timeline entries match filters"
          description="Relax the severity, category, or user filter to display chronological progression."
        />
      ) : (
        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] divide-y divide-[#15223a]">
          {filtered.map((entry) => (
            <div key={entry.id} className="px-5 py-4 flex flex-col sm:flex-row sm:items-start gap-3 sm:gap-6">
              <div className="sm:w-48 shrink-0">
                <div className="font-mono text-xs tabular-nums text-slate-200">{formatShortTime(entry.timestamp)}</div>
                {entry.timestampUncertain && (
                  <div className="text-[11px] font-medium text-amber-300 mt-0.5">Timestamp uncertain / skewed</div>
                )}
                <div className="text-[11px] text-slate-500 mt-0.5">{entry.entryType} · {entry.incidentId}</div>
              </div>

              <div className="flex-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className={`font-semibold ${severityTextClass(entry.severity)}`}>{entry.severity}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="font-medium text-slate-100">{entry.eventCategory.replace(/_/g, ' ')}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="text-slate-400">{entry.source}</span>
                </div>
                <p className="mt-1 text-xs text-slate-300 leading-relaxed">{entry.description}</p>
                <div className="mt-1.5 text-[11px] font-mono text-slate-500">
                  User: {entry.affectedUser} · System: {entry.affectedSystem} · Events: {entry.relatedEventIds.join(', ')}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
