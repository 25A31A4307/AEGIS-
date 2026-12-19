import { ArrowRight, ChevronDown, ChevronUp } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { AgentExecution, IncidentRecord } from '../../shared/types.ts';
import {
  EmptyNotice,
  IncidentSelector,
  PageIntro,
  formatShortTime,
} from '../components/ui.tsx';

export function AgentCenterPage({
  incidents,
  executions,
  selectedIncidentId,
  onSelectIncident,
}: {
  incidents: IncidentRecord[];
  executions: AgentExecution[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const incExecutions = useMemo(() => {
    const activeId = selectedIncidentId || incidents[0]?.id;
    return executions
      .filter((e) => e.incidentId === activeId)
      .sort((a, b) => a.stepOrder - b.stepOrder);
  }, [executions, incidents, selectedIncidentId]);

  const activeIncident = incidents.find((i) => i.id === selectedIncidentId) ?? incidents[0];

  return (
    <div>
      <PageIntro
        title="AI Agent Center"
        description="Nine specialized agents collaborating over a shared structured incident state with explicit handoffs, conditional human-review branches, evidence citations, and persistent execution records."
        actions={
          incidents.length > 0 && (
            <IncidentSelector
              incidents={incidents}
              selectedId={activeIncident?.id ?? ''}
              onSelect={onSelectIncident}
            />
          )
        }
      />

      {!activeIncident || incExecutions.length === 0 ? (
        <EmptyNotice
          title="No multi-agent execution trace available"
          description="Run the AEGIS demo or upload security logs to execute the 9-agent pipeline."
        />
      ) : (
        <>
          {/* Shared state handoff summary strip */}
          <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4 mb-6">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Orchestration Flow · {activeIncident.id}</h2>
                <p className="text-xs text-slate-400">
                  Run ID <span className="font-mono">{incExecutions[0].runId}</span> · {incExecutions.length} persisted steps
                </p>
              </div>
              {activeIncident.requiresHumanReview && (
                <span className="text-xs font-medium text-amber-300">
                  Human review branch triggered
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-9 gap-2">
              {incExecutions.map((step) => {
                const statusColor =
                  step.status === 'Escalated'
                    ? 'text-amber-300'
                    : step.status === 'Error'
                      ? 'text-red-400'
                      : 'text-emerald-400';
                return (
                  <button
                    key={step.id}
                    type="button"
                    onClick={() => setExpandedId(expandedId === step.id ? null : step.id)}
                    className={`rounded-md border p-2.5 text-left transition-colors ${
                      expandedId === step.id
                        ? 'border-sky-400 bg-sky-500/10'
                        : 'border-[#1b2a45] bg-[#080f1c] hover:bg-[#111c32]'
                    }`}
                  >
                    <div className="text-[11px] font-mono text-slate-500">0{step.stepOrder}</div>
                    <div className="mt-1 text-xs font-semibold text-slate-100 leading-tight">
                      {step.agentName.replace(' Agent', '')}
                    </div>
                    <div className={`mt-1.5 text-[11px] font-medium ${statusColor}`}>{step.status}</div>
                    <div className="mt-0.5 text-[10px] font-mono tabular-nums text-slate-500">
                      {Math.round(step.findings.confidence * 100)}% conf.
                    </div>
                  </button>
                );
              })}
            </div>
            {activeIncident.disagreementNote && (
              <p className="mt-3 text-xs text-amber-300 border-t border-[#1b2a45] pt-3">
                Disagreement / Branch Note: {activeIncident.disagreementNote}
              </p>
            )}
          </div>

          {/* Detailed Agent Execution Trace */}
          <div className="space-y-3">
            {incExecutions.map((exec) => {
              const isOpen = expandedId === exec.id || expandedId === null && exec.stepOrder <= 2;
              return (
                <div key={exec.id} className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setExpandedId(isOpen ? '__none__' : exec.id)}
                    className="w-full px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-left hover:bg-[#111c32] transition-colors"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className="font-mono text-xs text-sky-400">0{exec.stepOrder}</span>
                      <div className="min-w-0">
                        <div className="text-sm font-semibold text-slate-100 flex flex-wrap items-center gap-2">
                          <span>{exec.agentName}</span>
                          {exec.handoffFrom && (
                            <span className="inline-flex items-center gap-1 text-[11px] font-normal text-slate-400">
                              <ArrowRight className="h-3 w-3" /> from {exec.handoffFrom}
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-slate-400 mt-0.5 truncate max-w-2xl">
                          {exec.outputSummary}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-4 text-xs shrink-0">
                      <span className={exec.status === 'Escalated' ? 'text-amber-300 font-medium' : 'text-emerald-400 font-medium'}>
                        {exec.status}
                      </span>
                      <span className="font-mono tabular-nums text-slate-300">
                        {Math.round(exec.findings.confidence * 100)}%
                      </span>
                      <span className="font-mono tabular-nums text-slate-500 hidden sm:inline">
                        {exec.durationMs}ms
                      </span>
                      {isOpen ? <ChevronUp className="h-4 w-4 text-slate-400" /> : <ChevronDown className="h-4 w-4 text-slate-400" />}
                    </div>
                  </button>

                  {isOpen && (
                    <div className="border-t border-[#1b2a45] px-5 py-4 space-y-4 text-xs">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                          <div className="text-slate-400 font-medium mb-1">Input State</div>
                          <p className="text-slate-200 leading-relaxed">{exec.inputSummary}</p>
                        </div>
                        <div>
                          <div className="text-slate-400 font-medium mb-1">Investigation Finding</div>
                          <p className="text-slate-100 leading-relaxed">{exec.findings.conclusion}</p>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 border-t border-[#15223a] pt-3">
                        <div>
                          <div className="text-slate-400 font-medium mb-1">Supporting Event IDs</div>
                          <div className="font-mono text-[11px] text-sky-300">
                            {exec.findings.supportingEventIds.join(', ') || 'None'}
                          </div>
                        </div>
                        <div>
                          <div className="text-slate-400 font-medium mb-1">Uncertainty & Limitations</div>
                          <p className="text-slate-300 leading-relaxed">{exec.findings.uncertainty}</p>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 border-t border-[#15223a] pt-3">
                        <span>Execution ID: {exec.id} · Completed {formatShortTime(exec.completedAt)}</span>
                        <span>
                          Handoff To: {exec.handoffTo && exec.handoffTo.length > 0 ? exec.handoffTo.join(', ') : 'Human Approval Queue'}
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
