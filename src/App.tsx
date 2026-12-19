/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import { X } from 'lucide-react';
import type {
  AppSettings,
  ApprovalDecision,
  DashboardSummary,
  HistoricalMemoryRecord,
} from '../shared/types.ts';
import { api, type FullWorkspaceState, type ScenarioMeta } from './lib/api.ts';
import { SidebarShell, type NavPageId } from './components/SidebarShell.tsx';
import { OverviewDashboard } from './pages/OverviewDashboard.tsx';
import { AlertVerificationPage, ThreatDetectionPage } from './pages/DetectionAndVerification.tsx';
import { AgentCenterPage } from './pages/AgentCenter.tsx';
import { IncidentInvestigationPage, IncidentTimelinePage } from './pages/InvestigationAndTimeline.tsx';
import { HindsightMemoryPage, ThreatIntelligencePage } from './pages/IntelligenceAndMemory.tsx';
import { AttackPathPage, CrossEventCorrelationPage } from './pages/CorrelationAndAttackPath.tsx';
import { DigitalTwinPage, WhatIfSimulationPage } from './pages/TwinAndSimulation.tsx';
import { ResponseApprovalPage, RiskAnalysisPage } from './pages/RiskAndApproval.tsx';
import {
  DataSourcesPage,
  IncidentReportsPage,
  SettingsAndAuditPage,
  TestingEvaluationPage,
} from './pages/ReportsAndOperations.tsx';

export default function App() {
  const [activePage, setActivePage] = useState<NavPageId>('overview');
  const [dashboard, setDashboard] = useState<DashboardSummary | null>(null);
  const [state, setState] = useState<FullWorkspaceState | null>(null);
  const [scenarios, setScenarios] = useState<ScenarioMeta[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [demoRunning, setDemoRunning] = useState(false);
  const [banner, setBanner] = useState<{ tone: 'info' | 'error' | 'success'; text: string } | null>(null);

  const notify = (tone: 'info' | 'error' | 'success', text: string) => {
    setBanner({ tone, text });
  };

  const refreshAll = useCallback(async () => {
    try {
      const [dash, full, scens] = await Promise.all([
        api.getDashboard(),
        api.getOverviewState(),
        api.getScenarios(),
      ]);
      setDashboard(dash);
      setState(full);
      setScenarios(scens);
      setSelectedIncidentId((prev) => prev || full.incidents[0]?.id || 'All');
    } catch (err: unknown) {
      notify('error', err instanceof Error ? err.message : 'Unable to connect to AEGIS backend API.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleRunDemo = async (scenario: 'attack' | 'benign' = 'attack') => {
    setDemoRunning(true);
    try {
      const res = await api.runDemo(scenario);
      await refreshAll();
      if (res.incidentId) setSelectedIncidentId(res.incidentId);
      notify('success', res.message);
      setActivePage('agents');
    } catch (err: unknown) {
      notify('error', err instanceof Error ? err.message : 'Failed to execute AEGIS demo.');
    } finally {
      setDemoRunning(false);
    }
  };

  const handleOpenIncident = (incidentId: string) => {
    setSelectedIncidentId(incidentId);
    setActivePage('investigation');
  };

  const handleLabelAlert = async (
    alertId: string,
    label: 'True Positive' | 'False Positive' | 'Unlabeled',
    notes?: string,
  ) => {
    await api.labelAlert(alertId, label, notes);
    await refreshAll();
    notify('success', `Alert ${alertId} marked as ${label}.`);
  };

  const handleGeminiAnalyze = async (incidentId: string) => {
    const res = await api.geminiAnalyzeIncident(incidentId);
    await refreshAll();
    notify('success', `Gemini analysis complete for ${incidentId}.`);
    return res;
  };

  const handleSaveMemory = async (payload: {
    incidentId: string;
    verifiedOutcome: HistoricalMemoryRecord['verifiedOutcome'];
    actualResponse: string;
    lessonsLearned: string;
    wasInitialAssumptionWrong?: boolean;
    incorrectAssumptionNote?: string;
  }) => {
    const res = await api.saveMemory(payload);
    await refreshAll();
    notify('success', `Verified lesson saved to Hindsight Memory (${res.memory.id}).`);
  };

  const handleRunSimulation = async (incidentId: string, selectedIds: string[]) => {
    await api.simulateStrategies(incidentId, selectedIds);
    await refreshAll();
    notify('success', `Updated What-If simulation for ${incidentId} (Simulated Only).`);
  };

  const handleApprovalDecision = async (
    id: string,
    decision: Exclude<ApprovalDecision, 'Pending'>,
    notes?: string,
  ) => {
    await api.decideApproval(id, decision, notes);
    await refreshAll();
    notify('success', `Approval ${id} recorded as "${decision}" (Simulated Authorization Only).`);
  };

  const handleGenerateReport = async (incidentId: string) => {
    const res = await api.generateReport(incidentId);
    await refreshAll();
    notify('success', `Generated incident report ${res.report.id}.`);
  };

  const handleUploadLogs = async (payload: {
    fileName: string;
    format: 'csv' | 'json';
    content: string;
    synthetic?: boolean;
  }) => {
    const res = await api.uploadLogs(payload);
    await refreshAll();
    if (res.incidentIds[0]) setSelectedIncidentId(res.incidentIds[0]);
    notify(
      'success',
      `Ingested ${res.acceptedRows}/${res.totalRows} rows from ${payload.fileName} -> ${res.createdAlerts} alerts, ${res.createdIncidents} incident(s).`,
    );
  };

  const handleLoadScenario = async (scenarioKey: string) => {
    const res = await api.loadScenario(scenarioKey);
    await refreshAll();
    if (res.incidentId) setSelectedIncidentId(res.incidentId);
    notify(
      'success',
      `Loaded synthetic scenario (${res.eventsIngested} events -> ${res.createdAlerts} alerts, ${res.createdIncidents} incident(s)).`,
    );
  };

  const handleRunEvaluation = async () => {
    await api.runEvaluation();
    await refreshAll();
    notify('success', 'Benchmark evaluation re-run across baseline, verification pipeline, and Random Forest.');
  };

  const handleSaveSettings = async (payload: Partial<AppSettings>) => {
    await api.updateSettings(payload);
    await refreshAll();
    notify('success', 'Settings saved.');
  };

  const handleResetWorkspace = async () => {
    await api.resetWorkspace();
    await refreshAll();
    notify('info', 'Workspace reset to initial synthetic demo scenarios.');
  };

  const pendingApprovalsCount = dashboard?.metrics.pendingApprovals ?? 0;

  return (
    <SidebarShell
      activePage={activePage}
      onSelectPage={setActivePage}
      onRunDemo={() => void handleRunDemo('attack')}
      demoRunning={demoRunning}
      pendingApprovalsCount={pendingApprovalsCount}
    >
      {banner && (
        <div
          className={`mb-5 flex items-start justify-between gap-3 rounded-md border px-4 py-3 text-xs no-print ${
            banner.tone === 'error'
              ? 'border-red-400/40 bg-red-500/10 text-red-200'
              : banner.tone === 'success'
                ? 'border-emerald-400/35 bg-emerald-500/10 text-emerald-200'
                : 'border-sky-400/35 bg-sky-500/10 text-sky-200'
          }`}
        >
          <span>{banner.text}</span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="text-current opacity-70 hover:opacity-100 shrink-0"
            aria-label="Dismiss message"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {loading || !state ? (
        <div className="space-y-4">
          <div className="h-16 rounded-lg bg-[#0c1424] border border-[#1b2a45] animate-pulse" />
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="h-24 rounded-lg bg-[#0c1424] border border-[#1b2a45] animate-pulse" />
            ))}
          </div>
        </div>
      ) : (
        <>
          {activePage === 'overview' && (
            <OverviewDashboard
              summary={dashboard}
              onRefresh={() => void refreshAll()}
              onNavigate={setActivePage}
              onOpenIncident={handleOpenIncident}
              onRunBenignDemo={() => void handleRunDemo('benign')}
              demoRunning={demoRunning}
            />
          )}
          {activePage === 'detection' && (
            <ThreatDetectionPage
              alerts={state.alerts}
              events={state.securityEvents}
              onOpenIncident={handleOpenIncident}
            />
          )}
          {activePage === 'verification' && (
            <AlertVerificationPage alerts={state.alerts} onLabelAlert={handleLabelAlert} />
          )}
          {activePage === 'agents' && (
            <AgentCenterPage
              incidents={state.incidents}
              executions={state.agentExecutions}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
          {activePage === 'investigation' && (
            <IncidentInvestigationPage
              incidents={state.incidents}
              evidenceRecords={state.evidenceRecords}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
              onGeminiAnalyze={handleGeminiAnalyze}
              geminiConfigured={state.geminiConfigured}
            />
          )}
          {activePage === 'timeline' && (
            <IncidentTimelinePage
              incidents={state.incidents}
              timeline={state.incidentTimeline}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
          {activePage === 'intelligence' && (
            <ThreatIntelligencePage
              incidents={state.incidents}
              events={state.securityEvents}
              evaluation={state.evaluation}
            />
          )}
          {activePage === 'memory' && (
            <HindsightMemoryPage
              memories={state.historicalMemory}
              incidents={state.incidents}
              onSaveMemory={handleSaveMemory}
            />
          )}
          {activePage === 'correlation' && (
            <CrossEventCorrelationPage
              incidents={state.incidents}
              events={state.securityEvents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
          {activePage === 'attack-path' && (
            <AttackPathPage
              incidents={state.incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
          {activePage === 'digital-twin' && (
            <DigitalTwinPage
              incidents={state.incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
          {activePage === 'simulation' && (
            <WhatIfSimulationPage
              incidents={state.incidents}
              simulations={state.responseSimulations}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
              onRunSimulation={handleRunSimulation}
            />
          )}
          {activePage === 'risk' && (
            <RiskAnalysisPage
              incidents={state.incidents}
              riskAssessments={state.riskAssessments}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
          {activePage === 'approvals' && (
            <ResponseApprovalPage
              approvals={state.approvalRecords}
              incidents={state.incidents}
              onDecide={handleApprovalDecision}
            />
          )}
          {activePage === 'reports' && (
            <IncidentReportsPage
              incidents={state.incidents}
              reports={state.incidentReports}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
              onGenerateReport={handleGenerateReport}
            />
          )}
          {activePage === 'data-sources' && (
            <DataSourcesPage
              dataSources={state.dataSources}
              scenarios={scenarios}
              onUploadLogs={handleUploadLogs}
              onLoadScenario={handleLoadScenario}
            />
          )}
          {activePage === 'evaluation' && (
            <TestingEvaluationPage
              evaluation={state.evaluation}
              onRunEvaluation={handleRunEvaluation}
            />
          )}
          {activePage === 'settings' && (
            <SettingsAndAuditPage
              settings={state.settings}
              auditLogs={state.auditLogs}
              geminiConfigured={state.geminiConfigured}
              onSaveSettings={handleSaveSettings}
              onResetWorkspace={handleResetWorkspace}
            />
          )}
        </>
      )}
    </SidebarShell>
  );
}
