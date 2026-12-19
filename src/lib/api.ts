import type {
  AgentExecution,
  AlertRecord,
  AppSettings,
  ApprovalDecision,
  ApprovalRecord,
  AttackPathGraph,
  AuditLogRecord,
  DashboardSummary,
  DataSourceRecord,
  DigitalTwinSnapshot,
  EvaluationMetrics,
  EvidenceRecord,
  HistoricalMemoryRecord,
  IncidentRecord,
  IncidentReport,
  ResponseSimulation,
  RiskAssessment,
  SecurityEvent,
  TimelineEntry,
  UserRecord,
} from '../../shared/types.ts';

export interface FullWorkspaceState {
  users: UserRecord[];
  incidents: IncidentRecord[];
  alerts: AlertRecord[];
  securityEvents: SecurityEvent[];
  agentExecutions: AgentExecution[];
  evidenceRecords: EvidenceRecord[];
  riskAssessments: RiskAssessment[];
  incidentTimeline: TimelineEntry[];
  historicalMemory: HistoricalMemoryRecord[];
  responseSimulations: ResponseSimulation[];
  approvalRecords: ApprovalRecord[];
  incidentReports: IncidentReport[];
  dataSources: DataSourceRecord[];
  auditLogs: AuditLogRecord[];
  evaluation: EvaluationMetrics | null;
  settings: AppSettings;
  geminiConfigured: boolean;
}

export interface ScenarioMeta {
  key: string;
  label: string;
  description: string;
  eventCount: number;
}

export interface GeminiBriefResponse {
  brief: {
    executiveSummary: string;
    rootCauseNarrative: string;
    alternativeExplanations: string[];
    recommendedAnalystChecks: string[];
    citedEventIds: string[];
    uncertaintyStatement: string;
  };
  incident: IncidentRecord;
}

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers ?? {}) },
    ...options,
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) {
    throw new Error(data.error ?? `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getDashboard: () => requestJson<DashboardSummary>('/api/dashboard'),
  getOverviewState: () => requestJson<FullWorkspaceState>('/api/state/overview'),
  getScenarios: () => requestJson<ScenarioMeta[]>('/api/scenarios'),
  runDemo: (scenario: 'attack' | 'benign' | 'reset_all' = 'attack') =>
    requestJson<{ message: string; createdIncidents: number; createdAlerts: number; incidentId?: string }>(
      '/api/demo/run',
      { method: 'POST', body: JSON.stringify({ scenario }) },
    ),
  loadScenario: (scenarioKey: string) =>
    requestJson<{ sourceId: string; eventsIngested: number; createdAlerts: number; createdIncidents: number; incidentId?: string }>(
      '/api/scenarios/load',
      { method: 'POST', body: JSON.stringify({ scenarioKey }) },
    ),
  uploadLogs: (payload: { fileName: string; format: 'csv' | 'json'; content: string; synthetic?: boolean }) =>
    requestJson<{
      sourceId: string;
      totalRows: number;
      acceptedRows: number;
      rejectedRows: number;
      warnings: string[];
      createdAlerts: number;
      createdIncidents: number;
      incidentIds: string[];
    }>('/api/ingest/upload', { method: 'POST', body: JSON.stringify(payload) }),
  labelAlert: (id: string, label: 'True Positive' | 'False Positive' | 'Unlabeled', notes?: string) =>
    requestJson<{ alert: AlertRecord }>(`/api/alerts/${encodeURIComponent(id)}/label`, {
      method: 'POST',
      body: JSON.stringify({ label, notes }),
    }),
  geminiAnalyzeIncident: (incidentId: string) =>
    requestJson<GeminiBriefResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/gemini-analyze`, {
      method: 'POST',
    }),
  getAttackPath: (params?: { incidentId?: string; severity?: string; entityType?: string }) => {
    const sp = new URLSearchParams();
    if (params?.incidentId) sp.set('incidentId', params.incidentId);
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.entityType) sp.set('entityType', params.entityType);
    return requestJson<AttackPathGraph>(`/api/attack-path?${sp.toString()}`);
  },
  simulateStrategies: (incidentId: string, selectedStrategyIds?: string[]) =>
    requestJson<{ simulation: ResponseSimulation }>('/api/simulate', {
      method: 'POST',
      body: JSON.stringify({ incidentId, selectedStrategyIds }),
    }),
  getDigitalTwin: (incidentId?: string, strategyId?: string) => {
    const sp = new URLSearchParams();
    if (incidentId) sp.set('incidentId', incidentId);
    if (strategyId) sp.set('strategyId', strategyId);
    return requestJson<DigitalTwinSnapshot>(`/api/digital-twin?${sp.toString()}`);
  },
  decideApproval: (id: string, decision: Exclude<ApprovalDecision, 'Pending'>, notes?: string) =>
    requestJson<{ approval: ApprovalRecord; incident?: IncidentRecord }>(
      `/api/approvals/${encodeURIComponent(id)}/decide`,
      { method: 'POST', body: JSON.stringify({ decision, notes }) },
    ),
  saveMemory: (payload: {
    incidentId: string;
    verifiedOutcome: HistoricalMemoryRecord['verifiedOutcome'];
    actualResponse: string;
    lessonsLearned: string;
    wasInitialAssumptionWrong?: boolean;
    incorrectAssumptionNote?: string;
  }) =>
    requestJson<{ memory: HistoricalMemoryRecord; incident: IncidentRecord }>('/api/memory', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  generateReport: (incidentId: string) =>
    requestJson<{ report: IncidentReport }>('/api/reports/generate', {
      method: 'POST',
      body: JSON.stringify({ incidentId }),
    }),
  runEvaluation: () =>
    requestJson<{ evaluation: EvaluationMetrics }>('/api/evaluation/run', { method: 'POST' }),
  updateSettings: (payload: Partial<Pick<AppSettings, 'analystDisplayName' | 'autoVerifyBenignThreshold' | 'escalationConfidenceThreshold' | 'enableGeminiEnrichment'>>) =>
    requestJson<{ settings: AppSettings }>('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  resetWorkspace: () =>
    requestJson<{ ok: boolean; incidents: number; events: number }>('/api/reset-workspace', { method: 'POST' }),
};
