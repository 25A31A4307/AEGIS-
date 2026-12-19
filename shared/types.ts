export type SeverityLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type VerificationOutcome =
  | 'Likely Malicious'
  | 'Likely Benign'
  | 'Requires Human Review';

export type AnalystAlertLabel = 'Unlabeled' | 'True Positive' | 'False Positive';

export type IncidentStatus =
  | 'Detected'
  | 'Investigating'
  | 'Awaiting Approval'
  | 'Contained (Simulated)'
  | 'Resolved'
  | 'Dismissed (False Positive)';

export type AgentName =
  | 'Detection Agent'
  | 'Verification Agent'
  | 'Investigation Agent'
  | 'Behaviour Analysis Agent'
  | 'Risk Analysis Agent'
  | 'Threat Intelligence Agent'
  | 'Prediction Agent'
  | 'Hindsight Memory Agent'
  | 'Response Agent';

export type AgentStatus =
  | 'Idle'
  | 'Completed'
  | 'Escalated'
  | 'Skipped'
  | 'Error';

export type ApprovalDecision =
  | 'Pending'
  | 'Approved'
  | 'Rejected'
  | 'More Investigation Requested';

export interface UserRecord {
  id: string;
  username: string;
  fullName: string;
  department: string;
  role: string;
  privilegeLevel: 'Standard' | 'Elevated' | 'Admin';
  normalHoursStart: number;
  normalHoursEnd: number;
  knownCountries: string[];
  knownDevices: string[];
  knownIps: string[];
  avgDailyBytesMb: number;
  mfaEnabled: boolean;
  isAnalystAccount?: boolean;
}

export interface SecurityEvent {
  id: string;
  sourceId: string;
  timestamp: string;
  timestampUncertain: boolean;
  eventType:
    | 'login_success'
    | 'login_failed'
    | 'mfa_challenge'
    | 'mfa_failed'
    | 'privilege_escalation'
    | 'role_change'
    | 'file_access'
    | 'data_export'
    | 'network_connection'
    | 'process_spawn'
    | 'account_modified'
    | 'policy_change';
  userId: string;
  sourceIp: string;
  destIp: string;
  deviceId: string;
  hostname: string;
  system: string;
  location: string;
  country: string;
  bytesTransferred: number;
  privilegeDelta: number;
  authResult: 'success' | 'failure' | 'unknown';
  description: string;
  rawLog: string;
  synthetic: boolean;
  groundTruthLabel?: 'malicious' | 'benign';
  scenarioTag?: string;
  missingFields: string[];
  anomalyScore?: number;
  mlPredictedLabel?: 'malicious' | 'benign';
  mlConfidence?: number;
  sanitizedNote?: string;
}

export interface EvidenceRecord {
  id: string;
  incidentId?: string;
  alertId?: string;
  eventId: string;
  timestamp: string;
  sourceField: string;
  excerpt: string;
  polarity: 'Supporting' | 'Contradictory' | 'Contextual';
  summary: string;
  agentResponsible: AgentName | 'Correlation Engine' | 'Analyst';
  verifiedByHuman: boolean;
}

export interface AlertRecord {
  id: string;
  incidentId?: string;
  eventIds: string[];
  title: string;
  ruleId: string;
  ruleName: string;
  category: string;
  detectedAt: string;
  severity: SeverityLevel;
  riskScore: number;
  confidence: number;
  priorityScore: number;
  verificationOutcome: VerificationOutcome;
  analystLabel: AnalystAlertLabel;
  explanation: string;
  supportingIndicators: string[];
  contradictoryIndicators: string[];
  alternativeExplanations: string[];
  affectedUser: string;
  affectedHost: string;
  sourceIp: string;
  status: 'Open' | 'Verified' | 'Dismissed' | 'Escalated';
  synthetic: boolean;
  groundTruthLabel?: 'malicious' | 'benign';
}

export interface RiskFactor {
  factor: string;
  weight: number;
  rawValue: string;
  contribution: number;
  rationale: string;
}

export interface RiskAssessment {
  id: string;
  incidentId: string;
  calculatedAt: string;
  riskScore: number;
  severity: SeverityLevel;
  modelConfidence: number;
  businessImpactScore: number;
  factors: RiskFactor[];
  uncertaintyNote: string;
}

export interface AgentFinding {
  conclusion: string;
  supportingEventIds: string[];
  rawExcerpts: string[];
  supportingIndicators: string[];
  contradictoryEvidence: string[];
  alternativeExplanations: string[];
  confidence: number;
  uncertainty: string;
  humanVerificationStatus: 'Unverified' | 'Verified' | 'Disputed';
}

export interface AgentExecution {
  id: string;
  runId: string;
  incidentId: string;
  agentName: AgentName;
  stepOrder: number;
  status: AgentStatus;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  handoffFrom?: AgentName;
  handoffTo?: AgentName[];
  branchReason?: string;
  inputSummary: string;
  outputSummary: string;
  findings: AgentFinding;
  structuredOutput: Record<string, unknown>;
  errorMessage?: string;
  usedGemini: boolean;
}

export interface CorrelationLink {
  id: string;
  incidentId: string;
  sourceEventId: string;
  targetEventId: string;
  relationshipType: 'Observed' | 'Possible';
  matchedFields: string[];
  timeDeltaSeconds: number | null;
  rationale: string;
  missingInformation?: string;
  strength: number;
}

export interface TimelineEntry {
  id: string;
  incidentId: string;
  eventId?: string;
  timestamp: string;
  timestampUncertain: boolean;
  entryType: 'Event' | 'Detection' | 'Agent Finding' | 'Response' | 'Approval';
  eventCategory: string;
  source: string;
  affectedUser: string;
  affectedSystem: string;
  severity: SeverityLevel;
  description: string;
  relatedEventIds: string[];
}

export interface HistoricalMemoryRecord {
  id: string;
  incidentId: string;
  category: string;
  recordedAt: string;
  title: string;
  indicators: string[];
  eventIds: string[];
  rootCause: string;
  riskScore: number;
  investigationFindings: string;
  recommendedResponse: string;
  actualResponse: string;
  verifiedOutcome:
    | 'Confirmed Threat — Contained'
    | 'False Positive — Benign Activity'
    | 'Inconclusive — Monitoring'
    | 'Escalated';
  wasInitialAssumptionWrong: boolean;
  incorrectAssumptionNote?: string;
  lessonsLearned: string;
  verifiedByAnalyst: string;
  similarityKeywords: string[];
}

export interface SimulationStrategyResult {
  strategyId: string;
  strategyName: string;
  description: string;
  securityImpact: number;
  responseEffectiveness: number;
  businessDisruption: number;
  operationalImpact: number;
  recoveryComplexity: 'Low' | 'Medium' | 'High';
  recommendedPriority: number;
  estimatedRecoveryHours: number;
  assumptions: string[];
  projectedRiskAfter: number;
  digitalTwinOutcome: string;
  isRecommended: boolean;
}

export interface ResponseSimulation {
  id: string;
  incidentId: string;
  simulatedAt: string;
  scenarioName: string;
  selectedStrategyIds: string[];
  baselineRiskScore: number;
  strategies: SimulationStrategyResult[];
  summary: string;
  label: 'Simulated Only — No Live Changes Executed';
}

export interface ApprovalRecord {
  id: string;
  incidentId: string;
  proposedAction: string;
  strategyId: string;
  reason: string;
  supportingEventIds: string[];
  supportingEvidenceSummary: string;
  securityImpactScore: number;
  businessDisruptionScore: number;
  recommendedByAgent: AgentName;
  createdAt: string;
  decision: ApprovalDecision;
  decidedBy?: string;
  decidedAt?: string;
  analystNotes?: string;
  executionMode: 'Simulated Authorization Only';
}

export interface IncidentReport {
  id: string;
  incidentId: string;
  generatedAt: string;
  title: string;
  category: string;
  detectionTimestamp: string;
  severity: SeverityLevel;
  riskScore: number;
  modelConfidence: number;
  affectedAssets: string[];
  affectedUsers: string[];
  summary: string;
  supportingEvidence: EvidenceRecord[];
  agentFindings: Array<{
    agentName: AgentName;
    status: AgentStatus;
    conclusion: string;
    confidence: number;
    uncertainty: string;
  }>;
  timeline: TimelineEntry[];
  possibleRootCause: string;
  similarHistoricalIncidents: Array<{
    memoryId: string;
    title: string;
    similarityScore: number;
    lesson: string;
  }>;
  predictiveRiskInfo: string;
  simulatedStrategies: SimulationStrategyResult[];
  recommendedActions: string[];
  humanApprovalStatus: ApprovalDecision;
  finalOutcome: string;
  lessonsLearned: string;
  geminiNarrative?: string;
  limitations: string[];
}

export interface IncidentRecord {
  id: string;
  title: string;
  category: string;
  status: IncidentStatus;
  createdAt: string;
  updatedAt: string;
  detectionTimestamp: string;
  eventIds: string[];
  alertIds: string[];
  affectedUsers: string[];
  affectedHosts: string[];
  sourceIps: string[];
  riskScore: number;
  severity: SeverityLevel;
  confidence: number;
  verificationOutcome: VerificationOutcome;
  requiresHumanReview: boolean;
  disagreementNote?: string;
  rootCauseHypothesis: string;
  rootCauseVerified: boolean;
  predictiveWarning: string;
  futureRiskHorizon: string;
  recommendedStrategyId: string;
  similarMemoryIds: string[];
  correlationLinks: CorrelationLink[];
  missingEvidenceNotes: string[];
  synthetic: boolean;
  scenarioTag?: string;
  geminiEnhanced?: boolean;
  geminiSummary?: string;
  analystVerifiedOutcome?: string;
}

export interface DataSourceRecord {
  id: string;
  name: string;
  type: 'CSV Upload' | 'JSON Upload' | 'Synthetic Scenario' | 'Demo Seed';
  ingestedAt: string;
  totalRows: number;
  acceptedRows: number;
  rejectedRows: number;
  warnings: string[];
  synthetic: boolean;
  scenarioTag?: string;
}

export interface AuditLogRecord {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  entityType: string;
  entityId: string;
  details: string;
}

export interface EvaluationMetrics {
  evaluatedAt: string;
  datasetDescription: string;
  totalLabelledEvents: number;
  trainingCount: number;
  testCount: number;
  baseline: {
    name: string;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
    fpr: number;
    fnr: number;
  };
  verifiedPipeline: {
    name: string;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
    fpr: number;
    fnr: number;
  };
  randomForest: {
    modelType: string;
    implementationNote: string;
    trees: number;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
    fpr: number;
    fnr: number;
    accuracy: number;
    featureImportances: Array<{ feature: string; importance: number }>;
  };
  isolationForest: {
    modelType: string;
    trees: number;
    sampleSize: number;
    threshold: number;
    flaggedCount: number;
    avgScoreMalicious: number;
    avgScoreBenign: number;
    separationGap: number;
  };
  additionalMetrics: {
    riskClassificationAccuracy: number;
    memoryRetrievalRelevance: number;
    timelineOrderingAccuracy: number;
    correlationEvidenceCoverage: number;
    simulationRuleConsistency: number;
  };
  limitations: string[];
}

export interface AttackPathNode {
  id: string;
  label: string;
  type: 'User' | 'IP' | 'Device' | 'Host' | 'Event' | 'Alert' | 'Incident' | 'System';
  severity: SeverityLevel;
  details: string;
  eventIds: string[];
  synthetic: boolean;
  missingData?: boolean;
}

export interface AttackPathEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  relationType: 'Observed' | 'Hypothesis';
  matchedEvidence: string;
  eventIds: string[];
}

export interface AttackPathGraph {
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
  incompletePaths: string[];
  attributionDisclaimer: string;
}

export interface DigitalTwinNode {
  id: string;
  label: string;
  kind: 'User' | 'Device' | 'Server' | 'Identity Provider' | 'Database' | 'Firewall';
  zone: 'External' | 'Identity' | 'Workstations' | 'Core Servers' | 'Data';
  statusBefore: 'Normal' | 'Suspicious' | 'Compromised (Risk)' | 'Restricted';
  statusAfter: 'Normal' | 'Suspicious' | 'Compromised (Risk)' | 'Restricted' | 'Protected' | 'Disabled (Sim)' | 'Monitored';
  exposureBefore: number;
  exposureAfter: number;
  disruption: number;
  notes: string;
}

export interface DigitalTwinSnapshot {
  incidentId: string;
  scenarioTitle: string;
  selectedStrategyId: string;
  selectedStrategyName: string;
  isSimulated: true;
  nodes: DigitalTwinNode[];
  links: Array<{ from: string; to: string; stateBefore: 'Active' | 'Flagged'; stateAfter: 'Active' | 'Blocked (Sim)' | 'Step-Up MFA' | 'Monitored' }>;
  comparison: {
    exposureBefore: number;
    exposureAfter: number;
    securityGain: number;
    operationalDisruption: number;
    recoverySummary: string;
  };
}

export interface AppSettings {
  analystDisplayName: string;
  autoVerifyBenignThreshold: number;
  escalationConfidenceThreshold: number;
  enableGeminiEnrichment: boolean;
  geminiStatusNote: string;
  deploymentMode: string;
  mlRuntimeNote: string;
}

export interface DatabaseState {
  users: UserRecord[];
  securityEvents: SecurityEvent[];
  alerts: AlertRecord[];
  incidents: IncidentRecord[];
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
}

export interface DashboardSummary {
  metrics: {
    totalEvents: number;
    activeIncidents: number;
    criticalIncidents: number;
    unverifiedAlerts: number;
    falsePositives: number;
    investigatingIncidents: number;
    pendingApprovals: number;
    resolvedIncidents: number;
    memoryCount: number;
  };
  incidentsOverTime: Array<{ bucket: string; incidents: number; events: number }>;
  severityDistribution: Array<{ severity: SeverityLevel; count: number }>;
  categoryDistribution: Array<{ category: string; count: number }>;
  detectionTrends: Array<{ label: string; suspicious: number; verifiedMalicious: number; benign: number }>;
  responseStatus: Array<{ status: string; count: number }>;
  priorityIncidents: IncidentRecord[];
  recentAuditLogs: AuditLogRecord[];
  geminiConfigured: boolean;
  environmentMode: string;
}
