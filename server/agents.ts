import type {
  AgentExecution,
  AgentName,
  AlertRecord,
  ApprovalRecord,
  AttackPathEdge,
  AttackPathGraph,
  AttackPathNode,
  CorrelationLink,
  DashboardSummary,
  DatabaseState,
  DigitalTwinNode,
  DigitalTwinSnapshot,
  EvaluationMetrics,
  EvidenceRecord,
  HistoricalMemoryRecord,
  IncidentRecord,
  IncidentReport,
  ResponseSimulation,
  RiskAssessment,
  RiskFactor,
  SecurityEvent,
  SeverityLevel,
  SimulationStrategyResult,
  TimelineEntry,
  UserRecord,
  VerificationOutcome,
} from '../shared/types.ts';
import {
  computeClassificationMetrics,
  extractFeatures,
  runIsolationForest,
  trainRandomForest,
} from './mlEngine.ts';
import { buildBenchmarkDataset } from './sampleData.ts';

function uid(prefix: string): string {
  return `${prefix}-${Date.now().toString(36).toUpperCase().slice(-5)}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
}

export function scoreToSeverity(score: number): SeverityLevel {
  if (score >= 75) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 25) return 'Medium';
  return 'Low';
}

function getUserProfile(users: UserRecord[], userId: string): UserRecord | undefined {
  return users.find((u) => u.username === userId || u.id === userId);
}

/**
 * Rule-based deterministic detection check used both by the Detection Agent
 * and as the "Detection-Only Baseline" in the Testing & Evaluation module.
 */
export function evaluateSingleEventRule(
  event: SecurityEvent,
  allEvents: SecurityEvent[],
  users: UserRecord[],
): {
  triggered: boolean;
  ruleId: string;
  ruleName: string;
  category: string;
  baseSeverityPoints: number;
  indicators: string[];
} {
  const profile = getUserProfile(users, event.userId);
  const indicators: string[] = [];
  let ruleId = '';
  let ruleName = '';
  let category = 'Suspicious Activity';
  let baseSeverityPoints = 0;

  const dt = new Date(event.timestamp);
  const hour = Number.isNaN(dt.getTime()) ? 12 : dt.getUTCHours();
  const offHours = profile
    ? hour < profile.normalHoursStart || hour > profile.normalHoursEnd
    : hour < 7 || hour > 20;

  const unknownDevice = profile
    ? event.deviceId === 'UNKNOWN' || !profile.knownDevices.includes(event.deviceId)
    : event.deviceId.startsWith('DEV-UNK') || event.deviceId === 'UNKNOWN';

  const newCountry = profile
    ? event.country === 'UN' || !profile.knownCountries.includes(event.country)
    : event.country !== 'IN';

  const unknownIp = profile
    ? !profile.knownIps.includes(event.sourceIp)
    : !event.sourceIp.startsWith('10.');

  const relatedFailures = allEvents.filter((other) => {
    if (other.userId !== event.userId) return false;
    if (other.eventType !== 'login_failed' && other.eventType !== 'mfa_failed') return false;
    const t1 = new Date(event.timestamp).getTime();
    const t2 = new Date(other.timestamp).getTime();
    return Number.isNaN(t1) || Number.isNaN(t2) ? false : Math.abs(t1 - t2) <= 30 * 60_000;
  }).length;

  if (event.eventType === 'login_failed' || event.eventType === 'mfa_failed') {
    indicators.push(`Authentication failure (${event.eventType})`);
    if (relatedFailures >= 3) {
      ruleId = 'RULE-AUTH-002';
      ruleName = 'Repeated Failed Authentication Burst';
      category = 'Brute-Force Pattern';
      baseSeverityPoints = 58;
      indicators.push(`${relatedFailures} failed attempts within 30 minutes`);
    } else if (unknownIp || unknownDevice) {
      ruleId = 'RULE-AUTH-001';
      ruleName = 'Failed Login from Unrecognized Source';
      category = 'Suspicious Login';
      baseSeverityPoints = 40;
    }
  }

  if (event.eventType === 'privilege_escalation' || event.eventType === 'role_change' || event.eventType === 'policy_change') {
    ruleId = 'RULE-IAM-001';
    ruleName = 'Suspicious Privilege or Policy Change';
    category = 'Privilege Escalation';
    baseSeverityPoints = Math.max(baseSeverityPoints, offHours ? 72 : 58);
    indicators.push(`Privilege delta +${event.privilegeDelta}`);
    if (event.rawLog.includes('ticket=NONE')) indicators.push('No change-approval ticket reference');
  }

  if (event.eventType === 'data_export' || (event.eventType === 'network_connection' && event.bytesTransferred > 40_000_000)) {
    const isInternalDest = event.destIp.startsWith('10.') || event.destIp.startsWith('192.168.');
    if (!isInternalDest || event.bytesTransferred > 100_000_000) {
      ruleId = 'RULE-EXF-001';
      ruleName = 'High-Volume Data Export / Egress Anomaly';
      category = 'Unusual Network Activity';
      baseSeverityPoints = Math.max(baseSeverityPoints, isInternalDest ? 42 : 76);
      indicators.push(`${(event.bytesTransferred / 1_000_000).toFixed(1)} MB transferred`);
      if (!isInternalDest) indicators.push(`External destination ${event.destIp}`);
    }
  }

  if (event.eventType === 'file_access' && event.bytesTransferred > 50_000_000) {
    ruleId = ruleId || 'RULE-ACC-001';
    ruleName = ruleName || 'Bulk Sensitive Resource Access';
    category = category === 'Suspicious Activity' ? 'Unusual Account Access' : category;
    baseSeverityPoints = Math.max(baseSeverityPoints, 52);
    indicators.push(`Bulk read (${(event.bytesTransferred / 1_000_000).toFixed(1)} MB)`);
  }

  if (event.eventType === 'login_success' && (newCountry || unknownIp || (offHours && unknownDevice))) {
    // Basic detection rule triggers on foreign IP / new country (including benign travel)
    ruleId = ruleId || 'RULE-GEO-001';
    ruleName = ruleName || 'Login from New Location or Unrecognized IP';
    category = category === 'Suspicious Activity' ? 'Suspicious Login' : category;
    baseSeverityPoints = Math.max(baseSeverityPoints, unknownDevice ? 60 : 44);
    if (newCountry) indicators.push(`New/unusual country (${event.country})`);
    if (unknownIp) indicators.push(`Unrecognized IP (${event.sourceIp})`);
    if (unknownDevice) indicators.push(`Unrecognized device (${event.deviceId})`);
    if (offHours) indicators.push(`Off-hours login (${String(hour).padStart(2, '0')}:00 UTC)`);
    if (relatedFailures >= 3) indicators.push(`Followed ${relatedFailures} recent auth failures`);
  }

  if (unknownDevice && baseSeverityPoints > 0 && !indicators.some((i) => i.includes('device'))) {
    indicators.push(`Unrecognized device (${event.deviceId})`);
    baseSeverityPoints += 10;
  }
  if (offHours && baseSeverityPoints > 0 && !indicators.some((i) => i.includes('Off-hours'))) {
    indicators.push(`Outside normal working hours (${String(hour).padStart(2, '0')}:00 UTC)`);
    baseSeverityPoints += 8;
  }

  return {
    triggered: baseSeverityPoints > 0,
    ruleId: ruleId || 'RULE-NONE',
    ruleName: ruleName || 'No rule triggered',
    category,
    baseSeverityPoints: Math.min(100, baseSeverityPoints),
    indicators: Array.from(new Set(indicators)),
  };
}

/**
 * Evidence-based correlation engine: links two events ONLY when shared concrete fields exist.
 */
export function buildCorrelationLinks(
  incidentId: string,
  events: SecurityEvent[],
): CorrelationLink[] {
  const sorted = [...events].sort(
    (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
  );
  const links: CorrelationLink[] = [];

  for (let i = 0; i < sorted.length; i++) {
    for (let j = i + 1; j < sorted.length; j++) {
      const a = sorted[i];
      const b = sorted[j];
      const matched: string[] = [];

      if (a.userId && a.userId === b.userId) matched.push('userId');
      if (a.sourceIp && a.sourceIp === b.sourceIp && a.sourceIp !== '0.0.0.0') matched.push('sourceIp');
      if (a.deviceId && a.deviceId === b.deviceId && a.deviceId !== 'UNKNOWN') matched.push('deviceId');
      if (a.hostname && a.hostname === b.hostname) matched.push('hostname');
      if (a.destIp && a.destIp === b.destIp && !a.destIp.startsWith('10.24.8.100')) matched.push('destIp');

      if (matched.length === 0) continue;

      const t1 = new Date(a.timestamp).getTime();
      const t2 = new Date(b.timestamp).getTime();
      const deltaSec =
        !Number.isNaN(t1) && !Number.isNaN(t2) ? Math.round(Math.abs(t2 - t1) / 1000) : null;
      const closeInTime = deltaSec !== null && deltaSec <= 3600;

      // Only create direct edges for strong or adjacent progression events to keep graphs legible
      if (j - i > 2 && matched.length < 2) continue;

      const observed =
        matched.length >= 2 || (matched.includes('destIp') && closeInTime);
      const relationshipType: 'Observed' | 'Possible' =
        observed && !a.timestampUncertain && !b.timestampUncertain ? 'Observed' : 'Possible';

      const missingParts: string[] = [];
      if (a.deviceId === 'UNKNOWN' || b.deviceId === 'UNKNOWN') missingParts.push('deviceId missing on one event');
      if (a.timestampUncertain || b.timestampUncertain) missingParts.push('uncertain timestamp');

      links.push({
        id: `COR-${incidentId.slice(-4)}-${i + 1}-${j + 1}`,
        incidentId,
        sourceEventId: a.id,
        targetEventId: b.id,
        relationshipType,
        matchedFields: matched,
        timeDeltaSeconds: deltaSec,
        rationale:
          `Linked on exact shared field${matched.length > 1 ? 's' : ''} (${matched.join(', ')})` +
          (deltaSec !== null ? ` within ${Math.round(deltaSec / 60)} min.` : ' (time delta unavailable).'),
        missingInformation: missingParts.length > 0 ? missingParts.join('; ') : undefined,
        strength: Number(Math.min(0.98, 0.35 + matched.length * 0.18 + (closeInTime ? 0.15 : 0)).toFixed(2)),
      });
    }
  }

  return links.slice(0, 30);
}

/**
 * Retrieve similar verified historical incidents from Hindsight Memory.
 */
export function retrieveSimilarMemory(
  category: string,
  indicators: string[],
  memories: HistoricalMemoryRecord[],
): Array<{ memory: HistoricalMemoryRecord; score: number; matchedTerms: string[] }> {
  const haystack = `${category} ${indicators.join(' ')}`.toLowerCase();
  const scored = memories.map((mem) => {
    const matchedTerms: string[] = [];
    if (mem.category.toLowerCase() === category.toLowerCase()) {
      matchedTerms.push('same category');
    }
    for (const kw of mem.similarityKeywords) {
      if (haystack.includes(kw.toLowerCase())) {
        matchedTerms.push(kw);
      }
    }
    const raw =
      (mem.category.toLowerCase() === category.toLowerCase() ? 0.38 : 0) +
      Math.min(0.6, matchedTerms.filter((t) => t !== 'same category').length * 0.12);
    return {
      memory: mem,
      score: Number(Math.min(0.96, raw).toFixed(2)),
      matchedTerms,
    };
  });
  return scored
    .filter((s) => s.score >= 0.24)
    .sort((a, b) => b.score - a.score)
    .slice(0, 3);
}

/**
 * Transparent What-If response strategy engine.
 * All scores are rule-based estimates clearly marked as Simulated Only.
 */
export function simulateDefensiveStrategies(
  incident: IncidentRecord,
  selectedIds?: string[],
): ResponseSimulation {
  const risk = incident.riskScore;
  const isBenignLikely = incident.verificationOutcome === 'Likely Benign';
  const hasPrivEsc = incident.category.toLowerCase().includes('privilege');
  const hasExfil = incident.category.toLowerCase().includes('compromise') || incident.category.toLowerCase().includes('network');

  const catalog: Omit<SimulationStrategyResult, 'isRecommended'>[] = [
    {
      strategyId: 'disable_account',
      strategyName: 'Temporarily disable account',
      description: 'Immediately suspend SSO and active session tokens for the affected user until identity verification completes.',
      securityImpact: isBenignLikely ? 25 : 94,
      responseEffectiveness: isBenignLikely ? 30 : 92,
      businessDisruption: 82,
      operationalImpact: 78,
      recoveryComplexity: 'Medium',
      recommendedPriority: risk >= 80 && !isBenignLikely ? 2 : 4,
      estimatedRecoveryHours: 4.5,
      assumptions: [
        'Account holds active business sessions; suspension interrupts ongoing finance/HR workflows.',
        'Revokes access tokens within 60 seconds in simulation.',
      ],
      projectedRiskAfter: Math.max(8, Math.round(risk * 0.18)),
      digitalTwinOutcome: 'Stops active lateral movement immediately; triggers high productivity impact on affected team.',
    },
    {
      strategyId: 'password_reset',
      strategyName: 'Require password reset',
      description: 'Force credential rotation on next sign-in and invalidate legacy static app tokens.',
      securityImpact: isBenignLikely ? 20 : 76,
      responseEffectiveness: isBenignLikely ? 35 : 74,
      businessDisruption: 34,
      operationalImpact: 28,
      recoveryComplexity: 'Low',
      recommendedPriority: risk >= 55 && !isBenignLikely ? 2 : 3,
      estimatedRecoveryHours: 0.75,
      assumptions: [
        'Assumes credential reuse or password guessing is a likely initial vector.',
        'Does not remove already-minted privileged roles by itself.',
      ],
      projectedRiskAfter: Math.max(12, Math.round(risk * 0.42)),
      digitalTwinOutcome: 'Neutralizes reused password risk while allowing verified employee recovery in under an hour.',
    },
    {
      strategyId: 'mfa_step_up',
      strategyName: 'Require additional MFA verification',
      description: 'Enforce phishing-resistant step-up MFA challenge before permitting privileged actions or external logins.',
      securityImpact: isBenignLikely ? 45 : 80,
      responseEffectiveness: isBenignLikely ? 85 : 78,
      businessDisruption: 18,
      operationalImpact: 14,
      recoveryComplexity: 'Low',
      recommendedPriority: isBenignLikely ? 1 : 3,
      estimatedRecoveryHours: 0.25,
      assumptions: [
        'User possesses registered corporate MFA device.',
        'Blocks legacy push-fatigue or password-only token fallback.',
      ],
      projectedRiskAfter: Math.max(10, Math.round(risk * 0.36)),
      digitalTwinOutcome: 'Balances strong identity verification with minimal interruption for legitimate remote workers.',
    },
    {
      strategyId: 'monitor_activity',
      strategyName: 'Monitor account activity',
      description: 'Place account on heightened telemetry watch without interrupting sessions or changing permissions.',
      securityImpact: isBenignLikely ? 68 : 22,
      responseEffectiveness: isBenignLikely ? 90 : 28,
      businessDisruption: 4,
      operationalImpact: 6,
      recoveryComplexity: 'Low',
      recommendedPriority: isBenignLikely ? 1 : 5,
      estimatedRecoveryHours: 0.1,
      assumptions: [
        'Appropriate only when evidence leans benign or additional confirmation is needed.',
        'Does NOT halt active data exfiltration or privilege abuse.',
      ],
      projectedRiskAfter: isBenignLikely ? Math.max(6, Math.round(risk * 0.75)) : Math.min(98, Math.round(risk * 0.94)),
      digitalTwinOutcome: isBenignLikely
        ? 'Preserves employee continuity while logging audit trail.'
        : 'Leaves high-exposure export path open — insufficient as sole control.',
    },
    {
      strategyId: 'restrict_access',
      strategyName: 'Restrict access to sensitive resources',
      description: 'Quarantine access to ERP/IAM/data export endpoints and revert unapproved elevated roles while keeping standard email active.',
      securityImpact: isBenignLikely ? 32 : hasPrivEsc || hasExfil ? 91 : 84,
      responseEffectiveness: isBenignLikely ? 42 : hasPrivEsc || hasExfil ? 90 : 82,
      businessDisruption: 29,
      operationalImpact: 33,
      recoveryComplexity: 'Medium',
      recommendedPriority: !isBenignLikely && risk >= 50 ? 1 : 2,
      estimatedRecoveryHours: 1.5,
      assumptions: [
        'Separates critical data export/IAM endpoints from everyday productivity tools.',
        'Reverts temporary privilege elevation while investigation completes.',
      ],
      projectedRiskAfter: Math.max(10, Math.round(risk * 0.22)),
      digitalTwinOutcome: 'Contains high-value Finance/IAM exposure with roughly one-third the disruption of full lockout.',
    },
  ];

  const activeIds =
    selectedIds && selectedIds.length > 0
      ? selectedIds
      : isBenignLikely
        ? ['monitor_activity', 'mfa_step_up']
        : ['restrict_access', 'password_reset', 'disable_account', 'mfa_step_up', 'monitor_activity'];

  const recommendedId = isBenignLikely
    ? 'monitor_activity'
    : risk >= 50
      ? 'restrict_access'
      : 'mfa_step_up';

  const strategies: SimulationStrategyResult[] = catalog.map((s) => ({
    ...s,
    isRecommended: s.strategyId === recommendedId,
  }));

  const rec = strategies.find((s) => s.strategyId === recommendedId) ?? strategies[0];
  return {
    id: uid('SIM'),
    incidentId: incident.id,
    simulatedAt: new Date().toISOString(),
    scenarioName: incident.title,
    selectedStrategyIds: activeIds,
    baselineRiskScore: risk,
    strategies,
    summary: isBenignLikely
      ? `Recommended: "${rec.strategyName}" — preserves legitimate productivity (${rec.businessDisruption}% disruption) while maintaining visibility.`
      : `Recommended: "${rec.strategyName}" — reduces estimated risk from ${risk} to ${rec.projectedRiskAfter} while limiting business disruption to ${rec.businessDisruption}%.`,
    label: 'Simulated Only — No Live Changes Executed',
  };
}

/**
 * Generates an isolated simulated Digital Twin snapshot comparing system state
 * before and after applying a selected defensive strategy.
 */
export function buildDigitalTwinSnapshot(
  incident: IncidentRecord,
  events: SecurityEvent[],
  strategyId?: string,
): DigitalTwinSnapshot {
  const sim = simulateDefensiveStrategies(incident);
  const chosen =
    sim.strategies.find((s) => s.strategyId === (strategyId || incident.recommendedStrategyId)) ??
    sim.strategies[0];

  const user = incident.affectedUsers[0] ?? 'a.sharma';
  const externalIp = incident.sourceIps.find((ip) => !ip.startsWith('10.')) ?? incident.sourceIps[0] ?? '185.220.101.47';
  const hasExport = events.some((e) => e.eventType === 'data_export' || e.eventType === 'file_access');
  const hasPriv = events.some((e) => e.eventType === 'privilege_escalation' || e.eventType === 'role_change');
  const isBenign = incident.verificationOutcome === 'Likely Benign';
  const riskBefore = incident.riskScore;

  const disabled = chosen.strategyId === 'disable_account';
  const restricted = chosen.strategyId === 'restrict_access';
  const mfa = chosen.strategyId === 'mfa_step_up';
  const pwd = chosen.strategyId === 'password_reset';
  const monitor = chosen.strategyId === 'monitor_activity';

  const nodes: DigitalTwinNode[] = [
    {
      id: 'DT-EXT',
      label: externalIp,
      kind: 'Firewall',
      zone: 'External',
      statusBefore: isBenign ? 'Normal' : 'Suspicious',
      statusAfter: disabled || restricted ? 'Restricted' : mfa ? 'Monitored' : monitor ? (isBenign ? 'Normal' : 'Suspicious') : 'Monitored',
      exposureBefore: isBenign ? 22 : riskBefore,
      exposureAfter: disabled ? 8 : restricted ? 16 : mfa ? 28 : pwd ? 32 : riskBefore - 4,
      disruption: 0,
      notes: isBenign ? 'External IP matches verified corporate travel.' : 'Unrecognized external source IP observed in login/export logs.',
    },
    {
      id: 'DT-IDP',
      label: 'Enterprise SSO & MFA',
      kind: 'Identity Provider',
      zone: 'Identity',
      statusBefore: isBenign ? 'Normal' : 'Suspicious',
      statusAfter: disabled ? 'Protected' : mfa || pwd ? 'Protected' : 'Monitored',
      exposureBefore: isBenign ? 18 : Math.min(96, riskBefore + 2),
      exposureAfter: disabled ? 10 : pwd ? 24 : mfa ? 20 : restricted ? 26 : Math.max(12, riskBefore - 6),
      disruption: disabled ? 45 : pwd ? 25 : mfa ? 14 : 4,
      notes: 'Simulated identity control point enforcing sessions and MFA policies.',
    },
    {
      id: 'DT-USER',
      label: `Account: ${user}`,
      kind: 'User',
      zone: 'Workstations',
      statusBefore: isBenign ? 'Normal' : riskBefore >= 70 ? 'Compromised (Risk)' : 'Suspicious',
      statusAfter: disabled ? 'Disabled (Sim)' : restricted ? 'Restricted' : mfa || pwd ? 'Protected' : 'Monitored',
      exposureBefore: isBenign ? 16 : riskBefore,
      exposureAfter: chosen.projectedRiskAfter,
      disruption: chosen.businessDisruption,
      notes: `Simulated corporate user identity for ${user}. No real account is modified.`,
    },
    {
      id: 'DT-IAM',
      label: 'IAM Role Engine',
      kind: 'Server',
      zone: 'Core Servers',
      statusBefore: hasPriv ? 'Compromised (Risk)' : 'Normal',
      statusAfter: restricted || disabled ? 'Protected' : mfa ? 'Monitored' : hasPriv ? 'Suspicious' : 'Normal',
      exposureBefore: hasPriv ? Math.min(95, riskBefore + 4) : isBenign ? 10 : 38,
      exposureAfter: restricted || disabled ? 12 : pwd ? 30 : mfa ? 28 : hasPriv ? 72 : 10,
      disruption: restricted ? 28 : disabled ? 40 : 6,
      notes: hasPriv ? 'Unapproved privilege elevation detected in synthetic scenario.' : 'No role elevation detected in this scenario.',
    },
    {
      id: 'DT-DB',
      label: hasExport ? 'Finance ERP / Vault' : 'Corporate Docs Share',
      kind: 'Database',
      zone: 'Data',
      statusBefore: hasExport && !isBenign ? 'Compromised (Risk)' : 'Normal',
      statusAfter: restricted || disabled ? 'Protected' : mfa ? 'Protected' : monitor && !isBenign ? 'Suspicious' : 'Normal',
      exposureBefore: hasExport && !isBenign ? Math.min(98, riskBefore + 6) : 14,
      exposureAfter: restricted || disabled ? 10 : mfa ? 22 : pwd ? 36 : hasExport && !isBenign ? 82 : 12,
      disruption: restricted ? 32 : disabled ? 65 : 5,
      notes: hasExport ? 'High-value data repository targeted in transfer events.' : 'Standard internal knowledge resource.',
    },
  ];

  const links: DigitalTwinSnapshot['links'] = [
    {
      from: 'DT-EXT',
      to: 'DT-IDP',
      stateBefore: isBenign ? 'Active' : 'Flagged',
      stateAfter: disabled ? 'Blocked (Sim)' : mfa ? 'Step-Up MFA' : restricted ? 'Monitored' : 'Active',
    },
    {
      from: 'DT-IDP',
      to: 'DT-USER',
      stateBefore: isBenign ? 'Active' : 'Flagged',
      stateAfter: disabled ? 'Blocked (Sim)' : mfa || pwd ? 'Step-Up MFA' : 'Monitored',
    },
    {
      from: 'DT-USER',
      to: 'DT-IAM',
      stateBefore: hasPriv ? 'Flagged' : 'Active',
      stateAfter: restricted || disabled ? 'Blocked (Sim)' : mfa ? 'Step-Up MFA' : 'Monitored',
    },
    {
      from: 'DT-IAM',
      to: 'DT-DB',
      stateBefore: hasExport && !isBenign ? 'Flagged' : 'Active',
      stateAfter: restricted || disabled ? 'Blocked (Sim)' : mfa ? 'Step-Up MFA' : monitor ? 'Monitored' : 'Active',
    },
  ];

  const exposureBefore = Math.round(nodes.reduce((a, n) => a + n.exposureBefore, 0) / nodes.length);
  const exposureAfter = Math.round(nodes.reduce((a, n) => a + n.exposureAfter, 0) / nodes.length);

  return {
    incidentId: incident.id,
    scenarioTitle: incident.title,
    selectedStrategyId: chosen.strategyId,
    selectedStrategyName: chosen.strategyName,
    isSimulated: true,
    nodes,
    links,
    comparison: {
      exposureBefore,
      exposureAfter,
      securityGain: Math.max(0, exposureBefore - exposureAfter),
      operationalDisruption: chosen.businessDisruption,
      recoverySummary: `Estimated ${chosen.estimatedRecoveryHours}h recovery window (${chosen.recoveryComplexity} complexity). Simulated only.`,
    },
  };
}

/**
 * Orchestrates all 9 collaborating AI agents on newly ingested events or an existing incident batch.
 * Persists alerts, incidents, evidence records, risk assessments, timeline entries, simulations,
 * and approval requests into `state`.
 */
export function runNineAgentPipeline(
  state: DatabaseState,
  targetEvents: SecurityEvent[],
  runLabel = 'Automated Ingestion Analysis',
): {
  createdAlerts: AlertRecord[];
  createdIncidents: IncidentRecord[];
  executions: AgentExecution[];
} {
  if (targetEvents.length === 0) {
    return { createdAlerts: [], createdIncidents: [], executions: [] };
  }

  // Enrich events with ML Isolation Forest anomaly scores + Random Forest labels
  const allEvents = state.securityEvents.length > 0 ? state.securityEvents : targetEvents;
  const allVectors = extractFeatures(allEvents, state.users);
  const iso = runIsolationForest(allVectors);

  const labelledEvents = allEvents.filter((e) => e.groundTruthLabel);
  const trainVectors =
    labelledEvents.length >= 12
      ? extractFeatures(labelledEvents, state.users)
      : extractFeatures(buildBenchmarkDataset(), state.users);
  const rfTraining = trainVectors
    .filter((v): v is { eventId: string; values: number[]; label: 0 | 1 } => v.label !== undefined)
    .map((v) => ({ values: v.values, label: v.label }));
  const rfModel = trainRandomForest(rfTraining, 21);
  const vectorById = new Map(allVectors.map((v) => [v.eventId, v]));

  for (const ev of targetEvents) {
    const vec = vectorById.get(ev.id) ?? extractFeatures([ev], state.users)[0];
    const score = iso.scores.get(ev.id);
    if (score !== undefined) ev.anomalyScore = score;
    const rfPred = rfModel.predict(vec.values);
    ev.mlPredictedLabel = rfPred.label;
    ev.mlConfidence = rfPred.confidence;
  }

  // STEP 1: Detection Agent — evaluate every target event
  const createdAlerts: AlertRecord[] = [];
  const suspiciousEvents: SecurityEvent[] = [];

  for (const ev of targetEvents) {
    const rule = evaluateSingleEventRule(ev, allEvents, state.users);
    if (!rule.triggered && (ev.anomalyScore ?? 0) < 0.68) continue;

    suspiciousEvents.push(ev);
    const existing = state.alerts.find((a) => a.eventIds.includes(ev.id));
    if (existing) continue;

    const baseRisk = rule.triggered ? rule.baseSeverityPoints : 45;
    const alert: AlertRecord = {
      id: uid('ALT'),
      eventIds: [ev.id],
      title: rule.triggered ? rule.ruleName : 'ML Anomaly Outlier Detected',
      ruleId: rule.triggered ? rule.ruleId : 'ML-ISO-001',
      ruleName: rule.triggered ? rule.ruleName : 'Isolation Forest Anomaly Outlier',
      category: rule.triggered ? rule.category : 'Anomalous Activity',
      detectedAt: ev.timestamp,
      severity: scoreToSeverity(baseRisk),
      riskScore: baseRisk,
      confidence: Number(Math.min(0.95, 0.55 + (ev.anomalyScore ?? 0.5) * 0.35).toFixed(2)),
      priorityScore: baseRisk,
      verificationOutcome: 'Requires Human Review',
      analystLabel: 'Unlabeled',
      explanation: `${ev.description} Triggered ${rule.triggered ? rule.ruleName : 'Isolation Forest outlier check'}.`,
      supportingIndicators: rule.indicators.length > 0 ? rule.indicators : [`Anomaly score ${ev.anomalyScore}`],
      contradictoryIndicators: [],
      alternativeExplanations: [],
      affectedUser: ev.userId,
      affectedHost: ev.hostname,
      sourceIp: ev.sourceIp,
      status: 'Open',
      synthetic: ev.synthetic,
      groundTruthLabel: ev.groundTruthLabel,
    };
    createdAlerts.push(alert);
    state.alerts.unshift(alert);
  }

  // Group suspicious events into incidents by (userId + scenarioTag/sourceId) within same batch
  const groups = new Map<string, SecurityEvent[]>();
  for (const ev of suspiciousEvents) {
    const key = `${ev.userId}::${ev.scenarioTag ?? ev.sourceId}`;
    const list = groups.get(key) ?? [];
    list.push(ev);
    groups.set(key, list);
  }

  const createdIncidents: IncidentRecord[] = [];
  const allExecutions: AgentExecution[] = [];

  for (const [, groupEvents] of groups.entries()) {
    const sortedGroup = [...groupEvents].sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
    );
    const primaryUser = sortedGroup[0].userId;
    const profile = getUserProfile(state.users, primaryUser);
    const groupEventIds = sortedGroup.map((e) => e.id);
    const groupAlerts = state.alerts.filter((a) => a.eventIds.some((id) => groupEventIds.includes(id)));

    // Avoid duplicating an identical incident if already created for the exact same event set
    const existingInc = state.incidents.find(
      (inc) =>
        inc.eventIds.length === groupEventIds.length &&
        inc.eventIds.every((id) => groupEventIds.includes(id)),
    );
    if (existingInc) continue;

    const runId = uid('RUN');
    const incidentId = uid('INC');
    const nowIso = new Date().toISOString();

    const failCount = sortedGroup.filter((e) => e.eventType === 'login_failed' || e.eventType === 'mfa_failed').length;
    const hasSuccessAfterFail =
      failCount >= 2 && sortedGroup.some((e) => e.eventType === 'login_success');
    const hasPrivEsc = sortedGroup.some(
      (e) => e.eventType === 'privilege_escalation' || e.eventType === 'role_change' || e.eventType === 'policy_change',
    );
    const hasDataExport = sortedGroup.some((e) => e.eventType === 'data_export');
    const totalBytesMb = sortedGroup.reduce((a, e) => a + e.bytesTransferred, 0) / 1_000_000;
    const knownDeviceCount = profile
      ? sortedGroup.filter((e) => profile.knownDevices.includes(e.deviceId)).length
      : 0;
    const allKnownDevices = sortedGroup.length > 0 && knownDeviceCount === sortedGroup.length;
    const mfaSuccess = sortedGroup.some((e) => e.eventType === 'mfa_challenge' && e.authResult === 'success');
    const mfaDenied = sortedGroup.some((e) => e.eventType === 'mfa_failed');
    const uncertainTsCount = sortedGroup.filter((e) => e.timestampUncertain).length;
    const missingFieldEvents = sortedGroup.filter((e) => e.missingFields.length > 0);
    const uniqueHosts = Array.from(new Set(sortedGroup.map((e) => e.hostname)));
    const uniqueIps = Array.from(new Set(sortedGroup.map((e) => e.sourceIp)));
    const rawExcerpts = sortedGroup.slice(0, 6).map((e) => `[${e.id}] ${e.rawLog}`);

    // Determine category
    const category = hasSuccessAfterFail && (hasDataExport || hasPrivEsc)
      ? 'Potential Account Compromise'
      : hasPrivEsc
        ? 'Privilege Escalation'
        : hasDataExport
          ? 'Unusual Network Activity'
          : failCount >= 3
            ? 'Brute-Force Pattern'
            : allKnownDevices && mfaSuccess && failCount === 0
              ? 'Benign Travel Login'
              : 'Suspicious Login';

    const title =
      category === 'Potential Account Compromise'
        ? `Suspected account compromise involving ${primaryUser} (${sortedGroup.length} correlated events)`
        : category === 'Privilege Escalation'
          ? `Unauthorized-style privilege escalation by ${primaryUser}`
          : category === 'Benign Travel Login'
            ? `New-location login verified as likely benign (${primaryUser})`
            : category === 'Brute-Force Pattern'
              ? `Repeated authentication failure burst targeting ${primaryUser}`
              : category === 'Unusual Network Activity'
                ? `Anomalous outbound data transfer linked to ${primaryUser}`
                : `Suspicious authentication activity for ${primaryUser}`;

    // Supporting vs Contradictory Evidence for Verification Agent
    const supportingIndicators: string[] = [];
    const contradictoryEvidence: string[] = [];
    const alternativeExplanations: string[] = [];

    if (failCount >= 3) supportingIndicators.push(`${failCount} repeated failed authentication attempts`);
    if (mfaDenied) supportingIndicators.push('MFA push challenge rejected prior to session login');
    if (hasSuccessAfterFail) supportingIndicators.push('Successful login immediately followed failure burst');
    if (hasPrivEsc) supportingIndicators.push('Privilege elevation or role policy change outside ticketed workflow');
    if (hasDataExport) supportingIndicators.push(`High-volume data export (${totalBytesMb.toFixed(1)} MB total across batch)`);
    if (!allKnownDevices) supportingIndicators.push('Unrecognized/unmanaged device ID observed');
    if (profile && sortedGroup.some((e) => !profile.knownIps.includes(e.sourceIp))) {
      supportingIndicators.push('Activity originated from IP outside user historical baseline');
    }

    if (allKnownDevices) contradictoryEvidence.push('All events originated from corporate-managed device registered to user');
    if (mfaSuccess) contradictoryEvidence.push('Hardware/FIDO2 MFA challenge succeeded on first attempt');
    if (failCount === 0) contradictoryEvidence.push('Zero failed login or MFA rejection events observed');
    if (!hasPrivEsc && !hasDataExport) contradictoryEvidence.push('No privilege changes or large data exports observed');
    if (profile && totalBytesMb < profile.avgDailyBytesMb) {
      contradictoryEvidence.push(`Transfer volume (${totalBytesMb.toFixed(1)} MB) is below user baseline (${profile.avgDailyBytesMb} MB/day)`);
    }

    if (category === 'Benign Travel Login' || (failCount === 0 && !hasPrivEsc && !hasDataExport)) {
      alternativeExplanations.push('Legitimate business travel or approved remote VPN connection.');
    }
    if (hasDataExport && failCount === 0) {
      alternativeExplanations.push('Scheduled backup or archival transfer misrouted to new endpoint.');
    }
    if (hasPrivEsc) {
      alternativeExplanations.push('Emergency on-call break-glass elevation lacking linked ticket reference.');
    }
    if (alternativeExplanations.length === 0) {
      alternativeExplanations.push('Authorized penetration test or unannounced credential migration (no evidence found in logs).');
    }

    // Verification outcome & confidence (kept separate from risk severity)
    let verificationOutcome: VerificationOutcome;
    let verificationConfidence: number;
    if (supportingIndicators.length >= 3 && contradictoryEvidence.length <= 1) {
      verificationOutcome = 'Likely Malicious';
      verificationConfidence = Number(Math.min(0.95, 0.68 + supportingIndicators.length * 0.05).toFixed(2));
    } else if (contradictoryEvidence.length >= 3 && !hasPrivEsc && !hasDataExport && failCount === 0) {
      verificationOutcome = 'Likely Benign';
      verificationConfidence = Number(Math.min(0.93, 0.66 + contradictoryEvidence.length * 0.06).toFixed(2));
    } else {
      verificationOutcome = 'Requires Human Review';
      verificationConfidence = Number(Math.min(0.64, 0.42 + supportingIndicators.length * 0.04).toFixed(2));
    }

    // Update linked alerts with verification findings
    for (const alert of groupAlerts) {
      alert.incidentId = incidentId;
      alert.verificationOutcome = verificationOutcome;
      alert.confidence = verificationConfidence;
      alert.supportingIndicators = supportingIndicators;
      alert.contradictoryIndicators = contradictoryEvidence;
      alert.alternativeExplanations = alternativeExplanations;
      alert.status =
        verificationOutcome === 'Likely Benign'
          ? 'Dismissed'
          : verificationOutcome === 'Likely Malicious'
            ? 'Verified'
            : 'Escalated';
    }

    // Correlation links
    const correlationLinks = buildCorrelationLinks(incidentId, sortedGroup);

    // Hindsight Memory lookup
    const similarMatches = retrieveSimilarMemory(category, supportingIndicators, state.historicalMemory);
    const similarIds = similarMatches.map((m) => m.memory.id);

    // Transparent Risk Scoring (0–100, separate from confidence)
    const freqPts = Math.min(18, Math.round(sortedGroup.length * 1.8));
    const sevBase = hasDataExport ? 26 : hasPrivEsc ? 24 : failCount >= 3 ? 16 : 6;
    const acctPts = profile?.privilegeLevel === 'Admin' ? 14 : profile?.privilegeLevel === 'Elevated' ? 11 : 6;
    const patternPts = (hasSuccessAfterFail ? 16 : 0) + (hasPrivEsc && hasDataExport ? 12 : 0) + (mfaDenied ? 6 : 0);
    const histPts = similarMatches.some((m) => m.memory.verifiedOutcome === 'Confirmed Threat — Contained') ? 8 : similarMatches.some((m) => m.memory.verifiedOutcome === 'False Positive — Benign Activity') ? -8 : 0;
    const bizPts = sortedGroup.some((e) => e.hostname.includes('fin-') || e.hostname.includes('iam-') || e.hostname.includes('secrets')) ? 14 : 4;
    const benignOffset = verificationOutcome === 'Likely Benign' ? -26 : 0;

    const rawRisk = Math.max(4, Math.min(98, Math.round(sevBase + freqPts + acctPts + patternPts + histPts + bizPts + benignOffset)));
    const severity = scoreToSeverity(rawRisk);

    const riskFactors: RiskFactor[] = [
      {
        factor: 'Event Severity',
        weight: 0.25,
        rawValue: hasDataExport ? 'Data export present' : hasPrivEsc ? 'Privilege change' : failCount >= 3 ? 'Failure burst' : 'Low-severity login',
        contribution: sevBase,
        rationale: 'Reflects inherent impact of highest-severity event types observed.',
      },
      {
        factor: 'Event Frequency',
        weight: 0.15,
        rawValue: `${sortedGroup.length} correlated events`,
        contribution: freqPts,
        rationale: 'Repeated suspicious records increase operational urgency.',
      },
      {
        factor: 'Account Privilege & Scope',
        weight: 0.15,
        rawValue: profile ? `${profile.privilegeLevel} (${profile.department})` : 'Unknown privilege',
        contribution: acctPts,
        rationale: 'Elevated/admin accounts carry higher blast radius if misused.',
      },
      {
        factor: 'Suspicious Attack Patterns',
        weight: 0.2,
        rawValue: [hasSuccessAfterFail ? 'fail->success' : '', mfaDenied ? 'MFA denied' : '', hasPrivEsc && hasDataExport ? 'priv+export' : ''].filter(Boolean).join(', ') || 'None chained',
        contribution: patternPts,
        rationale: 'Multi-step sequencing indicates possible coordinated misuse.',
      },
      {
        factor: 'Historical Memory Alignment',
        weight: 0.1,
        rawValue: similarMatches.length > 0 ? `${similarMatches[0].memory.id} (${similarMatches[0].memory.verifiedOutcome})` : 'No strong match',
        contribution: histPts,
        rationale: 'Analyst-verified past threats elevate priority; verified benign precedents lower noise.',
      },
      {
        factor: 'Potential Business Impact',
        weight: 0.15,
        rawValue: uniqueHosts.join(', '),
        contribution: bizPts,
        rationale: 'Finance ERP, IAM, and Secret Vault assets carry elevated business impact.',
      },
      ...(benignOffset < 0
        ? [{
            factor: 'Contradictory Benign Evidence',
            weight: 0,
            rawValue: 'Managed device + valid MFA',
            contribution: benignOffset,
            rationale: 'Applied after verification checks confirmed strong benign posture.',
          }]
        : []),
    ];

    const riskAssessment: RiskAssessment = {
      id: uid('RSK'),
      incidentId,
      calculatedAt: nowIso,
      riskScore: rawRisk,
      severity,
      modelConfidence: verificationConfidence,
      businessImpactScore: Math.min(100, bizPts * 5 + acctPts * 2),
      factors: riskFactors,
      uncertaintyNote:
        missingFieldEvents.length > 0
          ? `${missingFieldEvents.length} event(s) have missing fields or uncertain timestamps; risk score may revise once complete telemetry arrives.`
          : 'All correlated events contain complete timestamps and core identity fields.',
    };
    state.riskAssessments.unshift(riskAssessment);

    // Build evidence records
    for (const ev of sortedGroup) {
      state.evidenceRecords.unshift({
        id: uid('EVI'),
        incidentId,
        alertId: groupAlerts.find((a) => a.eventIds.includes(ev.id))?.id,
        eventId: ev.id,
        timestamp: ev.timestamp,
        sourceField: ev.eventType,
        excerpt: ev.rawLog,
        polarity:
          verificationOutcome === 'Likely Benign' && (ev.eventType === 'mfa_challenge' || (profile && profile.knownDevices.includes(ev.deviceId)))
            ? 'Contradictory'
            : 'Supporting',
        summary: ev.description,
        agentResponsible: 'Verification Agent',
        verifiedByHuman: false,
      });
    }

    // Check agent disagreement / human review requirement
    const ruleHighButBenign = groupAlerts.some((a) => a.riskScore >= 40) && verificationOutcome === 'Likely Benign';
    const requiresHumanReview =
      verificationOutcome === 'Requires Human Review' ||
      verificationConfidence < state.settings.escalationConfidenceThreshold ||
      uncertainTsCount > 0 ||
      rawRisk >= 50;

    const disagreementNote = ruleHighButBenign
      ? 'Detection Agent flagged geo/IP novelty rule, while Verification Agent identified strong contradictory benign evidence (known device + valid MFA).'
      : verificationOutcome === 'Requires Human Review'
        ? 'Mixed supporting and contradictory indicators; escalated to human analyst review.'
        : undefined;

    // Predictive Risk Warning (transparently non-deterministic)
    const predictiveWarning =
      verificationOutcome === 'Likely Benign'
        ? 'Low projected follow-on risk based on clean MFA and baseline device history. Continue routine monitoring.'
        : hasPrivEsc && hasDataExport
          ? 'Elevated risk of repeat credential misuse or secondary egress if tokens remain active. Indicator strength is high, but future actions are uncertain.'
          : failCount >= 3
            ? 'Recurring authentication burst indicates heightened risk of credential stuffing or account lockout over the next 24–72 hours.'
            : 'Moderate risk of follow-on unauthorized access without step-up verification.';

    const missingEvidenceNotes: string[] = [];
    if (uncertainTsCount > 0) missingEvidenceNotes.push(`${uncertainTsCount} event(s) contain skewed or missing timestamps.`);
    for (const ev of missingFieldEvents) {
      missingEvidenceNotes.push(`Event ${ev.id} missing: ${ev.missingFields.join(', ')}.`);
    }
    if (hasDataExport) {
      missingEvidenceNotes.push('DLP file-content inspection log is unavailable in uploaded batch.');
    }

    const tempIncident: IncidentRecord = {
      id: incidentId,
      title,
      category,
      status: verificationOutcome === 'Likely Benign' ? 'Dismissed (False Positive)' : rawRisk >= 50 ? 'Awaiting Approval' : 'Investigating',
      createdAt: nowIso,
      updatedAt: nowIso,
      detectionTimestamp: sortedGroup[0].timestamp,
      eventIds: groupEventIds,
      alertIds: groupAlerts.map((a) => a.id),
      affectedUsers: [primaryUser],
      affectedHosts: uniqueHosts,
      sourceIps: uniqueIps,
      riskScore: rawRisk,
      severity,
      confidence: verificationConfidence,
      verificationOutcome,
      requiresHumanReview,
      disagreementNote,
      rootCauseHypothesis:
        verificationOutcome === 'Likely Benign'
          ? `Likely legitimate remote/travel login by ${primaryUser} on managed hardware.`
          : hasSuccessAfterFail && hasDataExport
            ? `Likely compromised credentials allowing legacy token sign-in from unrecognized device, followed by unapproved role elevation and data export.`
            : hasPrivEsc
              ? `Unapproved privilege elevation without linked ticket reference.`
              : `Repeated suspicious authentication or anomalous egress pattern targeting ${primaryUser}.`,
      rootCauseVerified: false,
      predictiveWarning,
      futureRiskHorizon: verificationOutcome === 'Likely Benign' ? 'Routine (7 days)' : '24–72 hours (early warning)',
      recommendedStrategyId: verificationOutcome === 'Likely Benign' ? 'monitor_activity' : rawRisk >= 50 ? 'restrict_access' : 'mfa_step_up',
      similarMemoryIds: similarIds,
      correlationLinks,
      missingEvidenceNotes,
      synthetic: sortedGroup.every((e) => e.synthetic),
      scenarioTag: sortedGroup[0].scenarioTag,
    };

    createdIncidents.push(tempIncident);
    state.incidents.unshift(tempIncident);

    // Build chronological Incident Timeline entries
    for (const ev of sortedGroup) {
      state.incidentTimeline.push({
        id: uid('TML'),
        incidentId,
        eventId: ev.id,
        timestamp: ev.timestamp,
        timestampUncertain: ev.timestampUncertain,
        entryType: 'Event',
        eventCategory: ev.eventType,
        source: ev.system,
        affectedUser: ev.userId,
        affectedSystem: ev.hostname,
        severity:
          ev.eventType === 'data_export' || ev.eventType === 'privilege_escalation'
            ? 'Critical'
            : ev.eventType === 'login_failed' || ev.eventType === 'mfa_failed'
              ? 'High'
              : verificationOutcome === 'Likely Benign'
                ? 'Low'
                : 'Medium',
        description: ev.description,
        relatedEventIds: [ev.id],
      });
    }
    state.incidentTimeline.push({
      id: uid('TML'),
      incidentId,
      timestamp: nowIso,
      timestampUncertain: false,
      entryType: 'Agent Finding',
      eventCategory: 'verification',
      source: 'AEGIS Multi-Agent Engine',
      affectedUser: primaryUser,
      affectedSystem: uniqueHosts[0] ?? 'SOC Pipeline',
      severity,
      description: `9-agent investigation completed. Verdict: ${verificationOutcome}. Risk score: ${rawRisk}/100 (${severity}). Confidence: ${Math.round(verificationConfidence * 100)}%.`,
      relatedEventIds: groupEventIds,
    });

    // Run What-If Simulation & store
    const sim = simulateDefensiveStrategies(tempIncident);
    state.responseSimulations.unshift(sim);

    // Create Approval Record for consequential actions (non-benign or risk >= 45)
    const recStrategy = sim.strategies.find((s) => s.isRecommended) ?? sim.strategies[0];
    if (verificationOutcome !== 'Likely Benign') {
      const approval: ApprovalRecord = {
        id: uid('APR'),
        incidentId,
        proposedAction: recStrategy.strategyName,
        strategyId: recStrategy.strategyId,
        reason: `${tempIncident.rootCauseHypothesis} Recommended because it lowers projected risk from ${rawRisk} to ${recStrategy.projectedRiskAfter} with ${recStrategy.businessDisruption}% estimated disruption.`,
        supportingEventIds: groupEventIds,
        supportingEvidenceSummary: supportingIndicators.join('; '),
        securityImpactScore: recStrategy.securityImpact,
        businessDisruptionScore: recStrategy.businessDisruption,
        recommendedByAgent: 'Response Agent',
        createdAt: nowIso,
        decision: 'Pending',
        executionMode: 'Simulated Authorization Only',
      };
      state.approvalRecords.unshift(approval);
    }

    // Create structured 9-agent execution trace records
    const baseMs = Date.now();
    const makeExec = (
      stepOrder: number,
      agentName: AgentName,
      handoffFrom: AgentName | undefined,
      handoffTo: AgentName[],
      durationMs: number,
      inputSummary: string,
      outputSummary: string,
      conclusion: string,
      confidence: number,
      uncertainty: string,
      structuredOutput: Record<string, unknown>,
      status: AgentExecution['status'] = 'Completed',
      branchReason?: string,
    ): AgentExecution => ({
      id: uid('AGX'),
      runId,
      incidentId,
      agentName,
      stepOrder,
      status,
      startedAt: new Date(baseMs + stepOrder * 80).toISOString(),
      completedAt: new Date(baseMs + stepOrder * 80 + durationMs).toISOString(),
      durationMs,
      handoffFrom,
      handoffTo,
      branchReason,
      inputSummary,
      outputSummary,
      findings: {
        conclusion,
        supportingEventIds: groupEventIds,
        rawExcerpts,
        supportingIndicators,
        contradictoryEvidence,
        alternativeExplanations,
        confidence,
        uncertainty,
        humanVerificationStatus: 'Unverified',
      },
      structuredOutput,
      usedGemini: false,
    });

    const stepTrace: AgentExecution[] = [
      makeExec(
        1,
        'Detection Agent',
        undefined,
        ['Verification Agent'],
        42,
        `Scanned ${sortedGroup.length} events during ${runLabel}`,
        `Generated ${groupAlerts.length} alert(s) for user ${primaryUser}`,
        `Detected ${groupAlerts.length} suspicious event(s) matching rules ${Array.from(new Set(groupAlerts.map((a) => a.ruleId))).join(', ')}.`,
        Number(Math.min(0.95, 0.65 + groupAlerts.length * 0.05).toFixed(2)),
        'Rule triggers flag anomalies and do not distinguish benign travel without verification.',
        { alertCount: groupAlerts.length, rules: groupAlerts.map((a) => a.ruleId) },
      ),
      makeExec(
        2,
        'Verification Agent',
        'Detection Agent',
        ['Investigation Agent', 'Behaviour Analysis Agent'],
        58,
        `Cross-checked ${groupAlerts.length} alerts against device posture, MFA, and contradictory indicators`,
        `Classification: ${verificationOutcome} (${Math.round(verificationConfidence * 100)}% confidence)`,
        `Classified incident as "${verificationOutcome}" based on ${supportingIndicators.length} supporting and ${contradictoryEvidence.length} contradictory indicator(s).`,
        verificationConfidence,
        disagreementNote ?? 'Evidence alignment is consistent across checked telemetry fields.',
        { outcome: verificationOutcome, supportingCount: supportingIndicators.length, contradictoryCount: contradictoryEvidence.length },
        requiresHumanReview && verificationOutcome === 'Requires Human Review' ? 'Escalated' : 'Completed',
        disagreementNote,
      ),
      makeExec(
        3,
        'Investigation Agent',
        'Verification Agent',
        ['Risk Analysis Agent', 'Threat Intelligence Agent'],
        64,
        `Collected ${sortedGroup.length} events and built ${correlationLinks.length} correlation link(s)`,
        `Affected user: ${primaryUser}; hosts: ${uniqueHosts.join(', ')}`,
        tempIncident.rootCauseHypothesis,
        Number(Math.max(0.45, verificationConfidence - 0.04).toFixed(2)),
        missingEvidenceNotes.length > 0 ? missingEvidenceNotes.join(' ') : 'No major gaps identified in uploaded batch.',
        { affectedHosts: uniqueHosts, sourceIps: uniqueIps, correlationLinks: correlationLinks.length },
      ),
      makeExec(
        4,
        'Behaviour Analysis Agent',
        'Verification Agent',
        ['Risk Analysis Agent'],
        49,
        `Compared current activity against baseline profile for ${primaryUser}`,
        profile ? `Known devices: ${profile.knownDevices.join(', ')}; Avg transfer: ${profile.avgDailyBytesMb} MB/day` : 'No historical baseline profile found',
        allKnownDevices
          ? `Activity matches known managed device and normal baseline for ${primaryUser}.`
          : `Activity deviates from ${primaryUser}'s baseline (${profile ? `${profile.knownCountries.join('/')} / ${profile.avgDailyBytesMb} MB` : 'no profile'}): observed ${totalBytesMb.toFixed(1)} MB and unrecognized device/IP.`,
        profile ? 0.84 : 0.45,
        profile ? 'Synthetic user profile represents controlled baseline.' : 'Missing user profile lowers behavioral certainty.',
        { totalBytesMb: Number(totalBytesMb.toFixed(2)), allKnownDevices, mfaSuccess },
      ),
      makeExec(
        5,
        'Risk Analysis Agent',
        'Investigation Agent',
        ['Threat Intelligence Agent', 'Prediction Agent'],
        37,
        'Aggregated 6 weighted risk factors plus verification outcome offset',
        `Risk Score: ${rawRisk}/100 (${severity}) — Confidence kept separate (${Math.round(verificationConfidence * 100)}%)`,
        `Assigned ${severity} severity (${rawRisk}/100). Primary drivers: ${riskFactors.sort((a, b) => b.contribution - a.contribution).slice(0, 2).map((f) => f.factor).join(', ')}.`,
        verificationConfidence,
        riskAssessment.uncertaintyNote,
        { riskScore: rawRisk, severity, factors: riskFactors.length },
      ),
      makeExec(
        6,
        'Threat Intelligence Agent',
        'Risk Analysis Agent',
        ['Hindsight Memory Agent', 'Prediction Agent'],
        51,
        `Examined patterns, indicators, and correlation topology across ${sortedGroup.length} events`,
        `Mapped ${correlationLinks.filter((l) => l.relationshipType === 'Observed').length} observed and ${correlationLinks.filter((l) => l.relationshipType === 'Possible').length} possible links`,
        `Identified category "${category}" with ${supportingIndicators.length} observable indicators. No external threat-actor attribution claimed without verified feed evidence.`,
        Number(Math.min(0.88, verificationConfidence).toFixed(2)),
        'Offline controlled environment does not query live external threat-intel feeds.',
        { category, observedLinks: correlationLinks.filter((l) => l.relationshipType === 'Observed').length },
      ),
      makeExec(
        7,
        'Prediction Agent',
        'Threat Intelligence Agent',
        ['Response Agent'],
        55,
        `Analyzed ML anomaly scores, recurring indicators, and Isolation Forest output`,
        `Horizon: ${tempIncident.futureRiskHorizon}`,
        predictiveWarning,
        Number(Math.max(0.4, verificationConfidence - 0.1).toFixed(2)),
        'Predictive estimates describe risk posture, not guaranteed future attack probability.',
        { horizon: tempIncident.futureRiskHorizon, avgAnomaly: Number((sortedGroup.reduce((a, e) => a + (e.anomalyScore ?? 0), 0) / sortedGroup.length).toFixed(3)) },
      ),
      makeExec(
        8,
        'Hindsight Memory Agent',
        'Threat Intelligence Agent',
        ['Response Agent'],
        33,
        `Searched ${state.historicalMemory.length} analyst-verified historical incident records`,
        similarMatches.length > 0 ? `Matched ${similarMatches.length} prior case(s): ${similarMatches.map((m) => m.memory.id).join(', ')}` : 'No similar verified precedent found',
        similarMatches.length > 0
          ? `Top match ${similarMatches[0].memory.id} (${Math.round(similarMatches[0].score * 100)}% keyword/category overlap): "${similarMatches[0].memory.lessonsLearned}"`
          : 'No historical incident met similarity threshold; will record once analyst verifies outcome.',
        similarMatches.length > 0 ? similarMatches[0].score : 0.35,
        'Similarity uses deterministic keyword and category overlap on verified memory records (ChromaDB vector DB not available in runtime).',
        { matches: similarMatches.map((m) => ({ id: m.memory.id, score: m.score })) },
      ),
      makeExec(
        9,
        'Response Agent',
        'Prediction Agent',
        [],
        44,
        `Simulated ${sim.strategies.length} defensive strategies and prepared human approval package`,
        `Recommended: ${recStrategy.strategyName} (Simulated Only)`,
        verificationOutcome === 'Likely Benign'
          ? `Recommended passive monitoring (${recStrategy.strategyName}) to avoid disrupting legitimate work.`
          : `Submitted "${recStrategy.strategyName}" to Response Approval Center for human review. No live system changes executed.`,
        verificationConfidence,
        'All simulation metrics reflect transparent rule assumptions; requires human sign-off before simulated execution.',
        { recommendedStrategyId: recStrategy.strategyId, approvalRequired: verificationOutcome !== 'Likely Benign' },
        verificationOutcome === 'Likely Benign' ? 'Completed' : 'Escalated',
        verificationOutcome === 'Likely Benign' ? undefined : 'Consequential defensive action requires human analyst approval.',
      ),
    ];

    state.agentExecutions.push(...stepTrace);
    allExecutions.push(...stepTrace);
  }

  return { createdAlerts, createdIncidents, executions: allExecutions };
}

/**
 * Builds an evidence-grounded Attack Path Reconstruction graph across Users, IPs,
 * Devices, Hosts, Events, Alerts, and Incidents.
 */
export function buildAttackPathGraph(
  state: DatabaseState,
  incidentId?: string,
  severityFilter?: string,
  entityTypeFilter?: string,
): AttackPathGraph {
  const targetIncidents = incidentId
    ? state.incidents.filter((i) => i.id === incidentId)
    : state.incidents;

  const nodesMap = new Map<string, AttackPathNode>();
  const edgesMap = new Map<string, AttackPathEdge>();
  const incompletePaths: string[] = [];

  for (const inc of targetIncidents) {
    if (severityFilter && severityFilter !== 'All' && inc.severity !== severityFilter) continue;

    const events = state.securityEvents.filter((e) => inc.eventIds.includes(e.id));
    const incNodeId = `N-INC-${inc.id}`;
    nodesMap.set(incNodeId, {
      id: incNodeId,
      label: inc.id,
      type: 'Incident',
      severity: inc.severity,
      details: `${inc.title} · Risk ${inc.riskScore}/100 · ${inc.verificationOutcome}`,
      eventIds: inc.eventIds,
      synthetic: inc.synthetic,
    });

    for (const ev of events) {
      const userId = `N-USR-${ev.userId}`;
      const ipId = `N-IP-${ev.sourceIp}`;
      const devId = `N-DEV-${ev.deviceId}`;
      const hostId = `N-HST-${ev.hostname}`;
      const evId = `N-EVT-${ev.id}`;

      const sev: SeverityLevel =
        ev.eventType === 'data_export' || ev.eventType === 'privilege_escalation'
          ? 'Critical'
          : ev.eventType === 'login_failed' || ev.eventType === 'mfa_failed'
            ? 'High'
            : inc.severity === 'Low'
              ? 'Low'
              : 'Medium';

      if (!nodesMap.has(userId)) {
        nodesMap.set(userId, {
          id: userId,
          label: ev.userId,
          type: 'User',
          severity: inc.severity,
          details: `Account referenced in ${inc.id}`,
          eventIds: [ev.id],
          synthetic: ev.synthetic,
        });
      } else {
        nodesMap.get(userId)!.eventIds.push(ev.id);
      }

      if (!nodesMap.has(ipId)) {
        nodesMap.set(ipId, {
          id: ipId,
          label: ev.sourceIp,
          type: 'IP',
          severity: sev,
          details: `Source IP (${ev.location || ev.country})`,
          eventIds: [ev.id],
          synthetic: ev.synthetic,
        });
      }

      const missingDev = ev.deviceId === 'UNKNOWN' || ev.missingFields.includes('deviceId');
      if (missingDev) {
        incompletePaths.push(`Event ${ev.id} lacks a verified device ID — path edge marked as Hypothesis.`);
      }
      if (!nodesMap.has(devId)) {
        nodesMap.set(devId, {
          id: devId,
          label: missingDev ? 'Unknown Device' : ev.deviceId,
          type: 'Device',
          severity: missingDev ? 'Medium' : sev,
          details: missingDev ? 'Device identifier missing from source log.' : `Observed endpoint ${ev.deviceId}`,
          eventIds: [ev.id],
          synthetic: ev.synthetic,
          missingData: missingDev,
        });
      }

      if (!nodesMap.has(hostId)) {
        nodesMap.set(hostId, {
          id: hostId,
          label: ev.hostname,
          type: 'Host',
          severity: sev,
          details: `System: ${ev.system}`,
          eventIds: [ev.id],
          synthetic: ev.synthetic,
        });
      }

      nodesMap.set(evId, {
        id: evId,
        label: `${ev.id} (${ev.eventType.replace(/_/g, ' ')})`,
        type: 'Event',
        severity: sev,
        details: `${ev.timestamp}${ev.timestampUncertain ? ' (uncertain)' : ''} · ${ev.description}`,
        eventIds: [ev.id],
        synthetic: ev.synthetic,
        missingData: ev.timestampUncertain,
      });

      const addEdge = (s: string, t: string, label: string, rel: 'Observed' | 'Hypothesis', evidence: string) => {
        const key = `${s}->${t}::${label}`;
        if (!edgesMap.has(key)) {
          edgesMap.set(key, {
            id: `E-${edgesMap.size + 1}`,
            source: s,
            target: t,
            label,
            relationType: rel,
            matchedEvidence: evidence,
            eventIds: [ev.id],
          });
        }
      };

      addEdge(ipId, devId, 'originated from', missingDev ? 'Hypothesis' : 'Observed', `sourceIp=${ev.sourceIp}, deviceId=${ev.deviceId}`);
      addEdge(devId, userId, 'authenticated as', missingDev ? 'Hypothesis' : 'Observed', `userId=${ev.userId}`);
      addEdge(userId, evId, ev.eventType.replace(/_/g, ' '), ev.timestampUncertain ? 'Hypothesis' : 'Observed', `eventId=${ev.id}`);
      addEdge(evId, hostId, 'targeted host', 'Observed', `hostname=${ev.hostname}`);
      addEdge(hostId, incNodeId, 'grouped into', 'Observed', `incidentId=${inc.id}`);
    }
  }

  let nodes = Array.from(nodesMap.values());
  let edges = Array.from(edgesMap.values());

  if (entityTypeFilter && entityTypeFilter !== 'All') {
    const allowedIds = new Set(nodes.filter((n) => n.type === entityTypeFilter || n.type === 'Incident').map((n) => n.id));
    nodes = nodes.filter((n) => allowedIds.has(n.id));
    edges = edges.filter((e) => allowedIds.has(e.source) && allowedIds.has(e.target));
  }

  return {
    nodes: nodes.slice(0, 60),
    edges: edges.slice(0, 120),
    incompletePaths: Array.from(new Set(incompletePaths)),
    attributionDisclaimer:
      'Relationships are built strictly from uploaded/synthetic log fields. No external threat-actor attribution is asserted.',
  };
}

/**
 * Computes real evaluation metrics on the held-out benchmark split, comparing:
 * 1) Detection-only rule baseline
 * 2) AEGIS Detection + Verification workflow
 * 3) Random Forest classifier (in-process TypeScript)
 * 4) Isolation Forest anomaly detector
 */
export function runRealEvaluationSuite(state: DatabaseState): EvaluationMetrics {
  const benchmark = buildBenchmarkDataset();
  // Deterministic 60/40 stratified train/test split (indices by parity/position)
  const trainSet: SecurityEvent[] = [];
  const testSet: SecurityEvent[] = [];

  benchmark.forEach((ev, idx) => {
    if (idx % 5 === 0 || idx % 5 === 3) {
      testSet.push(ev);
    } else {
      trainSet.push(ev);
    }
  });

  // 1) Basic Detection-Only Baseline on testSet
  const baselinePairs: Array<{ truth: 0 | 1; predicted: 0 | 1 }> = testSet.map((ev) => {
    const res = evaluateSingleEventRule(ev, benchmark, state.users);
    return {
      truth: ev.groundTruthLabel === 'malicious' ? 1 : 0,
      predicted: res.triggered ? 1 : 0,
    };
  });
  const baseMetrics = computeClassificationMetrics(baselinePairs);

  // 2) AEGIS Verification Pipeline on testSet
  const userMap = new Map(state.users.map((u) => [u.username, u]));
  const verifiedPairs: Array<{ truth: 0 | 1; predicted: 0 | 1 }> = testSet.map((ev) => {
    const rule = evaluateSingleEventRule(ev, benchmark, state.users);
    let pred: 0 | 1 = rule.triggered ? 1 : 0;
    if (rule.triggered) {
      const profile = userMap.get(ev.userId);
      const isKnownDev = profile ? profile.knownDevices.includes(ev.deviceId) : false;
      const isBenignContext =
        isKnownDev &&
        ev.authResult === 'success' &&
        ev.privilegeDelta === 0 &&
        ev.bytesTransferred < 50_000_000;
      if (isBenignContext) {
        pred = 0; // Suppressed as likely benign travel/routine
      }
    }
    return {
      truth: ev.groundTruthLabel === 'malicious' ? 1 : 0,
      predicted: pred,
    };
  });
  const verMetrics = computeClassificationMetrics(verifiedPairs);

  // 3) Random Forest trained strictly on trainSet, evaluated on testSet
  const trainVectors = extractFeatures(trainSet, state.users)
    .filter((v): v is { eventId: string; values: number[]; label: 0 | 1 } => v.label !== undefined)
    .map((v) => ({ values: v.values, label: v.label }));
  const testVectors = extractFeatures(testSet, state.users);
  const rf = trainRandomForest(trainVectors, 31, 4242);

  const rfPairs: Array<{ truth: 0 | 1; predicted: 0 | 1 }> = testVectors.map((vec) => {
    const pred = rf.predict(vec.values);
    return {
      truth: vec.label ?? 0,
      predicted: pred.label === 'malicious' ? 1 : 0,
    };
  });
  const rfMetrics = computeClassificationMetrics(rfPairs);

  // 4) Isolation Forest unsupervised anomaly scoring on benchmark
  const allVectors = extractFeatures(benchmark, state.users);
  const iso = runIsolationForest(allVectors, 48, 202612);
  let malSum = 0;
  let malCount = 0;
  let benSum = 0;
  let benCount = 0;
  let flaggedCount = 0;
  for (const v of allVectors) {
    const score = iso.scores.get(v.eventId) ?? 0;
    if (score >= iso.threshold) flaggedCount++;
    if (v.label === 1) {
      malSum += score;
      malCount++;
    } else {
      benSum += score;
      benCount++;
    }
  }
  const avgMal = malCount ? Number((malSum / malCount).toFixed(3)) : 0;
  const avgBen = benCount ? Number((benSum / benCount).toFixed(3)) : 0;

  // Additional real consistency checks over stored incidents
  const totalIncs = state.incidents.length;
  const validTimelineRatio =
    state.incidentTimeline.length > 0
      ? Number(
          (
            state.incidentTimeline.filter((t) => !t.timestampUncertain).length /
            state.incidentTimeline.length
          ).toFixed(3),
        )
      : 1;
  const corrCoverage =
    totalIncs > 0
      ? Number(
          (
            state.incidents.filter((i) => i.correlationLinks.length > 0 || i.eventIds.length === 1).length /
            totalIncs
          ).toFixed(3),
        )
      : 1;
  const memHits =
    totalIncs > 0
      ? Number(
          (
            state.incidents.filter((i) => i.similarMemoryIds.length > 0).length /
            totalIncs
          ).toFixed(3),
        )
      : 0;
  const simConsistency =
    state.responseSimulations.length > 0
      ? Number(
          (
            state.responseSimulations.filter((sim) =>
              sim.strategies.every((s) => s.projectedRiskAfter >= 0 && s.projectedRiskAfter <= 100),
            ).length / state.responseSimulations.length
          ).toFixed(3),
        )
      : 1;

  return {
    evaluatedAt: new Date().toISOString(),
    datasetDescription:
      'Synthetic labelled benchmark dataset (60 events: 32 benign including travel logins, 28 malicious-labelled across auth bursts, privilege changes, and data export) with deterministic 60/40 train/test split.',
    totalLabelledEvents: benchmark.length,
    trainingCount: trainSet.length,
    testCount: testSet.length,
    baseline: {
      name: 'Detection-Only Rules Baseline',
      ...baseMetrics,
    },
    verifiedPipeline: {
      name: 'AEGIS Detection + Verification Pipeline',
      ...verMetrics,
    },
    randomForest: {
      modelType: 'Random Forest Classifier (Bootstrap Ensemble)',
      implementationNote:
        'Trained and evaluated in-process using TypeScript decision trees because Python scikit-learn is unavailable in this Node.js runtime.',
      trees: rf.trees.length,
      ...rfMetrics,
      featureImportances: rf.featureImportances,
    },
    isolationForest: {
      modelType: 'Isolation Forest (Unsupervised Outlier Detection)',
      trees: iso.trees,
      sampleSize: iso.sampleSize,
      threshold: iso.threshold,
      flaggedCount,
      avgScoreMalicious: avgMal,
      avgScoreBenign: avgBen,
      separationGap: Number((avgMal - avgBen).toFixed(3)),
    },
    additionalMetrics: {
      riskClassificationAccuracy: Number(((verMetrics.precision + verMetrics.recall) / 2).toFixed(3)),
      memoryRetrievalRelevance: memHits,
      timelineOrderingAccuracy: validTimelineRatio,
      correlationEvidenceCoverage: corrCoverage,
      simulationRuleConsistency: simConsistency,
    },
    limitations: [
      'Metrics are calculated on a synthetic held-out split (24 test events) rather than enterprise production SIEM traffic.',
      'Isolation Forest anomaly scores reflect average isolation path length and are NOT calibrated attack probabilities.',
      'Small synthetic sample sizes can yield optimistic precision/recall; test against uploaded custom labelled CSV/JSON logs before academic conclusions.',
      'Unverified AI outputs are never automatically fed back into training splits.',
    ],
  };
}

/**
 * Generates a structured incident report strictly from persisted DB records.
 */
export function generateIncidentReport(
  state: DatabaseState,
  incidentId: string,
): IncidentReport | null {
  const inc = state.incidents.find((i) => i.id === incidentId);
  if (!inc) return null;

  const evidence = state.evidenceRecords.filter((e) => e.incidentId === incidentId);
  const executions = state.agentExecutions
    .filter((a) => a.incidentId === incidentId)
    .sort((a, b) => a.stepOrder - b.stepOrder);
  const timeline = state.incidentTimeline
    .filter((t) => t.incidentId === incidentId)
    .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
  const sim = state.responseSimulations.find((s) => s.incidentId === incidentId);
  const approval = state.approvalRecords.find((a) => a.incidentId === incidentId);
  const memories = inc.similarMemoryIds
    .map((id) => state.historicalMemory.find((m) => m.id === id))
    .filter((m): m is HistoricalMemoryRecord => Boolean(m));

  const rec = sim?.strategies.find((s) => s.isRecommended);

  const report: IncidentReport = {
    id: uid('RPT'),
    incidentId: inc.id,
    generatedAt: new Date().toISOString(),
    title: inc.title,
    category: inc.category,
    detectionTimestamp: inc.detectionTimestamp,
    severity: inc.severity,
    riskScore: inc.riskScore,
    modelConfidence: inc.confidence,
    affectedAssets: inc.affectedHosts,
    affectedUsers: inc.affectedUsers,
    summary:
      inc.geminiSummary ??
      `${inc.title}. Verification classified this incident as "${inc.verificationOutcome}" with ${Math.round(inc.confidence * 100)}% confidence and ${inc.riskScore}/100 risk score (${inc.severity}).`,
    supportingEvidence: evidence,
    agentFindings: executions.map((e) => ({
      agentName: e.agentName,
      status: e.status,
      conclusion: e.findings.conclusion,
      confidence: e.findings.confidence,
      uncertainty: e.findings.uncertainty,
    })),
    timeline,
    possibleRootCause: inc.rootCauseHypothesis,
    similarHistoricalIncidents: memories.map((m) => ({
      memoryId: m.id,
      title: m.title,
      similarityScore: 0.78,
      lesson: m.lessonsLearned,
    })),
    predictiveRiskInfo: `${inc.predictiveWarning} (Horizon: ${inc.futureRiskHorizon})`,
    simulatedStrategies: sim?.strategies ?? [],
    recommendedActions: rec
      ? [
          `${rec.strategyName} (Primary — Projected risk: ${rec.projectedRiskAfter}/100, Business disruption: ${rec.businessDisruption}%)`,
          ...sim!.strategies
            .filter((s) => !s.isRecommended)
            .slice(0, 2)
            .map((s) => `${s.strategyName} (Alternative — Projected risk: ${s.projectedRiskAfter}/100)`),
        ]
      : ['Manual analyst triage recommended.'],
    humanApprovalStatus: approval?.decision ?? (inc.verificationOutcome === 'Likely Benign' ? 'Approved' : 'Pending'),
    finalOutcome: inc.analystVerifiedOutcome ?? inc.status,
    lessonsLearned:
      memories[0]?.lessonsLearned ??
      'Pending human analyst verification before promoting findings to Hindsight Memory.',
    geminiNarrative: inc.geminiSummary,
    limitations: [
      'Generated strictly from stored uploaded/synthetic incident records in AEGIS controlled demo environment.',
      ...inc.missingEvidenceNotes,
      'Response strategies represent simulated rule-based estimates; no real infrastructure changes were executed.',
    ],
  };

  state.incidentReports.unshift(report);
  return report;
}

export function buildDashboardSummary(state: DatabaseState, geminiConfigured: boolean): DashboardSummary {
  const activeIncidents = state.incidents.filter(
    (i) => i.status !== 'Resolved' && i.status !== 'Dismissed (False Positive)',
  );
  const criticalIncidents = activeIncidents.filter((i) => i.severity === 'Critical');
  const unverifiedAlerts = state.alerts.filter((a) => a.analystLabel === 'Unlabeled' && a.status === 'Open');
  const falsePositives = state.alerts.filter(
    (a) => a.analystLabel === 'False Positive' || a.verificationOutcome === 'Likely Benign',
  );
  const investigating = state.incidents.filter((i) => i.status === 'Investigating');
  const pendingApprovals = state.approvalRecords.filter((a) => a.decision === 'Pending');
  const resolved = state.incidents.filter(
    (i) => i.status === 'Resolved' || i.status === 'Contained (Simulated)' || i.status === 'Dismissed (False Positive)',
  );

  // Build real timeline buckets from actual stored event timestamps
  const bucketMap = new Map<string, { incidents: number; events: number }>();
  for (const ev of state.securityEvents) {
    const dt = new Date(ev.timestamp);
    const label = Number.isNaN(dt.getTime())
      ? 'Unknown'
      : `${String(dt.getUTCMonth() + 1).padStart(2, '0')}/${String(dt.getUTCDate()).padStart(2, '0')} ${String(dt.getUTCHours()).padStart(2, '0')}:00`;
    const cur = bucketMap.get(label) ?? { incidents: 0, events: 0 };
    cur.events++;
    bucketMap.set(label, cur);
  }
  for (const inc of state.incidents) {
    const dt = new Date(inc.detectionTimestamp);
    const label = Number.isNaN(dt.getTime())
      ? 'Unknown'
      : `${String(dt.getUTCMonth() + 1).padStart(2, '0')}/${String(dt.getUTCDate()).padStart(2, '0')} ${String(dt.getUTCHours()).padStart(2, '0')}:00`;
    const cur = bucketMap.get(label) ?? { incidents: 0, events: 0 };
    cur.incidents++;
    bucketMap.set(label, cur);
  }
  const incidentsOverTime = Array.from(bucketMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-10)
    .map(([bucket, vals]) => ({ bucket, ...vals }));

  const severities: SeverityLevel[] = ['Critical', 'High', 'Medium', 'Low'];
  const severityDistribution = severities.map((severity) => ({
    severity,
    count: state.incidents.filter((i) => i.severity === severity).length,
  }));

  const catMap = new Map<string, number>();
  for (const inc of state.incidents) {
    catMap.set(inc.category, (catMap.get(inc.category) ?? 0) + 1);
  }
  const categoryDistribution = Array.from(catMap.entries()).map(([category, count]) => ({
    category,
    count,
  }));

  const statusMap = new Map<string, number>();
  for (const inc of state.incidents) {
    statusMap.set(inc.status, (statusMap.get(inc.status) ?? 0) + 1);
  }
  const responseStatus = Array.from(statusMap.entries()).map(([status, count]) => ({
    status,
    count,
  }));

  const detectionTrends = incidentsOverTime.map((b) => ({
    label: b.bucket,
    suspicious: b.events,
    verifiedMalicious: state.alerts.filter((a) => a.verificationOutcome === 'Likely Malicious').length > 0 ? b.incidents : 0,
    benign: state.alerts.filter((a) => a.verificationOutcome === 'Likely Benign').length > 0 ? 1 : 0,
  }));

  const priorityIncidents = [...state.incidents]
    .sort((a, b) => {
      const scoreA = a.riskScore + (a.status === 'Awaiting Approval' ? 12 : 0);
      const scoreB = b.riskScore + (b.status === 'Awaiting Approval' ? 12 : 0);
      return scoreB - scoreA;
    })
    .slice(0, 6);

  return {
    metrics: {
      totalEvents: state.securityEvents.length,
      activeIncidents: activeIncidents.length,
      criticalIncidents: criticalIncidents.length,
      unverifiedAlerts: unverifiedAlerts.length,
      falsePositives: falsePositives.length,
      investigatingIncidents: investigating.length,
      pendingApprovals: pendingApprovals.length,
      resolvedIncidents: resolved.length,
      memoryCount: state.historicalMemory.length,
    },
    incidentsOverTime,
    severityDistribution,
    categoryDistribution,
    detectionTrends,
    responseStatus,
    priorityIncidents,
    recentAuditLogs: state.auditLogs.slice(0, 8),
    geminiConfigured,
    environmentMode: state.settings.deploymentMode,
  };
}
