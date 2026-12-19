import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import {
  buildAttackPathGraph,
  buildDashboardSummary,
  buildDigitalTwinSnapshot,
  generateIncidentReport,
  runNineAgentPipeline,
  runRealEvaluationSuite,
  simulateDefensiveStrategies,
} from './server/agents.ts';
import { generateIncidentNarrativeWithGemini, isGeminiConfigured } from './server/gemini.ts';
import { parseUploadedLogContent } from './server/parser.ts';
import {
  SEED_HISTORICAL_MEMORY,
  SEED_USERS,
  buildAllScenarioSamples,
  buildBenignTravelScenario,
  buildDemoAttackScenario,
  buildPrivilegeScenario,
} from './server/sampleData.ts';
import {
  addAuditLog,
  createEmptyState,
  loadState,
  resetState,
  saveState,
} from './server/store.ts';
import type { DatabaseState, HistoricalMemoryRecord } from './shared/types.ts';

function seedInitialState(): DatabaseState {
  const state = createEmptyState();
  state.users = [...SEED_USERS];
  state.historicalMemory = [...SEED_HISTORICAL_MEMORY];

  const attackEvents = buildDemoAttackScenario('SRC-SEED-ATTACK');
  const benignEvents = buildBenignTravelScenario('SRC-SEED-BENIGN');
  const privEvents = buildPrivilegeScenario('SRC-SEED-PRIV');
  state.securityEvents = [...attackEvents, ...benignEvents, ...privEvents];

  state.dataSources = [
    {
      id: 'SRC-SEED-ATTACK',
      name: 'Synthetic Scenario: Account Compromise',
      type: 'Demo Seed',
      ingestedAt: new Date().toISOString(),
      totalRows: attackEvents.length,
      acceptedRows: attackEvents.length,
      rejectedRows: 0,
      warnings: ['Event EV-DEMO-011 flagged for skewed timestamp and missing deviceId.'],
      synthetic: true,
      scenarioTag: 'demo_account_compromise',
    },
    {
      id: 'SRC-SEED-BENIGN',
      name: 'Synthetic Scenario: Normal Employee Travel Login',
      type: 'Demo Seed',
      ingestedAt: new Date().toISOString(),
      totalRows: benignEvents.length,
      acceptedRows: benignEvents.length,
      rejectedRows: 0,
      warnings: [],
      synthetic: true,
      scenarioTag: 'normal_travel_login',
    },
    {
      id: 'SRC-SEED-PRIV',
      name: 'Synthetic Scenario: Off-Hours Privilege Escalation',
      type: 'Demo Seed',
      ingestedAt: new Date().toISOString(),
      totalRows: privEvents.length,
      acceptedRows: privEvents.length,
      rejectedRows: 0,
      warnings: [],
      synthetic: true,
      scenarioTag: 'suspicious_privilege_change',
    },
  ];

  runNineAgentPipeline(state, state.securityEvents, 'Initial Demo Seed');
  state.evaluation = runRealEvaluationSuite(state);

  // Pre-generate one report for the primary demo incident so Reports view is immediately populated
  const primaryInc = state.incidents.find((i) => i.category === 'Potential Account Compromise');
  if (primaryInc) {
    generateIncidentReport(state, primaryInc.id);
  }

  addAuditLog(
    state,
    'AEGIS System',
    'INITIAL_SEED',
    'Database',
    'SEED-001',
    `Initialized controlled demo workspace with ${state.securityEvents.length} synthetic events, ${state.incidents.length} incidents, and ${state.historicalMemory.length} verified memory records.`,
  );

  saveState(state);
  return state;
}

function getOrSeedState(): DatabaseState {
  const state = loadState();
  if (state.users.length === 0 && state.securityEvents.length === 0) {
    return seedInitialState();
  }
  return state;
}

function csvEscape(val: string | number | boolean | undefined | null): string {
  const str = String(val ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

async function startServer(): Promise<void> {
  // Boot DB on startup
  getOrSeedState();

  const app = express();
  app.use(express.json({ limit: '5mb' }));

  // Basic security headers appropriate for iframe preview
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // --- Health & Dashboard ---
  app.get('/api/health', (_req, res) => {
    const state = getOrSeedState();
    res.json({
      ok: true,
      service: 'AEGIS Backend API',
      geminiConfigured: isGeminiConfigured(),
      events: state.securityEvents.length,
      incidents: state.incidents.length,
      alerts: state.alerts.length,
    });
  });

  app.get('/api/dashboard', (_req, res) => {
    const state = getOrSeedState();
    res.json(buildDashboardSummary(state, isGeminiConfigured()));
  });

  app.get('/api/state/overview', (_req, res) => {
    const state = getOrSeedState();
    res.json({
      users: state.users,
      incidents: state.incidents,
      alerts: state.alerts,
      securityEvents: state.securityEvents,
      agentExecutions: state.agentExecutions,
      evidenceRecords: state.evidenceRecords,
      riskAssessments: state.riskAssessments,
      incidentTimeline: state.incidentTimeline,
      historicalMemory: state.historicalMemory,
      responseSimulations: state.responseSimulations,
      approvalRecords: state.approvalRecords,
      incidentReports: state.incidentReports,
      dataSources: state.dataSources,
      auditLogs: state.auditLogs,
      evaluation: state.evaluation,
      settings: state.settings,
      geminiConfigured: isGeminiConfigured(),
    });
  });

  // --- Demo Mode & Scenarios ---
  app.get('/api/scenarios', (_req, res) => {
    const all = buildAllScenarioSamples();
    res.json(
      Object.entries(all).map(([key, val]) => ({
        key,
        label: val.label,
        description: val.description,
        eventCount: val.events.length,
      })),
    );
  });

  app.post('/api/demo/run', (req, res) => {
    const schema = z.object({
      scenario: z.enum(['attack', 'benign', 'reset_all']).optional(),
    });
    const parsed = schema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid demo request payload.' });
      return;
    }

    const mode = parsed.data.scenario ?? 'attack';
    if (mode === 'reset_all') {
      const fresh = seedInitialState();
      res.json({
        message: 'Workspace reset with fresh synthetic attack and benign travel scenarios.',
        createdIncidents: fresh.incidents.length,
        createdAlerts: fresh.alerts.length,
        incidentId: fresh.incidents[0]?.id,
      });
      return;
    }

    const state = getOrSeedState();
    const ts = Date.now().toString(36).toUpperCase().slice(-4);
    const sourceId = `SRC-DEMO-${mode.toUpperCase()}-${ts}`;
    const rawEvents =
      mode === 'benign'
        ? buildBenignTravelScenario(sourceId, new Date().toISOString())
        : buildDemoAttackScenario(sourceId, new Date(Date.now() - 35 * 60_000).toISOString());

    // Ensure unique event IDs on repeat demo runs
    const events = rawEvents.map((ev, i) => ({
      ...ev,
      id: `EV-${mode === 'benign' ? 'BN' : 'DM'}-${ts}-${String(i + 1).padStart(2, '0')}`,
      scenarioTag: `${mode}_demo_${ts}`,
    }));

    state.securityEvents.unshift(...events);
    state.dataSources.unshift({
      id: sourceId,
      name: mode === 'benign' ? `Live Demo: Benign Employee Login (${ts})` : `Live Demo: Account Compromise Scenario (${ts})`,
      type: 'Synthetic Scenario',
      ingestedAt: new Date().toISOString(),
      totalRows: events.length,
      acceptedRows: events.length,
      rejectedRows: 0,
      warnings: mode === 'attack' ? ['Includes 1 event with skewed timestamp and missing deviceId to demonstrate uncertainty tracking.'] : [],
      synthetic: true,
      scenarioTag: `${mode}_demo_${ts}`,
    });

    const result = runNineAgentPipeline(state, events, `AEGIS Demo (${mode})`);
    if (result.createdIncidents[0]) {
      generateIncidentReport(state, result.createdIncidents[0].id);
    }
    state.evaluation = runRealEvaluationSuite(state);

    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'RUN_DEMO',
      'Scenario',
      sourceId,
      `Executed ${mode} demo scenario: ${events.length} events -> ${result.createdAlerts.length} alerts -> ${result.createdIncidents.length} incident(s).`,
    );

    saveState(state);
    res.json({
      message:
        mode === 'benign'
          ? 'Benign travel scenario processed. Verification Agent evaluated device posture and MFA to prevent a false positive.'
          : 'Full AEGIS account compromise demo executed across all 9 AI agents, correlation, attack path, simulation, and report generation.',
      createdAlerts: result.createdAlerts.length,
      createdIncidents: result.createdIncidents.length,
      incidentId: result.createdIncidents[0]?.id,
    });
  });

  app.post('/api/scenarios/load', (req, res) => {
    const schema = z.object({ scenarioKey: z.string().min(1).max(60) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'scenarioKey is required.' });
      return;
    }
    const all = buildAllScenarioSamples();
    const chosen = all[parsed.data.scenarioKey];
    if (!chosen) {
      res.status(404).json({ error: `Scenario "${parsed.data.scenarioKey}" not found.` });
      return;
    }

    const state = getOrSeedState();
    const suffix = Date.now().toString(36).toUpperCase().slice(-4);
    const sourceId = `SRC-SCEN-${suffix}`;
    const events = chosen.events.map((ev, idx) => ({
      ...ev,
      id: `${ev.id}-${suffix}-${idx + 1}`,
      sourceId,
      scenarioTag: `${parsed.data.scenarioKey}_${suffix}`,
    }));

    state.securityEvents.unshift(...events);
    state.dataSources.unshift({
      id: sourceId,
      name: chosen.label,
      type: 'Synthetic Scenario',
      ingestedAt: new Date().toISOString(),
      totalRows: events.length,
      acceptedRows: events.length,
      rejectedRows: 0,
      warnings: [],
      synthetic: true,
      scenarioTag: `${parsed.data.scenarioKey}_${suffix}`,
    });

    const result = runNineAgentPipeline(state, events, `Scenario: ${chosen.label}`);
    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'LOAD_SCENARIO',
      'DataSource',
      sourceId,
      `Loaded synthetic scenario "${chosen.label}" (${events.length} events).`,
    );
    saveState(state);

    res.json({
      sourceId,
      eventsIngested: events.length,
      createdAlerts: result.createdAlerts.length,
      createdIncidents: result.createdIncidents.length,
      incidentId: result.createdIncidents[0]?.id,
    });
  });

  // --- Data Upload (CSV / JSON) ---
  app.post('/api/ingest/upload', (req, res) => {
    const schema = z.object({
      fileName: z.string().min(1).max(160),
      format: z.enum(['csv', 'json']),
      content: z.string().min(1).max(2_000_000),
      synthetic: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid upload payload. Provide fileName, format (csv/json), and non-empty content.' });
      return;
    }

    const safeFileName = path.basename(parsed.data.fileName).replace(/[^a-zA-Z0-9._ -]/g, '_');
    const sourceId = `SRC-UP-${Date.now().toString(36).toUpperCase().slice(-5)}`;
    const result = parseUploadedLogContent(
      parsed.data.content,
      parsed.data.format,
      sourceId,
      parsed.data.synthetic ?? false,
    );

    if (result.acceptedRows === 0) {
      res.status(422).json({
        error: result.warnings[0] ?? 'No valid events could be parsed from the uploaded file.',
        warnings: result.warnings,
      });
      return;
    }

    const state = getOrSeedState();
    state.securityEvents.unshift(...result.events);
    state.dataSources.unshift({
      id: sourceId,
      name: safeFileName,
      type: parsed.data.format === 'csv' ? 'CSV Upload' : 'JSON Upload',
      ingestedAt: new Date().toISOString(),
      totalRows: result.totalRows,
      acceptedRows: result.acceptedRows,
      rejectedRows: result.rejectedRows,
      warnings: result.warnings,
      synthetic: parsed.data.synthetic ?? false,
    });

    const pipeline = runNineAgentPipeline(state, result.events, `Upload: ${safeFileName}`);
    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'UPLOAD_LOGS',
      'DataSource',
      sourceId,
      `Ingested ${result.acceptedRows}/${result.totalRows} rows from ${safeFileName}. Created ${pipeline.createdAlerts.length} alert(s) and ${pipeline.createdIncidents.length} incident(s).`,
    );
    saveState(state);

    res.json({
      sourceId,
      totalRows: result.totalRows,
      acceptedRows: result.acceptedRows,
      rejectedRows: result.rejectedRows,
      warnings: result.warnings,
      createdAlerts: pipeline.createdAlerts.length,
      createdIncidents: pipeline.createdIncidents.length,
      incidentIds: pipeline.createdIncidents.map((i) => i.id),
    });
  });

  // --- Alert Verification (Analyst TP/FP Labeling) ---
  app.post('/api/alerts/:id/label', (req, res) => {
    const schema = z.object({
      label: z.enum(['True Positive', 'False Positive', 'Unlabeled']),
      notes: z.string().max(600).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid label (True Positive, False Positive, Unlabeled) required.' });
      return;
    }

    const state = getOrSeedState();
    const alert = state.alerts.find((a) => a.id === req.params.id);
    if (!alert) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }

    alert.analystLabel = parsed.data.label;
    alert.status =
      parsed.data.label === 'False Positive'
        ? 'Dismissed'
        : parsed.data.label === 'True Positive'
          ? 'Verified'
          : 'Open';

    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'LABEL_ALERT',
      'Alert',
      alert.id,
      `Analyst marked alert as "${parsed.data.label}".${parsed.data.notes ? ` Note: ${parsed.data.notes}` : ''}`,
    );
    saveState(state);
    res.json({ alert });
  });

  // --- Gemini AI Enrichment (Server-Side Only) ---
  app.post('/api/incidents/:id/gemini-analyze', async (req, res) => {
    const state = getOrSeedState();
    const inc = state.incidents.find((i) => i.id === req.params.id);
    if (!inc) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    const events = state.securityEvents.filter((e) => inc.eventIds.includes(e.id));
    const response = await generateIncidentNarrativeWithGemini(inc, events);
    if (response.error || !response.brief) {
      res.status(response.status ?? 502).json({ error: response.error ?? 'Gemini analysis failed.' });
      return;
    }

    inc.geminiEnhanced = true;
    inc.geminiSummary = response.brief.executiveSummary;
    inc.updatedAt = new Date().toISOString();
    addAuditLog(
      state,
      'Gemini Interactions API',
      'AI_ENRICH_INCIDENT',
      'Incident',
      inc.id,
      `Generated evidence-bound investigation narrative citing ${response.brief.citedEventIds.length} verified event IDs.`,
    );
    saveState(state);
    res.json({ brief: response.brief, incident: inc });
  });

  // --- Attack Path Reconstruction ---
  app.get('/api/attack-path', (req, res) => {
    const state = getOrSeedState();
    const incidentId = typeof req.query.incidentId === 'string' && req.query.incidentId !== 'All' ? req.query.incidentId : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    const entityType = typeof req.query.entityType === 'string' ? req.query.entityType : undefined;
    res.json(buildAttackPathGraph(state, incidentId, severity, entityType));
  });

  // --- What-If Simulation ---
  app.post('/api/simulate', (req, res) => {
    const schema = z.object({
      incidentId: z.string().min(1),
      selectedStrategyIds: z.array(z.string()).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'incidentId is required.' });
      return;
    }
    const state = getOrSeedState();
    const inc = state.incidents.find((i) => i.id === parsed.data.incidentId);
    if (!inc) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    const sim = simulateDefensiveStrategies(inc, parsed.data.selectedStrategyIds);
    state.responseSimulations.unshift(sim);
    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'RUN_SIMULATION',
      'Incident',
      inc.id,
      `Ran What-If simulation comparing ${sim.selectedStrategyIds.length} selected strategy(ies) (Simulated Only).`,
    );
    saveState(state);
    res.json({ simulation: sim });
  });

  // --- Digital Twin ---
  app.get('/api/digital-twin', (req, res) => {
    const state = getOrSeedState();
    const incidentId = typeof req.query.incidentId === 'string' ? req.query.incidentId : state.incidents[0]?.id;
    const strategyId = typeof req.query.strategyId === 'string' ? req.query.strategyId : undefined;
    const inc = state.incidents.find((i) => i.id === incidentId) ?? state.incidents[0];
    if (!inc) {
      res.status(404).json({ error: 'No incident available for digital twin simulation.' });
      return;
    }
    const events = state.securityEvents.filter((e) => inc.eventIds.includes(e.id));
    res.json(buildDigitalTwinSnapshot(inc, events, strategyId));
  });

  // --- Human-in-the-Loop Response Approvals ---
  app.post('/api/approvals/:id/decide', (req, res) => {
    const schema = z.object({
      decision: z.enum(['Approved', 'Rejected', 'More Investigation Requested']),
      notes: z.string().max(800).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid approval decision required.' });
      return;
    }

    const state = getOrSeedState();
    const approval = state.approvalRecords.find((a) => a.id === req.params.id);
    if (!approval) {
      res.status(404).json({ error: 'Approval record not found.' });
      return;
    }

    approval.decision = parsed.data.decision;
    approval.decidedBy = state.settings.analystDisplayName;
    approval.decidedAt = new Date().toISOString();
    approval.analystNotes = parsed.data.notes ?? '';

    const inc = state.incidents.find((i) => i.id === approval.incidentId);
    if (inc) {
      inc.updatedAt = approval.decidedAt;
      if (parsed.data.decision === 'Approved') {
        inc.status = 'Contained (Simulated)';
        inc.analystVerifiedOutcome = `Approved simulated action: ${approval.proposedAction}`;
      } else if (parsed.data.decision === 'Rejected') {
        inc.status = 'Investigating';
      } else {
        inc.status = 'Investigating';
        inc.requiresHumanReview = true;
      }

      state.incidentTimeline.push({
        id: `TML-APR-${Date.now().toString(36).toUpperCase().slice(-5)}`,
        incidentId: inc.id,
        timestamp: approval.decidedAt,
        timestampUncertain: false,
        entryType: 'Approval',
        eventCategory: 'human_decision',
        source: 'Response Approval Center',
        affectedUser: inc.affectedUsers[0] ?? 'unknown',
        affectedSystem: inc.affectedHosts[0] ?? 'SOC',
        severity: inc.severity,
        description: `Human decision: ${parsed.data.decision} for "${approval.proposedAction}" (Simulated Only).${parsed.data.notes ? ` Note: ${parsed.data.notes}` : ''}`,
        relatedEventIds: approval.supportingEventIds,
      });
    }

    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'APPROVAL_DECISION',
      'Approval',
      approval.id,
      `Decision "${parsed.data.decision}" recorded for "${approval.proposedAction}" (Simulated Authorization Only).`,
    );
    saveState(state);
    res.json({ approval, incident: inc });
  });

  // --- Hindsight Memory (Verified Lessons Only) ---
  app.post('/api/memory', (req, res) => {
    const schema = z.object({
      incidentId: z.string().min(1),
      verifiedOutcome: z.enum([
        'Confirmed Threat — Contained',
        'False Positive — Benign Activity',
        'Inconclusive — Monitoring',
        'Escalated',
      ]),
      actualResponse: z.string().min(3).max(500),
      lessonsLearned: z.string().min(5).max(800),
      wasInitialAssumptionWrong: z.boolean().optional(),
      incorrectAssumptionNote: z.string().max(400).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Complete all verified lesson fields before saving to Hindsight Memory.' });
      return;
    }

    const state = getOrSeedState();
    const inc = state.incidents.find((i) => i.id === parsed.data.incidentId);
    if (!inc) {
      res.status(404).json({ error: 'Referenced incident not found.' });
      return;
    }

    const mem: HistoricalMemoryRecord = {
      id: `MEM-${Date.now().toString(36).toUpperCase().slice(-5)}`,
      incidentId: inc.id,
      category: inc.category,
      recordedAt: new Date().toISOString(),
      title: inc.title,
      indicators: state.evidenceRecords
        .filter((e) => e.incidentId === inc.id && e.polarity === 'Supporting')
        .map((e) => e.summary)
        .slice(0, 5),
      eventIds: inc.eventIds,
      rootCause: inc.rootCauseHypothesis,
      riskScore: inc.riskScore,
      investigationFindings: inc.geminiSummary ?? inc.rootCauseHypothesis,
      recommendedResponse: inc.recommendedStrategyId,
      actualResponse: parsed.data.actualResponse,
      verifiedOutcome: parsed.data.verifiedOutcome,
      wasInitialAssumptionWrong: parsed.data.wasInitialAssumptionWrong ?? false,
      incorrectAssumptionNote: parsed.data.incorrectAssumptionNote,
      lessonsLearned: parsed.data.lessonsLearned,
      verifiedByAnalyst: `${state.settings.analystDisplayName} (Verified)`,
      similarityKeywords: [
        ...inc.category.toLowerCase().split(/\s+/),
        ...inc.affectedUsers.map((u) => u.toLowerCase()),
        ...(parsed.data.verifiedOutcome.toLowerCase().includes('benign') ? ['benign', 'false'] : ['threat', 'contained']),
      ],
    };

    state.historicalMemory.unshift(mem);
    inc.rootCauseVerified = true;
    inc.analystVerifiedOutcome = parsed.data.verifiedOutcome;
    if (parsed.data.verifiedOutcome === 'False Positive — Benign Activity') {
      inc.status = 'Dismissed (False Positive)';
    } else if (parsed.data.verifiedOutcome === 'Confirmed Threat — Contained') {
      inc.status = 'Resolved';
    }
    if (!inc.similarMemoryIds.includes(mem.id)) {
      inc.similarMemoryIds.unshift(mem.id);
    }

    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'SAVE_MEMORY',
      'HistoricalMemory',
      mem.id,
      `Stored analyst-verified outcome "${mem.verifiedOutcome}" for incident ${inc.id}.`,
    );
    saveState(state);
    res.json({ memory: mem, incident: inc });
  });

  // --- Automated Reports + CSV Export ---
  app.post('/api/reports/generate', (req, res) => {
    const schema = z.object({ incidentId: z.string().min(1) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'incidentId is required.' });
      return;
    }
    const state = getOrSeedState();
    const report = generateIncidentReport(state, parsed.data.incidentId);
    if (!report) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'GENERATE_REPORT',
      'IncidentReport',
      report.id,
      `Generated structured incident report for ${report.incidentId}.`,
    );
    saveState(state);
    res.json({ report });
  });

  app.get('/api/reports/:id/csv', (req, res) => {
    const state = getOrSeedState();
    const report = state.incidentReports.find((r) => r.id === req.params.id);
    if (!report) {
      res.status(404).json({ error: 'Report not found.' });
      return;
    }
    const header = 'Section,Key,Value,Timestamp\n';
    const rows: string[] = [
      ['Overview', 'Report ID', report.id, report.generatedAt],
      ['Overview', 'Incident ID', report.incidentId, report.detectionTimestamp],
      ['Overview', 'Title', report.title, ''],
      ['Overview', 'Category', report.category, ''],
      ['Overview', 'Severity', report.severity, ''],
      ['Overview', 'Risk Score', `${report.riskScore}/100`, ''],
      ['Overview', 'Model Confidence', `${Math.round(report.modelConfidence * 100)}%`, ''],
      ['Overview', 'Human Approval', report.humanApprovalStatus, ''],
      ['Overview', 'Root Cause', report.possibleRootCause, ''],
      ['Overview', 'Lessons Learned', report.lessonsLearned, ''],
      ...report.agentFindings.map((a) => ['Agent Finding', a.agentName, `${a.status}: ${a.conclusion}`, '']),
      ...report.timeline.map((t) => ['Timeline', t.eventCategory, `${t.affectedUser} @ ${t.affectedSystem}: ${t.description}`, t.timestamp]),
      ...report.simulatedStrategies.map((s) => [
        'Simulated Strategy',
        s.strategyName,
        `Security=${s.securityImpact}% Disruption=${s.businessDisruption}% ProjectedRisk=${s.projectedRiskAfter}`,
        '',
      ]),
    ].map((r) => r.map(csvEscape).join(','));

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${report.id}.csv"`);
    res.send(header + rows.join('\n'));
  });

  // --- Evaluation Suite ---
  app.post('/api/evaluation/run', (_req, res) => {
    const state = getOrSeedState();
    const evaluation = runRealEvaluationSuite(state);
    state.evaluation = evaluation;
    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'RUN_EVALUATION',
      'Evaluation',
      'EVAL-BENCH',
      `Executed held-out benchmark evaluation: Baseline F1=${evaluation.baseline.f1}, Verified F1=${evaluation.verifiedPipeline.f1}, Random Forest F1=${evaluation.randomForest.f1}.`,
    );
    saveState(state);
    res.json({ evaluation });
  });

  // --- Settings ---
  app.patch('/api/settings', (req, res) => {
    const schema = z.object({
      analystDisplayName: z.string().min(2).max(60).optional(),
      autoVerifyBenignThreshold: z.number().min(0.4).max(0.95).optional(),
      escalationConfidenceThreshold: z.number().min(0.3).max(0.9).optional(),
      enableGeminiEnrichment: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid settings update.' });
      return;
    }
    const state = getOrSeedState();
    state.settings = { ...state.settings, ...parsed.data };
    addAuditLog(
      state,
      state.settings.analystDisplayName,
      'UPDATE_SETTINGS',
      'Settings',
      'APP-CONFIG',
      'Updated analyst review thresholds and preferences.',
    );
    saveState(state);
    res.json({ settings: state.settings });
  });

  app.post('/api/reset-workspace', (_req, res) => {
    const fresh = seedInitialState();
    resetState(fresh);
    res.json({ ok: true, incidents: fresh.incidents.length, events: fresh.securityEvents.length });
  });

  // Error handler for API routes
  app.use('/api', (err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const message = err instanceof Error ? err.message : 'Unexpected server error';
    res.status(500).json({ error: message });
  });

  // --- Vite Middleware (Dev) or Static Dist (Prod) ---
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  const PORT = Number(process.env.PORT ?? 3000);
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AEGIS server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start AEGIS server:', err);
  process.exit(1);
});
