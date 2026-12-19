import fs from 'node:fs';
import path from 'node:path';
import type { DatabaseState } from '../shared/types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.join(DATA_DIR, 'aegis-db.json');

export function createEmptyState(): DatabaseState {
  return {
    users: [],
    securityEvents: [],
    alerts: [],
    incidents: [],
    agentExecutions: [],
    evidenceRecords: [],
    riskAssessments: [],
    incidentTimeline: [],
    historicalMemory: [],
    responseSimulations: [],
    approvalRecords: [],
    incidentReports: [],
    dataSources: [],
    auditLogs: [],
    evaluation: null,
    settings: {
      analystDisplayName: 'SOC Analyst',
      autoVerifyBenignThreshold: 0.72,
      escalationConfidenceThreshold: 0.65,
      enableGeminiEnrichment: true,
      geminiStatusNote: 'Uses server-side GEMINI_API_KEY via @google/genai Interactions API when configured.',
      deploymentMode: 'Controlled Demonstration (Uploaded & Synthetic Logs)',
      mlRuntimeNote: 'In-process TypeScript Isolation Forest & Random Forest (Node.js runtime; Python scikit-learn unavailable in container).',
    },
  };
}

let cachedState: DatabaseState | null = null;

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

export function loadState(): DatabaseState {
  if (cachedState) {
    return cachedState;
  }
  ensureDataDir();
  if (fs.existsSync(DB_FILE)) {
    try {
      const raw = fs.readFileSync(DB_FILE, 'utf8');
      const parsed = JSON.parse(raw) as Partial<DatabaseState>;
      cachedState = {
        ...createEmptyState(),
        ...parsed,
        settings: {
          ...createEmptyState().settings,
          ...(parsed.settings ?? {}),
        },
      };
      return cachedState;
    } catch {
      cachedState = createEmptyState();
      return cachedState;
    }
  }
  cachedState = createEmptyState();
  return cachedState;
}

export function saveState(state: DatabaseState): void {
  ensureDataDir();
  cachedState = state;
  const tmpFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(state, null, 2), 'utf8');
  fs.renameSync(tmpFile, DB_FILE);
}

export function resetState(newState: DatabaseState): void {
  saveState(newState);
}

export function addAuditLog(
  state: DatabaseState,
  actor: string,
  action: string,
  entityType: string,
  entityId: string,
  details: string,
): void {
  const id = `AUD-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
  state.auditLogs.unshift({
    id,
    timestamp: new Date().toISOString(),
    actor,
    action,
    entityType,
    entityId,
    details,
  });
  if (state.auditLogs.length > 500) {
    state.auditLogs = state.auditLogs.slice(0, 500);
  }
}

export function getDbPath(): string {
  return DB_FILE;
}
