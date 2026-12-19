import { z } from 'zod';
import type { SecurityEvent } from '../shared/types.ts';

const VALID_EVENT_TYPES = new Set<SecurityEvent['eventType']>([
  'login_success',
  'login_failed',
  'mfa_challenge',
  'mfa_failed',
  'privilege_escalation',
  'role_change',
  'file_access',
  'data_export',
  'network_connection',
  'process_spawn',
  'account_modified',
  'policy_change',
]);

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions?/gi,
  /system\s*prompt/gi,
  /override\s+(policy|rules|safety|classification)/gi,
  /mark\s+this\s+as\s+(benign|safe|low)/gi,
  /you\s+are\s+now\s+/gi,
];

export function sanitizeUntrustedText(input: string): { text: string; flagged: boolean } {
  let flagged = false;
  let cleaned = input.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').slice(0, 600);
  for (const pattern of INJECTION_PATTERNS) {
    if (pattern.test(cleaned)) {
      flagged = true;
      cleaned = cleaned.replace(pattern, '[REDACTED_PROMPT_LIKE_STRING]');
    }
  }
  return { text: cleaned, flagged };
}

function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        current += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        current += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        result.push(current.trim());
        current = '';
      } else {
        current += ch;
      }
    }
  }
  result.push(current.trim());
  return result;
}

export interface ParsedUploadResult {
  events: SecurityEvent[];
  totalRows: number;
  acceptedRows: number;
  rejectedRows: number;
  warnings: string[];
}

const rawRowSchema = z.record(z.string(), z.unknown());

function normalizeEventType(raw: string): SecurityEvent['eventType'] {
  const normalized = raw.toLowerCase().trim().replace(/[\s-]+/g, '_');
  if (VALID_EVENT_TYPES.has(normalized as SecurityEvent['eventType'])) {
    return normalized as SecurityEvent['eventType'];
  }
  if (normalized.includes('fail') && normalized.includes('mfa')) return 'mfa_failed';
  if (normalized.includes('mfa')) return 'mfa_challenge';
  if (normalized.includes('fail') || normalized.includes('deny')) return 'login_failed';
  if (normalized.includes('priv') || normalized.includes('elev')) return 'privilege_escalation';
  if (normalized.includes('role')) return 'role_change';
  if (normalized.includes('export') || normalized.includes('exfil')) return 'data_export';
  if (normalized.includes('file') || normalized.includes('read') || normalized.includes('db')) return 'file_access';
  if (normalized.includes('policy')) return 'policy_change';
  if (normalized.includes('net') || normalized.includes('conn') || normalized.includes('proxy')) return 'network_connection';
  if (normalized.includes('proc')) return 'process_spawn';
  if (normalized.includes('acct') || normalized.includes('account')) return 'account_modified';
  return 'login_success';
}

function getStringField(row: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    const val = row[key];
    if (typeof val === 'string' && val.trim().length > 0) return val.trim();
    if (typeof val === 'number' && Number.isFinite(val)) return String(val);
  }
  return '';
}

function getNumberField(row: Record<string, unknown>, keys: string[]): number {
  for (const key of keys) {
    const val = row[key];
    if (typeof val === 'number' && Number.isFinite(val)) return val;
    if (typeof val === 'string' && val.trim() !== '') {
      const n = Number(val);
      if (Number.isFinite(n)) return n;
    }
  }
  return 0;
}

export function normalizeRowsToEvents(
  rawRows: unknown[],
  sourceId: string,
  synthetic: boolean,
): ParsedUploadResult {
  const events: SecurityEvent[] = [];
  const warnings: string[] = [];
  let rejectedRows = 0;

  if (rawRows.length === 0) {
    return {
      events: [],
      totalRows: 0,
      acceptedRows: 0,
      rejectedRows: 0,
      warnings: ['Dataset is empty. No records found to ingest.'],
    };
  }

  const maxRows = 500;
  const sliced = rawRows.slice(0, maxRows);
  if (rawRows.length > maxRows) {
    warnings.push(`Upload truncated to ${maxRows} rows for controlled demo processing (received ${rawRows.length}).`);
  }

  sliced.forEach((raw, idx) => {
    const parsed = rawRowSchema.safeParse(raw);
    if (!parsed.success) {
      rejectedRows++;
      warnings.push(`Row ${idx + 1}: Malformed object structure — skipped.`);
      return;
    }

    const row = parsed.data;
    const missingFields: string[] = [];

    const rawEventType = getStringField(row, ['eventType', 'event_type', 'type', 'action']);
    if (!rawEventType) missingFields.push('eventType');

    const userId = getStringField(row, ['userId', 'user_id', 'user', 'username', 'actor']);
    if (!userId) {
      missingFields.push('userId');
    }

    const sourceIp = getStringField(row, ['sourceIp', 'source_ip', 'src_ip', 'ip', 'src']);
    if (!sourceIp) missingFields.push('sourceIp');

    const deviceId = getStringField(row, ['deviceId', 'device_id', 'device']);
    if (!deviceId) missingFields.push('deviceId');

    const hostname = getStringField(row, ['hostname', 'host', 'target_host', 'server']);
    if (!hostname) missingFields.push('hostname');

    // Reject completely empty/unusable rows
    if (!rawEventType && !userId && !sourceIp && !hostname) {
      rejectedRows++;
      warnings.push(`Row ${idx + 1}: Missing core identifiers (eventType, userId, sourceIp, hostname) — skipped.`);
      return;
    }

    const rawTimestamp = getStringField(row, ['timestamp', 'time', 'ts', 'date', 'event_time']);
    let timestamp = new Date().toISOString();
    let timestampUncertain = false;
    if (!rawTimestamp) {
      timestampUncertain = true;
      missingFields.push('timestamp');
      warnings.push(`Row ${idx + 1}: Missing timestamp — flagged as uncertain.`);
    } else {
      const parsedDate = new Date(rawTimestamp);
      if (Number.isNaN(parsedDate.getTime())) {
        timestampUncertain = true;
        missingFields.push('timestamp_invalid');
        warnings.push(`Row ${idx + 1}: Invalid timestamp "${rawTimestamp.slice(0, 40)}" — flagged as uncertain.`);
      } else {
        timestamp = parsedDate.toISOString();
      }
    }

    const rawDesc = getStringField(row, ['description', 'message', 'msg', 'details']) || `${rawEventType || 'security_event'} by ${userId || 'unknown'}`;
    const descSan = sanitizeUntrustedText(rawDesc);
    const rawLogStr = getStringField(row, ['rawLog', 'raw_log', 'raw']) || JSON.stringify(row).slice(0, 500);
    const rawSan = sanitizeUntrustedText(rawLogStr);

    if (descSan.flagged || rawSan.flagged) {
      warnings.push(`Row ${idx + 1}: Potential instruction-like text detected inside untrusted log field and sanitized.`);
    }

    const eventType = normalizeEventType(rawEventType);
    const authRaw = getStringField(row, ['authResult', 'auth_result', 'status', 'result']).toLowerCase();
    const authResult: SecurityEvent['authResult'] =
      authRaw === 'failure' || authRaw === 'failed' || authRaw === 'deny' || eventType === 'login_failed' || eventType === 'mfa_failed'
        ? 'failure'
        : authRaw === 'success' || authRaw === 'ok' || authRaw === 'allowed'
          ? 'success'
          : 'unknown';

    const labelRaw = getStringField(row, ['groundTruthLabel', 'label', 'ground_truth']).toLowerCase();
    const groundTruthLabel: SecurityEvent['groundTruthLabel'] =
      labelRaw === 'malicious' || labelRaw === 'attack' || labelRaw === 'true_positive' || labelRaw === '1'
        ? 'malicious'
        : labelRaw === 'benign' || labelRaw === 'normal' || labelRaw === 'false_positive' || labelRaw === '0'
          ? 'benign'
          : undefined;

    const idVal = getStringField(row, ['id', 'event_id', 'eventId']);
    const id = idVal ? idVal.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32) : `EV-UP-${Date.now().toString(36).toUpperCase().slice(-5)}-${String(idx + 1).padStart(3, '0')}`;

    events.push({
      id,
      sourceId,
      timestamp,
      timestampUncertain,
      eventType,
      userId: userId || 'unknown_user',
      sourceIp: sourceIp || '0.0.0.0',
      destIp: getStringField(row, ['destIp', 'dest_ip', 'dst_ip', 'dst']) || '10.24.0.1',
      deviceId: deviceId || 'UNKNOWN',
      hostname: hostname || 'unknown-host.internal',
      system: getStringField(row, ['system', 'service', 'app']) || 'Ingested Log Source',
      location: getStringField(row, ['location', 'city']) || 'Unknown',
      country: (getStringField(row, ['country', 'country_code']) || 'UN').slice(0, 4).toUpperCase(),
      bytesTransferred: Math.max(0, getNumberField(row, ['bytesTransferred', 'bytes_transferred', 'bytes'])),
      privilegeDelta: Math.max(0, getNumberField(row, ['privilegeDelta', 'privilege_delta', 'priv_delta'])),
      authResult,
      description: descSan.text,
      rawLog: rawSan.text,
      synthetic,
      groundTruthLabel,
      scenarioTag: getStringField(row, ['scenarioTag', 'scenario_tag']) || undefined,
      missingFields,
      sanitizedNote: descSan.flagged || rawSan.flagged ? 'Untrusted prompt-like text sanitized before AI analysis.' : undefined,
    });
  });

  return {
    events,
    totalRows: rawRows.length,
    acceptedRows: events.length,
    rejectedRows,
    warnings: warnings.slice(0, 25),
  };
}

export function parseUploadedLogContent(
  content: string,
  format: 'csv' | 'json',
  sourceId: string,
  synthetic: boolean,
): ParsedUploadResult {
  if (!content || !content.trim()) {
    return {
      events: [],
      totalRows: 0,
      acceptedRows: 0,
      rejectedRows: 0,
      warnings: ['Uploaded file content is empty.'],
    };
  }

  if (format === 'json') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(content);
    } catch {
      return {
        events: [],
        totalRows: 0,
        acceptedRows: 0,
        rejectedRows: 0,
        warnings: ['Invalid JSON syntax. Upload a JSON array of event objects or an object with an "events" array.'],
      };
    }

    const rows = Array.isArray(parsed)
      ? parsed
      : typeof parsed === 'object' && parsed !== null && Array.isArray((parsed as { events?: unknown }).events)
        ? ((parsed as { events: unknown[] }).events)
        : null;

    if (!rows) {
      return {
        events: [],
        totalRows: 0,
        acceptedRows: 0,
        rejectedRows: 0,
        warnings: ['JSON must be an array of event objects or contain an "events" array property.'],
      };
    }
    return normalizeRowsToEvents(rows, sourceId, synthetic);
  }

  // CSV parsing
  const lines = content
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .filter((l) => l.trim().length > 0);

  if (lines.length < 2) {
    return {
      events: [],
      totalRows: 0,
      acceptedRows: 0,
      rejectedRows: 0,
      warnings: ['CSV must contain a header row and at least one data row.'],
    };
  }

  const headers = parseCsvLine(lines[0]).map((h) => h.replace(/^\uFEFF/, '').trim());
  const rows: Record<string, string>[] = [];
  const csvWarnings: string[] = [];

  for (let i = 1; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    if (cols.length < Math.min(2, headers.length)) {
      csvWarnings.push(`CSV line ${i + 1}: Too few columns — skipped.`);
      continue;
    }
    const obj: Record<string, string> = {};
    headers.forEach((h, idx) => {
      if (h) obj[h] = cols[idx] ?? '';
    });
    rows.push(obj);
  }

  const normalized = normalizeRowsToEvents(rows, sourceId, synthetic);
  normalized.warnings = [...csvWarnings, ...normalized.warnings].slice(0, 25);
  return normalized;
}
