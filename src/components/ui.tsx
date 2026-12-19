import type { ReactNode } from 'react';
import type { SeverityLevel, VerificationOutcome } from '../../shared/types.ts';

export function severityTextClass(severity: SeverityLevel): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-400';
    case 'High':
      return 'text-orange-400';
    case 'Medium':
      return 'text-amber-300';
    default:
      return 'text-emerald-400';
  }
}

export function severityDotColor(severity: SeverityLevel): string {
  switch (severity) {
    case 'Critical':
      return '#f87171';
    case 'High':
      return '#fb923c';
    case 'Medium':
      return '#fcd34d';
    default:
      return '#34d399';
  }
}

export function outcomeTextClass(outcome: VerificationOutcome): string {
  if (outcome === 'Likely Malicious') return 'text-red-400';
  if (outcome === 'Likely Benign') return 'text-emerald-400';
  return 'text-amber-300';
}

export function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Invalid time';
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1_000_000_000) return `${(bytes / 1_000_000_000).toFixed(2)} GB`;
  if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(1)} MB`;
  if (bytes >= 1_000) return `${(bytes / 1_000).toFixed(1)} KB`;
  return `${bytes} B`;
}

export function PageIntro({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between border-b border-[#1b2a45] pb-4 mb-6">
      <div className="max-w-3xl">
        <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-slate-100">{title}</h1>
        <p className="mt-1 text-sm text-slate-400 leading-relaxed">{description}</p>
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0 flex-wrap">{actions}</div>}
    </div>
  );
}

export function SectionHeading({
  title,
  meta,
  actions,
}: {
  title: string;
  meta?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
      <div>
        <h2 className="text-base font-semibold text-slate-100">{title}</h2>
        {meta && <p className="text-xs text-slate-400 mt-0.5">{meta}</p>}
      </div>
      {actions}
    </div>
  );
}

export function MetricBlock({
  label,
  value,
  hint,
  tone = 'default',
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: 'default' | 'accent' | 'critical' | 'warning' | 'safe';
}) {
  const valColor =
    tone === 'critical'
      ? 'text-red-400'
      : tone === 'warning'
        ? 'text-amber-300'
        : tone === 'safe'
          ? 'text-emerald-400'
          : tone === 'accent'
            ? 'text-sky-400'
            : 'text-slate-100';

  return (
    <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] px-4 py-3.5">
      <div className="text-xs text-slate-400">{label}</div>
      <div className={`mt-1 text-2xl font-semibold font-mono tabular-nums ${valColor}`}>{value}</div>
      {hint && <div className="mt-1 text-[11px] text-slate-500">{hint}</div>}
    </div>
  );
}

export function EmptyNotice({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-dashed border-[#243656] bg-[#0a111f] px-6 py-10 text-center">
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="mt-1.5 text-xs text-slate-400 max-w-md mx-auto leading-relaxed">{description}</p>
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  );
}

export function IncidentSelector({
  incidents,
  selectedId,
  onSelect,
  includeAll = false,
}: {
  incidents: Array<{ id: string; title: string; severity: SeverityLevel }>;
  selectedId: string;
  onSelect: (id: string) => void;
  includeAll?: boolean;
}) {
  return (
    <label className="inline-flex items-center gap-2 text-xs text-slate-400">
      <span className="whitespace-nowrap">Incident</span>
      <select
        value={selectedId}
        onChange={(e) => onSelect(e.target.value)}
        className="rounded-md border border-[#243656] bg-[#0c1424] px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-sky-400 max-w-[300px]"
      >
        {includeAll && <option value="All">All Incidents</option>}
        {incidents.map((inc) => (
          <option key={inc.id} value={inc.id}>
            {inc.id} · {inc.severity} · {inc.title.slice(0, 42)}
          </option>
        ))}
      </select>
    </label>
  );
}
