import { useEffect, useMemo, useState } from 'react';
import type {
  AttackPathGraph,
  AttackPathNode,
  IncidentRecord,
  SecurityEvent,
} from '../../shared/types.ts';
import { api } from '../lib/api.ts';
import {
  EmptyNotice,
  IncidentSelector,
  PageIntro,
  SectionHeading,
  severityDotColor,
  severityTextClass,
} from '../components/ui.tsx';

export function CrossEventCorrelationPage({
  incidents,
  events,
  selectedIncidentId,
  onSelectIncident,
}: {
  incidents: IncidentRecord[];
  events: SecurityEvent[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
}) {
  const activeIncidents = selectedIncidentId === 'All'
    ? incidents
    : incidents.filter((i) => i.id === selectedIncidentId);

  const links = activeIncidents.flatMap((i) => i.correlationLinks);
  const eventMap = new Map(events.map((e) => [e.id, e]));

  return (
    <div>
      <PageIntro
        title="Cross-Event Correlation"
        description="Deterministic evidence-based correlation connecting events strictly via exact matching user IDs, IP addresses, devices, hostnames, and timestamps. Distinguishes Observed links from Possible hypotheses."
        actions={
          <IncidentSelector
            incidents={incidents}
            selectedId={selectedIncidentId}
            onSelect={onSelectIncident}
            includeAll
          />
        }
      />

      {links.length === 0 ? (
        <EmptyNotice
          title="No correlation links available"
          description="Select another incident or upload multi-event logs sharing identity or network identifiers."
        />
      ) : (
        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1b2a45] text-slate-400">
                <th className="px-4 py-2.5 font-medium">Incident</th>
                <th className="px-4 py-2.5 font-medium">Connected Events</th>
                <th className="px-4 py-2.5 font-medium">Relation</th>
                <th className="px-4 py-2.5 font-medium">Exact Matched Fields</th>
                <th className="px-4 py-2.5 font-medium text-right">Time Δ</th>
                <th className="px-4 py-2.5 font-medium">Rationale &amp; Missing Data</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#15223a]">
              {links.map((link) => {
                const src = eventMap.get(link.sourceEventId);
                const tgt = eventMap.get(link.targetEventId);
                return (
                  <tr key={link.id} className="hover:bg-[#111c32]">
                    <td className="px-4 py-3 font-mono text-sky-300 whitespace-nowrap">{link.incidentId}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-200 whitespace-nowrap">
                      {link.sourceEventId} → {link.targetEventId}
                      <div className="text-slate-500">
                        {src?.eventType.replace(/_/g, ' ')} → {tgt?.eventType.replace(/_/g, ' ')}
                      </div>
                    </td>
                    <td className={`px-4 py-3 font-medium whitespace-nowrap ${link.relationshipType === 'Observed' ? 'text-emerald-400' : 'text-amber-300'}`}>
                      {link.relationshipType}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-200">
                      {link.matchedFields.join(', ')}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-300 whitespace-nowrap">
                      {link.timeDeltaSeconds !== null ? `${Math.round(link.timeDeltaSeconds / 60)}m` : 'Unknown'}
                    </td>
                    <td className="px-4 py-3 text-slate-300 max-w-sm">
                      <div>{link.rationale}</div>
                      {link.missingInformation && (
                        <div className="text-amber-300 text-[11px] mt-0.5">Missing: {link.missingInformation}</div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const LAYER_ORDER: AttackPathNode['type'][] = ['IP', 'Device', 'User', 'Event', 'Host', 'Incident'];

export function AttackPathPage({
  incidents,
  selectedIncidentId,
  onSelectIncident,
}: {
  incidents: IncidentRecord[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
}) {
  const [graph, setGraph] = useState<AttackPathGraph | null>(null);
  const [sevFilter, setSevFilter] = useState('All');
  const [entityFilter, setEntityFilter] = useState('All');
  const [selectedNode, setSelectedNode] = useState<AttackPathNode | null>(null);
  const [error, setError] = useState<string | null>(null);

  const effectiveIncidentId = selectedIncidentId === 'All' ? incidents[0]?.id ?? 'All' : selectedIncidentId;

  useEffect(() => {
    let active = true;
    setError(null);
    api
      .getAttackPath({
        incidentId: effectiveIncidentId,
        severity: sevFilter,
        entityType: entityFilter,
      })
      .then((res) => {
        if (!active) return;
        setGraph(res);
        setSelectedNode(res.nodes[0] ?? null);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Failed to load attack path graph.');
      });
    return () => {
      active = false;
    };
  }, [effectiveIncidentId, sevFilter, entityFilter]);

  const layout = useMemo(() => {
    if (!graph) return { positions: new Map<string, { x: number; y: number }>(), width: 1000, height: 420 };
    const buckets = new Map<string, AttackPathNode[]>();
    for (const n of graph.nodes) {
      const list = buckets.get(n.type) ?? [];
      list.push(n);
      buckets.set(n.type, list);
    }
    const positions = new Map<string, { x: number; y: number }>();
    const activeLayers = LAYER_ORDER.filter((l) => (buckets.get(l)?.length ?? 0) > 0);
    const width = Math.max(920, activeLayers.length * 175);
    const maxNodesInLayer = Math.max(1, ...Array.from(buckets.values()).map((a) => a.length));
    const height = Math.max(380, maxNodesInLayer * 58 + 70);

    activeLayers.forEach((layer, lIdx) => {
      const nodesInLayer = buckets.get(layer) ?? [];
      const x = 90 + (lIdx * (width - 180)) / Math.max(1, activeLayers.length - 1);
      nodesInLayer.forEach((node, idx) => {
        const y = 60 + ((idx + 0.5) * (height - 100)) / Math.max(1, nodesInLayer.length);
        positions.set(node.id, { x, y });
      });
    });

    return { positions, width, height };
  }, [graph]);

  return (
    <div>
      <PageIntro
        title="Attack Path Reconstruction"
        description="Interactive evidence-grounded graph connecting source IPs, devices, users, events, hosts, and incidents. Solid edges are directly observed; dashed edges mark incomplete paths or hypotheses."
        actions={
          <IncidentSelector
            incidents={incidents}
            selectedId={effectiveIncidentId}
            onSelect={onSelectIncident}
          />
        }
      />

      <div className="flex flex-wrap items-center gap-2 mb-4">
        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value)}
          className="rounded-md border border-[#243656] bg-[#0c1424] px-3 py-1.5 text-xs text-slate-100"
        >
          <option value="All">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          value={entityFilter}
          onChange={(e) => setEntityFilter(e.target.value)}
          className="rounded-md border border-[#243656] bg-[#0c1424] px-3 py-1.5 text-xs text-slate-100"
        >
          <option value="All">All Entity Types</option>
          <option value="IP">IP</option>
          <option value="Device">Device</option>
          <option value="User">User</option>
          <option value="Event">Event</option>
          <option value="Host">Host</option>
        </select>

        <span className="text-xs text-slate-400 ml-auto">
          Solid line = Observed · Dashed amber = Hypothesis / Missing data
        </span>
      </div>

      {error && (
        <div className="rounded-md border border-red-400/40 bg-red-500/10 px-4 py-3 text-xs text-red-300 mb-4">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-4">
        <div className="xl:col-span-3 rounded-lg bg-[#080f1c] border border-[#1b2a45] p-3 overflow-x-auto">
          {graph && graph.nodes.length > 0 ? (
            <svg viewBox={`0 0 ${layout.width} ${layout.height}`} className="w-full min-w-[760px] h-auto">
              {/* Edges */}
              {graph.edges.map((edge) => {
                const p1 = layout.positions.get(edge.source);
                const p2 = layout.positions.get(edge.target);
                if (!p1 || !p2) return null;
                const isHyp = edge.relationType === 'Hypothesis';
                return (
                  <g key={edge.id}>
                    <line
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke={isHyp ? '#f59e0b' : '#33527d'}
                      strokeWidth={isHyp ? 1.5 : 1.3}
                      strokeDasharray={isHyp ? '5 4' : undefined}
                      opacity={0.78}
                    />
                  </g>
                );
              })}

              {/* Nodes */}
              {graph.nodes.map((node) => {
                const pos = layout.positions.get(node.id);
                if (!pos) return null;
                const isSel = selectedNode?.id === node.id;
                const accent = node.missingData ? '#f59e0b' : severityDotColor(node.severity);
                return (
                  <g
                    key={node.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onClick={() => setSelectedNode(node)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={-68}
                      y={-18}
                      width={136}
                      height={36}
                      rx={6}
                      fill={isSel ? '#162847' : '#0d182b'}
                      stroke={isSel ? '#38bdf8' : accent}
                      strokeWidth={isSel ? 2 : 1.2}
                    />
                    <text
                      x={0}
                      y={-3}
                      textAnchor="middle"
                      fill="#94a3b8"
                      fontSize={9}
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.type}
                    </text>
                    <text
                      x={0}
                      y={10}
                      textAnchor="middle"
                      fill="#e2e8f0"
                      fontSize={10}
                      fontFamily="Manrope, sans-serif"
                    >
                      {node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          ) : (
            <EmptyNotice
              title="No attack path nodes"
              description="Choose another incident or severity filter to render evidence relationships."
            />
          )}
        </div>

        <div className="rounded-lg bg-[#0c1424] border border-[#1b2a45] p-4 space-y-4">
          <SectionHeading title="Node Inspector" meta="Click any node in the graph" />
          {selectedNode ? (
            <div className="space-y-2 text-xs">
              <div className="font-mono text-sky-300">{selectedNode.type}</div>
              <div className="text-sm font-semibold text-slate-100 break-words">{selectedNode.label}</div>
              <div className={`font-medium ${severityTextClass(selectedNode.severity)}`}>
                Severity: {selectedNode.severity}
              </div>
              <p className="text-slate-300 leading-relaxed">{selectedNode.details}</p>
              <div className="pt-2 border-t border-[#1b2a45]">
                <div className="text-slate-400 mb-1">Linked Event IDs</div>
                <div className="font-mono text-[11px] text-slate-200 break-all">
                  {Array.from(new Set(selectedNode.eventIds)).join(', ')}
                </div>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-400">Select a node to inspect linked evidence.</p>
          )}

          {graph && graph.incompletePaths.length > 0 && (
            <div className="border-t border-[#1b2a45] pt-3">
              <div className="text-xs font-semibold text-amber-300 mb-1">Incomplete Log Paths</div>
              <ul className="text-[11px] text-amber-200/90 space-y-1 list-disc list-inside">
                {graph.incompletePaths.map((p, i) => (
                  <li key={i}>{p}</li>
                ))}
              </ul>
            </div>
          )}

          {graph && (
            <p className="text-[11px] text-slate-500 border-t border-[#1b2a45] pt-3 leading-relaxed">
              {graph.attributionDisclaimer}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
