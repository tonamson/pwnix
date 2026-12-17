'use client';

import {useTranslations} from 'next-intl';
import {Badge} from '@/components/ui';
import {cn} from '@/lib/cn';
import {humanizeEnum, statusTone} from '@/lib/format';
import type {Node, NodeEdge} from '@/lib/types';

type GraphViewProps = {
  nodes: Node[];
  edges: NodeEdge[];
  ariaLabel?: string;
  selectedNodeId?: string | null;
  onSelectNode?: (nodeId: string) => void;
};

type NodePosition = {
  x: number;
  y: number;
  layer: number;
  row: number;
};

type Layout = {
  positions: Map<string, NodePosition>;
  width: number;
  height: number;
};

const CARD_WIDTH = 216;
const CARD_HEIGHT = 92;
const GAP_X = 88;
const GAP_Y = 22;
const PADDING = 14;

const NODE_TYPES = ['plan', 'agent', 'tool', 'approval_gate', 'report'] as const;
const EDGE_KINDS = ['depends_on', 'handoff', 'evidence'] as const;

const TYPE_ACCENT: Record<string, string> = {
  plan: 'border-l-primary',
  agent: 'border-l-success',
  tool: 'border-l-warning',
  approval_gate: 'border-l-danger',
  report: 'border-l-primary',
};

const EDGE_STROKE: Record<string, string> = {
  depends_on: 'var(--muted)',
  handoff: 'var(--primary)',
  evidence: 'var(--success)',
};

const EDGE_DASH: Record<string, string | undefined> = {
  depends_on: undefined,
  handoff: '6 4',
  evidence: '2 4',
};

function computeLayout(nodes: Node[], edges: NodeEdge[]): Layout {
  const ids = new Set(nodes.map((node) => node.id));
  const layers = new Map<string, number>();
  const indegree = new Map<string, number>();
  for (const node of nodes) {
    layers.set(node.id, 0);
    indegree.set(node.id, 0);
  }
  const outgoing = new Map<string, string[]>();
  for (const edge of edges) {
    if (!ids.has(edge.from_node) || !ids.has(edge.to_node) || edge.from_node === edge.to_node) {
      continue;
    }
    const existing = outgoing.get(edge.from_node);
    if (existing) {
      existing.push(edge.to_node);
    } else {
      outgoing.set(edge.from_node, [edge.to_node]);
    }
    indegree.set(edge.to_node, (indegree.get(edge.to_node) ?? 0) + 1);
  }

  // Longest-path layering via Kahn's algorithm. Nodes in a cycle keep layer 0
  // and are still positioned without overlap.
  const queue: string[] = [];
  for (const node of nodes) {
    if ((indegree.get(node.id) ?? 0) === 0) {
      queue.push(node.id);
    }
  }
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current) break;
    const currentLayer = layers.get(current) ?? 0;
    for (const next of outgoing.get(current) ?? []) {
      layers.set(next, Math.max(layers.get(next) ?? 0, currentLayer + 1));
      const remaining = (indegree.get(next) ?? 0) - 1;
      indegree.set(next, remaining);
      if (remaining === 0) {
        queue.push(next);
      }
    }
  }

  const rowsByLayer = new Map<number, number>();
  const positions = new Map<string, NodePosition>();
  let maxLayer = 0;
  let maxRows = 1;
  for (const node of nodes) {
    const layer = layers.get(node.id) ?? 0;
    if (layer > maxLayer) maxLayer = layer;
    const row = rowsByLayer.get(layer) ?? 0;
    rowsByLayer.set(layer, row + 1);
    if (row + 1 > maxRows) maxRows = row + 1;
    positions.set(node.id, {
      x: PADDING + layer * (CARD_WIDTH + GAP_X),
      y: PADDING + row * (CARD_HEIGHT + GAP_Y),
      layer,
      row,
    });
  }

  const width = PADDING * 2 + (maxLayer + 1) * CARD_WIDTH + maxLayer * GAP_X;
  const height = PADDING * 2 + maxRows * CARD_HEIGHT + (maxRows - 1) * GAP_Y;
  return {positions, width, height};
}

export default function GraphView({
  nodes,
  edges,
  ariaLabel,
  selectedNodeId = null,
  onSelectNode,
}: GraphViewProps) {
  const t = useTranslations('Runs');

  const typeLabels: Record<string, string> = {
    plan: t('nodeTypePlan'),
    agent: t('nodeTypeAgent'),
    tool: t('nodeTypeTool'),
    approval_gate: t('nodeTypeApprovalGate'),
    report: t('nodeTypeReport'),
  };
  const statusLabels: Record<string, string> = {
    pending: t('nodeStatusPending'),
    ready: t('nodeStatusReady'),
    running: t('nodeStatusRunning'),
    waiting_approval: t('nodeStatusWaitingApproval'),
    paused: t('nodeStatusPaused'),
    done: t('nodeStatusDone'),
    failed: t('nodeStatusFailed'),
    skipped: t('nodeStatusSkipped'),
    cancelled: t('nodeStatusCancelled'),
  };
  const edgeLabels: Record<string, string> = {
    depends_on: t('graphEdgeDepends'),
    handoff: t('graphEdgeHandoff'),
    evidence: t('graphEdgeEvidence'),
  };
  const roleLabels: Record<string, string> = {
    supervisor: t('roleSupervisor'),
    planner: t('rolePlanner'),
    recon: t('roleRecon'),
    analyst: t('roleAnalyst'),
    exploit: t('roleExploit'),
    verifier: t('roleVerifier'),
    reporter: t('roleReporter'),
    curator: t('roleCurator'),
  };

  const typeText = (value: string) => typeLabels[value] ?? humanizeEnum(value);
  const statusText = (value: string) => statusLabels[value] ?? humanizeEnum(value);
  const edgeText = (value: string) => edgeLabels[value] ?? humanizeEnum(value);
  const roleText = (value: string) => roleLabels[value] ?? humanizeEnum(value);

  if (nodes.length === 0) {
    return <p className="text-sm text-muted">{t('graphEmpty')}</p>;
  }

  const {positions, width, height} = computeLayout(nodes, edges);
  const nodeTitles = new Map(nodes.map((node) => [node.id, node.title || node.id]));

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-muted">
        <span className="font-medium text-text">{t('graphLegendTitle')}:</span>
        <span className="inline-flex flex-wrap items-center gap-3">
          {NODE_TYPES.map((type) => (
            <span key={type} className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className={cn(
                  'inline-block h-2.5 w-2.5 rounded-sm border-l-4 bg-surface-2',
                  TYPE_ACCENT[type],
                )}
              />
              {typeText(type)}
            </span>
          ))}
        </span>
        <span className="inline-flex flex-wrap items-center gap-3">
          {EDGE_KINDS.map((kind) => (
            <span key={kind} className="inline-flex items-center gap-1.5">
              <svg width="22" height="8" viewBox="0 0 22 8" aria-hidden="true">
                <line
                  x1="0"
                  y1="4"
                  x2="22"
                  y2="4"
                  strokeWidth="1.75"
                  strokeDasharray={EDGE_DASH[kind]}
                  style={{stroke: EDGE_STROKE[kind]}}
                />
              </svg>
              {edgeText(kind)}
            </span>
          ))}
        </span>
      </div>
      {onSelectNode ? <p className="text-xs text-muted">{t('graphHint')}</p> : null}

      <div
        role="group"
        aria-label={ariaLabel ?? t('graphAriaLabel')}
        className="overflow-x-auto rounded-card border border-border bg-surface-2/50 p-2"
      >
        <div className="relative min-w-fit" style={{width, height}}>
          <svg
            width={width}
            height={height}
            viewBox={`0 0 ${width} ${height}`}
            aria-hidden="true"
            className="absolute left-0 top-0"
          >
            <defs>
              <marker id="graph-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 z" style={{fill: 'var(--muted)'}} />
              </marker>
            </defs>
            {edges.map((edge, index) => {
              const from = positions.get(edge.from_node);
              const to = positions.get(edge.to_node);
              if (!from || !to) return null;
              const x1 = from.x + CARD_WIDTH;
              const y1 = from.y + CARD_HEIGHT / 2;
              const x2 = to.x;
              const y2 = to.y + CARD_HEIGHT / 2;
              const stroke = EDGE_STROKE[edge.kind] ?? 'var(--muted)';
              const dash = EDGE_DASH[edge.kind];
              return (
                <line
                  key={`${edge.from_node}-${edge.to_node}-${edge.kind}-${index}`}
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  strokeWidth={1.5}
                  strokeDasharray={dash}
                  markerEnd="url(#graph-arrow)"
                  style={{stroke}}
                />
              );
            })}
          </svg>
          <div role="list" aria-label={t('graphNodesLabel')}>
            {nodes.map((node) => {
              const position = positions.get(node.id);
              if (!position) return null;
              const selected = selectedNodeId === node.id;
              const accent = TYPE_ACCENT[node.type] ?? 'border-l-border';
              return (
                <div
                  key={node.id}
                  role="listitem"
                  className="absolute"
                  style={{left: position.x, top: position.y, width: CARD_WIDTH, height: CARD_HEIGHT}}
                >
                  <button
                    type="button"
                    onClick={() => onSelectNode?.(node.id)}
                    aria-pressed={selected}
                    className={cn(
                      'flex h-full w-full flex-col overflow-hidden rounded-card border border-l-4 border-border bg-surface p-2.5 text-left text-text shadow-sm transition-colors hover:bg-surface-2',
                      'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-surface-2',
                      accent,
                      selected && 'ring-2 ring-primary',
                    )}
                  >
                    <span
                      title={node.title}
                      className="w-full truncate text-[13px] font-semibold text-text"
                    >
                      {node.title || t('nodeUntitled')}
                    </span>
                    <span className="mt-0.5 w-full truncate text-[11px] text-muted">
                      {typeText(node.type)} · {node.agent_role ? roleText(node.agent_role) : '—'}
                    </span>
                    <span className="mt-auto flex items-center gap-1.5">
                      <Badge tone={statusTone(node.status)} className="px-1.5 py-0 text-[11px]">
                        {statusText(node.status)}
                      </Badge>
                      <span className="text-[11px] text-muted">
                        {t('nodeAttempts')}: {node.attempts}
                      </span>
                    </span>
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <details className="rounded-card border border-border bg-surface p-3">
        <summary className="cursor-pointer text-xs font-medium text-text">
          {t('graphTextList')}
        </summary>
        <div className="mt-3 space-y-3">
          <div>
            <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">
              {t('graphNodesLabel')}
            </div>
            <ul className="list-disc space-y-1 pl-5 text-xs text-text">
              {nodes.map((node) => (
                <li key={node.id}>
                  {node.title || t('nodeUntitled')} — {typeText(node.type)} ·{' '}
                  {node.agent_role ? roleText(node.agent_role) : '—'} ·{' '}
                  {statusText(node.status)}
                </li>
              ))}
            </ul>
          </div>
          <div>
            <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">
              {t('graphEdgesLabel')}
            </div>
            {edges.length === 0 ? (
              <p className="text-xs text-muted">{t('graphNoEdges')}</p>
            ) : (
              <ul className="list-disc space-y-1 pl-5 text-xs text-text">
                {edges.map((edge, index) => (
                  <li key={`${edge.from_node}-${edge.to_node}-${index}`}>
                    {nodeTitles.get(edge.from_node) ?? edge.from_node} →{' '}
                    {nodeTitles.get(edge.to_node) ?? edge.to_node} ({edgeText(edge.kind)})
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </details>
    </div>
  );
}
