'use client';

import {useCallback, useMemo} from 'react';
import {useTranslations} from 'next-intl';
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  Handle,
  Position,
  MarkerType,
  type Node as FlowNode,
  type Edge as FlowEdge,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/style.css';
import {cn} from '@/lib/cn';
import {humanizeEnum} from '@/lib/format';
import type {NodeOverlay} from '@/lib/pentestMap.mjs';
import type {Node, NodeEdge} from '@/lib/types';

type GraphViewProps = {
  nodes: Node[];
  edges: NodeEdge[];
  ariaLabel?: string;
  selectedNodeId?: string | null;
  // Extra cards drawn as selected (multi-pick); selectedNodeId still drives edges.
  pickedNodeIds?: Set<string>;
  onSelectNode?: (nodeId: string) => void;
  // Optional map of node id -> highest finding severity on that node. When
  // present, a coloured corner marker flags vectors that found something.
  severityByNode?: Map<string, string>;
  // Optional set of node ids to emphasise (e.g. the path to an impact goal).
  // Highlighted-but-unselected nodes get a subtle ring so the path stands out.
  highlightedNodeIds?: Set<string>;
  // Lifecycle render flags, all server-derived (see lib/pentestMap.mjs). The
  // component only styles from them; it never decides lifecycle/reachability.
  lifecycleByNode?: Map<string, string>; // node id -> lifecycle string
  retestDueNodeIds?: Set<string>; // nodes to flag with a retest-due badge
  brokenGoalIds?: Set<string>; // goal nodes whose path to impact was cut
  overlayByNode?: Map<string, NodeOverlay>; // honeypot / scope markers
};

type Point = {x: number; y: number};

const CARD_WIDTH = 240;
const CARD_HEIGHT = 76;
const GAP_X = 96; // horizontal gap between columns (layers)
const GAP_Y = 28; // vertical gap between rows within a column
const PADDING = 8;

type StatusTone = 'success' | 'primary' | 'warning' | 'danger' | 'muted';

// One color dimension only: status. Type/role is written on the card as text.
const STATUS_TONE: Record<string, StatusTone> = {
  pending: 'muted',
  ready: 'primary',
  running: 'primary',
  waiting_approval: 'warning',
  paused: 'warning',
  done: 'success',
  failed: 'danger',
  skipped: 'muted',
  cancelled: 'muted',
};
const STATUS_ORDER = Object.keys(STATUS_TONE);

const TONE_VAR: Record<StatusTone, string> = {
  success: 'var(--success)',
  primary: 'var(--primary)',
  warning: 'var(--warning)',
  danger: 'var(--danger)',
  muted: 'var(--muted)',
};
const TONE_TEXT: Record<StatusTone, string> = {
  success: 'text-success',
  primary: 'text-primary',
  warning: 'text-warning',
  danger: 'text-danger',
  muted: 'text-muted',
};

// Highest finding severity on a node, mapped to a corner-marker tone so
// dangerous vectors stand out. Low/info stay muted to avoid false alarm.
const SEVERITY_TONE: Record<string, StatusTone> = {
  critical: 'danger',
  high: 'danger',
  medium: 'warning',
  low: 'muted',
  info: 'muted',
};

const EDGE_DASH: Record<string, string | undefined> = {
  depends_on: undefined,
  handoff: '6 4',
  evidence: '2 4',
};

function toneOf(status: string): StatusTone {
  return STATUS_TONE[status] ?? 'muted';
}

// Left-to-right layered layout (Sugiyama-style): longest-path columns, then a
// few barycenter sweeps over the row order within each column to cut crossings.
// React Flow renders the nodes/edges; this only decides where each card sits.
// ponytail: heuristic ordering; swap in a real crossing minimiser if runs grow past ~200 nodes.
function computeLayout(nodes: Node[], edges: NodeEdge[]): {positions: Map<string, Point>; order: string[]} {
  const ids = new Set(nodes.map((node) => node.id));
  const columnOf = new Map<string, number>();
  const indegree = new Map<string, number>();
  const outgoing = new Map<string, string[]>();
  for (const node of nodes) {
    columnOf.set(node.id, 0);
    indegree.set(node.id, 0);
    outgoing.set(node.id, []);
  }
  const valid = (edge: NodeEdge) =>
    ids.has(edge.from_node) && ids.has(edge.to_node) && edge.from_node !== edge.to_node;
  for (const edge of edges) {
    if (!valid(edge)) continue;
    outgoing.get(edge.from_node)?.push(edge.to_node);
    indegree.set(edge.to_node, (indegree.get(edge.to_node) ?? 0) + 1);
  }

  const queue = nodes.filter((node) => indegree.get(node.id) === 0).map((node) => node.id);
  for (let i = 0; i < queue.length; i++) {
    const next = (columnOf.get(queue[i]) ?? 0) + 1;
    for (const to of outgoing.get(queue[i]) ?? []) {
      columnOf.set(to, Math.max(columnOf.get(to) ?? 0, next));
      const remaining = (indegree.get(to) ?? 0) - 1;
      indegree.set(to, remaining);
      if (remaining === 0) queue.push(to);
    }
  }

  const columns: string[][] = [];
  for (const node of nodes) (columns[columnOf.get(node.id) ?? 0] ??= []).push(node.id);
  for (let i = 0; i < columns.length; i++) columns[i] ??= [];

  const neighbors = new Map<string, string[]>();
  for (const node of nodes) neighbors.set(node.id, []);
  for (const edge of edges) {
    if (!valid(edge)) continue;
    neighbors.get(edge.from_node)?.push(edge.to_node);
    neighbors.get(edge.to_node)?.push(edge.from_node);
  }

  const rowOf = new Map<string, number>();
  const rank = (column: string[]) =>
    column.forEach((id, i) => rowOf.set(id, i - (column.length - 1) / 2));
  columns.forEach(rank);
  for (let pass = 0; pass < 6; pass++) {
    const sequence = pass % 2 === 0 ? columns : [...columns].reverse();
    for (const column of sequence) {
      const score = new Map<string, number>();
      for (const id of column) {
        const around = neighbors.get(id) ?? [];
        score.set(
          id,
          around.length === 0
            ? (rowOf.get(id) ?? 0)
            : around.reduce((sum, other) => sum + (rowOf.get(other) ?? 0), 0) / around.length,
        );
      }
      column.sort((a, b) => (score.get(a) ?? 0) - (score.get(b) ?? 0));
      rank(column);
    }
  }

  const columnHeight = (column: string[]) =>
    column.length * CARD_HEIGHT + Math.max(0, column.length - 1) * GAP_Y;
  const contentHeight = Math.max(CARD_HEIGHT, ...columns.map(columnHeight));
  const positions = new Map<string, Point>();
  columns.forEach((column, depth) => {
    const x = PADDING + depth * (CARD_WIDTH + GAP_X);
    let y = PADDING + (contentHeight - columnHeight(column)) / 2;
    for (const id of column) {
      positions.set(id, {x, y});
      y += CARD_HEIGHT + GAP_Y;
    }
  });

  return {positions, order: columns.flat()};
}

type RunNodeData = {
  meta: string;
  title: string;
  statusLabel: string;
  tone: StatusTone;
  running: boolean;
  attempts: number;
  selected: boolean;
  highlighted: boolean;
  fullTitle: string;
  severityTone?: StatusTone;
  lifecycle?: string; // raw lifecycle, exposed as data-lifecycle for styling/tests
  dimmed: boolean; // greyed: fixed/absent findings no longer in play
  lifecycleLabel?: string; // localized label for the dimmed states
  retestDueLabel?: string; // set when the node is stale / retest-due
  brokenPathLabel?: string; // set on a goal whose path to impact was cut
  honeypotLabel?: string;
  scope?: NodeOverlay['scope']; // exposed as data-scope for styling/tests
  scopeLabel?: string;
};

// Custom React Flow node: the run/plan/tool/approval/report card. Handles on the
// left (incoming) and right (outgoing) make the flow read left-to-right.
function RunNode({data}: NodeProps) {
  const d = data as RunNodeData;
  return (
    <div
      title={d.fullTitle}
      data-lifecycle={d.lifecycle}
      data-scope={d.scope}
      className={cn(
        'relative flex flex-col justify-between overflow-hidden rounded-none border bg-surface py-2 pl-4 pr-3 text-left',
        d.dimmed && 'opacity-50',
        d.scope === 'out' && 'border-dashed bg-surface-2',
        d.scope === 'unknown' && 'border-dotted',
        d.selected
          ? 'border-primary ring-1 ring-primary'
          : d.highlighted
            ? 'border-primary/60 ring-1 ring-primary/40'
            : d.scope
              ? 'border-muted'
              : 'border-border',
      )}
      style={{width: CARD_WIDTH, height: CARD_HEIGHT}}
    >
      <Handle type="target" position={Position.Left} isConnectable={false} style={{opacity: 0}} />
      <span aria-hidden="true" className="absolute inset-y-0 left-0 w-1" style={{background: TONE_VAR[d.tone]}} />
      {d.severityTone ? (
        <span
          aria-hidden="true"
          className="absolute right-1.5 top-1.5 h-2.5 w-2.5 rounded-none"
          style={{background: TONE_VAR[d.severityTone]}}
        />
      ) : null}
      <span className="flex w-full items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-wider text-muted">
        <span className="truncate">{d.meta}</span>
        {d.attempts > 1 ? <span className="shrink-0 tabular-nums">×{d.attempts}</span> : null}
      </span>
      <span className="w-full truncate text-[13px] font-semibold text-text">{d.title}</span>
      <span className={cn('inline-flex items-center gap-1.5 text-[11px] font-medium', TONE_TEXT[d.tone])}>
        <span
          aria-hidden="true"
          className={cn('h-1.5 w-1.5 rounded-none', d.running && 'motion-safe:animate-pulse')}
          style={{background: TONE_VAR[d.tone]}}
        />
        {d.statusLabel}
      </span>
      {d.lifecycleLabel || d.retestDueLabel || d.brokenPathLabel || d.honeypotLabel || d.scopeLabel ? (
        <span className="pointer-events-none absolute bottom-1.5 right-1.5 flex flex-wrap justify-end gap-1">
          {d.honeypotLabel ? (
            <span className="rounded-none border border-warning bg-warning/20 px-1 py-px text-[9px] font-semibold uppercase tracking-wide text-warning">
              ⚠ {d.honeypotLabel}
            </span>
          ) : null}
          {d.scopeLabel ? (
            <span
              className={cn(
                'rounded-none border border-muted bg-surface px-1 py-px text-[9px] font-medium uppercase tracking-wide',
                d.scope === 'out' ? 'border-dashed text-text' : 'border-dotted text-muted',
              )}
            >
              {d.scopeLabel}
            </span>
          ) : null}
          {d.lifecycleLabel ? (
            <span className="rounded-none border border-border bg-surface-2 px-1 py-px text-[9px] font-medium uppercase tracking-wide text-muted">
              {d.lifecycleLabel}
            </span>
          ) : null}
          {d.retestDueLabel ? (
            <span className="rounded-none border border-warning/40 bg-warning/10 px-1 py-px text-[9px] font-medium uppercase tracking-wide text-warning">
              {d.retestDueLabel}
            </span>
          ) : null}
          {d.brokenPathLabel ? (
            <span className="rounded-none border border-danger/40 bg-danger/10 px-1 py-px text-[9px] font-medium uppercase tracking-wide text-danger">
              {d.brokenPathLabel}
            </span>
          ) : null}
        </span>
      ) : null}
      <Handle type="source" position={Position.Right} isConnectable={false} style={{opacity: 0}} />
    </div>
  );
}

const nodeTypes = {run: RunNode};

// React Flow v13 follows the page-level `data-theme` on <html> for its own
// chrome (controls, minimap, background); our custom nodes/edges use the app's
// CSS tokens, so they match either theme automatically.

export default function GraphView({
  nodes,
  edges,
  ariaLabel,
  selectedNodeId = null,
  pickedNodeIds,
  onSelectNode,
  severityByNode,
  highlightedNodeIds,
  lifecycleByNode,
  retestDueNodeIds,
  brokenGoalIds,
  overlayByNode,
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

  // Only fixed/absent get a greyed lifecycle label; other states are neutral.
  const lifecycleLabels: Record<string, string> = {
    fixed: t('graphLifecycleFixed'),
    absent: t('graphLifecycleAbsent'),
  };

  const scopeLabels = {out: t('graphScopeOut'), unknown: t('graphScopeUnknown')};
  const scopeHints = {out: t('graphScopeOutHint'), unknown: t('graphScopeUnknownHint')};
  const overlayLabels = (id: string) => {
    const overlay = overlayByNode?.get(id);
    return [
      overlay?.honeypot ? t('graphHoneypot') : null,
      overlay?.scope ? scopeLabels[overlay.scope] : null,
    ].filter((label): label is string => label !== null);
  };

  const typeText = (value: string) => typeLabels[value] ?? humanizeEnum(value);
  const statusText = (value: string) => statusLabels[value] ?? humanizeEnum(value);
  const edgeText = (value: string) => edgeLabels[value] ?? humanizeEnum(value);
  const roleText = (value: string) => roleLabels[value] ?? humanizeEnum(value);

  const {positions, order} = useMemo(() => computeLayout(nodes, edges), [nodes, edges]);
  const nodeById = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  const titleOf = (id: string) => nodeById.get(id)?.title || t('nodeUntitled');

  const touchesSelection = useCallback(
    (edge: NodeEdge) =>
      selectedNodeId !== null &&
      (edge.to_node === selectedNodeId || edge.from_node === selectedNodeId),
    [selectedNodeId],
  );

  const flowNodes: FlowNode[] = useMemo(
    () =>
      order.map((id) => {
        const node = nodeById.get(id)!;
        const position = positions.get(id) ?? {x: 0, y: 0};
        const title = node.title || t('nodeUntitled');
        const meta = node.agent_role
          ? `${typeText(node.type)} · ${roleText(node.agent_role)}`
          : typeText(node.type);
        const tone = toneOf(node.status);
        const severity = severityByNode?.get(node.id);
        const lifecycle = lifecycleByNode?.get(node.id);
        const dimmed = lifecycle === 'fixed' || lifecycle === 'absent';
        const overlay = overlayByNode?.get(node.id);
        const overlayHints = [
          overlay?.honeypot ? t('graphHoneypotHint') : null,
          overlay?.scope ? scopeHints[overlay.scope] : null,
        ].filter(Boolean);
        const data: RunNodeData = {
          meta,
          title,
          statusLabel: statusText(node.status),
          tone,
          running: node.status === 'running',
          attempts: node.attempts,
          selected: selectedNodeId === node.id || (pickedNodeIds?.has(node.id) ?? false),
          highlighted: highlightedNodeIds?.has(node.id) ?? false,
          fullTitle: [title, `${meta} · ${statusText(node.status)}`, ...overlayHints].join('\n'),
          severityTone: severity ? SEVERITY_TONE[severity] : undefined,
          lifecycle,
          dimmed,
          lifecycleLabel: dimmed ? lifecycleLabels[lifecycle] : undefined,
          retestDueLabel: retestDueNodeIds?.has(node.id) ? t('graphRetestDue') : undefined,
          brokenPathLabel: brokenGoalIds?.has(node.id) ? t('graphBrokenPath') : undefined,
          honeypotLabel: overlay?.honeypot ? t('graphHoneypot') : undefined,
          scope: overlay?.scope,
          scopeLabel: overlay?.scope ? scopeLabels[overlay.scope] : undefined,
        };
        return {
          id,
          type: 'run',
          position,
          data,
          draggable: false,
          selectable: true,
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
          width: CARD_WIDTH,
          height: CARD_HEIGHT,
        } satisfies FlowNode;
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      order,
      positions,
      nodeById,
      selectedNodeId,
      pickedNodeIds,
      severityByNode,
      highlightedNodeIds,
      lifecycleByNode,
      retestDueNodeIds,
      brokenGoalIds,
      overlayByNode,
    ],
  );

  const flowEdges: FlowEdge[] = useMemo(
    () =>
      edges
        .filter((edge) => positions.has(edge.from_node) && positions.has(edge.to_node))
        .map((edge, index) => {
          const active = touchesSelection(edge);
          const dimmed = selectedNodeId !== null && !active;
          const color = active ? 'var(--primary)' : 'var(--muted)';
          return {
            id: `${edge.from_node}-${edge.to_node}-${edge.kind}-${index}`,
            source: edge.from_node,
            target: edge.to_node,
            type: 'default',
            style: {
              stroke: color,
              strokeWidth: active ? 2 : 1.5,
              strokeDasharray: EDGE_DASH[edge.kind],
              opacity: active ? 1 : dimmed ? 0.25 : 0.6,
            },
            markerEnd: {type: MarkerType.ArrowClosed, color, width: 16, height: 16},
          } satisfies FlowEdge;
        }),
    [edges, positions, selectedNodeId, touchesSelection],
  );

  // Legends.
  const statusCounts = new Map<string, number>();
  for (const node of nodes) statusCounts.set(node.status, (statusCounts.get(node.status) ?? 0) + 1);
  const legendStatuses = [...statusCounts.keys()].sort(
    (a, b) => (STATUS_ORDER.indexOf(a) + 1 || 99) - (STATUS_ORDER.indexOf(b) + 1 || 99),
  );
  const overlayCounts = new Map<string, number>();
  for (const node of nodes)
    for (const label of overlayLabels(node.id))
      overlayCounts.set(label, (overlayCounts.get(label) ?? 0) + 1);
  const legendEdgeKinds = [...new Set(edges.map((edge) => edge.kind))];

  if (nodes.length === 0) {
    return <p className="text-sm text-muted">{t('graphEmpty')}</p>;
  }

  return (
    <div className="min-w-0 space-y-3">
      <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-muted">
        <span className="font-medium text-text">{t('graphLegendTitle')}</span>
        {legendStatuses.map((status) => (
          <span key={status} className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="h-2 w-2 rounded-none"
              style={{background: TONE_VAR[toneOf(status)]}}
            />
            <span className="text-text">{statusText(status)}</span>
            <span className="font-mono tabular-nums">{statusCounts.get(status)}</span>
          </span>
        ))}
        {[...overlayCounts].map(([label, count]) => (
          <span key={label} className="inline-flex items-center gap-1.5">
            <span className="text-text">{label}</span>
            <span className="font-mono tabular-nums">{count}</span>
          </span>
        ))}
      </div>

      <ReactFlowProvider>
        <div
          role="group"
          aria-label={ariaLabel ?? t('graphAriaLabel')}
          className="h-[70vh] w-full overflow-hidden rounded-none border border-border bg-surface-2/40"
        >
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{padding: 0.2, maxZoom: 1}}
            minZoom={0.3}
            maxZoom={1.5}
            nodesDraggable={false}
            nodesConnectable={false}
            edgesFocusable={false}
            elementsSelectable
            proOptions={{hideAttribution: false}}
            onNodeClick={(_, node) => onSelectNode?.(node.id)}
          >
            <Background variant={BackgroundVariant.Dots} gap={20} size={1} />
            <Controls showInteractive={false} />
            <MiniMap
              pannable
              zoomable
              nodeColor={(node) => TONE_VAR[(node.data as RunNodeData).tone]}
              maskColor="color-mix(in srgb, var(--bg) 70%, transparent)"
            />
          </ReactFlow>
        </div>
      </ReactFlowProvider>

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 text-xs text-muted">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
          {legendEdgeKinds.map((kind) => (
            <span key={kind} className="inline-flex items-center gap-1.5">
              <svg width="20" height="6" viewBox="0 0 20 6" aria-hidden="true">
                <line
                  x1="0"
                  y1="3"
                  x2="20"
                  y2="3"
                  strokeWidth="1.5"
                  strokeDasharray={EDGE_DASH[kind]}
                  style={{stroke: 'var(--muted)'}}
                />
              </svg>
              {edgeText(kind)}
            </span>
          ))}
        </div>
        {onSelectNode ? <p>{t('graphHint')}</p> : null}
      </div>

      <details className="rounded-none border border-border bg-surface p-3">
        <summary className="cursor-pointer text-xs font-medium text-text">{t('graphTextList')}</summary>
        <div className="mt-3 space-y-3">
          <div>
            <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">
              {t('graphNodesLabel')}
            </div>
            <ul className="list-disc space-y-1 pl-5 text-xs text-text">
              {order.map((id) => {
                const node = nodeById.get(id);
                if (!node) return null;
                return (
                  <li key={id}>
                    {titleOf(id)} · {typeText(node.type)}
                    {node.agent_role ? ` · ${roleText(node.agent_role)}` : ''} · {statusText(node.status)}
                    {overlayLabels(id).map((label) => ` · ${label}`)}
                  </li>
                );
              })}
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
                    {titleOf(edge.from_node)} → {titleOf(edge.to_node)} ({edgeText(edge.kind)})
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
