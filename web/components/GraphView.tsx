'use client';

import {useEffect, useId, useMemo, useRef, useState} from 'react';
import {useTranslations} from 'next-intl';
import {cn} from '@/lib/cn';
import {humanizeEnum} from '@/lib/format';
import type {Node, NodeEdge} from '@/lib/types';

type GraphViewProps = {
  nodes: Node[];
  edges: NodeEdge[];
  ariaLabel?: string;
  selectedNodeId?: string | null;
  onSelectNode?: (nodeId: string) => void;
};

type Point = {x: number; y: number};

type Layout = {
  positions: Map<string, Point>;
  /** Waypoints per edge index; undefined means a back edge (cycle), drawn as a side loop. */
  routes: Map<number, Point[]>;
  /** Node ids in reading order: layer by layer, left to right. */
  order: string[];
  width: number;
  height: number;
};

const CARD_WIDTH = 240;
const CARD_HEIGHT = 76;
const GAP_X = 80; // horizontal gap between columns (layers); leaves room for edges
const GAP_Y = 28; // vertical gap between rows within a column
const PADDING = 24;
const ZOOM_MIN = 0.4;
const ZOOM_MAX = 1.5;
const ZOOM_STEP = 0.1;

type StatusTone = 'success' | 'primary' | 'warning' | 'danger' | 'muted';

// One color dimension only: status. Type is written on the card as text.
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

const TONE_CLASS: Record<StatusTone, {bg: string; text: string}> = {
  success: {bg: 'bg-success', text: 'text-success'},
  primary: {bg: 'bg-primary', text: 'text-primary'},
  warning: {bg: 'bg-warning', text: 'text-warning'},
  danger: {bg: 'bg-danger', text: 'text-danger'},
  muted: {bg: 'bg-muted', text: 'text-muted'},
};

const EDGE_DASH: Record<string, string | undefined> = {
  depends_on: undefined,
  handoff: '6 4',
  evidence: '2 4',
};

function toneOf(status: string): (typeof TONE_CLASS)[StatusTone] {
  return TONE_CLASS[STATUS_TONE[status] ?? 'muted'];
}

function clampZoom(value: number): number {
  return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, Math.round(value * 100) / 100));
}

// Left-to-right layered layout (Sugiyama-style): longest-path columns, then a
// few barycenter sweeps over the row order within each column to cut crossings.
// Forward edges draw as a direct curve from the source's right edge to the
// target's left edge; back edges (cycles) loop above via loopPath.
// ponytail: heuristic ordering; swap in a real crossing minimiser if runs grow past ~200 nodes.
function computeLayout(nodes: Node[], edges: NodeEdge[]): Layout {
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

  // Kahn longest-path. Nodes inside a cycle keep the deepest column reached.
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

  // Undirected neighbours for barycenter ordering.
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

  // Forward edge: source right-center → target left-center (two endpoints; the
  // curve itself is drawn by routePath). Back edges get no route and loop above.
  const routes = new Map<number, Point[]>();
  edges.forEach((edge, index) => {
    if (!valid(edge)) return;
    const from = positions.get(edge.from_node);
    const to = positions.get(edge.to_node);
    if (!from || !to) return;
    if ((columnOf.get(edge.to_node) ?? 0) <= (columnOf.get(edge.from_node) ?? 0)) return;
    routes.set(index, [
      {x: from.x + CARD_WIDTH, y: from.y + CARD_HEIGHT / 2},
      {x: to.x, y: to.y + CARD_HEIGHT / 2},
    ]);
  });

  return {
    positions,
    routes,
    order: columns.flat(),
    width: PADDING * 2 + columns.length * CARD_WIDTH + Math.max(0, columns.length - 1) * GAP_X,
    height: PADDING * 2 + contentHeight,
  };
}

function routePath(points: Point[]): string {
  // Horizontal S-curve from source right-center to target left-center, with
  // horizontal tangents so the arrowhead enters the target cleanly.
  const a = points[0];
  const b = points[points.length - 1];
  const midX = (a.x + b.x) / 2;
  return `M${a.x},${a.y} C${midX},${a.y} ${midX},${b.y} ${b.x},${b.y}`;
}

function loopPath(from: Point, to: Point): string {
  // Back edge (cycle): leave the source's left side, loop above, enter the
  // target's right side.
  const x1 = from.x;
  const y1 = from.y + CARD_HEIGHT / 2;
  const x2 = to.x + CARD_WIDTH;
  const y2 = to.y + CARD_HEIGHT / 2;
  const bulge = Math.min(y1, y2) - 48;
  return `M${x1},${y1} C${x1 - 40},${bulge} ${x2 + 40},${bulge} ${x2},${y2}`;
}

export default function GraphView({
  nodes,
  edges,
  ariaLabel,
  selectedNodeId = null,
  onSelectNode,
}: GraphViewProps) {
  const t = useTranslations('Runs');
  const markerId = `graph-arrow-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`;
  const viewportRef = useRef<HTMLDivElement>(null);
  const [viewportWidth, setViewportWidth] = useState(0);
  // null = follow the viewport width; a number = zoom chosen by the operator.
  const [manualZoom, setManualZoom] = useState<number | null>(null);

  useEffect(() => {
    const element = viewportRef.current;
    if (!element) return;
    const observer = new ResizeObserver(() => setViewportWidth(element.clientWidth));
    observer.observe(element);
    setViewportWidth(element.clientWidth);
    return () => observer.disconnect();
  }, [nodes.length]);

  const layout = useMemo(() => computeLayout(nodes, edges), [nodes, edges]);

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

  const {positions, routes, order, width, height} = layout;
  // Default: cards at their designed size; a graph wider than the viewport
  // scrolls horizontally (operator can zoom out or Fit to see it all at once).
  const widthZoom = viewportWidth > 0 ? clampZoom(Math.min(1, (viewportWidth - 2) / width)) : 1;
  const zoom = manualZoom ?? 1;
  const fitAll = () => {
    const element = viewportRef.current;
    const maxHeight = element ? parseFloat(getComputedStyle(element).maxHeight) : NaN;
    setManualZoom(
      clampZoom(Math.min(widthZoom, Number.isFinite(maxHeight) ? (maxHeight - 2) / height : 1)),
    );
  };
  const nodeById = new Map(nodes.map((node) => [node.id, node]));
  const titleOf = (id: string) => nodeById.get(id)?.title || t('nodeUntitled');

  const statusCounts = new Map<string, number>();
  for (const node of nodes) statusCounts.set(node.status, (statusCounts.get(node.status) ?? 0) + 1);
  const legendStatuses = [...statusCounts.keys()].sort(
    (a, b) => (STATUS_ORDER.indexOf(a) + 1 || 99) - (STATUS_ORDER.indexOf(b) + 1 || 99),
  );
  const legendEdgeKinds = [...new Set(edges.map((edge) => edge.kind))];

  const touchesSelection = (edge: NodeEdge) =>
    selectedNodeId !== null && (edge.to_node === selectedNodeId || edge.from_node === selectedNodeId);
  // Draw highlighted edges last so they sit on top.
  const drawnEdges = edges
    .map((edge, index) => ({edge, index}))
    .sort((a, b) => Number(touchesSelection(a.edge)) - Number(touchesSelection(b.edge)));

  const controlClass =
    'inline-flex h-8 min-w-8 items-center justify-center px-2 text-xs text-text hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-40';

  return (
    <div className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-muted">
          <span className="font-medium text-text">{t('graphLegendTitle')}</span>
          {legendStatuses.map((status) => (
            <span key={status} className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className={cn('h-2 w-2 rounded-full', toneOf(status).bg)} />
              <span className="text-text">{statusText(status)}</span>
              <span className="font-mono tabular-nums">{statusCounts.get(status)}</span>
            </span>
          ))}
        </div>
        <div
          role="group"
          aria-label={t('graphControls')}
          className="inline-flex shrink-0 items-center divide-x divide-border overflow-hidden rounded-card border border-border bg-surface"
        >
          <button
            type="button"
            className={controlClass}
            onClick={() => setManualZoom(clampZoom(zoom - ZOOM_STEP))}
            disabled={zoom <= ZOOM_MIN}
            aria-label={t('graphZoomOut')}
            title={t('graphZoomOut')}
          >
            −
          </button>
          <span className="inline-flex h-8 w-12 items-center justify-center font-mono text-xs tabular-nums text-muted">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            className={controlClass}
            onClick={() => setManualZoom(clampZoom(zoom + ZOOM_STEP))}
            disabled={zoom >= ZOOM_MAX}
            aria-label={t('graphZoomIn')}
            title={t('graphZoomIn')}
          >
            +
          </button>
          <button
            type="button"
            className={controlClass}
            onClick={fitAll}
            title={t('graphFit')}
          >
            {t('graphFit')}
          </button>
        </div>
      </div>

      <div
        ref={viewportRef}
        role="group"
        aria-label={ariaLabel ?? t('graphAriaLabel')}
        className="max-h-[70vh] overflow-auto rounded-card border border-border bg-surface-2/40"
      >
        <div className="mx-auto" style={{width: width * zoom, height: height * zoom}}>
          <div
            className="relative origin-top-left"
            style={{width, height, transform: `scale(${zoom})`}}
          >
            <svg
              width={width}
              height={height}
              viewBox={`0 0 ${width} ${height}`}
              aria-hidden="true"
              className="absolute left-0 top-0"
              fill="none"
            >
              <defs>
                {(['idle', 'active'] as const).map((state) => (
                  <marker
                    key={state}
                    id={`${markerId}-${state}`}
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="8"
                    markerHeight="8"
                    markerUnits="userSpaceOnUse"
                    orient="auto"
                  >
                    <path
                      d="M0,0 L10,5 L0,10 z"
                      style={{fill: state === 'active' ? 'var(--primary)' : 'var(--muted)'}}
                    />
                  </marker>
                ))}
              </defs>
              {drawnEdges.map(({edge, index}) => {
                const from = positions.get(edge.from_node);
                const to = positions.get(edge.to_node);
                if (!from || !to || edge.from_node === edge.to_node) return null;
                const route = routes.get(index);
                const active = touchesSelection(edge);
                const dimmed = selectedNodeId !== null && !active;
                return (
                  <path
                    key={`${edge.from_node}-${edge.to_node}-${edge.kind}-${index}`}
                    d={route ? routePath(route) : loopPath(from, to)}
                    strokeWidth={active ? 2 : 1.5}
                    strokeDasharray={EDGE_DASH[edge.kind]}
                    strokeLinecap="round"
                    markerEnd={`url(#${markerId}-${active ? 'active' : 'idle'})`}
                    style={{
                      stroke: active ? 'var(--primary)' : 'var(--muted)',
                      opacity: active ? 1 : dimmed ? 0.25 : 0.6,
                    }}
                  />
                );
              })}
            </svg>
            <div role="list" aria-label={t('graphNodesLabel')}>
              {order.map((id) => {
                const node = nodeById.get(id);
                const position = positions.get(id);
                if (!node || !position) return null;
                const selected = selectedNodeId === node.id;
                const tone = toneOf(node.status);
                const title = node.title || t('nodeUntitled');
                const meta = node.agent_role
                  ? `${typeText(node.type)} · ${roleText(node.agent_role)}`
                  : typeText(node.type);
                return (
                  <div
                    key={node.id}
                    role="listitem"
                    className="absolute"
                    style={{
                      left: position.x,
                      top: position.y,
                      width: CARD_WIDTH,
                      height: CARD_HEIGHT,
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => onSelectNode?.(node.id)}
                      aria-pressed={selected}
                      title={`${title}\n${meta} · ${statusText(node.status)}`}
                      className={cn(
                        'relative flex h-full w-full flex-col justify-between overflow-hidden rounded-card border bg-surface py-2 pl-4 pr-3 text-left transition-colors hover:border-muted motion-reduce:transition-none',
                        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-surface-2',
                        selected ? 'border-primary ring-1 ring-primary' : 'border-border',
                      )}
                    >
                      <span aria-hidden="true" className={cn('absolute inset-y-0 left-0 w-1', tone.bg)} />
                      <span className="flex w-full items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-wider text-muted">
                        <span className="truncate">{meta}</span>
                        {node.attempts > 1 ? (
                          <span className="shrink-0 tabular-nums" title={t('nodeAttempts')}>
                            ×{node.attempts}
                          </span>
                        ) : null}
                      </span>
                      <span className="w-full truncate text-[13px] font-semibold text-text">{title}</span>
                      <span className={cn('inline-flex items-center gap-1.5 text-[11px] font-medium', tone.text)}>
                        <span
                          aria-hidden="true"
                          className={cn(
                            'h-1.5 w-1.5 rounded-full',
                            tone.bg,
                            node.status === 'running' && 'motion-safe:animate-pulse',
                          )}
                        />
                        {statusText(node.status)}
                      </span>
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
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

      <details className="rounded-card border border-border bg-surface p-3">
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
