'use client';

import {useTranslations} from 'next-intl';
import type {Node, NodeEdge} from '@/lib/types';

type GraphViewProps = {
  nodes: Node[];
  edges: NodeEdge[];
  ariaLabel?: string;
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

const CARD_WIDTH = 210;
const CARD_HEIGHT = 82;
const GAP_X = 90;
const GAP_Y = 20;
const PADDING = 12;

const DEFAULT_NODE_STYLE = {border: '#3a4560', background: '#12192b', color: '#a9b7d6'};

const NODE_STATUS_STYLES: Record<string, {border: string; background: string; color: string}> = {
  pending: DEFAULT_NODE_STYLE,
  ready: {border: '#4b6b9c', background: '#12203a', color: '#b7d1ff'},
  running: {border: '#3b82f6', background: '#0f1f3d', color: '#bcd7ff'},
  waiting_approval: {border: '#d99a2b', background: '#2a2110', color: '#ffd88a'},
  paused: {border: '#8b5cf6', background: '#1b1433', color: '#d9c8ff'},
  done: {border: '#2f9e6b', background: '#10251c', color: '#9fe3b8'},
  failed: {border: '#dc4c4c', background: '#2a1212', color: '#ffadad'},
  skipped: DEFAULT_NODE_STYLE,
  cancelled: DEFAULT_NODE_STYLE,
};

const EDGE_COLORS: Record<string, string> = {
  depends_on: '#6b86b8',
  handoff: '#8b5cf6',
  evidence: '#2f9e6b',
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

export default function GraphView({nodes, edges, ariaLabel}: GraphViewProps) {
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

  const typeText = (value: string) => typeLabels[value] ?? value;
  const statusText = (value: string) => statusLabels[value] ?? value;
  const edgeText = (value: string) => edgeLabels[value] ?? value;

  if (nodes.length === 0) {
    return <p>{t('graphEmpty')}</p>;
  }

  const {positions, width, height} = computeLayout(nodes, edges);
  const nodeTitles = new Map(nodes.map((node) => [node.id, node.title || node.id]));

  return (
    <div>
      <div
        role="group"
        aria-label={ariaLabel ?? t('graphAriaLabel')}
        style={{overflowX: 'auto', border: '1px solid #22304d', borderRadius: 8, padding: 4, background: '#0a0f1d'}}
      >
        <div style={{position: 'relative', width, height, minWidth: width}}>
          <svg
            width={width}
            height={height}
            viewBox={`0 0 ${width} ${height}`}
            aria-hidden="true"
            style={{position: 'absolute', left: 0, top: 0}}
          >
            <defs>
              <marker id="graph-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 z" fill="#8ba3cc" />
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
              const stroke = EDGE_COLORS[edge.kind] ?? '#6b86b8';
              const dash = edge.kind === 'depends_on' ? undefined : edge.kind === 'handoff' ? '6 4' : '2 4';
              return (
                <line
                  key={`${edge.from_node}-${edge.to_node}-${edge.kind}-${index}`}
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  stroke={stroke}
                  strokeWidth={1.5}
                  strokeDasharray={dash}
                  markerEnd="url(#graph-arrow)"
                />
              );
            })}
          </svg>
          <div role="list" aria-label={t('graphNodesLabel')}>
            {nodes.map((node) => {
              const position = positions.get(node.id);
              if (!position) return null;
              const style = NODE_STATUS_STYLES[node.status] ?? DEFAULT_NODE_STYLE;
              return (
                <div
                  key={node.id}
                  role="listitem"
                  style={{
                    position: 'absolute',
                    left: position.x,
                    top: position.y,
                    width: CARD_WIDTH,
                    height: CARD_HEIGHT,
                    boxSizing: 'border-box',
                    border: `1px solid ${style.border}`,
                    borderRadius: 8,
                    padding: '8px 10px',
                    background: style.background,
                    color: style.color,
                    overflow: 'hidden',
                  }}
                >
                  <div
                    title={node.title}
                    style={{fontSize: 13, fontWeight: 600, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis'}}
                  >
                    {node.title || t('nodeUntitled')}
                  </div>
                  <div style={{fontSize: 11, marginTop: 2, opacity: 0.85}}>
                    {typeText(node.type)} · {node.agent_role || '—'}
                  </div>
                  <div style={{fontSize: 11, marginTop: 6}}>
                    <span
                      style={{
                        display: 'inline-block',
                        padding: '1px 6px',
                        borderRadius: 999,
                        border: `1px solid ${style.border}`,
                        background: 'rgba(0, 0, 0, 0.25)',
                      }}
                    >
                      {statusText(node.status)}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <details style={{marginTop: 8}}>
        <summary>{t('graphTextList')}</summary>
        <div style={{marginTop: 8}}>
          <div style={{fontSize: 12, color: '#8fa2c8', marginBottom: 4}}>{t('graphNodesLabel')}</div>
          <ul style={{margin: 0, paddingLeft: 20, fontSize: 13}}>
            {nodes.map((node) => (
              <li key={node.id}>
                {node.title || t('nodeUntitled')} — {typeText(node.type)} · {node.agent_role || '—'} ·{' '}
                {statusText(node.status)}
              </li>
            ))}
          </ul>
          <div style={{fontSize: 12, color: '#8fa2c8', margin: '8px 0 4px'}}>{t('graphEdgesLabel')}</div>
          {edges.length === 0 ? (
            <p style={{margin: 0}}>{t('graphNoEdges')}</p>
          ) : (
            <ul style={{margin: 0, paddingLeft: 20, fontSize: 13}}>
              {edges.map((edge, index) => (
                <li key={`${edge.from_node}-${edge.to_node}-${index}`}>
                  {nodeTitles.get(edge.from_node) ?? edge.from_node} → {nodeTitles.get(edge.to_node) ?? edge.to_node}{' '}
                  ({edgeText(edge.kind)})
                </li>
              ))}
            </ul>
          )}
        </div>
      </details>
    </div>
  );
}
