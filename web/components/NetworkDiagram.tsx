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
import type {Asset, AssetEdge, Segment, Service} from '@/lib/types';

type NetworkDiagramProps = {
  segments: Segment[];
  assets: Asset[];
  servicesByAsset: Record<string, Service[]>;
  edges: AssetEdge[];
  ariaLabel?: string;
  selectedAssetId?: string | null;
  onSelectAsset?: (assetId: string) => void;
};

// Layout constants (px). The diagram groups assets into vertical columns by the
// network zone of their segment, then stacks assets under a zone header.
const CARD_WIDTH = 220;
const CARD_HEIGHT = 74;
const ZONE_HEIGHT = 48;
const GAP_X = 80; // horizontal gap between zone columns
const GAP_Y = 20; // vertical gap between asset cards within a column
const HEADER_GAP = 28; // gap below a zone header before its first asset
const PADDING = 12;

type ZoneTone = 'danger' | 'warning' | 'primary' | 'success' | 'muted';

// One zone is drawn in one tone; the asset kind is written on the card as text.
const ZONE_TONE: Record<string, ZoneTone> = {
  internet: 'muted',
  dmz: 'warning',
  internal: 'primary',
  lab: 'success',
};
// Columns are ordered outside-in: the internet on the left, the lab on the right.
const ZONE_ORDER = ['internet', 'dmz', 'internal', 'lab'];
const UNGROUPED = '__ungrouped__';

const TONE_VAR: Record<ZoneTone, string> = {
  danger: 'var(--danger)',
  warning: 'var(--warning)',
  primary: 'var(--primary)',
  success: 'var(--success)',
  muted: 'var(--muted)',
};

const EDGE_DASH: Record<string, string | undefined> = {
  pivot: '6 4',
  route: undefined,
  trust: '2 4',
};

function zoneToneOf(zone: string): ZoneTone {
  return ZONE_TONE[zone] ?? 'muted';
}

// Short port summary for an asset: the first few listening ports.
function portSummary(services: Service[]): {ports: string; extra: number} {
  const ports = services
    .map((service) => service.port)
    .filter((port) => Number.isFinite(port) && port > 0);
  const unique = [...new Set(ports)].sort((a, b) => a - b);
  const shown = unique.slice(0, 4);
  return {ports: shown.join(', '), extra: Math.max(0, unique.length - shown.length)};
}

type AssetNodeData = {
  name: string;
  meta: string;
  ports: string;
  extraPorts: number;
  tone: ZoneTone;
  selected: boolean;
  fullTitle: string;
};

// Custom React Flow node: one host/asset card. Handles on left (incoming) and
// right (outgoing) keep asset-to-asset links reading left-to-right; a top handle
// receives the dashed "belongs to this zone" membership link.
function AssetNode({data}: NodeProps) {
  const d = data as AssetNodeData;
  return (
    <div
      title={d.fullTitle}
      className={cn(
        'relative flex flex-col justify-between overflow-hidden rounded-none border bg-surface py-2 pl-4 pr-3 text-left',
        d.selected ? 'border-primary ring-1 ring-primary' : 'border-border',
      )}
      style={{width: CARD_WIDTH, height: CARD_HEIGHT}}
    >
      <Handle type="target" position={Position.Top} isConnectable={false} style={{opacity: 0}} />
      <Handle type="target" position={Position.Left} isConnectable={false} style={{opacity: 0}} />
      <span aria-hidden="true" className="absolute inset-y-0 left-0 w-1" style={{background: TONE_VAR[d.tone]}} />
      <span className="w-full truncate text-[13px] font-semibold text-text">{d.name}</span>
      <span className="w-full truncate font-mono text-[10px] uppercase tracking-wider text-muted">{d.meta}</span>
      <span className="flex w-full items-center gap-1 font-mono text-[10px] text-muted">
        {d.ports ? (
          <>
            <span className="truncate text-text/80">{d.ports}</span>
            {d.extraPorts > 0 ? <span className="shrink-0 tabular-nums">+{d.extraPorts}</span> : null}
          </>
        ) : (
          <span className="text-muted">—</span>
        )}
      </span>
      <Handle type="source" position={Position.Right} isConnectable={false} style={{opacity: 0}} />
    </div>
  );
}

type ZoneNodeData = {label: string; subtitle: string; tone: ZoneTone};

// Custom React Flow node: a column header naming the network zone.
function ZoneNode({data}: NodeProps) {
  const d = data as ZoneNodeData;
  return (
    <div
      className="flex flex-col justify-center overflow-hidden rounded-none border border-border bg-surface-2 px-3 py-1.5"
      style={{width: CARD_WIDTH, height: ZONE_HEIGHT}}
    >
      <span className="flex items-center gap-1.5 text-[13px] font-semibold text-text">
        <span aria-hidden="true" className="h-2 w-2 rounded-none" style={{background: TONE_VAR[d.tone]}} />
        {d.label}
      </span>
      {d.subtitle ? (
        <span className="truncate font-mono text-[10px] text-muted">{d.subtitle}</span>
      ) : null}
      <Handle type="source" position={Position.Bottom} isConnectable={false} style={{opacity: 0}} />
    </div>
  );
}

const nodeTypes = {asset: AssetNode, zone: ZoneNode};

export default function NetworkDiagram({
  segments,
  assets,
  servicesByAsset,
  edges,
  ariaLabel,
  selectedAssetId = null,
  onSelectAsset,
}: NetworkDiagramProps) {
  const t = useTranslations('Topology');

  const zoneLabels: Record<string, string> = {
    internet: t('zoneInternet'),
    dmz: t('zoneDmz'),
    internal: t('zoneInternal'),
    lab: t('zoneLab'),
  };
  const edgeLabels: Record<string, string> = {
    pivot: t('diagramEdgePivot'),
    route: t('diagramEdgeRoute'),
    trust: t('diagramEdgeTrust'),
  };
  const zoneText = (zone: string) =>
    zone === UNGROUPED ? t('noSegment') : (zoneLabels[zone] ?? humanizeEnum(zone));
  const edgeText = (kind: string) => edgeLabels[kind] ?? humanizeEnum(kind);

  const segmentById = useMemo(() => {
    const map = new Map<string, Segment>();
    for (const segment of segments) map.set(segment.id, segment);
    return map;
  }, [segments]);
  const assetById = useMemo(() => new Map(assets.map((asset) => [asset.id, asset])), [assets]);
  const assetName = useCallback(
    (id: string) => assetById.get(id)?.name || t('none'),
    [assetById, t],
  );

  // Group assets into zone columns via their segment, keeping input order within
  // each column. Zones render in ZONE_ORDER; unknown zones follow; ungrouped last.
  const columns = useMemo(() => {
    const byZone = new Map<string, Asset[]>();
    for (const asset of assets) {
      const segment = asset.segment_id ? segmentById.get(asset.segment_id) : undefined;
      const zone = segment?.zone || UNGROUPED;
      (byZone.get(zone) ?? byZone.set(zone, []).get(zone)!).push(asset);
    }
    const zones = [...byZone.keys()].sort((a, b) => {
      const rank = (zone: string) => {
        if (zone === UNGROUPED) return ZONE_ORDER.length + 1;
        const index = ZONE_ORDER.indexOf(zone);
        return index === -1 ? ZONE_ORDER.length : index;
      };
      return rank(a) - rank(b) || a.localeCompare(b);
    });
    return zones.map((zone) => ({zone, assets: byZone.get(zone) ?? []}));
  }, [assets, segmentById]);

  // Node positions: zone header on top of each column, assets stacked beneath.
  const positions = useMemo(() => {
    const map = new Map<string, {x: number; y: number}>();
    columns.forEach((column, index) => {
      const x = PADDING + index * (CARD_WIDTH + GAP_X);
      map.set(`zone:${column.zone}`, {x, y: PADDING});
      let y = PADDING + ZONE_HEIGHT + HEADER_GAP;
      for (const asset of column.assets) {
        map.set(asset.id, {x, y});
        y += CARD_HEIGHT + GAP_Y;
      }
    });
    return map;
  }, [columns]);

  const flowNodes: FlowNode[] = useMemo(() => {
    const nodes: FlowNode[] = [];
    for (const column of columns) {
      const tone = zoneToneOf(column.zone);
      const zonePos = positions.get(`zone:${column.zone}`) ?? {x: 0, y: 0};
      const firstSegment = segments.find((segment) => segment.zone === column.zone);
      const subtitle =
        column.zone === UNGROUPED
          ? t('diagramAssetCount', {count: column.assets.length})
          : firstSegment?.cidr || t('diagramAssetCount', {count: column.assets.length});
      nodes.push({
        id: `zone:${column.zone}`,
        type: 'zone',
        position: zonePos,
        data: {label: zoneText(column.zone), subtitle, tone} satisfies ZoneNodeData,
        draggable: false,
        selectable: false,
        width: CARD_WIDTH,
        height: ZONE_HEIGHT,
      });
      for (const asset of column.assets) {
        const position = positions.get(asset.id) ?? {x: 0, y: 0};
        const {ports, extra} = portSummary(servicesByAsset[asset.id] ?? []);
        const address = asset.ip || asset.hostname;
        const meta = address ? `${asset.kind} · ${address}` : asset.kind;
        const data: AssetNodeData = {
          name: asset.name || asset.hostname || asset.ip || asset.id,
          meta,
          ports,
          extraPorts: extra,
          tone,
          selected: selectedAssetId === asset.id,
          fullTitle: `${asset.name}\n${meta}${ports ? `\n${ports}` : ''}`,
        };
        nodes.push({
          id: asset.id,
          type: 'asset',
          position,
          data,
          draggable: false,
          selectable: true,
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
          width: CARD_WIDTH,
          height: CARD_HEIGHT,
        });
      }
    }
    return nodes;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [columns, positions, servicesByAsset, selectedAssetId, segments]);

  const touchesSelection = useCallback(
    (edge: AssetEdge) =>
      selectedAssetId !== null &&
      (edge.from_asset_id === selectedAssetId || edge.to_asset_id === selectedAssetId),
    [selectedAssetId],
  );

  const flowEdges: FlowEdge[] = useMemo(() => {
    const result: FlowEdge[] = [];
    // Dashed membership links: zone header → each of its assets.
    for (const column of columns) {
      for (const asset of column.assets) {
        const dimmed = selectedAssetId !== null && selectedAssetId !== asset.id;
        result.push({
          id: `member-${column.zone}-${asset.id}`,
          source: `zone:${column.zone}`,
          target: asset.id,
          type: 'smoothstep',
          style: {
            stroke: 'var(--muted)',
            strokeWidth: 1,
            strokeDasharray: '2 4',
            opacity: dimmed ? 0.15 : 0.4,
          },
        });
      }
    }
    // Explicit asset-to-asset links (pivot / route / trust).
    edges
      .filter((edge) => positions.has(edge.from_asset_id) && positions.has(edge.to_asset_id))
      .forEach((edge, index) => {
        const active = touchesSelection(edge);
        const dimmed = selectedAssetId !== null && !active;
        const color = active ? 'var(--primary)' : 'var(--muted)';
        result.push({
          id: `edge-${edge.from_asset_id}-${edge.to_asset_id}-${index}`,
          source: edge.from_asset_id,
          target: edge.to_asset_id,
          type: 'default',
          style: {
            stroke: color,
            strokeWidth: active ? 2 : 1.5,
            strokeDasharray: EDGE_DASH[edge.kind],
            opacity: active ? 1 : dimmed ? 0.25 : 0.7,
          },
          markerEnd: {type: MarkerType.ArrowClosed, color, width: 16, height: 16},
        });
      });
    return result;
  }, [columns, edges, positions, selectedAssetId, touchesSelection]);

  const legendZones = columns.map((column) => column.zone);
  const legendEdgeKinds = [...new Set(edges.map((edge) => edge.kind))];

  if (assets.length === 0) {
    return <p className="text-sm text-muted">{t('graphEmpty')}</p>;
  }

  return (
    <div className="min-w-0 space-y-3">
      <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-muted">
        <span className="font-medium text-text">{t('diagramLegendZones')}</span>
        {legendZones.map((zone) => (
          <span key={zone} className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="h-2 w-2 rounded-none"
              style={{background: TONE_VAR[zoneToneOf(zone)]}}
            />
            <span className="text-text">{zoneText(zone)}</span>
          </span>
        ))}
      </div>

      <ReactFlowProvider>
        <div
          role="group"
          aria-label={ariaLabel ?? t('diagramAriaLabel')}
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
            onNodeClick={(_, node) => {
              if (node.type === 'asset') onSelectAsset?.(node.id);
            }}
          >
            <Background variant={BackgroundVariant.Dots} gap={20} size={1} />
            <Controls showInteractive={false} />
            <MiniMap
              pannable
              zoomable
              nodeColor={(node) => TONE_VAR[(node.data as {tone?: ZoneTone}).tone ?? 'muted']}
              maskColor="color-mix(in srgb, var(--bg) 70%, transparent)"
            />
          </ReactFlow>
        </div>
      </ReactFlowProvider>

      {legendEdgeKinds.length > 0 ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-muted">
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
      ) : null}

      <details className="rounded-none border border-border bg-surface p-3">
        <summary className="cursor-pointer text-xs font-medium text-text">{t('diagramTextList')}</summary>
        <div className="mt-3 space-y-3">
          {columns.map((column) => (
            <div key={column.zone}>
              <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">
                {zoneText(column.zone)}
              </div>
              <ul className="list-disc space-y-1 pl-5 text-xs text-text">
                {column.assets.map((asset) => {
                  const address = asset.ip || asset.hostname;
                  return (
                    <li key={asset.id}>
                      {asset.name || asset.id} · {asset.kind}
                      {address ? ` · ${address}` : ''}
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
          <div>
            <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">
              {t('diagramEdgesLabel')}
            </div>
            {edges.length === 0 ? (
              <p className="text-xs text-muted">{t('diagramNoEdges')}</p>
            ) : (
              <ul className="list-disc space-y-1 pl-5 text-xs text-text">
                {edges.map((edge, index) => (
                  <li key={`${edge.from_asset_id}-${edge.to_asset_id}-${index}`}>
                    {assetName(edge.from_asset_id)} → {assetName(edge.to_asset_id)} ({edgeText(edge.kind)})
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
