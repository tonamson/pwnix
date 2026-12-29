'use client';

import {useEffect, useMemo, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {listRunEdges, listRunFindings, listRunNodes} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {severityDisplayTone} from '@/lib/format';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
} from '@/components/ui';
import GraphView from '@/components/GraphView';
import type {Finding, Node, NodeEdge, Run} from '@/lib/types';

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

// Attack-path graph surfaced at the top of the project view. Reuses the run
// dependency graph (GraphView) but tints each node by the worst finding on it,
// so a reader can see at a glance which vectors turned up something dangerous.
// Clicking a node reveals its findings with a link to the full finding, rather
// than dumping text up front.
export default function EngagementAttackGraph({runs}: {runs: Run[]}) {
  const t = useTranslations('Engagements');
  const {token, ready} = useToken();

  const sortedRuns = useMemo(
    () =>
      [...runs].sort((a, b) =>
        b.created_at > a.created_at ? 1 : b.created_at < a.created_at ? -1 : 0,
      ),
    [runs],
  );

  const [selectedRunId, setSelectedRunId] = useState('');
  useEffect(() => {
    if (sortedRuns.length === 0) {
      setSelectedRunId('');
      return;
    }
    setSelectedRunId((current) =>
      current && sortedRuns.some((run) => run.id === current) ? current : sortedRuns[0].id,
    );
  }, [sortedRuns]);

  const [nodes, setNodes] = useState<Node[]>([]);
  const [edges, setEdges] = useState<NodeEdge[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  useEffect(() => {
    if (!ready || !token || !selectedRunId) {
      setNodes([]);
      setEdges([]);
      setFindings([]);
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoading(true);
    setError('');
    setSelectedNodeId(null);
    void (async () => {
      try {
        const [nodeList, edgeList, findingList] = await Promise.all([
          listRunNodes(selectedRunId, {signal}),
          listRunEdges(selectedRunId, {signal}),
          listRunFindings(selectedRunId, {signal}).catch(() => [] as Finding[]),
        ]);
        if (signal.aborted) return;
        setNodes(nodeList);
        setEdges(edgeList);
        setFindings(findingList);
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [ready, token, selectedRunId]);

  // node id -> worst finding severity on that node.
  const severityByNode = useMemo(() => {
    const map = new Map<string, string>();
    const rank = (value: string) => {
      const index = SEVERITY_ORDER.indexOf(value);
      return index === -1 ? SEVERITY_ORDER.length : index;
    };
    for (const finding of findings) {
      if (!finding.node_id) continue;
      const current = map.get(finding.node_id);
      if (!current || rank(finding.severity) < rank(current)) {
        map.set(finding.node_id, finding.severity);
      }
    }
    return map;
  }, [findings]);

  const severityText = (value: string) => {
    const map: Record<string, string> = {
      critical: t('sevCritical'),
      high: t('sevHigh'),
      medium: t('sevMedium'),
      low: t('sevLow'),
      info: t('sevInfo'),
    };
    return map[value] ?? value;
  };

  const selectedNode = useMemo(
    () => nodes.find((node) => node.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId],
  );
  const nodeFindings = useMemo(
    () => (selectedNodeId ? findings.filter((finding) => finding.node_id === selectedNodeId) : []),
    [selectedNodeId, findings],
  );
  const engagementId = useMemo(
    () => runs.find((run) => run.id === selectedRunId)?.engagement_id ?? '',
    [runs, selectedRunId],
  );

  if (runs.length === 0) return null;
  // When the selected run has no graph yet (and we're not mid-load/error),
  // render nothing rather than a tall empty card. The attack graph only earns
  // its space on the overview once there are vectors to show.
  if (!loading && !error && nodes.length === 0) return null;

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <div className="space-y-1">
          <CardTitle>{t('attackGraphTitle')}</CardTitle>
          <p className="text-sm text-muted">{t('attackGraphHint')}</p>
        </div>
        {sortedRuns.length > 1 ? (
          <div>
            <label htmlFor="attack-graph-run" className="sr-only">
              {t('attackGraphRunLabel')}
            </label>
            <Select
              id="attack-graph-run"
              data-testid="attack-graph-run"
              value={selectedRunId}
              onChange={(event) => setSelectedRunId(event.target.value)}
            >
              {sortedRuns.map((run) => (
                <option key={run.id} value={run.id}>
                  {run.goal || run.id}
                </option>
              ))}
            </Select>
          </div>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-4">
        {loading ? (
          <Skeleton className="h-[70vh]" />
        ) : error ? (
          <ErrorState title={t('attackGraphError')} message={error} />
        ) : nodes.length === 0 ? (
          <EmptyState title={t('attackGraphEmpty')} description={t('attackGraphEmptyHint')} />
        ) : (
          <>
            <p className="text-xs text-muted">
              {t('attackGraphSummary', {
                nodes: String(nodes.length),
                withFindings: String(severityByNode.size),
              })}
            </p>
            <GraphView
              nodes={nodes}
              edges={edges}
              severityByNode={severityByNode}
              selectedNodeId={selectedNodeId}
              onSelectNode={(id) =>
                setSelectedNodeId((previous) => (previous === id ? null : id))
              }
            />
            {selectedNode ? (
              <div
                data-testid="attack-graph-node-detail"
                className="space-y-2 rounded-none border border-border bg-surface-2/40 p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-semibold text-text">
                    {selectedNode.title || t('attackGraphNodeUntitled')}
                  </div>
                  <Link
                    href={{
                      pathname: '/logs',
                      query: {
                        run_id: selectedRunId,
                        node_id: selectedNode.id,
                        engagement_id: engagementId,
                      },
                    }}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs text-primary underline underline-offset-2 hover:opacity-80"
                  >
                    {t('attackGraphViewLogs')}
                  </Link>
                </div>
                {nodeFindings.length === 0 ? (
                  <p className="text-xs text-muted">{t('attackGraphNodeNoFindings')}</p>
                ) : (
                  <ul className="space-y-1.5">
                    {nodeFindings.map((finding) => (
                      <li key={finding.id} className="flex flex-wrap items-center gap-2 text-sm">
                        <Badge tone={severityDisplayTone(finding.severity)}>
                          {severityText(finding.severity)}
                        </Badge>
                        <span className="min-w-0 break-words text-text">{finding.title}</span>
                        <Link
                          href={{
                            pathname: '/findings',
                            query: {
                              engagement_id: finding.engagement_id,
                              run_id: finding.run_id,
                              finding_id: finding.id,
                            },
                          }}
                          className="text-primary underline underline-offset-2 hover:opacity-80"
                        >
                          {t('attackGraphViewFinding')}
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ) : (
              <p className="text-xs text-muted">{t('attackGraphSelectHint')}</p>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
