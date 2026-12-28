'use client';

import {useEffect, useMemo, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {getLogEvents, listRunNodes} from '@/lib/api';
import {
  EVENT_ACTOR_LABEL_KEYS,
  EVENT_KIND_LABEL_KEYS,
  errorMessage,
  prettyJSON,
  translatedLabels,
  truncateText,
} from '@/lib/run';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {useToken} from '@/lib/token';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
} from '@/components/ui';
import type {BadgeTone} from '@/components/ui/Badge';
import type {EventRecord, Node} from '@/lib/types';

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

// Group each event kind into a visual lane so the timeline reads at a glance:
// what the model thought, what tool it ran, how the step ended.
type StepLane = 'think' | 'tool' | 'status' | 'approval' | 'fail' | 'other';
// Tool calls (the actions the agent took) are the headline; model narration is
// secondary. Badge tone and the timeline dot colour follow the same lane.
const LANE_TONE: Record<StepLane, BadgeTone> = {
  think: 'neutral',
  tool: 'info',
  status: 'success',
  approval: 'warning',
  fail: 'danger',
  other: 'neutral',
};
const LANE_VAR: Record<StepLane, string> = {
  think: 'var(--muted)',
  tool: 'var(--primary)',
  status: 'var(--success)',
  approval: 'var(--warning)',
  fail: 'var(--danger)',
  other: 'var(--muted)',
};

function laneOf(kind: string): StepLane {
  if (/fail|error|denied|rejected|budget_exceeded|rate_limit/.test(kind)) return 'fail';
  if (/approval/.test(kind)) return 'approval';
  if (/tool/.test(kind)) return 'tool';
  if (/provider|supervisor|assistant|plan|worker|curator/.test(kind)) return 'think';
  if (/node|run|status|checkpoint|report|graph|case/.test(kind)) return 'status';
  return 'other';
}

export default function NodeLogsClient() {
  const t = useTranslations('NodeLogs');
  const tEvents = useTranslations('Events');
  const {token, ready} = useToken();

  const [runId, setRunId] = useState('');
  const [nodeId, setNodeId] = useState('');
  const [engagementId, setEngagementId] = useState('');

  const [events, setEvents] = useState<EventRecord[]>([]);
  const [node, setNode] = useState<Node | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [truncated, setTruncated] = useState(false);

  useEffect(() => {
    setRunId(queryParam('run_id'));
    setNodeId(queryParam('node_id'));
    setEngagementId(queryParam('engagement_id'));
  }, []);

  useEffect(() => {
    if (!ready || !token || !runId || !nodeId) {
      if (ready && (!runId || !nodeId)) setLoading(false);
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoading(true);
    setError('');
    void (async () => {
      try {
        const [logs, nodeList] = await Promise.all([
          getLogEvents({run_id: runId, limit: 1000}, {signal}),
          listRunNodes(runId, {signal}).catch(() => [] as Node[]),
        ]);
        if (signal.aborted) return;
        // The logs endpoint has no node filter, so we fetch a run window and
        // filter client-side. A full window means older steps may be cut off.
        setTruncated(logs.data.length >= 1000);
        setEvents(logs.data.filter((event) => event.node_id === nodeId));
        setNode(nodeList.find((item) => item.id === nodeId) ?? null);
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [ready, token, runId, nodeId]);

  const kindLabels = useMemo(() => translatedLabels(EVENT_KIND_LABEL_KEYS, tEvents), [tEvents]);
  const actorLabels = useMemo(() => translatedLabels(EVENT_ACTOR_LABEL_KEYS, tEvents), [tEvents]);
  const kindText = (kind: string) => kindLabels[kind] ?? humanizeEnum(kind);
  const actorText = (actor: string) => actorLabels[actor] ?? humanizeEnum(actor);

  const orderedEvents = useMemo(
    () => [...events].sort((a, b) => a.seq - b.seq),
    [events],
  );

  const backHref = engagementId
    ? {pathname: '/engagements' as const, query: {id: engagementId}}
    : {pathname: '/engagements' as const};

  return (
    <div className="mx-auto max-w-3xl space-y-4 px-4 py-6">
      <div className="space-y-1">
        <Link
          href={backHref}
          className="text-xs text-primary underline underline-offset-2 hover:opacity-80"
        >
          {t('back')}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>

      <Card>
        <CardHeader className="space-y-1">
          <CardTitle>{node?.title || t('vectorFallback')}</CardTitle>
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
            {node ? (
              <Badge tone={statusTone(node.status)}>{humanizeEnum(node.status)}</Badge>
            ) : null}
            {node?.agent_role ? <span>{humanizeEnum(node.agent_role)}</span> : null}
            {!loading && !error ? <span>{t('stepsSummary', {count: String(orderedEvents.length)})}</span> : null}
          </div>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="space-y-2">
              <Skeleton className="h-14" />
              <Skeleton className="h-14" />
              <Skeleton className="h-14" />
            </div>
          ) : error ? (
            <ErrorState title={t('loadError')} message={error} />
          ) : !runId || !nodeId ? (
            <EmptyState title={t('missingParams')} description={t('missingParamsHint')} />
          ) : orderedEvents.length === 0 ? (
            <EmptyState title={t('empty')} description={t('emptyHint')} />
          ) : (
            <>
              {truncated ? (
                <p className="mb-2 border border-warning/30 bg-warning/10 p-2 text-xs text-warning">
                  {t('truncatedNotice')}
                </p>
              ) : null}
              <ol className="space-y-2">
              {orderedEvents.map((event) => {
                const lane = laneOf(event.kind);
                const payload = prettyJSON(event.payload_json);
                const preview = payload ? truncateText(payload.replace(/\s+/g, ' '), 140) : '';
                return (
                  <li
                    key={event.seq}
                    className="flex gap-3 rounded-none border border-border bg-surface p-3"
                  >
                    <span
                      aria-hidden
                      className="mt-1 h-2.5 w-2.5 shrink-0 rounded-none"
                      style={{background: LANE_VAR[lane]}}
                    />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <Badge tone={LANE_TONE[lane]}>{kindText(event.kind)}</Badge>
                        <span className="text-muted">
                          {event.actor_type ? actorText(event.actor_type) : '—'}
                          {event.actor_id ? `:${event.actor_id}` : ''}
                        </span>
                        <span className="text-muted">{formatDateTimeLocal(event.ts)}</span>
                      </div>
                      {preview ? (
                        <p className="break-words font-mono text-xs text-muted">{preview}</p>
                      ) : null}
                      {payload ? (
                        <details>
                          <summary className="cursor-pointer text-xs font-medium text-text">
                            {t('payloadToggle')}
                          </summary>
                          <pre className="mt-1 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                            {truncateText(payload, 4000)}
                          </pre>
                        </details>
                      ) : null}
                    </div>
                  </li>
                );
              })}
              </ol>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
