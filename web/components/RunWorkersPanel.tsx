'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import {useTranslations} from 'next-intl';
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
import {Link} from '@/i18n/navigation';
import {listRunWorkers} from '@/lib/api';
import {humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {RunWorker, RunWorkersResponse, WorkerActivity} from '@/lib/types';

type RunWorkersPanelProps = {
  runId: string;
  active?: boolean;
  pollMs?: number;
  // Where the "View details" link points (the full run view). Optional — the
  // panel only renders the link when a destination is given.
  detailsHref?: {pathname: string; query?: Record<string, string>};
};

// A short, human-readable line of what the worker is doing right now. This is a
// status indicator ("still running, currently…") — deliberately NOT the raw
// tool-call arguments or any process transcript, which stay server-side only.
function activityText(activity: WorkerActivity, t: (key: string) => string): string {
  if (!activity || !activity.kind) return t('workersNoActivity');
  if (activity.kind === 'assistant') {
    return activity.text || t('workersNoActivity');
  }
  if (activity.kind === 'tool_call') {
    return `${t('workersToolCall')}: ${activity.tool_name || 'tool'}`;
  }
  if (activity.kind === 'tool_result') {
    const name = activity.tool_name || 'tool';
    const status = activity.status || 'done';
    return `${t('workersToolResult')}: ${name} (${status})`;
  }
  return t('workersNoActivity');
}

const ROLE_LABEL_KEYS: Record<string, string> = {
  supervisor: 'roleSupervisor',
  planner: 'rolePlanner',
  recon: 'roleRecon',
  analyst: 'roleAnalyst',
  exploit: 'roleExploit',
  verifier: 'roleVerifier',
  reporter: 'roleReporter',
  curator: 'roleCurator',
};

function roleText(role: string, t: (key: string) => string): string {
  const mapped = ROLE_LABEL_KEYS[role];
  return mapped ? t(mapped) : humanizeEnum(role);
}

const WORKER_STATUS_KEYS: Record<string, string> = {
  pending: 'nodeStatusPending',
  ready: 'nodeStatusReady',
  running: 'nodeStatusRunning',
  waiting_approval: 'nodeStatusWaitingApproval',
  paused: 'nodeStatusPaused',
  done: 'nodeStatusDone',
  failed: 'nodeStatusFailed',
  skipped: 'nodeStatusSkipped',
  cancelled: 'nodeStatusCancelled',
};

function workerStatusText(status: string, t: (key: string) => string): string {
  return WORKER_STATUS_KEYS[status] ? t(WORKER_STATUS_KEYS[status]) : humanizeEnum(status);
}

// One line per worker: status + role + what it's doing now, trimmed. No raw
// request/response bodies, no tool-call JSON, no thinking transcript — the
// end-user view shows the result and a live "still working" indicator only.
function WorkerStatusRow({worker, t}: {worker: RunWorker; t: (key: string) => string}) {
  const activity = activityText(worker.last_activity, t);
  const short = activity.length > 140 ? `${activity.slice(0, 140)}…` : activity;
  const label = worker.title || roleText(worker.agent_role || worker.node_type, t);
  return (
    <div
      className="flex items-center gap-2 rounded-none border border-border bg-surface p-2.5"
      data-testid={`run-worker-${worker.node_id}`}
    >
      <Badge tone={statusTone(worker.status)}>{workerStatusText(worker.status, t)}</Badge>
      <Badge tone="neutral">
        {worker.agent_role ? roleText(worker.agent_role, t) : worker.node_type}
      </Badge>
      <span className="min-w-0 flex-1 truncate text-xs text-text" title={activity}>
        <span className="font-medium">{label}</span>
        <span className="text-muted"> — {short}</span>
      </span>
    </div>
  );
}

export default function RunWorkersPanel({
  runId,
  active = false,
  pollMs = 1000,
  detailsHref,
}: RunWorkersPanelProps) {
  const t = useTranslations('Runs');
  const {token, ready} = useToken();
  const [data, setData] = useState<RunWorkersResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const controllerRef = useRef<AbortController | null>(null);
  const seqRef = useRef(0);

  const load = useCallback(
    async (showLoading: boolean) => {
      if (!token) return;
      controllerRef.current?.abort();
      const controller = new AbortController();
      controllerRef.current = controller;
      const seq = seqRef.current + 1;
      seqRef.current = seq;
      if (showLoading) setLoading(true);
      try {
        const result = await listRunWorkers(runId, {signal: controller.signal});
        if (controller.signal.aborted || seq !== seqRef.current) return;
        setData(result);
        setError('');
      } catch (err) {
        if (controller.signal.aborted || seq !== seqRef.current) return;
        setError(errorMessage(err));
      } finally {
        if (seq === seqRef.current) {
          if (controllerRef.current === controller) controllerRef.current = null;
          if (showLoading) setLoading(false);
        }
      }
    },
    [runId, token],
  );

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setData(null);
      setLoading(false);
      setError('');
      return;
    }
    void load(true);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
      seqRef.current += 1;
    };
  }, [ready, token, load]);

  useEffect(() => {
    if (!ready || !token || !active) return;
    const timer = setInterval(() => {
      void load(false);
    }, Math.max(500, pollMs));
    return () => clearInterval(timer);
  }, [ready, token, active, pollMs, load]);

  const summary = data?.summary;
  const workers = data?.workers ?? [];

  return (
    <Card data-testid="run-workers">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="space-y-1">
            <CardTitle as="h3">{t('workersTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('workersSubtitle')}</p>
          </div>
          <div className="flex items-center gap-2">
            {active ? <Badge tone="success">{t('workersLive')}</Badge> : null}
            <button
              type="button"
              className="rounded-none border border-border bg-surface-2 px-2.5 py-1 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              onClick={() => void load(true)}
              disabled={!ready || !token || loading}
            >
              {t('refresh')}
            </button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {error ? (
          <ErrorState
            title={t('workersLoadError')}
            message={error}
            onRetry={() => void load(true)}
            retryLabel={t('retry')}
            className="py-4"
          />
        ) : null}
        {!data && loading ? (
          <div className="space-y-2" aria-busy="true">
            <p role="status" className="sr-only">
              {t('workersLoading')}
            </p>
            <Skeleton className="h-16" />
            <Skeleton className="h-32" />
          </div>
        ) : null}
        {summary ? (
          <div
            className="flex flex-wrap gap-2"
            data-testid="run-workers-summary"
            aria-label={t('workersTitle')}
          >
            <Badge tone={summary.active > 0 ? 'success' : 'neutral'}>
              {t('workersRunning')}: {summary.running}
            </Badge>
            <Badge tone={summary.waiting_approval > 0 ? 'warning' : 'neutral'}>
              {t('workersWaiting')}: {summary.waiting_approval}
            </Badge>
            <Badge tone="neutral">
              {t('workersTotal')}: {summary.total}
            </Badge>
            <Badge tone="info">{t('workersDone')}: {summary.done}</Badge>
            <Badge tone="neutral">{t('workersPending')}: {summary.pending}</Badge>
            {summary.failed > 0 ? (
              <Badge tone="danger">{t('workersFailed')}: {summary.failed}</Badge>
            ) : null}
          </div>
        ) : null}
        {data && workers.length === 0 ? (
          <EmptyState title={t('workersEmpty')} className="py-6" />
        ) : null}
        {workers.map((worker) => (
          <WorkerStatusRow key={worker.node_id} worker={worker} t={t} />
        ))}
        {detailsHref && workers.length > 0 ? (
          <Link
            href={detailsHref}
            className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t('workersViewDetails')}
          </Link>
        ) : null}
      </CardContent>
    </Card>
  );
}
