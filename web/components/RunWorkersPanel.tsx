'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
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
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {RunWorker, RunWorkersResponse, WorkerActivity, WorkerMessage} from '@/lib/types';

type RunWorkersPanelProps = {
  runId: string;
  active?: boolean;
  pollMs?: number;
  // Compact mode renders a one-line summary per worker (no raw bodies) for the
  // simplified engagement overview.
  compact?: boolean;
  // Where the "View details" link in compact mode points (the full run view).
  detailsHref?: {pathname: string; query?: Record<string, string>};
};

function activityText(activity: WorkerActivity, t: (key: string) => string): string {
  if (!activity || !activity.kind) return t('workersNoActivity');
  if (activity.kind === 'assistant') {
    return activity.text || t('workersNoActivity');
  }
  if (activity.kind === 'tool_call') {
    const name = activity.tool_name || 'tool';
    return activity.arguments
      ? `${t('workersToolCall')}: ${name} ${activity.arguments}`
      : `${t('workersToolCall')}: ${name}`;
  }
  if (activity.kind === 'tool_result') {
    const name = activity.tool_name || 'tool';
    const status = activity.status || 'done';
    return `${t('workersToolResult')}: ${name} (${status})`;
  }
  return t('workersNoActivity');
}

function roleLabel(role: string, t: (key: string) => string): string {
  switch (role) {
    case 'assistant':
      return t('workersRoleAssistant');
    case 'tool':
      return t('workersRoleTool');
    case 'user':
      return t('workersRoleUser');
    case 'system':
      return t('workersRoleSystem');
    default:
      return humanizeEnum(role);
  }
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

// Compact, one-line-per-worker view for the simple-mode engagement overview:
// role + title + what the worker is doing right now, trimmed. No input/output
// bodies, no raw tool-call JSON, no thinking transcript — those live in the
// full (advanced / run-detail) panel the "View details" link points to.
function CompactWorkerRow({worker, t}: {worker: RunWorker; t: (key: string) => string}) {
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

function WorkerMessageRow({
  message,
  t,
  dateText,
}: {
  message: WorkerMessage;
  t: (key: string) => string;
  dateText: (value: string) => string;
}) {
  return (
    <article className="space-y-1.5 rounded-none border border-border bg-surface p-2.5">
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted">
        <Badge tone={message.role === 'assistant' ? 'info' : 'neutral'}>
          {roleLabel(message.role, t)}
        </Badge>
        <span>{dateText(message.created_at)}</span>
        {message.truncated ? <Badge tone="warning">truncated</Badge> : null}
      </div>
      {message.text ? (
        <p className="whitespace-pre-wrap break-words text-xs text-text">{message.text}</p>
      ) : null}
      {message.tool_calls?.map((call, index) => (
        <div key={`call-${index}`} className="space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone="warning">{t('workersToolCall')}</Badge>
            <code className="break-all font-mono text-[11px] text-text">{call.tool_name}</code>
          </div>
          {call.arguments ? (
            <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-1.5 font-mono text-[11px] text-muted">
              {call.arguments}
            </pre>
          ) : null}
        </div>
      ))}
      {message.tool_results?.map((result, index) => (
        <div key={`result-${index}`} className="flex flex-wrap items-center gap-1.5">
          <Badge tone={result.status === 'error' ? 'danger' : 'success'}>
            {t('workersToolResult')}
          </Badge>
          <code className="break-all font-mono text-[11px] text-text">{result.tool_name}</code>
          <span className="text-[11px] text-muted">{result.status}</span>
        </div>
      ))}
    </article>
  );
}

const FIELD_LABEL_KEYS: Record<string, string> = {
  goal: 'workersFieldGoal',
  instructions: 'workersFieldInstructions',
  success_criteria: 'workersFieldSuccessCriteria',
  tool_intent: 'workersFieldToolIntent',
  expected_output: 'workersFieldExpectedOutput',
  status: 'workersFieldStatus',
  summary: 'workersFieldSummary',
  rationale: 'workersFieldRationale',
  observations: 'workersFieldObservations',
  findings: 'workersFieldFindings',
  proposed_next: 'workersFieldProposedNext',
  chains: 'workersFieldChains',
  coverage: 'workersFieldCoverage',
  report: 'workersFieldReport',
  cleanup: 'workersFieldCleanup',
  evidence: 'workersFieldEvidence',
  hypotheses: 'workersFieldHypotheses',
  plan: 'workersFieldPlan',
};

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

function fieldLabel(key: string, t: (key: string) => string): string {
  const mapped = FIELD_LABEL_KEYS[key];
  return mapped ? t(mapped) : key;
}

function roleText(role: string, t: (key: string) => string): string {
  const mapped = ROLE_LABEL_KEYS[role];
  return mapped ? t(mapped) : humanizeEnum(role);
}

function displayValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return String(value);
  }
}

function StructuredBlock({
  title,
  value,
  emptyLabel,
  testId,
  t,
}: {
  title: string;
  value: unknown;
  emptyLabel: string;
  testId: string;
  t: (key: string) => string;
}) {
  const isEmpty =
    value === null ||
    value === undefined ||
    (typeof value === 'string' && value.trim() === '') ||
    (typeof value === 'object' && !Array.isArray(value) && Object.keys(value as object).length === 0);
  return (
    <div
      className="rounded-none border border-border bg-surface-2/40 p-2.5"
      data-testid={testId}
    >
      <div className="text-[11px] font-medium uppercase tracking-wide text-muted">{title}</div>
      {isEmpty ? (
        <p className="mt-1 text-xs text-muted">{emptyLabel}</p>
      ) : typeof value === 'object' && !Array.isArray(value) ? (
        <dl className="mt-2 space-y-2">
          {Object.entries(value as Record<string, unknown>).map(([key, item]) => (
            <div key={key} className="min-w-0 space-y-0.5">
              <dt
                className="break-all font-mono text-[11px] font-medium text-muted"
                title={key}
              >
                {fieldLabel(key, t)}
              </dt>
              <dd className="break-words text-xs text-text">
                {Array.isArray(item) && item.every((entry) => typeof entry === 'string') ? (
                  <ul className="list-disc space-y-0.5 pl-4">
                    {item.map((entry, index) => (
                      <li key={`${key}-${index}`} className="whitespace-pre-wrap">
                        {String(entry)}
                      </li>
                    ))}
                  </ul>
                ) : typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean' ? (
                  <span className="whitespace-pre-wrap">{displayValue(item)}</span>
                ) : (
                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface p-2 font-mono text-[11px] text-text">
                    {displayValue(item)}
                  </pre>
                )}
              </dd>
            </div>
          ))}
        </dl>
      ) : (
        <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface p-2 font-mono text-[11px] text-text">
          {displayValue(value)}
        </pre>
      )}
    </div>
  );
}

function WorkerCard({
  worker,
  t,
  dateText,
}: {
  worker: RunWorker;
  t: (key: string) => string;
  dateText: (value: string) => string;
}) {
  const activeStatus = worker.status === 'running' || worker.status === 'waiting_approval';
  const [expanded, setExpanded] = useState<boolean | null>(null);
  const isOpen = expanded ?? activeStatus;
  const statusText = workerStatusText(worker.status, t);
  const activity = activityText(worker.last_activity, t);
  const messages = worker.messages ?? [];

  return (
    <article
      className="space-y-2 rounded-none border border-border bg-surface p-3 shadow-none"
      data-testid={`run-worker-${worker.node_id}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={statusTone(worker.status)}>{statusText}</Badge>
        <Badge tone="neutral">
          {worker.agent_role ? roleText(worker.agent_role, t) : worker.node_type}
        </Badge>
        <strong className="min-w-0 break-words text-sm font-semibold text-text">
          {worker.title || roleText(worker.agent_role || worker.node_type, t)}
        </strong>
        <span className="ml-auto text-[11px] text-muted">
          {t('workersAttempts')}: {worker.attempts} · {t('workersUpdated')}: {dateText(worker.updated_at)}
        </span>
      </div>
      <div className="rounded-none border border-border bg-surface-2/40 p-2.5">
        <div className="text-[11px] font-medium uppercase tracking-wide text-muted">
          {t('workersLastActivity')}
        </div>
        <p className="mt-1 whitespace-pre-wrap break-words text-xs text-text">
          {activity.length > 600 ? `${activity.slice(0, 600)}…` : activity}
        </p>
      </div>
      <div className="grid gap-2 lg:grid-cols-2">
        <StructuredBlock
          title={t('workersInput')}
          value={worker.input}
          emptyLabel={t('workersNoInput')}
          testId={`run-worker-input-${worker.node_id}`}
          t={t}
        />
        <StructuredBlock
          title={t('workersOutput')}
          value={worker.output}
          emptyLabel={t('workersNoOutput')}
          testId={`run-worker-output-${worker.node_id}`}
          t={t}
        />
      </div>
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-text">{t('workersThinking')}</span>
          <span className="text-[11px] text-muted">
            {t('workersMessages')}: {worker.message_count}
          </span>
          {messages.length > 0 ? (
            <button
              type="button"
              className="text-[11px] font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              aria-expanded={isOpen}
              onClick={() => setExpanded(!isOpen)}
            >
              {isOpen ? t('workersHideMessages') : t('workersShowMessages')}
            </button>
          ) : null}
        </div>
        {isOpen ? (
          messages.length === 0 ? (
            <p className="text-xs text-muted">{t('workersNoThinking')}</p>
          ) : (
            <div
              className="flex max-h-[32rem] flex-col gap-2 overflow-y-auto rounded-none border border-border bg-surface-2/20 p-2"
              data-testid={`run-worker-messages-${worker.node_id}`}
            >
              {messages.map((message) => (
                <WorkerMessageRow
                  key={message.id}
                  message={message}
                  t={t}
                  dateText={dateText}
                />
              ))}
            </div>
          )
        ) : null}
      </div>
    </article>
  );
}

export default function RunWorkersPanel({
  runId,
  active = false,
  pollMs = 1000,
  compact = false,
  detailsHref,
}: RunWorkersPanelProps) {
  const t = useTranslations('Runs');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [data, setData] = useState<RunWorkersResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const controllerRef = useRef<AbortController | null>(null);
  const seqRef = useRef(0);
  const dateText = (value: string) => formatDateTimeLocal(value, locale);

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
        {compact
          ? workers.map((worker) => (
              <CompactWorkerRow key={worker.node_id} worker={worker} t={t} />
            ))
          : workers.map((worker) => (
              <WorkerCard key={worker.node_id} worker={worker} t={t} dateText={dateText} />
            ))}
        {compact && detailsHref && workers.length > 0 ? (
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
