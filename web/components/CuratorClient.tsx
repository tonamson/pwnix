'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Modal,
  Select,
  Skeleton,
  StatCard,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {useUiMode} from '@/components/use-ui-mode';
import {
  getCuratorRun,
  getCuratorStatus,
  listCuratorRuns,
  pauseCurator,
  resumeCurator,
  runCurator,
  stopCurator,
} from '@/lib/api';
import {
  formatDateTimeLocal,
  formatNumber,
  humanizeEnum,
  severityTone,
  statusTone,
} from '@/lib/format';
import {errorMessage, prettyJSON} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  CuratorRun,
  CuratorRunCounters,
  CuratorRunsResponse,
  CuratorStatus,
} from '@/lib/types';

const RUNS_PAGE_SIZE = 20;

const RUN_STATUSES = ['running', 'paused', 'completed', 'failed', 'stopped'] as const;

const COUNTER_FIELDS: Array<{field: keyof CuratorRunCounters; key: string}> = [
  {field: 'discovered', key: 'counterDiscovered'},
  {field: 'new', key: 'counterNew'},
  {field: 'updated', key: 'counterUpdated'},
  {field: 'processed', key: 'counterProcessed'},
  {field: 'enriched', key: 'counterEnriched'},
  {field: 'fetched', key: 'counterFetched'},
  {field: 'writeups', key: 'counterWriteups'},
  {field: 'pocs', key: 'counterPocs'},
  {field: 'kb_sources', key: 'counterKbSources'},
  {field: 'sources', key: 'counterSources'},
  {field: 'ready', key: 'counterReady'},
  {field: 'pending', key: 'counterPending'},
  {field: 'needs_review', key: 'counterNeedsReview'},
  {field: 'failed', key: 'counterFailed'},
  {field: 'skipped', key: 'counterSkipped'},
  {field: 'source_errors', key: 'counterSourceErrors'},
  {field: 'stale', key: 'counterStale'},
  {field: 'warnings', key: 'counterWarnings'},
  {field: 'rechecked', key: 'counterRechecked'},
  {field: 'candidates_deferred', key: 'counterCandidatesDeferred'},
];

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as {name?: unknown}).name === 'AbortError'
  );
}

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQueryRun(runId: string | null) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  if (runId) params.set('run', runId);
  else params.delete('run');
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function runStatusLabel(status: string, t: (key: string) => string): string {
  switch (status) {
    case 'running':
      return t('statusRunning');
    case 'paused':
      return t('statusPaused');
    case 'completed':
      return t('statusCompleted');
    case 'failed':
      return t('statusFailed');
    case 'stopped':
      return t('statusStopped');
    default:
      return humanizeEnum(status);
  }
}

function triggerLabel(trigger: string, t: (key: string) => string): string {
  switch (trigger) {
    case 'manual':
      return t('triggerManual');
    case 'scheduled':
      return t('triggerScheduled');
    case 'recheck':
      return t('triggerRecheck');
    default:
      return humanizeEnum(trigger);
  }
}

function CuratorSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {Array.from({length: 4}).map((_, index) => (
          <Skeleton key={index} className="h-28" />
        ))}
      </div>
      <Skeleton className="h-56" />
      <Skeleton className="h-64" />
    </div>
  );
}

function RunCountersGrid({
  run,
  locale,
}: {
  run: CuratorRun;
  locale: string;
}) {
  const t = useTranslations('Curator');
  return (
    <dl className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4 xl:grid-cols-5">
      {COUNTER_FIELDS.map(({field, key}) => {
        const value = run.counters?.[field];
        return (
          <div key={field} className="rounded-card border border-border bg-surface-2/40 px-3 py-2">
            <dt className="font-medium text-muted">{t(key)}</dt>
            <dd className="tabular-nums text-text">
              {formatNumber(typeof value === 'number' ? value : 0, locale)}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

export default function CuratorClient() {
  const t = useTranslations('Curator');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();
  const [mode] = useUiMode();

  const [status, setStatus] = useState<CuratorStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusLoaded, setStatusLoaded] = useState(false);
  const [statusError, setStatusError] = useState('');
  const [statusTick, setStatusTick] = useState(0);

  const [runs, setRuns] = useState<CuratorRunsResponse | null>(null);
  const [runsLoading, setRunsLoading] = useState(false);
  const [runsLoaded, setRunsLoaded] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [runsTick, setRunsTick] = useState(0);
  const [runsOffset, setRunsOffset] = useState(0);
  const [runsStatusFilter, setRunsStatusFilter] = useState('all');

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [runDetail, setRunDetail] = useState<CuratorRun | null>(null);
  const [runDetailLoading, setRunDetailLoading] = useState(false);
  const [runDetailError, setRunDetailError] = useState('');
  const [runDetailTick, setRunDetailTick] = useState(0);

  const [pendingAction, setPendingAction] = useState<'run' | 'pause' | 'resume' | 'stop' | null>(
    null,
  );
  const [confirmAction, setConfirmAction] = useState<'pause' | 'resume' | 'stop' | null>(null);
  const [actionError, setActionError] = useState('');

  useEffect(() => {
    const id = queryParam('run').trim();
    if (id) setSelectedRunId(id);
    function onPopState() {
      const next = queryParam('run').trim();
      setSelectedRunId(next || null);
    }
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setStatus(null);
      setRuns(null);
      setStatusLoading(false);
      setRunsLoading(false);
      setStatusLoaded(false);
      setRunsLoaded(false);
      setStatusError('');
      setRunsError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setStatusLoading(true);
      setStatusError('');
      try {
        const body = await getCuratorStatus({signal});
        if (signal.aborted) return;
        setStatus(body);
        setStatusLoaded(true);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setStatusError(errorMessage(err));
        setStatusLoaded(true);
      } finally {
        if (!signal.aborted) setStatusLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, statusTick]);

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setRunsLoading(true);
      setRunsError('');
      try {
        const body = await listCuratorRuns(
          {
            limit: RUNS_PAGE_SIZE,
            offset: runsOffset,
            status: runsStatusFilter === 'all' ? undefined : runsStatusFilter,
          },
          {signal},
        );
        if (signal.aborted) return;
        setRuns(body);
        setRunsLoaded(true);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setRunsError(errorMessage(err));
        setRunsLoaded(true);
      } finally {
        if (!signal.aborted) setRunsLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, runsOffset, runsStatusFilter, runsTick]);

  useEffect(() => {
    if (!selectedRunId) {
      setRunDetail(null);
      setRunDetailError('');
      setRunDetailLoading(false);
      return;
    }
    if (!ready || !token) return;
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setRunDetailLoading(true);
      setRunDetailError('');
      setRunDetail((current) => (current && current.id === selectedRunId ? current : null));
      try {
        const body = await getCuratorRun(selectedRunId as string, {signal});
        if (signal.aborted) return;
        setRunDetail(body);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setRunDetailError(errorMessage(err));
      } finally {
        if (!signal.aborted) setRunDetailLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, selectedRunId, runDetailTick]);

  function openRun(runId: string) {
    setRunDetail(null);
    setRunDetailError('');
    setSelectedRunId(runId);
    updateQueryRun(runId);
  }

  function closeRun() {
    updateQueryRun(null);
    setSelectedRunId(null);
    setRunDetail(null);
    setRunDetailError('');
  }

  async function handleRunNow() {
    setPendingAction('run');
    setActionError('');
    try {
      const response = await runCurator({trigger: 'manual'});
      toast({
        title: t('runQueuedTitle'),
        description: t('runQueuedDescription', {job: response.job_id}),
        tone: 'success',
      });
      setStatusTick((value) => value + 1);
      setRunsTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      setActionError(message);
      toast({title: t('actionErrorTitle'), description: message, tone: 'danger'});
    } finally {
      setPendingAction(null);
    }
  }

  async function executeControl(action: 'pause' | 'resume' | 'stop') {
    setPendingAction(action);
    setActionError('');
    try {
      if (action === 'pause') {
        await pauseCurator();
        toast({title: t('pauseDone'), tone: 'success'});
      } else if (action === 'resume') {
        await resumeCurator();
        toast({title: t('resumeDone'), tone: 'success'});
      } else {
        await stopCurator();
        toast({title: t('stopDone'), tone: 'success'});
      }
      setConfirmAction(null);
      setStatusTick((value) => value + 1);
      setRunsTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      setActionError(message);
      toast({title: t('actionErrorTitle'), description: message, tone: 'danger'});
      setConfirmAction(null);
    } finally {
      setPendingAction(null);
    }
  }

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={statusLoading || runsLoading}
          onClick={() => {
            setStatusTick((value) => value + 1);
            setRunsTick((value) => value + 1);
          }}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6">
        {header}
        <CuratorSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  const statusBusy =
    pendingAction !== null || statusLoading;
  const runBlocked =
    !status ||
    !status.enabled ||
    status.paused ||
    Boolean(status.active_job) ||
    Boolean(status.active_run) ||
    Boolean(status.paused_run);
  const runBlockedHint = !status
    ? ''
    : !status.enabled || status.paused
      ? t('actionDisabledHint')
      : Boolean(status.active_job) || Boolean(status.active_run) || Boolean(status.paused_run)
        ? t('actionBusyHint')
        : '';
  const pauseDisabled =
    statusBusy ||
    !status ||
    (status.paused && !status.active_job && !status.active_run);
  const resumeDisabled = statusBusy || !status || (!status.paused && !status.paused_run);
  const stopDisabled = statusBusy || !status;

  const confirmTitle =
    confirmAction === 'pause'
      ? t('confirmPauseTitle')
      : confirmAction === 'resume'
        ? t('confirmResumeTitle')
        : t('confirmStopTitle');
  const confirmDescription =
    confirmAction === 'pause'
      ? t('confirmPauseDescription')
      : confirmAction === 'resume'
        ? t('confirmResumeDescription')
        : t('confirmStopDescription');
  const confirmLabel =
    confirmAction === 'pause'
      ? t('confirmPauseLabel')
      : confirmAction === 'resume'
        ? t('confirmResumeLabel')
        : t('confirmStopLabel');

  const runRows = runs?.data ?? [];
  const runsTotal = runs?.total ?? 0;
  const runsFrom = runsTotal === 0 ? 0 : runsOffset + 1;
  const runsTo = runsTotal === 0 ? 0 : Math.min(runsOffset + runRows.length, runsTotal);
  const runsHasMore = runsOffset + runRows.length < runsTotal;

  const pendingNoPoc = Array.isArray(status?.pending_no_poc) ? status.pending_no_poc : [];
  const counts = status?.counts;
  const settings = status?.settings;
  const routingText = prettyJSON(settings?.model_routing ?? settings?.model_routing_json ?? {});

  return (
    <div className="space-y-6">
      {header}

      {statusError && !status ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={statusError}
          onRetry={() => setStatusTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !statusLoaded || (statusLoading && !status) ? (
        <CuratorSkeleton label={t('loading')} />
      ) : status ? (
        <>
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle>{t('controlsTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('controlsHint')}</p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone={status.enabled ? 'success' : 'neutral'}>
                    {status.enabled ? t('enabled') : t('disabled')}
                  </Badge>
                  <Badge tone={status.paused ? 'warning' : 'success'}>
                    {status.paused ? t('paused') : t('notPaused')}
                  </Badge>
                  {status.active_job ? (
                    <Badge tone="info">
                      {t('jobLabel', {id: status.active_job.id})}
                    </Badge>
                  ) : null}
                  {status.active_run ? <Badge tone="info">{t('activeRun')}</Badge> : null}
                  {status.paused_run ? <Badge tone="warning">{t('pausedRun')}</Badge> : null}
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {actionError ? (
                <div
                  role="alert"
                  className="rounded-card border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
                >
                  {actionError}
                </div>
              ) : null}
              {statusError ? (
                <p role="alert" className="text-xs text-danger">
                  {statusError}
                </p>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  loading={pendingAction === 'run'}
                  disabled={runBlocked || pendingAction !== null}
                  onClick={() => void handleRunNow()}
                >
                  {t('updateNow')}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={pauseDisabled}
                  onClick={() => setConfirmAction('pause')}
                >
                  {t('pause')}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={resumeDisabled}
                  onClick={() => setConfirmAction('resume')}
                >
                  {t('resume')}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className="text-danger hover:bg-danger/10"
                  disabled={stopDisabled}
                  onClick={() => setConfirmAction('stop')}
                >
                  {t('stop')}
                </Button>
              </div>
              {runBlockedHint ? <p className="text-xs text-muted">{runBlockedHint}</p> : null}
              <p className="text-xs text-muted">{t('updateNowHint')}</p>
            </CardContent>
          </Card>

          <Card data-testid="curator-settings-readonly">
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle>{t('settingsTitle')}</CardTitle>
                    <Badge tone="neutral">{t('readOnlySummary')}</Badge>
                  </div>
                  <p className="text-xs text-muted">{t('settingsHint')}</p>
                </div>
                <Link
                  href="/settings/cve-research"
                  data-testid="curator-settings-link"
                  className="inline-flex h-8 items-center rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text transition-colors hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {t('editSettings')}
                </Link>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <dl className="grid gap-3 text-xs sm:grid-cols-2 xl:grid-cols-3">
                <div>
                  <dt className="font-medium text-muted">{t('intervalMinutes')}</dt>
                  <dd className="tabular-nums text-text">
                    {settings ? formatNumber(settings.interval_minutes, locale) : '—'}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('initialBackfillDays')}</dt>
                  <dd className="tabular-nums text-text">
                    {settings ? formatNumber(settings.initial_backfill_days, locale) : '—'}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('pendingRecheckDays')}</dt>
                  <dd className="tabular-nums text-text">
                    {settings ? formatNumber(settings.pending_recheck_days, locale) : '—'}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('maxItemsPerRun')}</dt>
                  <dd className="tabular-nums text-text">
                    {settings ? formatNumber(settings.max_items_per_run, locale) : '—'}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('tokenBudgetPerRun')}</dt>
                  <dd className="tabular-nums text-text">
                    {settings ? formatNumber(settings.token_budget_per_run, locale) : '—'}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('lastRunAt')}</dt>
                  <dd className="text-text">
                    {formatDateTimeLocal(settings?.last_run_at, locale)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('updatedBy')}</dt>
                  <dd className="break-words text-text">
                    {t('updatedByValue', {by: settings?.updated_by || '—'})}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('updatedMeta')}</dt>
                  <dd className="text-text">
                    {t('updatedMetaValue', {
                      time: formatDateTimeLocal(settings?.updated_at, locale),
                    })}
                  </dd>
                </div>
              </dl>
              <div className="space-y-1">
                <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('enabledSources')}
                </h3>
                {settings && settings.enabled_sources.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {settings.enabled_sources.map((source) => (
                      <Badge key={source} tone="info">
                        {source}
                      </Badge>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-muted">{t('none')}</p>
                )}
              </div>
              <div className="space-y-1">
                <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('modelRouting')}
                </h3>
                {routingText ? (
                  <pre className="max-h-48 overflow-auto rounded-card border border-border bg-surface-2 p-3 font-mono text-xs text-text">
                    {routingText}
                  </pre>
                ) : (
                  <p className="text-xs text-muted">{t('none')}</p>
                )}
              </div>
            </CardContent>
          </Card>

          <div className="grid gap-6 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>{t('statsTitle')}</CardTitle>
                <p className="text-xs text-muted">{t('statsHint')}</p>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <StatCard
                    label={t('statTotal')}
                    value={formatNumber(counts?.total ?? 0, locale)}
                  />
                  <StatCard
                    label={t('statReady')}
                    value={formatNumber(counts?.ready ?? 0, locale)}
                    tone="success"
                  />
                  <StatCard
                    label={t('statPending')}
                    value={formatNumber(counts?.pending ?? 0, locale)}
                    tone="warning"
                  />
                  <StatCard
                    label={t('statNeedsReview')}
                    value={formatNumber(counts?.needs_review ?? 0, locale)}
                    tone="warning"
                  />
                  <StatCard
                    label={t('statStale')}
                    value={formatNumber(counts?.stale ?? 0, locale)}
                    tone="warning"
                  />
                  <StatCard
                    label={t('statKev')}
                    value={formatNumber(counts?.kev ?? 0, locale)}
                    tone="danger"
                  />
                  <StatCard
                    label={t('statHasPoc')}
                    value={formatNumber(counts?.has_poc ?? 0, locale)}
                    tone="info"
                  />
                  <StatCard
                    label={t('statHasWriteup')}
                    value={formatNumber(counts?.has_writeup ?? 0, locale)}
                    tone="info"
                  />
                </div>
                <p className="text-xs text-muted">
                  {t('lastUpdated', {
                    time: formatDateTimeLocal(counts?.last_updated, locale),
                  })}{' '}
                  ·{' '}
                  {t('lastCheckedAt', {
                    time: formatDateTimeLocal(counts?.last_checked_at, locale),
                  })}
                </p>
              </CardContent>
            </Card>

            {mode === 'advanced' ? (
            <Card>
              <CardHeader>
                <CardTitle>{t('tokensTitle')}</CardTitle>
                <p className="text-xs text-muted">{t('tokensHint')}</p>
              </CardHeader>
              <CardContent className="space-y-3">
                <StatCard
                  label={t('tokensTotal')}
                  value={formatNumber(status.tokens_total ?? status.usage?.tokens_total ?? 0, locale)}
                />
                <StatCard
                  label={t('tokensLastRun')}
                  value={formatNumber(status.usage?.last_run_tokens ?? 0, locale)}
                  tone="info"
                />
              </CardContent>
            </Card>
            ) : null}
          </div>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle>{t('lastRunTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('lastRunHint')}</p>
                </div>
                {status.last_run ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={statusTone(status.last_run.status)}>
                      {runStatusLabel(status.last_run.status, t)}
                    </Badge>
                    <Badge tone="neutral">
                      {triggerLabel(status.last_run.trigger, t)}
                    </Badge>
                  </div>
                ) : null}
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {status.last_run ? (
                <>
                  <dl className="grid gap-3 text-xs sm:grid-cols-2 xl:grid-cols-4">
                    <div>
                      <dt className="font-medium text-muted">{t('runId')}</dt>
                      <dd className="break-all font-mono text-text">{status.last_run.id}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted">{t('runStarted')}</dt>
                      <dd className="text-text">
                        {t('runStartedValue', {
                          time: formatDateTimeLocal(status.last_run.started_at, locale),
                        })}
                      </dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted">{t('runEnded')}</dt>
                      <dd className="text-text">
                        {t('runEndedValue', {
                          time: formatDateTimeLocal(status.last_run.ended_at, locale),
                        })}
                      </dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted">{t('runTokens')}</dt>
                      <dd className="tabular-nums text-text">
                        {formatNumber(status.last_run.usage?.tokens ?? 0, locale)}
                      </dd>
                    </div>
                  </dl>
                  {status.last_run.error ? (
                    <p
                      role="alert"
                      className="break-words rounded-card border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-text"
                    >
                      <span className="font-medium">{t('runError')}: </span>
                      {status.last_run.error}
                    </p>
                  ) : null}
                  {mode === 'advanced' ? (
                    <RunCountersGrid run={status.last_run} locale={locale} />
                  ) : null}
                  {mode === 'advanced' &&
                  Array.isArray(status.last_run.counters?.warning_details) &&
                  status.last_run.counters.warning_details.length > 0 ? (
                    <div className="space-y-1">
                      <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                        {t('counterWarnings')}
                      </h3>
                      <ul className="list-disc space-y-1 pl-5 text-xs text-muted">
                        {status.last_run.counters.warning_details.map((warning, index) => (
                          <li key={index} className="break-words">
                            {warning}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </>
              ) : (
                <EmptyState
                  title={t('lastRunNoneTitle')}
                  description={t('lastRunNoneDescription')}
                  className="py-8"
                />
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle>{t('pendingTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('pendingHint')}</p>
                </div>
                <Badge tone="warning">
                  {t('pendingCount', {
                    count: formatNumber(status.pending_no_poc_count ?? 0, locale),
                  })}
                </Badge>
              </div>
            </CardHeader>
            <CardContent>
              {pendingNoPoc.length === 0 ? (
                <EmptyState
                  title={t('pendingEmptyTitle')}
                  description={t('pendingEmptyDescription')}
                  className="py-8"
                />
              ) : (
                <Table>
                  <caption className="sr-only">{t('pendingHint')}</caption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('pendingColCve')}</TableHead>
                      <TableHead>{t('pendingColTitle')}</TableHead>
                      <TableHead>{t('pendingColSeverity')}</TableHead>
                      <TableHead>{t('pendingColCvss')}</TableHead>
                      <TableHead>{t('pendingColLastChecked')}</TableHead>
                      <TableHead>{t('pendingColRecheckAfter')}</TableHead>
                      <TableHead>{t('pendingColRecheckDue')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {pendingNoPoc.map((item) => (
                      <TableRow key={item.cve_id}>
                        <TableCell>
                          <Link
                            href={{pathname: '/cve-library', query: {id: item.cve_id}}}
                            title={t('openInLibrary')}
                            className="break-all font-mono font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {item.cve_id}
                          </Link>
                        </TableCell>
                        <TableCell className="min-w-[12rem] max-w-md break-words">
                          {item.title || '—'}
                        </TableCell>
                        <TableCell>
                          {item.severity ? (
                            <Badge tone={severityTone(item.severity)}>{item.severity}</Badge>
                          ) : (
                            '—'
                          )}
                        </TableCell>
                        <TableCell className="tabular-nums">
                          {formatNumber(item.cvss_score, locale)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs">
                          {formatDateTimeLocal(item.last_checked_at, locale)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs">
                          {formatDateTimeLocal(item.recheck_after, locale)}
                        </TableCell>
                        <TableCell>
                          <Badge tone={item.recheck_due ? 'warning' : 'neutral'}>
                            {item.recheck_due ? t('pendingDueYes') : t('pendingDueNo')}
                          </Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          {mode === 'advanced' ? (
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle>{t('runsTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('runsHint')}</p>
                </div>
                <div className="flex items-end gap-2">
                  <div className="space-y-1">
                    <label
                      htmlFor="curator-runs-status"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('runsFilter')}
                    </label>
                    <Select
                      id="curator-runs-status"
                      value={runsStatusFilter}
                      onChange={(event) => {
                        setRunsStatusFilter(event.target.value);
                        setRunsOffset(0);
                      }}
                    >
                      <option value="all">{t('allStatuses')}</option>
                      {RUN_STATUSES.map((value) => (
                        <option key={value} value={value}>
                          {runStatusLabel(value, t)}
                        </option>
                      ))}
                    </Select>
                  </div>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {runsError ? (
                <ErrorState
                  title={t('runsErrorTitle')}
                  message={runsError}
                  onRetry={() => setRunsTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : !runsLoaded || (runsLoading && runRows.length === 0) ? (
                <div className="space-y-3" aria-busy="true">
                  <p role="status" className="sr-only">
                    {t('loadingRuns')}
                  </p>
                  <Skeleton className="h-12" />
                  <Skeleton className="h-12" />
                  <Skeleton className="h-12" />
                </div>
              ) : runRows.length === 0 ? (
                <EmptyState
                  title={t('emptyRunsTitle')}
                  description={t('emptyRunsDescription')}
                  className="py-8"
                />
              ) : (
                <>
                  <Table>
                    <caption className="sr-only">{t('runsHint')}</caption>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('runsColId')}</TableHead>
                        <TableHead>{t('runsColTrigger')}</TableHead>
                        <TableHead>{t('runsColStatus')}</TableHead>
                        <TableHead>{t('runsColStarted')}</TableHead>
                        <TableHead>{t('runsColEnded')}</TableHead>
                        <TableHead>{t('runsColProcessed')}</TableHead>
                        <TableHead>{t('runsColTokens')}</TableHead>
                        <TableHead>
                          <span className="sr-only">{t('runsColActions')}</span>
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {runRows.map((run) => (
                        <TableRow key={run.id}>
                          <TableCell>
                            <button
                              type="button"
                              onClick={() => openRun(run.id)}
                              className="break-all font-mono text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {run.id}
                            </button>
                          </TableCell>
                          <TableCell className="text-xs">
                            {triggerLabel(run.trigger, t)}
                          </TableCell>
                          <TableCell>
                            <Badge tone={statusTone(run.status)}>
                              {runStatusLabel(run.status, t)}
                            </Badge>
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-xs">
                            {formatDateTimeLocal(run.started_at, locale)}
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-xs">
                            {formatDateTimeLocal(run.ended_at, locale)}
                          </TableCell>
                          <TableCell className="tabular-nums text-xs">
                            {formatNumber(run.counters?.processed ?? 0, locale)}
                          </TableCell>
                          <TableCell className="tabular-nums text-xs">
                            {formatNumber(run.usage?.tokens ?? 0, locale)}
                          </TableCell>
                          <TableCell>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => openRun(run.id)}
                            >
                              {t('viewRun')}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-muted">
                      {t('paginationShowing', {
                        from: formatNumber(runsFrom, locale),
                        to: formatNumber(runsTo, locale),
                        total: formatNumber(runsTotal, locale),
                      })}
                    </span>
                    <div className="flex gap-2">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={runsLoading || runsOffset === 0}
                        onClick={() => setRunsOffset(Math.max(0, runsOffset - RUNS_PAGE_SIZE))}
                      >
                        {t('prevPage')}
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={runsLoading || !runsHasMore}
                        onClick={() => setRunsOffset(runsOffset + RUNS_PAGE_SIZE)}
                      >
                        {t('nextPage')}
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
          ) : null}
        </>
      ) : null}

      <Modal
        open={selectedRunId !== null}
        onClose={closeRun}
        title={
          selectedRunId ? t('runDetailTitle', {id: selectedRunId}) : t('runsTitle')
        }
        closeLabel={t('close')}
        size="lg"
      >
        {runDetailError ? (
          <ErrorState
            title={t('runDetailErrorTitle')}
            message={runDetailError}
            onRetry={() => setRunDetailTick((value) => value + 1)}
            retryLabel={t('retry')}
          />
        ) : runDetailLoading && !runDetail ? (
          <div className="space-y-3" aria-busy="true">
            <p role="status" className="sr-only">
              {t('runDetailLoading')}
            </p>
            <Skeleton className="h-20" />
            <Skeleton className="h-40" />
          </div>
        ) : runDetail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={statusTone(runDetail.status)}>
                {runStatusLabel(runDetail.status, t)}
              </Badge>
              <Badge tone="neutral">{triggerLabel(runDetail.trigger, t)}</Badge>
            </div>
            <dl className="grid gap-3 text-xs sm:grid-cols-2">
              <div>
                <dt className="font-medium text-muted">{t('runId')}</dt>
                <dd className="break-all font-mono text-text">{runDetail.id}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted">{t('runTokens')}</dt>
                <dd className="tabular-nums text-text">
                  {formatNumber(runDetail.usage?.tokens ?? 0, locale)}
                </dd>
              </div>
              <div>
                <dt className="font-medium text-muted">{t('runTrigger')}</dt>
                <dd className="text-text">{triggerLabel(runDetail.trigger, t)}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted">{t('runStatus')}</dt>
                <dd className="text-text">{runStatusLabel(runDetail.status, t)}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted">{t('runStarted')}</dt>
                <dd className="text-text">
                  {t('runStartedValue', {
                    time: formatDateTimeLocal(runDetail.started_at, locale),
                  })}
                </dd>
              </div>
              <div>
                <dt className="font-medium text-muted">{t('runEnded')}</dt>
                <dd className="text-text">
                  {t('runEndedValue', {
                    time: formatDateTimeLocal(runDetail.ended_at, locale),
                  })}
                </dd>
              </div>
            </dl>
            {runDetail.error ? (
              <p
                role="alert"
                className="break-words rounded-card border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-text"
              >
                <span className="font-medium">{t('runError')}: </span>
                {runDetail.error}
              </p>
            ) : null}
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('countersTitle')}
              </h3>
              <RunCountersGrid run={runDetail} locale={locale} />
            </div>
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('usageTitle')}
              </h3>
              <dl className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                <div>
                  <dt className="font-medium text-muted">{t('extractionAttempts')}</dt>
                  <dd className="tabular-nums text-text">
                    {formatNumber(runDetail.usage?.extraction_attempts ?? 0, locale)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('extractionFailures')}</dt>
                  <dd className="tabular-nums text-text">
                    {formatNumber(runDetail.usage?.extraction_failures ?? 0, locale)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('extractionRetries')}</dt>
                  <dd className="tabular-nums text-text">
                    {formatNumber(runDetail.usage?.extraction_retries ?? 0, locale)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('runTokens')}</dt>
                  <dd className="tabular-nums text-text">
                    {formatNumber(runDetail.usage?.tokens ?? 0, locale)}
                  </dd>
                </div>
              </dl>
            </div>
            {Array.isArray(runDetail.usage?.item_attempts) &&
            runDetail.usage.item_attempts.length > 0 ? (
              <div className="space-y-2">
                <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('runItemAttempts')}
                </h3>
                <ul className="space-y-1 text-xs">
                  {runDetail.usage.item_attempts.map((attempt, index) => (
                    <li
                      key={`${attempt.cve_id}-${attempt.attempt}-${index}`}
                      className="flex flex-wrap items-center gap-2 rounded-card border border-border bg-surface-2/40 px-2 py-1"
                    >
                      <span className="break-all font-mono text-text">
                        {attempt.cve_id || t('runAttemptCve')}
                      </span>
                      <Badge tone="neutral">
                        {t('runAttemptNumber', {n: attempt.attempt})}
                      </Badge>
                      <Badge tone={attempt.valid ? 'success' : 'danger'}>
                        {attempt.valid ? t('runAttemptValid') : t('runAttemptInvalid')}
                      </Badge>
                      {attempt.error ? (
                        <span className="break-words text-danger">{attempt.error}</span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {prettyJSON(runDetail.cursor) ? (
              <div className="space-y-2">
                <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('runCursor')}
                </h3>
                <pre className="max-h-48 overflow-auto rounded-card border border-border bg-surface-2 p-3 font-mono text-xs text-text">
                  {prettyJSON(runDetail.cursor)}
                </pre>
              </div>
            ) : null}
          </div>
        ) : (
          <EmptyState title={t('runsTitle')} description={t('emptyRunsDescription')} />
        )}
      </Modal>

      <ConfirmDialog
        open={confirmAction !== null}
        title={confirmTitle}
        description={confirmDescription}
        confirmLabel={confirmLabel}
        cancelLabel={t('cancel')}
        tone={confirmAction === 'stop' ? 'danger' : 'primary'}
        loading={pendingAction !== null && pendingAction === confirmAction}
        onConfirm={() => {
          if (confirmAction) void executeControl(confirmAction);
        }}
        onCancel={() => {
          if (pendingAction === null) setConfirmAction(null);
        }}
      />
    </div>
  );
}
