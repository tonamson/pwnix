'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import RunView from '@/components/RunView';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {getRun, listEngagements, listRunsByEngagement} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage, runOriginKey, runStatusKey, truncateText} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Engagement, Run} from '@/lib/types';

const RUN_STATUSES = [
  'queued',
  'running',
  'pausing',
  'paused',
  'stopping',
  'stopped',
  'completed',
  'failed',
] as const;

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQuery(engagementId: string, runId: string | null) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  const chain = params.get('chain') ?? '';
  const nextParams = new URLSearchParams();
  if (engagementId) nextParams.set('engagement_id', engagementId);
  if (runId) nextParams.set('id', runId);
  if (chain) nextParams.set('chain', chain);
  const query = nextParams.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function clearChainQuery() {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  if (!params.has('chain')) return;
  params.delete('chain');
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  window.history.replaceState(null, '', next);
}

function parseExplicitEngagementParam(): string {
  return queryParam('engagement_id');
}

function parseExplicitRunParam(): string {
  return queryParam('run') || queryParam('id');
}

function RunsListSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-3" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-20" />
      <Skeleton className="h-20" />
      <Skeleton className="h-20" />
    </div>
  );
}

export default function RunsClient() {
  const t = useTranslations('Runs');
  const tEngagements = useTranslations('Engagements');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(false);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [engagementsTick, setEngagementsTick] = useState(0);
  const [selectedEngagementId, setSelectedEngagementId] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState('all');

  const [runs, setRuns] = useState<Run[]>([]);
  const [runsLoading, setRunsLoading] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [runsTick, setRunsTick] = useState(0);

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const desiredRunIdRef = useRef<string | null>(null);
  const selectedRunIdRef = useRef<string | null>(null);
  const loadedEngagementRef = useRef<string | null>(null);

  useEffect(() => {
    selectedRunIdRef.current = selectedRunId;
  }, [selectedRunId]);

  const statusLabels: Record<string, string> = {
    queued: t('statusQueued'),
    running: t('statusRunning'),
    pausing: t('statusPausing'),
    paused: t('statusPaused'),
    stopping: t('statusStopping'),
    stopped: t('statusStopped'),
    completed: t('statusCompleted'),
    failed: t('statusFailed'),
  };
  const statusText = (status: string) => statusLabels[status] ?? humanizeEnum(status);

  const engagementStatusLabels: Record<string, string> = {
    draft: tEngagements('statusDraft'),
    active: tEngagements('statusActive'),
    archived: tEngagements('statusArchived'),
  };
  const engagementStatusText = (status: string) =>
    engagementStatusLabels[status] ?? humanizeEnum(status);

  const originLabel = (origin: string) => {
    const key = runOriginKey(origin);
    return key ? t(key) : humanizeEnum(origin);
  };

  // Resolve the engagement list and the deep-linked engagement/run query
  // parameters. `?id=<runId>` alone is resolved to its engagement via GET run.
  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoading(false);
      setEngagementsLoaded(false);
      setEngagementsError('');
      setSelectedEngagementId(null);
      setRuns([]);
      setRunsLoading(false);
      setRunsError('');
      setSelectedRunId(null);
      desiredRunIdRef.current = null;
      loadedEngagementRef.current = null;
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function init() {
      setEngagementsLoading(true);
      setEngagementsLoaded(false);
      setEngagementsError('');
      try {
        const list = await listEngagements({signal});
        if (signal.aborted) return;
        setEngagements(list);
        setEngagementsLoaded(true);

        const queryEngagement = parseExplicitEngagementParam();
        const queryRun = parseExplicitRunParam();
        let chosen: string | null = null;

        if (queryRun !== '') {
          try {
            const run = await getRun(queryRun, {signal});
            if (signal.aborted) return;
            if (run?.engagement_id && list.some((engagement) => engagement.id === run.engagement_id)) {
              chosen = run.engagement_id;
            }
          } catch {
            // Unknown or inaccessible run id: fall back to engagement param / first engagement.
          }
        }
        if (
          chosen === null &&
          queryEngagement !== '' &&
          list.some((engagement) => engagement.id === queryEngagement)
        ) {
          chosen = queryEngagement;
        }
        if (chosen === null && list.length > 0) {
          chosen = list[0].id;
        }
        desiredRunIdRef.current = queryRun !== '' ? queryRun : null;
        loadedEngagementRef.current = null;
        setSelectedRunId(null);
        setSelectedEngagementId(chosen);
      } catch (err) {
        if (!signal.aborted) {
          setEngagementsError(errorMessage(err));
          setEngagementsLoaded(true);
        }
      } finally {
        if (!signal.aborted) setEngagementsLoading(false);
      }
    }
    void init();
    return () => controller.abort();
  }, [ready, token, engagementsTick]);

  // Load runs for the selected engagement. Quick refresh keeps the current
  // selection when the run still exists.
  useEffect(() => {
    if (!ready || !token) return;
    if (!selectedEngagementId) {
      setRuns([]);
      setRunsLoading(false);
      setRunsError('');
      setSelectedRunId(null);
      return;
    }
    const engagementId = selectedEngagementId;
    const controller = new AbortController();
    const {signal} = controller;
    const engagementChanged = loadedEngagementRef.current !== engagementId;
    const previousSelected = selectedRunIdRef.current;
    if (engagementChanged) {
      loadedEngagementRef.current = engagementId;
      setRuns([]);
      setSelectedRunId(null);
      selectedRunIdRef.current = null;
    }
    async function loadRuns() {
      if (engagementChanged) {
        setSelectedRunId(null);
      }
      setRunsLoading(true);
      setRunsError('');
      try {
        const list = await listRunsByEngagement(engagementId, {signal});
        if (signal.aborted) return;
        setRuns(list);
        const wanted = desiredRunIdRef.current ?? (engagementChanged ? null : previousSelected);
        desiredRunIdRef.current = null;
        let pick: string | null = null;
        if (wanted && list.some((run) => run.id === wanted)) {
          pick = wanted;
        } else if (list.length > 0) {
          pick = list[0].id;
        }
        setSelectedRunId(pick);
        selectedRunIdRef.current = pick;
      } catch (err) {
        if (signal.aborted) return;
        setRunsError(errorMessage(err));
      } finally {
        if (!signal.aborted) setRunsLoading(false);
      }
    }
    void loadRuns();
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, runsTick]);

  // Keep the URL shareable: ?engagement_id=...&id=... on every selection.
  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) return;
    if (runsLoading || desiredRunIdRef.current) return;
    updateQuery(selectedEngagementId, selectedRunId);
  }, [ready, token, selectedEngagementId, selectedRunId, runsLoading]);

  // Sync browser back/forward with query parameters.
  useEffect(() => {
    function onPopState() {
      const queryEngagement = parseExplicitEngagementParam();
      const queryRun = parseExplicitRunParam();
      desiredRunIdRef.current = queryRun !== '' ? queryRun : null;
      if (
        queryEngagement !== '' &&
        engagements.some((engagement) => engagement.id === queryEngagement)
      ) {
        setSelectedEngagementId(queryEngagement);
        setRunsTick((value) => value + 1);
        return;
      }
      if (queryRun !== '') {
        void getRun(queryRun)
          .then((run) => {
            if (run?.engagement_id && engagements.some((engagement) => engagement.id === run.engagement_id)) {
              setSelectedEngagementId(run.engagement_id);
              setRunsTick((value) => value + 1);
            }
          })
          .catch(() => {
            // Ignore unknown run ids from history navigation.
          });
      }
    }
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [engagements]);

  const selectEngagement = useCallback((value: string) => {
    desiredRunIdRef.current = null;
    clearChainQuery();
    setSelectedRunId(null);
    selectedRunIdRef.current = null;
    if (value === '') {
      updateQuery('', null);
      setSelectedEngagementId(null);
    } else {
      setSelectedEngagementId(value);
    }
  }, []);

  function selectRun(id: string) {
    if (id !== selectedRunId) {
      desiredRunIdRef.current = null;
      clearChainQuery();
      setSelectedRunId(id);
      selectedRunIdRef.current = id;
    }
  }

  function refreshRuns() {
    setRunsTick((value) => value + 1);
  }

  const refreshButton = (
    <Button
      variant="secondary"
      size="sm"
      loading={runsLoading}
      disabled={!selectedEngagementId || runsLoading}
      onClick={refreshRuns}
    >
      {t('refresh')}
    </Button>
  );

  if (!ready) {
    return (
      <div className="space-y-6">
        <header className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </header>
        <RunsListSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6">
        <header className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </header>
        <ApiUnavailable />
      </div>
    );
  }

  if ((engagementsLoading || !engagementsLoaded) && engagements.length === 0) {
    return (
      <div className="space-y-6">
        <header className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </header>
        <RunsListSkeleton label={t('loading')} />
      </div>
    );
  }

  if (engagementsError && engagements.length === 0) {
    return (
      <div className="space-y-6">
        <header className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </header>
        <ErrorState
          title={t('engagementsErrorTitle')}
          message={engagementsError}
          onRetry={() => setEngagementsTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  const filteredRuns =
    statusFilter === 'all' ? runs : runs.filter((run) => run.status === statusFilter);

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">{refreshButton}</div>
      </header>

      {engagements.length === 0 ? (
        <EmptyState
          title={t('emptyEngagements')}
          description={t('emptyEngagementsHint')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center justify-center rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      ) : (
        <>
          <Card>
            <CardContent className="grid gap-4 p-4 sm:grid-cols-2 lg:grid-cols-3">
              <div className="space-y-1">
                <label
                  htmlFor="runs-engagement-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('engagementLabel')}
                </label>
                <Select
                  id="runs-engagement-filter"
                  value={selectedEngagementId ?? ''}
                  onChange={(event) => selectEngagement(event.target.value)}
                >
                  <option value="">{t('selectEngagement')}</option>
                  {engagements.map((engagement) => (
                    <option key={engagement.id} value={engagement.id}>
                      {engagement.name} ({engagementStatusText(engagement.status)})
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="runs-status-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('statusFilter')}
                </label>
                <Select
                  id="runs-status-filter"
                  value={statusFilter}
                  onChange={(event) => setStatusFilter(event.target.value)}
                >
                  <option value="all">{t('allStatuses')}</option>
                  {RUN_STATUSES.map((status) => (
                    <option key={status} value={status}>
                      {statusText(status)}
                    </option>
                  ))}
                </Select>
              </div>
              {engagementsError ? (
                <div className="flex items-end">
                  <p role="alert" className="text-xs text-danger">
                    {engagementsError}
                  </p>
                </div>
              ) : null}
            </CardContent>
          </Card>

          {!selectedEngagementId ? (
            <EmptyState title={t('selectEngagement')} />
          ) : (
            <div className="grid gap-6 lg:grid-cols-[minmax(17rem,21rem)_minmax(0,1fr)] lg:items-start">
              <Card>
                <CardHeader>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <CardTitle>{t('listTitle')}</CardTitle>
                    <span className="text-xs text-muted">
                      {filteredRuns.length}/{runs.length}
                    </span>
                  </div>
                </CardHeader>
                <CardContent>
                  {runsError ? (
                    <ErrorState
                      title={t('listErrorTitle')}
                      message={runsError}
                      onRetry={refreshRuns}
                      retryLabel={t('retry')}
                    />
                  ) : runsLoading && runs.length === 0 ? (
                    <RunsListSkeleton label={t('runsLoading')} />
                  ) : runs.length === 0 ? (
                    <EmptyState title={t('runsEmpty')} />
                  ) : filteredRuns.length === 0 ? (
                    <EmptyState title={t('runsEmpty')} description={t('runsFilteredEmpty')} />
                  ) : (
                    <ul className="space-y-2" aria-label={t('listAriaLabel')}>
                      {filteredRuns.map((run) => {
                        const selected = selectedRunId === run.id;
                        const goal = run.goal ? truncateText(run.goal, 110) : '—';
                        return (
                          <li key={run.id}>
                            <button
                              type="button"
                              onClick={() => selectRun(run.id)}
                              aria-pressed={selected}
                              className={
                                'w-full space-y-2 rounded-card border p-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-surface ' +
                                (selected
                                  ? 'border-primary bg-primary/10'
                                  : 'border-border bg-surface hover:bg-surface-2')
                              }
                            >
                              <span className="flex flex-wrap items-center gap-2">
                                <Badge tone={statusTone(run.status)}>{statusText(run.status)}</Badge>
                                <Badge tone="neutral">{originLabel(run.origin)}</Badge>
                              </span>
                              <span className="block break-words text-sm font-medium text-text">
                                {goal}
                              </span>
                              {run.error ? (
                                <span className="block break-words text-xs text-danger">
                                  <span className="font-medium">{t('errorPreviewLabel')}: </span>
                                  {truncateText(run.error, 140)}
                                </span>
                              ) : null}
                              <span className="block space-y-0.5 font-mono text-[11px] text-muted">
                                <span className="block break-all">{run.id}</span>
                                <span className="block">
                                  {formatDateTimeLocal(run.created_at, locale)}
                                </span>
                              </span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </CardContent>
              </Card>

              <section className="min-w-0">
                {selectedRunId ? (
                  <RunView key={selectedRunId} runId={selectedRunId} />
                ) : runsLoading ? (
                  <RunsListSkeleton label={t('runsLoading')} />
                ) : (
                  <EmptyState title={t('selectRun')} />
                )}
              </section>
            </div>
          )}
        </>
      )}
    </div>
  );
}
