'use client';

import {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import SafeMarkdown from '@/components/SafeMarkdown';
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
  useToast,
  type BadgeTone,
} from '@/components/ui';
import {
  getRun,
  listCaseItems,
  listEngagements,
  listGraphSnapshots,
  listRunsByEngagement,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {
  downloadJSON,
  errorMessage,
  parseMaybeJSON,
  pickReportFromCaseItems,
  prettyJSON,
  reportFields,
  snapshotEdgeCount,
  snapshotNodeCount,
  truncateText,
} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {CaseItem, Engagement, GraphSnapshot, Run} from '@/lib/types';

const SECONDARY_LINK_CLASS =
  'inline-flex h-8 items-center justify-center gap-2 rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text transition-colors hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg';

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
  const params = new URLSearchParams();
  if (engagementId) params.set('engagement_id', engagementId);
  if (runId) params.set('id', runId);
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

// Triggers a client-side download of a text file. The Blob URL is revoked on a
// short delay so browsers that start the download asynchronously can still read
// it after click() returns.
function downloadTextFile(filename: string, text: string): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const blob = new Blob([text], {type: 'text/markdown;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

function trustTone(trust: string): BadgeTone {
  if (trust === 'verified') return 'success';
  if (trust === 'derived') return 'info';
  if (trust === 'untrusted') return 'warning';
  return 'neutral';
}

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as {name?: unknown}).name === 'AbortError'
  );
}

function ReportSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-32" />
      <Skeleton className="h-72" />
    </div>
  );
}

export default function ReportsClient() {
  const t = useTranslations('Reports');
  const tRuns = useTranslations('Runs');
  const tEngagements = useTranslations('Engagements');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(false);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [engagementsTick, setEngagementsTick] = useState(0);
  const [selectedEngagementId, setSelectedEngagementId] = useState<string | null>(null);

  const [runs, setRuns] = useState<Run[]>([]);
  const [runsLoading, setRunsLoading] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [runsTick, setRunsTick] = useState(0);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);

  const [report, setReport] = useState<CaseItem | null>(null);
  const [snapshots, setSnapshots] = useState<GraphSnapshot[]>([]);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState('');
  const [snapshotsLoading, setSnapshotsLoading] = useState(false);
  const [snapshotsError, setSnapshotsError] = useState('');
  const [reportTick, setReportTick] = useState(0);

  const desiredRunIdRef = useRef<string | null>(null);
  const selectedRunIdRef = useRef<string | null>(null);
  const loadedEngagementRef = useRef<string | null>(null);

  useEffect(() => {
    selectedRunIdRef.current = selectedRunId;
  }, [selectedRunId]);

  const runStatusLabels: Record<string, string> = {
    queued: tRuns('statusQueued'),
    running: tRuns('statusRunning'),
    pausing: tRuns('statusPausing'),
    paused: tRuns('statusPaused'),
    stopping: tRuns('statusStopping'),
    stopped: tRuns('statusStopped'),
    completed: tRuns('statusCompleted'),
    failed: tRuns('statusFailed'),
  };
  const runStatusText = (status: string) => runStatusLabels[status] ?? humanizeEnum(status);

  const engagementStatusLabels: Record<string, string> = {
    draft: tEngagements('statusDraft'),
    active: tEngagements('statusActive'),
    archived: tEngagements('statusArchived'),
  };
  const engagementStatusText = (status: string) =>
    engagementStatusLabels[status] ?? humanizeEnum(status);

  const trustLabels: Record<string, string> = {
    untrusted: t('trustUntrusted'),
    derived: t('trustDerived'),
    verified: t('trustVerified'),
  };
  const statusLabels: Record<string, string> = {
    open: t('statusOpen'),
    verified: t('statusVerified'),
    rejected: t('statusRejected'),
    closed: t('statusClosed'),
  };
  const kindLabels: Record<string, string> = {
    observation: t('kindObservation'),
    hypothesis: t('kindHypothesis'),
    finding: t('kindFinding'),
    question: t('kindQuestion'),
    note: t('kindNote'),
    report: t('kindReport'),
  };
  const trustText = (value: string) => trustLabels[value] ?? humanizeEnum(value);
  const statusText = (value: string) => statusLabels[value] ?? humanizeEnum(value);
  const kindText = (value: string) => kindLabels[value] ?? humanizeEnum(value);

  // Resolve the engagement list and any deep-linked engagement/run query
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
      setReport(null);
      setSnapshots([]);
      setReportLoading(false);
      setReportError('');
      setSnapshotsLoading(false);
      setSnapshotsError('');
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

        const queryEngagement = queryParam('engagement_id');
        const queryRun = queryParam('id');
        let chosen: string | null = null;

        if (queryRun !== '') {
          try {
            const run = await getRun(queryRun, {signal});
            if (signal.aborted) return;
            if (
              run?.engagement_id &&
              list.some((engagement) => engagement.id === run.engagement_id)
            ) {
              chosen = run.engagement_id;
            }
          } catch (err) {
            if (signal.aborted || isAbortError(err)) return;
            // Unknown or inaccessible run id: fall back to engagement param / first engagement.
          }
        }
        if (signal.aborted) return;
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
        if (signal.aborted) return;
        desiredRunIdRef.current = queryRun !== '' ? queryRun : null;
        loadedEngagementRef.current = null;
        setSelectedRunId(null);
        setSelectedEngagementId(chosen);
      } catch (err) {
        if (signal.aborted) return;
        setEngagementsError(errorMessage(err));
        setEngagementsLoaded(true);
      } finally {
        if (!signal.aborted) setEngagementsLoading(false);
      }
    }
    void init();
    return () => controller.abort();
  }, [ready, token, engagementsTick]);

  // Load runs for the selected engagement.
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

  // Load the selected run's case items (from which the latest report is
  // derived) and graph snapshots. The two requests fail independently so a
  // snapshot error never hides a report (and vice versa).
  useEffect(() => {
    if (!ready || !token || !selectedRunId) {
      setReport(null);
      setSnapshots([]);
      setReportLoading(false);
      setReportError('');
      setSnapshotsLoading(false);
      setSnapshotsError('');
      return;
    }
    const runId = selectedRunId;
    const controller = new AbortController();
    const {signal} = controller;
    setReportLoading(true);
    setReportError('');
    setReport(null);
    setSnapshotsLoading(true);
    setSnapshotsError('');
    setSnapshots([]);
    async function loadReportData() {
      const reportTask = (async () => {
        try {
          const caseList = await listCaseItems(runId, {signal});
          if (signal.aborted) return;
          setReport(pickReportFromCaseItems(caseList));
          setReportError('');
        } catch (err) {
          if (signal.aborted || isAbortError(err)) return;
          setReportError(errorMessage(err));
        } finally {
          if (!signal.aborted) setReportLoading(false);
        }
      })();
      const snapshotsTask = (async () => {
        try {
          const snapshotList = await listGraphSnapshots(runId, {signal});
          if (signal.aborted) return;
          setSnapshots(snapshotList);
          setSnapshotsError('');
        } catch (err) {
          if (signal.aborted || isAbortError(err)) return;
          setSnapshotsError(errorMessage(err));
        } finally {
          if (!signal.aborted) setSnapshotsLoading(false);
        }
      })();
      await Promise.all([reportTask, snapshotsTask]);
    }
    void loadReportData();
    return () => controller.abort();
  }, [ready, token, selectedRunId, reportTick]);

  // Keep the URL shareable: ?engagement_id=...&id=... on every selection.
  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) return;
    if (runsLoading || desiredRunIdRef.current) return;
    updateQuery(selectedEngagementId, selectedRunId);
  }, [ready, token, selectedEngagementId, selectedRunId, runsLoading]);

  const selectEngagement = useCallback((value: string) => {
    desiredRunIdRef.current = null;
    setSelectedRunId(null);
    selectedRunIdRef.current = null;
    setRuns([]);
    setReport(null);
    setSnapshots([]);
    setReportError('');
    setReportLoading(false);
    setSnapshotsError('');
    setSnapshotsLoading(false);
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
      setReport(null);
      setSnapshots([]);
      setReportError('');
      setReportLoading(true);
      setSnapshotsError('');
      setSnapshotsLoading(true);
      setSelectedRunId(id);
      selectedRunIdRef.current = id;
    }
  }

  function refreshReport() {
    setReportTick((value) => value + 1);
  }

  function refreshRuns() {
    setRunsTick((value) => value + 1);
  }

  const sortedSnapshots = useMemo(
    () => [...snapshots].sort((a, b) => b.seq - a.seq),
    [snapshots],
  );

  const selectedRun = useMemo(
    () => runs.find((run) => run.id === selectedRunId) ?? null,
    [runs, selectedRunId],
  );

  const reportContent = useMemo(
    () => (report ? reportFields(report) : null),
    [report],
  );

  function handleDownloadReport() {
    if (!report || !selectedRunId) return;
    const fields = reportFields(report);
    const body =
      fields.markdown ||
      fields.summary ||
      `# ${report.title || t('reportTitle')}\n`;
    downloadTextFile(`report-${selectedRunId}.md`, body);
    toast({title: t('downloaded'), tone: 'success'});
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
          loading={reportLoading || snapshotsLoading}
          disabled={!selectedRunId || reportLoading || snapshotsLoading}
          onClick={refreshReport}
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
        <div className="space-y-4" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-28" />
          <Skeleton className="h-72" />
        </div>
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6">
        {header}
        <EmptyState title={t('tokenRequiredTitle')} description={t('tokenRequired')} />
      </div>
    );
  }

  if ((engagementsLoading || !engagementsLoaded) && engagements.length === 0) {
    return (
      <div className="space-y-6">
        {header}
        <div className="space-y-4" aria-busy="true">
          <p role="status" className="sr-only">
            {t('engagementsLoading')}
          </p>
          <Skeleton className="h-28" />
          <Skeleton className="h-72" />
        </div>
      </div>
    );
  }

  if (engagementsError && engagements.length === 0) {
    return (
      <div className="space-y-6">
        {header}
        <ErrorState
          title={t('engagementsLoadError')}
          message={engagementsError}
          onRetry={() => setEngagementsTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {header}

      {engagements.length === 0 ? (
        <EmptyState
          title={t('noEngagementsTitle')}
          description={t('noEngagementsDescription')}
          action={
            <Link href="/engagements" className={SECONDARY_LINK_CLASS}>
              {t('goToEngagements')}
            </Link>
          }
        />
      ) : (
        <>
          <Card>
            <CardContent className="grid gap-4 p-4 sm:grid-cols-2">
              <div className="space-y-1">
                <label
                  htmlFor="reports-engagement-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('engagementLabel')}
                </label>
                <Select
                  id="reports-engagement-filter"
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
                  htmlFor="reports-run-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('runLabel')}
                </label>
                <Select
                  id="reports-run-filter"
                  value={selectedRunId ?? ''}
                  disabled={!selectedEngagementId || runsLoading || runs.length === 0}
                  onChange={(event) => selectRun(event.target.value)}
                >
                  <option value="">{t('selectRun')}</option>
                  {runs.map((run) => (
                    <option key={run.id} value={run.id}>
                      {run.goal ? truncateText(run.goal, 60) : run.id} —{' '}
                      {runStatusText(run.status)}
                    </option>
                  ))}
                </Select>
              </div>
              {engagementsError ? (
                <p role="alert" className="text-xs text-danger sm:col-span-2">
                  {engagementsError}
                </p>
              ) : null}
            </CardContent>
          </Card>

          {!selectedEngagementId ? (
            <EmptyState title={t('selectPrompt')} />
          ) : runsError ? (
            <ErrorState
              title={t('runsLoadError')}
              message={runsError}
              onRetry={refreshRuns}
              retryLabel={t('retry')}
            />
          ) : runsLoading && runs.length === 0 ? (
            <ReportSkeleton label={t('runsLoading')} />
          ) : runs.length === 0 ? (
            <EmptyState
              title={t('noRunsTitle')}
              description={t('noRunsDescription')}
              action={
                <Link href="/engagements" className={SECONDARY_LINK_CLASS}>
                  {t('goToEngagements')}
                </Link>
              }
            />
          ) : !selectedRunId ? (
            <EmptyState title={t('selectPrompt')} />
          ) : (
            <div className="space-y-6">
              <Card>
                <CardHeader>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0 space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <CardTitle>{t('reportTitle')}</CardTitle>
                        {selectedRun ? (
                          <Badge tone={statusTone(selectedRun.status)}>
                            {runStatusText(selectedRun.status)}
                          </Badge>
                        ) : null}
                      </div>
                      <p className="break-all text-xs text-muted">
                        {t('runId')}: <span className="font-mono">{selectedRunId}</span>
                      </p>
                      {selectedRun?.goal ? (
                        <p className="whitespace-pre-wrap break-words text-sm text-text">
                          {selectedRun.goal}
                        </p>
                      ) : null}
                    </div>
                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <Link
                        href={{
                          pathname: '/runs',
                          query: {engagement_id: selectedEngagementId, id: selectedRunId},
                        }}
                        className={SECONDARY_LINK_CLASS}
                      >
                        {t('openRun')}
                      </Link>
                      {report && !reportLoading ? (
                        <Button size="sm" onClick={handleDownloadReport}>
                          {t('downloadMarkdown')}
                        </Button>
                      ) : null}
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="space-y-4">
                  {reportLoading ? (
                    <div className="space-y-3" aria-busy="true">
                      <p role="status" className="sr-only">
                        {t('reportLoading')}
                      </p>
                      <Skeleton className="h-6 w-48" />
                      <Skeleton className="h-64" />
                    </div>
                  ) : reportError ? (
                    <ErrorState
                      title={t('reportLoadError')}
                      message={reportError}
                      onRetry={refreshReport}
                      retryLabel={t('retry')}
                    />
                  ) : !report || !reportContent ? (
                    <EmptyState
                      title={t('reportEmptyTitle')}
                      description={t('reportEmptyDescription')}
                      action={
                        <Link
                          href={{
                            pathname: '/runs',
                            query: {engagement_id: selectedEngagementId, id: selectedRunId},
                          }}
                          className={SECONDARY_LINK_CLASS}
                        >
                          {t('openRun')}
                        </Link>
                      }
                    />
                  ) : (
                    <>
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={statusTone(report.status)}>
                          {t('status')}: {statusText(report.status)}
                        </Badge>
                        <Badge tone={trustTone(report.trust)}>
                          {t('trust')}: {trustText(report.trust)}
                        </Badge>
                        <Badge tone="neutral">
                          {t('kind')}: {kindText(report.kind)}
                        </Badge>
                        <span className="text-xs text-muted">
                          {t('updatedAt')}: {formatDateTimeLocal(report.updated_at, locale)}
                        </span>
                      </div>

                      {report.title ? (
                        <h3 className="break-words text-base font-semibold text-text">
                          {report.title}
                        </h3>
                      ) : null}

                      <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2">
                        <div className="min-w-0">
                          <dt className="font-medium uppercase tracking-wide text-muted">
                            {t('reportId')}
                          </dt>
                          <dd className="mt-0.5 break-all font-mono text-text">
                            {report.id || '—'}
                          </dd>
                        </div>
                        <div className="min-w-0">
                          <dt className="font-medium uppercase tracking-wide text-muted">
                            {t('createdAt')}
                          </dt>
                          <dd className="mt-0.5 break-words text-text">
                            {formatDateTimeLocal(report.created_at, locale)}
                          </dd>
                        </div>
                        {report.provenance_agent || report.provenance_node ? (
                          <div className="min-w-0 sm:col-span-2">
                            <dt className="font-medium uppercase tracking-wide text-muted">
                              {t('provenance')}
                            </dt>
                            <dd className="mt-0.5 break-words text-text">
                              {[
                                report.provenance_agent,
                                report.provenance_node,
                                report.provenance_source,
                              ]
                                .filter((value) => !!value)
                                .join(' · ') || '—'}
                            </dd>
                          </div>
                        ) : null}
                      </dl>

                      {reportContent.summary ? (
                        <div className="space-y-1">
                          <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                            {t('summaryLabel')}
                          </h3>
                          <p className="whitespace-pre-wrap break-words text-sm text-text">
                            {reportContent.summary}
                          </p>
                        </div>
                      ) : null}

                      {reportContent.markdown ? (
                        <div className="space-y-1">
                          <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                            {t('markdownLabel')}
                          </h3>
                          <div className="rounded-card border border-border bg-surface-2/40 p-4">
                            <SafeMarkdown markdown={reportContent.markdown} headingBase={3} />
                          </div>
                        </div>
                      ) : !reportContent.summary ? (
                        <p className="text-sm text-muted">{t('contentEmpty')}</p>
                      ) : null}
                    </>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle>{t('snapshotsTitle')}</CardTitle>
                </CardHeader>
                <CardContent>
                  {snapshotsLoading ? (
                    <div className="space-y-3" aria-busy="true">
                      <p role="status" className="sr-only">
                        {t('snapshotsLoading')}
                      </p>
                      <Skeleton className="h-20" />
                      <Skeleton className="h-20" />
                    </div>
                  ) : snapshotsError ? (
                    <ErrorState
                      title={t('snapshotsLoadError')}
                      message={snapshotsError}
                      onRetry={refreshReport}
                      retryLabel={t('retry')}
                    />
                  ) : sortedSnapshots.length === 0 ? (
                    <EmptyState title={t('snapshotsEmpty')} className="py-6" />
                  ) : (
                    <div className="space-y-3">
                      {sortedSnapshots.map((snapshot) => {
                        const snapshotJSON = prettyJSON({
                          nodes: parseMaybeJSON(snapshot.nodes),
                          edges: parseMaybeJSON(snapshot.edges),
                        });
                        const nodeCount = snapshotNodeCount(snapshot);
                        const edgeCount = snapshotEdgeCount(snapshot);
                        return (
                          <article
                            key={snapshot.id}
                            className="space-y-2 rounded-card border border-border bg-surface p-3 shadow-sm"
                          >
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="min-w-0 space-y-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  <strong className="break-words text-sm font-semibold text-text">
                                    {snapshot.label || '—'}
                                  </strong>
                                  <Badge tone="neutral">#{snapshot.seq}</Badge>
                                  {nodeCount !== null ? (
                                    <Badge tone="neutral">
                                      {t('nodesLabel')}: {nodeCount}
                                    </Badge>
                                  ) : null}
                                  {edgeCount !== null ? (
                                    <Badge tone="neutral">
                                      {t('edgesLabel')}: {edgeCount}
                                    </Badge>
                                  ) : null}
                                </div>
                                <p className="break-all font-mono text-[11px] text-muted">
                                  {t('snapshotId')}: {snapshot.id}
                                  {snapshot.artifact_id
                                    ? ` · ${t('artifactLabel')}: ${snapshot.artifact_id}`
                                    : ''}{' '}
                                  · {formatDateTimeLocal(snapshot.created_at, locale)}
                                </p>
                              </div>
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() =>
                                  downloadJSON(
                                    `run-${selectedRunId}-snapshot-${snapshot.seq}.json`,
                                    {
                                      id: snapshot.id,
                                      run_id: snapshot.run_id,
                                      seq: snapshot.seq,
                                      label: snapshot.label,
                                      artifact_id: snapshot.artifact_id,
                                      created_at: snapshot.created_at,
                                      nodes: parseMaybeJSON(snapshot.nodes),
                                      edges: parseMaybeJSON(snapshot.edges),
                                    },
                                  )
                                }
                              >
                                {t('snapshotsDownload')}
                              </Button>
                            </div>
                            <details>
                              <summary className="cursor-pointer text-xs font-medium text-text">
                                {t('snapshotsJson')}
                              </summary>
                              <pre className="mt-1 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                                {truncateText(snapshotJSON || '—', 8000)}
                              </pre>
                            </details>
                          </article>
                        );
                      })}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </>
      )}
    </div>
  );
}
