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
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
  useToast,
  type BadgeTone,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import EvidenceValue from '@/components/EvidenceValue';
import ChainEscalationSummary from '@/components/ChainEscalationSummary';
import ChainGraph from '@/components/ChainGraph';
import ChainList from '@/components/ChainList';
import ReportProfilePanel from '@/components/ReportProfilePanel';
import ReportResultsSummary from '@/components/ReportResultsSummary';
import POCPackagePanel from '@/components/POCPackagePanel';
import {useUiMode} from '@/components/use-ui-mode';
import {
  ApiError,
  downloadEngagementReportExport,
  downloadRunReportExport,
  getEngagementReport,
  getRun,
  getRunReport,
  getRunReportModel,
  listCaseItems,
  listEngagements,
  listGraphSnapshots,
  listReports,
  listRunChains,
  listRunFindings,
  listRunsByEngagement,
  rebuildRunReport,
  updateCaseItemStatus,
} from '@/lib/api';
import {chainEscalationStats, safeChainsForScope, severityLabelKey} from '@/lib/chainsUi.mjs';
import {triggerBlobDownload} from '@/lib/download.mjs';
import {formatDateTimeLocal, humanizeEnum, severityDisplayTone, statusTone} from '@/lib/format';
import {normalizeReportLang, reportFindingSections, reportSummaryFields, selectReportMarkdown} from '@/lib/report.mjs';
import {
  asRecord,
  downloadJSON,
  errorMessage,
  parseMaybeJSON,
  pickReportFromCaseItems,
  prettyJSON,
  snapshotEdgeCount,
  snapshotNodeCount,
  truncateText,
} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  CaseItem,
  CaseStatus,
  Engagement,
  EngagementReportResponse,
  Finding,
  FindingChainWithSteps,
  GraphSnapshot,
  ReportFinding,
  ReportListEntry,
  ReportModel,
  Run,
} from '@/lib/types';

const SECONDARY_LINK_CLASS =
  'inline-flex h-8 items-center justify-center gap-2 rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text transition-colors hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg';

const REPORT_PAGE_SIZE = 10;
const REPORT_LANG_STORAGE_KEY = 'rt_report_lang';
const NARRATIVE_DROPPED_WARNING = 'reporter narrative dropped on rebuild';

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQuery(
  engagementId: string,
  runId: string | null,
  chainId?: string | null,
) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams();
  if (engagementId) params.set('engagement_id', engagementId);
  if (runId) params.set('id', runId);
  const chain =
    chainId === undefined
      ? new URLSearchParams(window.location.search).get('chain') ?? ''
      : chainId ?? '';
  if (chain) params.set('chain', chain);
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function updateChainQueryParam(chainId: string | null) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  if (chainId) params.set('chain', chainId);
  else params.delete('chain');
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function readStoredReportLang(): 'en' | 'vi' {
  if (typeof window === 'undefined') return 'en';
  try {
    return normalizeReportLang(window.localStorage.getItem(REPORT_LANG_STORAGE_KEY));
  } catch {
    return 'en';
  }
}

function persistReportLang(lang: 'en' | 'vi') {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(REPORT_LANG_STORAGE_KEY, lang);
  } catch {
    // localStorage may be unavailable in private mode; the toggle still works.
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

function ListSkeleton({label, rows = 3}: {label: string; rows?: number}) {
  return (
    <div className="space-y-3" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      {Array.from({length: rows}).map((_, index) => (
        <Skeleton key={index} className="h-20" />
      ))}
    </div>
  );
}

export default function ReportsClient() {
  const t = useTranslations('Reports');
  const [mode] = useUiMode();
  const tRuns = useTranslations('Runs');
  const tEngagements = useTranslations('Engagements');
  const tChains = useTranslations('Chains');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(false);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [engagementsTick, setEngagementsTick] = useState(0);
  const [selectedEngagementId, setSelectedEngagementId] = useState<string | null>(null);

  const [reportsReady, setReportsReady] = useState(false);
  const [reports, setReports] = useState<ReportListEntry[]>([]);
  const [reportsTotal, setReportsTotal] = useState(0);
  const [reportsOffset, setReportsOffset] = useState(0);
  const [reportsLoading, setReportsLoading] = useState(false);
  const [reportsLoaded, setReportsLoaded] = useState(false);
  const [reportsError, setReportsError] = useState('');
  const [reportsTick, setReportsTick] = useState(0);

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
  const [chains, setChains] = useState<FindingChainWithSteps[]>([]);
  const [runFindings, setRunFindings] = useState<Finding[]>([]);
  const [selectedChainId, setSelectedChainId] = useState<string | null>(null);
  const [reportTick, setReportTick] = useState(0);

  const [reportLang, setReportLang] = useState<'en' | 'vi'>('en');
  const [exportBusy, setExportBusy] = useState<'run' | 'engagement' | null>(null);

  const [pendingAction, setPendingAction] = useState<{id: string; status: CaseStatus} | null>(
    null,
  );
  const [actionError, setActionError] = useState('');
  const [confirmReject, setConfirmReject] = useState<ReportFinding | null>(null);

  const [rollup, setRollup] = useState<EngagementReportResponse | null>(null);
  const [rollupLoading, setRollupLoading] = useState(false);
  const [rollupError, setRollupError] = useState('');
  const rollupAbortRef = useRef<AbortController | null>(null);
  const rollupPrintRef = useRef<HTMLDivElement | null>(null);

  const desiredRunIdRef = useRef<string | null>(null);
  const selectedRunIdRef = useRef<string | null>(null);
  const loadedEngagementRef = useRef<string | null>(null);
  const actionRequestRef = useRef(0);

  useEffect(() => {
    setReportLang(readStoredReportLang());
  }, []);

  useEffect(() => {
    const sync = () => {
      const fromQuery = queryParam('chain').trim();
      setSelectedChainId(fromQuery === '' ? null : fromQuery);
    };
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, []);

  useEffect(() => {
    return () => {
      rollupAbortRef.current?.abort();
    };
  }, []);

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
    unverified: t('statusUnverified'),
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
  const persistenceText = (value: string) => {
    if (value === 'not_performed') return t('persistenceNotPerformed');
    if (value === 'present') return t('persistencePresent');
    return t('persistenceUnknown');
  };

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
      setReportsReady(false);
      setReports([]);
      setReportsTotal(0);
      setReportsOffset(0);
      setReportsLoading(false);
      setReportsLoaded(false);
      setReportsError('');
      setRuns([]);
      setRunsLoading(false);
      setRunsError('');
      setSelectedRunId(null);
      setReport(null);
      setSnapshots([]);
      setChains([]);
      setRunFindings([]);
      setSelectedChainId(null);
      setReportLoading(false);
      setReportError('');
      setSnapshotsLoading(false);
      setSnapshotsError('');
      setRollup(null);
      setRollupError('');
      setRollupLoading(false);
      setPendingAction(null);
      setActionError('');
      setConfirmReject(null);
      actionRequestRef.current += 1;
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
      setReportsReady(false);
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
        actionRequestRef.current += 1;
        setSelectedRunId(null);
        setSelectedEngagementId(chosen);
        setReportsReady(true);
      } catch (err) {
        if (signal.aborted) return;
        setEngagementsError(errorMessage(err));
        setEngagementsLoaded(true);
        setReportsReady(true);
      } finally {
        if (!signal.aborted) setEngagementsLoading(false);
      }
    }
    void init();
    return () => controller.abort();
  }, [ready, token, engagementsTick]);

  // Load the paginated list of generated reports for the selected engagement
  // (or all engagements when no filter is selected).
  useEffect(() => {
    if (!ready || !token || !reportsReady) return;
    const controller = new AbortController();
    const {signal} = controller;
    async function loadReportsList() {
      setReportsLoading(true);
      setReportsError('');
      try {
        const body = await listReports(
          {
            engagement_id: selectedEngagementId ?? undefined,
            limit: REPORT_PAGE_SIZE,
            offset: reportsOffset,
          },
          {signal},
        );
        if (signal.aborted) return;
        setReports(Array.isArray(body?.data) ? body.data : []);
        setReportsTotal(typeof body?.total === 'number' ? body.total : 0);
        setReportsLoaded(true);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setReportsError(errorMessage(err));
        setReportsLoaded(true);
      } finally {
        if (!signal.aborted) setReportsLoading(false);
      }
    }
    void loadReportsList();
    return () => controller.abort();
  }, [ready, token, reportsReady, selectedEngagementId, reportsOffset, reportsTick]);

  // Load runs for the selected engagement (fallback selector for runs without
  // a report yet).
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
        if (pick !== selectedRunIdRef.current) {
          actionRequestRef.current += 1;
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

  // Load the selected run's report (with legacy case-item fallback) and graph
  // snapshots. The two requests fail independently so a snapshot error never
  // hides a report (and vice versa).
  useEffect(() => {
    if (!ready || !token || !selectedRunId) {
      setReport(null);
      setSnapshots([]);
      setChains([]);
      setRunFindings([]);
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
    setActionError('');
    setPendingAction(null);
    setConfirmReject(null);
    setSnapshotsLoading(true);
    setSnapshotsError('');
    setSnapshots([]);
    setChains([]);
    setRunFindings([]);
    async function loadReportData() {
      const reportTask = (async () => {
        try {
          let item: CaseItem | null = null;
          try {
            const body = await getRunReport(runId, {signal});
            if (signal.aborted) return;
            item = body?.report ?? null;
          } catch (err) {
            if (signal.aborted || isAbortError(err)) return;
            if (err instanceof ApiError && err.status === 404) {
              const caseList = await listCaseItems(runId, {signal});
              if (signal.aborted) return;
              item = pickReportFromCaseItems(caseList);
            } else {
              setReportError(errorMessage(err));
              return;
            }
          }
          if (signal.aborted) return;
          if (item) {
            try {
              const modelBody = await getRunReportModel(runId, {signal});
              if (signal.aborted) return;
              if (modelBody?.model) {
                const content = asRecord(parseMaybeJSON(item.content_json)) ?? {};
                item = {...item, content_json: {...content, model: modelBody.model}};
              }
            } catch (err) {
              if (signal.aborted || isAbortError(err)) return;
              // Legacy reports have no structured model; keep content as-is.
            }
          }
          setReport(item);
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
      const chainsTask = (async () => {
        try {
          const [chainList, findingList] = await Promise.all([
            listRunChains(runId, {signal}).catch(() => []),
            listRunFindings(runId, {signal}).catch(() => []),
          ]);
          if (signal.aborted) return;
          setChains(Array.isArray(chainList) ? chainList : []);
          setRunFindings(Array.isArray(findingList) ? findingList : []);
        } catch (err) {
          if (signal.aborted || isAbortError(err)) return;
          setChains([]);
          setRunFindings([]);
        }
      })();
      await Promise.all([reportTask, snapshotsTask, chainsTask]);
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

  useEffect(() => {
    // A different engagement has a different rollup; drop the previous preview.
    setRollup(null);
    setRollupError('');
    setRollupLoading(false);
    rollupAbortRef.current?.abort();
  }, [selectedEngagementId]);

  const selectEngagement = useCallback((value: string) => {
    actionRequestRef.current += 1;
    desiredRunIdRef.current = null;
    setSelectedChainId(null);
    updateChainQueryParam(null);
    setSelectedRunId(null);
    selectedRunIdRef.current = null;
    setRuns([]);
    setReport(null);
    setSnapshots([]);
    setChains([]);
    setRunFindings([]);
    setReportError('');
    setReportLoading(false);
    setSnapshotsError('');
    setSnapshotsLoading(false);
    setReportsOffset(0);
    setRollup(null);
    setRollupError('');
    setPendingAction(null);
    setActionError('');
    setConfirmReject(null);
    if (value === '') {
      updateQuery('', null);
      setSelectedEngagementId(null);
    } else {
      setSelectedEngagementId(value);
    }
  }, []);

  function selectRun(id: string) {
    const nextId = id === '' ? null : id;
    if (nextId !== selectedRunId) {
      actionRequestRef.current += 1;
      desiredRunIdRef.current = null;
      setSelectedChainId(null);
      updateChainQueryParam(null);
      setReport(null);
      setSnapshots([]);
      setChains([]);
      setRunFindings([]);
      setReportError('');
      setReportLoading(nextId !== null);
      setSnapshotsError('');
      setSnapshotsLoading(nextId !== null);
      setPendingAction(null);
      setActionError('');
      setConfirmReject(null);
      setSelectedRunId(nextId);
      selectedRunIdRef.current = nextId;
    }
  }

  function selectReportEntry(entry: ReportListEntry) {
    if (entry.engagement_id !== selectedEngagementId) {
      actionRequestRef.current += 1;
      desiredRunIdRef.current = entry.run_id;
      loadedEngagementRef.current = null;
      setSelectedChainId(null);
      updateChainQueryParam(null);
      setSelectedRunId(null);
      selectedRunIdRef.current = null;
      setPendingAction(null);
      setActionError('');
      setConfirmReject(null);
      setReport(null);
      setSnapshots([]);
      setChains([]);
      setRunFindings([]);
      setReportsOffset(0);
      setSelectedEngagementId(entry.engagement_id);
    } else {
      selectRun(entry.run_id);
    }
  }

  function refreshReport() {
    setReportTick((value) => value + 1);
    setReportsTick((value) => value + 1);
  }

  function refreshRuns() {
    setRunsTick((value) => value + 1);
  }

  function refreshReportsList() {
    setReportsTick((value) => value + 1);
  }

  const sortedSnapshots = useMemo(
    () => [...snapshots].sort((a, b) => b.seq - a.seq),
    [snapshots],
  );

  const selectedRun = useMemo(
    () => runs.find((run) => run.id === selectedRunId) ?? null,
    [runs, selectedRunId],
  );

  const safeChains = useMemo(
    () =>
      safeChainsForScope(chains, runFindings, {
        engagementId: selectedEngagementId ?? '',
        runId: selectedRunId ?? '',
      }),
    [chains, runFindings, selectedEngagementId, selectedRunId],
  );
  const chainStats = useMemo(() => chainEscalationStats(safeChains), [safeChains]);
  const selectedChain = useMemo(
    () => safeChains.find((chain) => chain.id === selectedChainId) ?? null,
    [safeChains, selectedChainId],
  );

  function selectChain(chainId: string | null) {
    setSelectedChainId(chainId);
    updateChainQueryParam(chainId);
  }

  const reportContent = useMemo(() => {
    if (!report) return null;
    const fields = reportSummaryFields(report);
    return {
      summary: fields.summary,
      markdown: selectReportMarkdown(report, reportLang),
      verified: fields.verified,
      unverified: fields.unverified,
      rejected: fields.rejected,
      persistence: fields.persistence,
      graphMmd: fields.graphMmd,
      model: fields.model,
      warnings: fields.warnings,
    };
  }, [report, reportLang]);

  const findingSections = useMemo(
    () => reportFindingSections((reportContent?.model as ReportModel | null) ?? null),
    [reportContent],
  );

  const hasStructuredFindings = useMemo(() => {
    if (!reportContent?.model) return false;
    return (
      findingSections.verified.length > 0 ||
      findingSections.unverified.length > 0 ||
      findingSections.rejected.length > 0
    );
  }, [reportContent, findingSections]);

  const rollupContent = useMemo(() => {
    if (!rollup) return null;
    const markdown =
      reportLang === 'vi'
        ? rollup.markdown_vi || rollup.markdown_en
        : rollup.markdown_en || rollup.markdown_vi;
    const sections = reportFindingSections((rollup.model as ReportModel | null) ?? null);
    const persistence =
      rollup.model && typeof rollup.model.persistence_not_performed === 'boolean'
        ? rollup.model.persistence_not_performed
          ? 'not_performed'
          : 'present'
        : '';
    const warnings =
      rollup.model && Array.isArray(rollup.model.warnings)
        ? rollup.model.warnings.filter((item) => typeof item === 'string' && item !== '')
        : [];
    return {markdown, sections, persistence, warnings};
  }, [rollup, reportLang]);

  const reportHasAnyFindings = hasStructuredFindings;

  function handleLanguageChange(lang: 'en' | 'vi') {
    setReportLang(lang);
    persistReportLang(lang);
  }

  async function applyFindingStatus(findingId: string, status: CaseStatus) {
    if (!selectedRunId || !findingId) return;
    const runId = selectedRunId;
    const actionToken = actionRequestRef.current + 1;
    actionRequestRef.current = actionToken;
    const isCurrent = () =>
      actionRequestRef.current === actionToken && selectedRunIdRef.current === runId;
    setPendingAction({id: findingId, status});
    setActionError('');
    try {
      await updateCaseItemStatus(runId, findingId, status);
      if (!isCurrent()) return;
      const rebuilt = await rebuildRunReport(runId);
      if (!isCurrent()) return;
      let nextReport: CaseItem | null = rebuilt?.report ?? null;
      try {
        const fresh = await getRunReport(runId);
        if (!isCurrent()) return;
        if (fresh?.report) nextReport = fresh.report;
      } catch {
        if (!isCurrent()) return;
        // Keep the rebuild response when the follow-up read fails.
      }
      try {
        const modelBody = await getRunReportModel(runId);
        if (!isCurrent()) return;
        if (modelBody?.model && nextReport) {
          const content = asRecord(parseMaybeJSON(nextReport.content_json)) ?? {};
          nextReport = {...nextReport, content_json: {...content, model: modelBody.model}};
        }
      } catch {
        if (!isCurrent()) return;
        // A legacy report may not expose a structured model.
      }
      if (!isCurrent()) return;
      if (nextReport) setReport(nextReport);
      const fields = nextReport ? reportSummaryFields(nextReport) : null;
      const warnings = fields?.warnings ?? [];
      toast({
        title: t('findingUpdated'),
        description: warnings.length > 0 ? warnings.join('; ') : undefined,
        tone: warnings.length > 0 ? 'warning' : 'success',
      });
      setConfirmReject(null);
      setReportsTick((value) => value + 1);
    } catch (err) {
      if (!isCurrent()) return;
      const message = errorMessage(err);
      setActionError(message);
      toast({title: t('findingUpdateError'), description: message, tone: 'danger'});
    } finally {
      if (actionRequestRef.current === actionToken) setPendingAction(null);
    }
  }

  async function handleExportRunZip() {
    if (!selectedRunId) return;
    setExportBusy('run');
    try {
      const file = await downloadRunReportExport(selectedRunId, reportLang);
      triggerBlobDownload(file.blob, file.filename);
      toast({title: t('exportZipSuccess'), tone: 'success'});
    } catch (err) {
      toast({title: t('exportZipError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setExportBusy(null);
    }
  }

  async function handleLoadRollup() {
    if (!selectedEngagementId) return;
    rollupAbortRef.current?.abort();
    const controller = new AbortController();
    rollupAbortRef.current = controller;
    const {signal} = controller;
    setRollupLoading(true);
    setRollupError('');
    try {
      const data = await getEngagementReport(selectedEngagementId, {signal});
      if (signal.aborted) return;
      setRollup(data);
    } catch (err) {
      if (signal.aborted || isAbortError(err)) return;
      setRollupError(errorMessage(err));
    } finally {
      if (!signal.aborted) setRollupLoading(false);
    }
  }

  async function handleExportEngagementZip() {
    if (!selectedEngagementId) return;
    setExportBusy('engagement');
    try {
      const file = await downloadEngagementReportExport(selectedEngagementId, reportLang);
      triggerBlobDownload(file.blob, file.filename);
      toast({title: t('rollupExportSuccess'), tone: 'success'});
    } catch (err) {
      toast({
        title: t('rollupExportError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      setExportBusy(null);
    }
  }

  // One-click PDF: open the already-rendered rollup in a new window with a
  // small self-contained print stylesheet and invoke the browser's native
  // print dialog, which offers "Save as PDF". No server-side headless Chrome.
  function handleExportPDF() {
    const node = rollupPrintRef.current;
    if (!node) return;
    const win = window.open('', '_blank', 'width=900,height=720');
    if (!win) {
      toast({title: t('rollupExportPdfPopupBlocked'), tone: 'danger'});
      return;
    }
    const title = `${t('rollupExportPdfTitle')}`;
    const css =
      'body{font-family:system-ui,-apple-system,sans-serif;color:#111;max-width:52rem;margin:1.5rem auto;padding:0 1rem;line-height:1.55}' +
      'h1,h2,h3,h4,h5{margin:1.2em 0 .4em;line-height:1.25}h1{font-size:1.6rem}h2{font-size:1.3rem}h3{font-size:1.1rem}' +
      'table{border-collapse:collapse;width:100%;margin:.6em 0}th,td{border:1px solid #999;padding:.3em .5em;text-align:left;font-size:.9rem;vertical-align:top}' +
      'code{background:#f4f4f4;border-radius:3px;padding:.1em .3em;font-size:.85rem}pre{background:#f4f4f4;border-radius:3px;padding:.6em;overflow:auto}' +
      'ul,ol{padding-left:1.4rem}a{color:#06c;text-decoration:none}@media print{body{margin:0}}';
    win.document.write(
      `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${title}</title><style>${css}</style></head><body>${node.innerHTML}</body></html>`,
    );
    win.document.close();
    win.focus();
    win.setTimeout(() => win.print(), 300);
  }

  function handleDownloadReport() {
    if (!report || !selectedRunId || !reportContent) return;
    const body =
      reportContent.markdown ||
      reportContent.summary ||
      `# ${report.title || t('reportTitle')}\n`;
    downloadTextFile(`report-${selectedRunId}-${reportLang}.md`, body);
    toast({title: t('downloaded'), tone: 'success'});
  }

  function warningText(warning: string): string {
    return warning === NARRATIVE_DROPPED_WARNING ? t('warningNarrativeDropped') : warning;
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
        <ApiUnavailable />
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

  const reportsFrom = reportsTotal === 0 ? 0 : reportsOffset + 1;
  const reportsTo = Math.min(reportsOffset + reports.length, reportsTotal);
  const canPrevPage = reportsOffset > 0 && !reportsLoading;
  const canNextPage = reportsOffset + REPORT_PAGE_SIZE < reportsTotal && !reportsLoading;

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
          <ReportProfilePanel
            engagements={engagements.map((engagement) => ({
              id: engagement.id,
              name: engagement.name,
              status: engagement.status,
            }))}
            onChanged={refreshReportsList}
          />
          {mode === 'advanced' ? <POCPackagePanel /> : null}
          <Card>
            <CardContent className="space-y-4 p-4">
              <div className="grid gap-4 sm:grid-cols-2">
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
                    <option value="">{t('allEngagements')}</option>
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
              </div>
              <div className="flex flex-col gap-2 border-t border-border pt-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="space-y-1">
                  <div
                    role="group"
                    aria-label={t('reportLanguage')}
                    className="flex flex-wrap items-center gap-2"
                  >
                    <span className="text-xs font-medium text-muted">{t('reportLanguage')}</span>
                    <Button
                      size="sm"
                      variant={reportLang === 'en' ? 'primary' : 'secondary'}
                      aria-pressed={reportLang === 'en'}
                      onClick={() => handleLanguageChange('en')}
                    >
                      {t('langEn')}
                    </Button>
                    <Button
                      size="sm"
                      variant={reportLang === 'vi' ? 'primary' : 'secondary'}
                      aria-pressed={reportLang === 'vi'}
                      onClick={() => handleLanguageChange('vi')}
                    >
                      {t('langVi')}
                    </Button>
                  </div>
                  <p className="text-xs text-muted">{t('reportLanguageHint')}</p>
                </div>
                {engagementsError ? (
                  <p role="alert" className="text-xs text-danger">
                    {engagementsError}
                  </p>
                ) : null}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <CardTitle>{t('reportsListTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('reportsListHint')}</p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="neutral">
                    {t('reportsCount', {count: reportsTotal})}
                  </Badge>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setReportsOffset(Math.max(0, reportsOffset - REPORT_PAGE_SIZE))}
                    disabled={!canPrevPage}
                  >
                    {t('pagePrev')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setReportsOffset(reportsOffset + REPORT_PAGE_SIZE)}
                    disabled={!canNextPage}
                  >
                    {t('pageNext')}
                  </Button>
                </div>
              </div>
              {reportsTotal > 0 ? (
                <p className="text-xs text-muted">
                  {t('pageRange', {from: reportsFrom, to: reportsTo, total: reportsTotal})}
                </p>
              ) : null}
            </CardHeader>
            <CardContent>
              {reportsError ? (
                <ErrorState
                  title={t('reportsLoadError')}
                  message={reportsError}
                  onRetry={refreshReportsList}
                  retryLabel={t('retry')}
                />
              ) : !reportsLoaded || (reportsLoading && reports.length === 0) ? (
                <ListSkeleton label={t('reportsLoading')} />
              ) : reports.length === 0 ? (
                <EmptyState
                  title={t('reportsEmptyTitle')}
                  description={t('reportsEmptyDescription')}
                />
              ) : (
                <ul className="space-y-2">
                  {reports.map((entry) => {
                    const selected = entry.run_id === selectedRunId;
                    const title =
                      entry.title || truncateText(entry.run_goal || entry.run_id, 90);
                    return (
                      <li
                        key={`${entry.run_id}|${entry.report_case_item_id}`}
                        className={`rounded-none border p-3 ${
                          selected
                            ? 'border-primary/50 bg-primary/5'
                            : 'border-border bg-surface'
                        }`}
                      >
                        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                          <div className="min-w-0 space-y-1.5">
                            <button
                              type="button"
                              onClick={() => selectReportEntry(entry)}
                              className="break-words text-left text-sm font-semibold text-text underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {title}
                            </button>
                            <p className="break-words text-xs text-muted">
                              {entry.engagement_name || '—'} · {runStatusText(entry.run_status)} ·{' '}
                              {formatDateTimeLocal(entry.updated_at, locale)}
                            </p>
                            {entry.summary ? (
                              <p className="break-words text-xs text-text">
                                {truncateText(entry.summary, 240)}
                              </p>
                            ) : null}
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge tone="success">
                                {t('verifiedFindings')}: {entry.verified_findings}
                              </Badge>
                              <Badge tone="warning">
                                {t('unverifiedFindings')}: {entry.unverified_findings}
                              </Badge>
                              <Badge tone="danger">
                                {t('rejectedFindings')}: {entry.rejected_findings}
                              </Badge>
                              <Badge
                                tone={
                                  entry.persistence === 'not_performed'
                                    ? 'warning'
                                    : entry.persistence === 'present'
                                      ? 'info'
                                      : 'neutral'
                                }
                              >
                                {t('persistenceLabel')}: {persistenceText(entry.persistence)}
                              </Badge>
                              {entry.languages.includes('en') ? (
                                <Badge tone="neutral">{t('langEn')}</Badge>
                              ) : null}
                              {entry.languages.includes('vi') ? (
                                <Badge tone="neutral">{t('langVi')}</Badge>
                              ) : null}
                            </div>
                          </div>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => selectReportEntry(entry)}
                          >
                            {t('selectReport')}
                          </Button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </CardContent>
          </Card>

          {selectedEngagementId ? (
            <Card>
              <CardHeader>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-1">
                    <CardTitle>{t('rollupTitle')}</CardTitle>
                    <p className="text-xs text-muted">{t('rollupHint')}</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={rollupLoading}
                      onClick={handleLoadRollup}
                    >
                      {t('rollupLoad')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={exportBusy === 'engagement'}
                      disabled={exportBusy !== null}
                      onClick={handleExportEngagementZip}
                    >
                      {exportBusy === 'engagement'
                        ? t('rollupExporting')
                        : t('rollupExportZip')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={!rollupContent?.markdown}
                      onClick={handleExportPDF}
                    >
                      {t('rollupExportPdf')}
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                {rollupError ? (
                  <ErrorState
                    title={t('rollupLoadError')}
                    message={rollupError}
                    onRetry={handleLoadRollup}
                    retryLabel={t('retry')}
                  />
                ) : rollupLoading ? (
                  <ListSkeleton label={t('rollupLoading')} rows={2} />
                ) : !rollup || !rollupContent ? (
                  <EmptyState title={t('rollupNotLoaded')} className="py-6" />
                ) : (
                  <>
                    <ReportResultsSummary
                      sections={rollupContent.sections}
                      labels={{
                        found: t('verifiedFindings'),
                        unverified: t('unverifiedFindings'),
                        clean: t('rejectedFindings'),
                        impact: t('persistenceLabel'),
                        generatedAt: `${t('rollupGeneratedAt')}: ${formatDateTimeLocal(
                          rollup.generated_at,
                          locale,
                        )}`,
                        severityHeading: t('findingSeverity'),
                      }}
                      impactValue={persistenceText(rollupContent.persistence)}
                      impactTone={
                        rollupContent.persistence === 'present'
                          ? 'present'
                          : rollupContent.persistence === 'not_performed'
                            ? 'not_performed'
                            : 'unknown'
                      }
                      severityLabel={(sev) => humanizeEnum(sev)}
                    />
                    {rollupContent.warnings.length > 0 ? (
                      <div className="rounded-none border border-warning/40 bg-warning/10 p-3">
                        <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                          {t('rebuildWarningsTitle')}
                        </h3>
                        <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-text">
                          {rollupContent.warnings.map((warning, index) => (
                            <li key={`${warning}-${index}`}>{warningText(warning)}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {rollupContent.markdown ? (
                      <div
                        ref={rollupPrintRef}
                        className="rounded-none border border-border bg-surface-2/40 p-4"
                      >
                        <SafeMarkdown markdown={rollupContent.markdown} headingBase={3} />
                      </div>
                    ) : null}
                    <div className="space-y-2">
                      <h3 className="text-sm font-semibold text-text">
                        {t('rollupFindingsTitle')}
                      </h3>
                      {rollupContent.sections.verified.length === 0 &&
                      rollupContent.sections.unverified.length === 0 &&
                      rollupContent.sections.rejected.length === 0 ? (
                        <p className="text-xs text-muted">{t('rollupNoFindings')}</p>
                      ) : (
                        <ul className="space-y-2">
                          {[
                            ...rollupContent.sections.verified,
                            ...rollupContent.sections.unverified,
                            ...rollupContent.sections.rejected,
                          ].map((finding, index) => (
                            <li
                              key={`${finding.id || 'finding'}-${index}`}
                              className="rounded-none border border-border bg-surface p-2.5 text-xs"
                            >
                              <div className="flex flex-wrap items-center gap-2">
                                <strong className="break-words text-text">
                                  {finding.title || finding.id || '—'}
                                </strong>
                                {finding.severity ? (
                                  <Badge tone={severityDisplayTone(finding.severity)}>
                                    {finding.severity}
                                  </Badge>
                                ) : null}
                                <Badge tone="neutral">
                                  {statusText(finding.verification_status)}
                                </Badge>
                              </div>
                              {finding.affected_asset ? (
                                <p className="mt-1 break-all text-muted">
                                  {t('findingAsset')}: {finding.affected_asset}
                                </p>
                              ) : null}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          ) : null}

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
              {safeChains.length > 0 ? (
                <Card data-testid="report-chains-escalation">
                  <CardHeader>
                    <CardTitle>{tChains('escalationTitle')}</CardTitle>
                    <p className="text-xs text-muted">{tChains('escalationSubtitle')}</p>
                  </CardHeader>
                  <CardContent>
                    <ChainEscalationSummary
                      stats={chainStats}
                      labels={{
                        chains: tChains('escChains'),
                        verified: tChains('escVerified'),
                        maxSteps: tChains('escMaxSteps'),
                        findingsChained: tChains('escFindingsChained'),
                        topSeverity: tChains('escTopSeverity'),
                      }}
                      severityLabel={(sev) => {
                        const key = severityLabelKey(sev);
                        return key ? tChains(key) : sev;
                      }}
                    />
                  </CardContent>
                </Card>
              ) : null}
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
                        <Badge
                          tone={selectedRun && ['completed', 'stopped', 'failed'].includes(selectedRun.status) ? 'success' : 'warning'}
                          data-testid="report-status-badge"
                          title={
                            selectedRun && ['completed', 'stopped', 'failed'].includes(selectedRun.status)
                              ? t('reportFinalHint')
                              : t('reportInterimHint')
                          }
                        >
                          {selectedRun && ['completed', 'stopped', 'failed'].includes(selectedRun.status)
                            ? t('reportFinalBadge')
                            : t('reportInterimBadge')}
                        </Badge>
                        <Badge tone="neutral">
                          {t('reportLanguage')}:{' '}
                          {reportLang === 'vi' ? t('langVi') : t('langEn')}
                        </Badge>
                      </div>
                      {mode === 'advanced' ? (
                        <p className="break-all text-xs text-muted">
                          {t('runId')}: <span className="font-mono">{selectedRunId}</span>
                        </p>
                      ) : null}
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
                        <Button size="sm" variant="secondary" onClick={handleDownloadReport}>
                          {t('downloadMarkdown')}
                        </Button>
                      ) : null}
                      {report && !reportLoading ? (
                        <Button
                          size="sm"
                          loading={exportBusy === 'run'}
                          disabled={exportBusy !== null}
                          onClick={handleExportRunZip}
                        >
                          {exportBusy === 'run' ? t('exportZipWorking') : t('exportZip')}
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
                      {/* Lead with what a reader actually wants: the report
                          title, the plain-language summary, then the full
                          readable report. Technical badges and metadata follow,
                          and the dense/internal parts are Advanced-only. */}
                      {report.title ? (
                        <h3 className="break-words text-base font-semibold text-text">
                          {report.title}
                        </h3>
                      ) : null}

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
                          <div className="rounded-none border border-border bg-surface-2/40 p-4">
                            <SafeMarkdown markdown={reportContent.markdown} headingBase={3} />
                          </div>
                        </div>
                      ) : !reportContent.summary ? (
                        <p className="text-sm text-muted">{t('contentEmpty')}</p>
                      ) : null}

                      <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
                        <Badge tone={statusTone(report.status)}>
                          {t('status')}: {statusText(report.status)}
                        </Badge>
                        {mode === 'advanced' ? (
                          <Badge tone={trustTone(report.trust)}>
                            {t('trust')}: {trustText(report.trust)}
                          </Badge>
                        ) : null}
                        {mode === 'advanced' ? (
                          <Badge tone="neutral">
                            {t('kind')}: {kindText(report.kind)}
                          </Badge>
                        ) : null}
                        <Badge tone="success">
                          {t('verifiedFindings')}: {reportContent.verified}
                        </Badge>
                        <Badge tone="warning">
                          {t('unverifiedFindings')}: {reportContent.unverified}
                        </Badge>
                        <Badge tone="danger">
                          {t('rejectedFindings')}: {reportContent.rejected}
                        </Badge>
                        <Badge
                          tone={
                            reportContent.persistence === 'not_performed'
                              ? 'warning'
                              : reportContent.persistence === 'present'
                                ? 'info'
                                : 'neutral'
                          }
                        >
                          {t('persistenceLabel')}: {persistenceText(reportContent.persistence)}
                        </Badge>
                        <span className="text-xs text-muted">
                          {t('updatedAt')}: {formatDateTimeLocal(report.updated_at, locale)}
                        </span>
                      </div>

                      {mode === 'advanced' && reportContent.warnings.length > 0 ? (
                        <div className="rounded-none border border-warning/40 bg-warning/10 p-3">
                          <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                            {t('rebuildWarningsTitle')}
                          </h3>
                          <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-text">
                            {reportContent.warnings.map((warning, index) => (
                              <li key={`${warning}-${index}`}>{warningText(warning)}</li>
                            ))}
                          </ul>
                        </div>
                      ) : null}

                      {mode === 'advanced' ? (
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
                      ) : null}
                    </>
                  )}
                </CardContent>
              </Card>

              {safeChains.length > 0 ? (
                <Card data-testid="report-chains-card">
                  <CardHeader>
                    <CardTitle>{tChains('title')}</CardTitle>
                    <p className="text-xs text-muted">{tChains('subtitle')}</p>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <ChainList
                      chains={safeChains}
                      findings={runFindings}
                      engagementId={selectedEngagementId ?? ''}
                      runId={selectedRunId ?? ''}
                      selectedChainId={selectedChain?.id ?? null}
                      onSelectChain={(chainId) => {
                        selectChain(chainId === selectedChainId ? null : chainId);
                      }}
                      onChanged={refreshReport}
                    />
                    {selectedChain ? (
                      <ChainGraph
                        chain={selectedChain}
                        findings={runFindings}
                        engagementId={selectedEngagementId ?? ''}
                        runId={selectedRunId ?? ''}
                      />
                    ) : null}
                  </CardContent>
                </Card>
              ) : null}

              {report && !reportLoading && reportContent ? (
                <Card>
                  <CardHeader>
                    <CardTitle>{t('findingsTitle')}</CardTitle>
                    <p className="text-xs text-muted">{t('findingsHint')}</p>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    {actionError ? (
                      <p role="alert" className="text-xs text-danger">
                        {actionError}
                      </p>
                    ) : null}
                    {!reportContent.model ? (
                      <p className="text-sm text-muted">{t('findingLegacyNote')}</p>
                    ) : !reportHasAnyFindings ? (
                      <p className="text-sm text-muted">{t('findingsEmpty')}</p>
                    ) : (
                      ([
                        ['verified', findingSections.verified, 'verifiedFindings', 'success'],
                        [
                          'unverified',
                          findingSections.unverified,
                          'unverifiedFindings',
                          'warning',
                        ],
                        ['rejected', findingSections.rejected, 'rejectedFindings', 'danger'],
                      ] as const).map(([sectionKey, items, headingKey, tone]) =>
                        items.length === 0 ? null : (
                          <section key={sectionKey} className="space-y-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <h3 className="text-sm font-semibold text-text">
                                {t(headingKey)}
                              </h3>
                              <Badge tone={tone}>{items.length}</Badge>
                            </div>
                            <ul className="space-y-2">
                              {items.map((finding, index) => {
                                const findingKey = finding.id || `${sectionKey}-${index}`;
                                const working = pendingAction?.id === finding.id;
                                const canAct = Boolean(finding.id) && pendingAction === null;
                                return (
                                  <li
                                    key={findingKey}
                                    className="space-y-2 rounded-none border border-border bg-surface p-3"
                                  >
                                    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                                      <div className="min-w-0 space-y-1">
                                        <div className="flex flex-wrap items-center gap-2">
                                          <strong className="break-words text-sm text-text">
                                            {finding.title || finding.id || '—'}
                                          </strong>
                                          {finding.severity ? (
                                            <Badge tone={severityDisplayTone(finding.severity)}>
                                              {finding.severity}
                                            </Badge>
                                          ) : null}
                                          <Badge tone="neutral">
                                            {t('verificationStatusLabel')}:{' '}
                                            {statusText(finding.verification_status)}
                                          </Badge>
                                        </div>
                                        <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
                                          {finding.affected_asset ? (
                                            <div className="min-w-0">
                                              <dt className="inline text-muted">
                                                {t('findingAsset')}:{' '}
                                              </dt>
                                              <dd className="inline break-all text-text">
                                                {finding.affected_asset}
                                              </dd>
                                            </div>
                                          ) : null}
                                          {finding.confidence ? (
                                            <div className="min-w-0">
                                              <dt className="inline text-muted">
                                                {t('findingConfidence')}:{' '}
                                              </dt>
                                              <dd className="inline text-text">
                                                {finding.confidence}
                                              </dd>
                                            </div>
                                          ) : null}
                                          {finding.cve_refs.length > 0 ? (
                                            <div className="min-w-0 sm:col-span-2">
                                              <dt className="inline text-muted">
                                                {t('findingCves')}:{' '}
                                              </dt>
                                              <dd className="inline-flex flex-wrap gap-1">
                                                {finding.cve_refs.map((ref, refIndex) => (
                                                  <Badge
                                                    key={`${ref.label}-${refIndex}`}
                                                    tone="neutral"
                                                  >
                                                    {ref.label}
                                                  </Badge>
                                                ))}
                                              </dd>
                                            </div>
                                          ) : null}
                                          {mode === 'advanced' && finding.id ? (
                                            <div className="min-w-0 sm:col-span-2">
                                              <dt className="inline text-muted">
                                                {t('findingId')}:{' '}
                                              </dt>
                                              <dd className="inline break-all font-mono text-text">
                                                {finding.id}
                                              </dd>
                                            </div>
                                          ) : null}
                                        </dl>
                                      </div>
                                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                                        {sectionKey !== 'verified' ? (
                                          <Button
                                            size="sm"
                                            variant="secondary"
                                            loading={working && pendingAction?.status === 'verified'}
                                            disabled={!canAct}
                                            onClick={() =>
                                              void applyFindingStatus(finding.id, 'verified')
                                            }
                                          >
                                            {t('findingActionVerify')}
                                          </Button>
                                        ) : null}
                                        {sectionKey !== 'rejected' ? (
                                          <Button
                                            size="sm"
                                            variant="danger"
                                            loading={
                                              working && pendingAction?.status === 'rejected'
                                            }
                                            disabled={!canAct}
                                            onClick={() => setConfirmReject(finding)}
                                          >
                                            {t('findingActionReject')}
                                          </Button>
                                        ) : null}
                                        {sectionKey !== 'unverified' ? (
                                          <Button
                                            size="sm"
                                            variant="secondary"
                                            loading={working && pendingAction?.status === 'open'}
                                            disabled={!canAct}
                                            onClick={() =>
                                              void applyFindingStatus(finding.id, 'open')
                                            }
                                          >
                                            {t('findingActionReopen')}
                                          </Button>
                                        ) : null}
                                      </div>
                                    </div>
                                  </li>
                                );
                              })}
                            </ul>
                          </section>
                        ),
                      )
                    )}
                    {pendingAction ? (
                      <p role="status" className="text-xs text-muted">
                        {t('findingWorking')}
                      </p>
                    ) : null}
                  </CardContent>
                </Card>
              ) : null}

              {mode === 'advanced' && report && !reportLoading && reportContent ? (
                <Card>
                  <CardHeader>
                    <div className="flex flex-wrap items-center gap-2">
                      <CardTitle>{t('graphTitle')}</CardTitle>
                      {reportContent.model?.graph &&
                      typeof reportContent.model.graph.snapshot_seq === 'number' &&
                      reportContent.model.graph.snapshot_seq > 0 ? (
                        <Badge tone="neutral">
                          {t('graphSnapshotSeq')}: {reportContent.model.graph.snapshot_seq}
                        </Badge>
                      ) : null}
                    </div>
                    <p className="text-xs text-muted">{t('graphHint')}</p>
                  </CardHeader>
                  <CardContent>
                    {reportContent.graphMmd ? (
                      <details open>
                        <summary className="cursor-pointer text-xs font-medium text-text">
                          {t('graphMermaidLabel')}
                        </summary>
                        <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                          {reportContent.graphMmd}
                        </pre>
                      </details>
                    ) : (
                      <p className="text-sm text-muted">{t('graphEmpty')}</p>
                    )}
                  </CardContent>
                </Card>
              ) : null}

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
                            className="space-y-2 rounded-none border border-border bg-surface p-3 shadow-none"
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
                                {mode === 'advanced' ? (
                                  <p className="break-all font-mono text-[11px] text-muted">
                                    {t('snapshotId')}: {snapshot.id}
                                    {snapshot.artifact_id
                                      ? ` · ${t('artifactLabel')}: ${snapshot.artifact_id}`
                                      : ''}{' '}
                                    · {formatDateTimeLocal(snapshot.created_at, locale)}
                                  </p>
                                ) : (
                                  <p className="text-[11px] text-muted">
                                    {formatDateTimeLocal(snapshot.created_at, locale)}
                                  </p>
                                )}
                              </div>
                              {mode === 'advanced' ? (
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
                              ) : null}
                            </div>
                            {snapshot.artifact_id ? (
                              <EvidenceValue
                                artifactId={snapshot.artifact_id}
                                provenance="report:evidence:graph_snapshot"
                                capturedAt={snapshot.created_at}
                                engagementId={selectedEngagementId}
                                surface="report"
                              />
                            ) : null}
                            {mode === 'advanced' ? (
                              <details>
                                <summary className="cursor-pointer text-xs font-medium text-text">
                                  {t('snapshotsJson')}
                                </summary>
                                <pre className="mt-1 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                                  {truncateText(snapshotJSON || '—', 8000)}
                                </pre>
                              </details>
                            ) : null}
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

      <ConfirmDialog
        open={confirmReject !== null}
        title={t('confirmRejectTitle')}
        description={t('confirmRejectDescription')}
        confirmLabel={t('findingActionReject')}
        tone="danger"
        loading={
          confirmReject !== null &&
          pendingAction?.id === confirmReject.id &&
          pendingAction?.status === 'rejected'
        }
        onCancel={() => {
          if (pendingAction === null) setConfirmReject(null);
        }}
        onConfirm={() => {
          if (confirmReject) void applyFindingStatus(confirmReject.id, 'rejected');
        }}
      />
    </div>
  );
}
