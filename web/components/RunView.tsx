'use client';

import {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import ApprovalList from '@/components/ApprovalList';
import AttackTimeline from '@/components/AttackTimeline';
import ChainGraph from '@/components/ChainGraph';
import ChainList from '@/components/ChainList';
import GraphView from '@/components/GraphView';
import RunWorkersPanel from '@/components/RunWorkersPanel';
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
import {
  apiPaths,
  getRun,
  listApprovals,
  listCaseItems,
  listGraphSnapshots,
  listRunChains,
  listRunEdges,
  listRunFindings,
  listRunNodes,
  pauseRun,
  resumeRun,
  stopRun,
} from '@/lib/api';
import {safeChainsForScope} from '@/lib/chainsUi.mjs';
import {formatDateTimeLocal, formatTokens, humanizeEnum, statusTone} from '@/lib/format';
import {
  EVENT_ACTOR_LABEL_KEYS,
  EVENT_KIND_LABEL_KEYS,
  downloadJSON,
  errorMessage,
  groupCaseItems,
  parseMaybeJSON,
  pickReportFromCaseItems,
  prettyJSON,
  reportFields,
  runOriginKey,
  runStatusKey,
  snapshotEdgeCount,
  snapshotNodeCount,
  textValue,
  translatedLabels,
  truncateText,
} from '@/lib/run';
import {subscribeSSE} from '@/lib/sse';
import {useToken} from '@/lib/token';
import {useUiMode} from '@/components/use-ui-mode';
import type {
  Approval,
  CaseItem,
  EventRecord,
  Finding,
  FindingChainWithSteps,
  GraphSnapshot,
  Node,
  NodeEdge,
  Run,
} from '@/lib/types';

type RunViewProps = {
  runId: string;
};

type LiveState = 'connecting' | 'live' | 'reconnecting' | 'error';

const CASE_KIND_TONES: Record<string, BadgeTone> = {
  observation: 'neutral',
  hypothesis: 'info',
  finding: 'warning',
  question: 'info',
  note: 'neutral',
};

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function trustTone(trust: string): BadgeTone {
  if (trust === 'verified') return 'success';
  if (trust === 'derived') return 'info';
  if (trust === 'untrusted') return 'warning';
  return 'neutral';
}

function RunSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-36" />
      <Skeleton className="h-72" />
      <Skeleton className="h-48" />
    </div>
  );
}

function DetailItem({label, children}: {label: string; children: React.ReactNode}) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-0.5 whitespace-pre-wrap break-words text-sm text-text">{children}</dd>
    </div>
  );
}

export default function RunView({runId}: RunViewProps) {
  const t = useTranslations('Runs');
  const tEvents = useTranslations('Events');
  const tChains = useTranslations('Chains');
  const locale = useLocale();
  const [mode] = useUiMode();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [run, setRun] = useState<Run | null>(null);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [edges, setEdges] = useState<NodeEdge[]>([]);
  const [caseItems, setCaseItems] = useState<CaseItem[]>([]);
  const [snapshots, setSnapshots] = useState<GraphSnapshot[]>([]);
  const [report, setReport] = useState<CaseItem | null>(null);
  const [runApprovals, setRunApprovals] = useState<Approval[]>([]);
  const [chains, setChains] = useState<FindingChainWithSteps[]>([]);
  const [runFindings, setRunFindings] = useState<Finding[]>([]);
  const [selectedChainId, setSelectedChainId] = useState<string | null>(null);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [liveError, setLiveError] = useState('');
  const [liveState, setLiveState] = useState<LiveState>('connecting');
  const [controlAction, setControlAction] = useState<'pause' | 'resume' | 'stop' | null>(null);
  const [runTab, setRunTab] = useState('overview');
  const [confirmStopOpen, setConfirmStopOpen] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [eventKindFilter, setEventKindFilter] = useState('all');
  const lastSeqRef = useRef(0);
  const refreshControllerRef = useRef<AbortController | null>(null);
  const refreshSeqRef = useRef(0);
  const loadingRef = useRef(false);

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
  const nodeTypeLabels: Record<string, string> = {
    plan: t('nodeTypePlan'),
    agent: t('nodeTypeAgent'),
    tool: t('nodeTypeTool'),
    approval_gate: t('nodeTypeApprovalGate'),
    report: t('nodeTypeReport'),
  };
  const nodeStatusLabels: Record<string, string> = {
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
  const trustLabels: Record<string, string> = {
    untrusted: t('trustUntrusted'),
    derived: t('trustDerived'),
    verified: t('trustVerified'),
  };
  const kindLabels: Record<string, string> = {
    observation: t('kindObservation'),
    hypothesis: t('kindHypothesis'),
    finding: t('kindFinding'),
    question: t('kindQuestion'),
    note: t('kindNote'),
    report: t('reportTitle'),
  };
  const caseStatusLabels: Record<string, string> = {
    open: t('statusOpen'),
    verified: t('statusVerified'),
    rejected: t('statusRejected'),
    closed: t('statusClosed'),
  };
  const roleLabels: Record<string, string> = {
    supervisor: t('roleSupervisor'),
    planner: t('rolePlanner'),
    recon: t('roleRecon'),
    analyst: t('roleAnalyst'),
    exploit: t('roleExploit'),
    verifier: t('roleVerifier'),
    reporter: t('roleReporter'),
    curator: t('roleCurator'),
  };
  const eventKindLabels = useMemo(
    () => translatedLabels(EVENT_KIND_LABEL_KEYS, tEvents),
    [tEvents],
  );
  const actorLabels = useMemo(
    () => translatedLabels(EVENT_ACTOR_LABEL_KEYS, tEvents),
    [tEvents],
  );
  const statusText = (value: string) => statusLabels[value] ?? humanizeEnum(value);
  const nodeTypeText = (value: string) => nodeTypeLabels[value] ?? humanizeEnum(value);
  const nodeStatusText = (value: string) => nodeStatusLabels[value] ?? humanizeEnum(value);
  const trustText = (value: string) => trustLabels[value] ?? humanizeEnum(value);
  const kindText = (value: string) => kindLabels[value] ?? humanizeEnum(value);
  const caseStatusText = (value: string) => caseStatusLabels[value] ?? humanizeEnum(value);
  const roleText = (value: string) => roleLabels[value] ?? humanizeEnum(value);
  const eventKindText = (value: string) => eventKindLabels[value] ?? humanizeEnum(value);
  const actorText = (value: string) => actorLabels[value] ?? humanizeEnum(value);
  const originLabel = (origin: string) => {
    const key = runOriginKey(origin);
    return key ? t(key) : humanizeEnum(origin);
  };
  const dateText = (value: string) => formatDateTimeLocal(value, locale);

  // Every refresh aborts any older in-flight request and carries a monotonic
  // request id. Only the latest request may apply state, so overlapping SSE,
  // manual and post-action refreshes can never overwrite newer data.
  const loadAll = useCallback(
    async (showLoading: boolean) => {
      if (!token) return;
      refreshControllerRef.current?.abort();
      const controller = new AbortController();
      refreshControllerRef.current = controller;
      const requestId = refreshSeqRef.current + 1;
      refreshSeqRef.current = requestId;
      const {signal} = controller;
      if (showLoading || loadingRef.current) {
        loadingRef.current = true;
        setLoading(true);
      }
      try {
        const [
          runData,
          nodeList,
          edgeList,
          caseList,
          snapshotList,
          approvals,
          chainList,
          findingList,
        ] = await Promise.all([
          getRun(runId, {signal}),
          listRunNodes(runId, {signal}),
          listRunEdges(runId, {signal}),
          listCaseItems(runId, {signal}),
          listGraphSnapshots(runId, {signal}),
          listApprovals('pending', {signal}),
          listRunChains(runId, {signal}).catch(() => []),
          listRunFindings(runId, {signal}).catch(() => []),
        ]);
        if (signal.aborted || requestId !== refreshSeqRef.current) return;
        setRun(runData);
        setNodes(nodeList);
        setEdges(edgeList);
        setCaseItems(caseList);
        setSnapshots(snapshotList);
        setRunApprovals(approvals.filter((approval) => approval.run_id === runId));
        setChains(Array.isArray(chainList) ? chainList : []);
        setRunFindings(Array.isArray(findingList) ? findingList : []);
        setReport(pickReportFromCaseItems(caseList));
        setLoadError('');
      } catch (err) {
        if (signal.aborted || requestId !== refreshSeqRef.current) return;
        setLoadError(errorMessage(err));
      } finally {
        if (requestId === refreshSeqRef.current) {
          if (refreshControllerRef.current === controller) refreshControllerRef.current = null;
          loadingRef.current = false;
          setLoading(false);
        }
      }
    },
    [runId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const sync = () => {
      const fromQuery = queryParam('chain').trim();
      setSelectedChainId(fromQuery === '' ? null : fromQuery);
    };
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, [ready, token, runId]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      refreshControllerRef.current?.abort();
      refreshControllerRef.current = null;
      refreshSeqRef.current += 1;
      setRun(null);
      setNodes([]);
      setEdges([]);
      setCaseItems([]);
      setSnapshots([]);
      setReport(null);
      setRunApprovals([]);
      setChains([]);
      setRunFindings([]);
      setSelectedChainId(null);
      setEvents([]);
      loadingRef.current = false;
      setLoading(false);
      setLoadError('');
      setLiveError('');
      setControlAction(null);
      setConfirmStopOpen(false);
      setSelectedNodeId(null);
      setEventKindFilter('all');
      lastSeqRef.current = 0;
      return;
    }
    lastSeqRef.current = 0;
    setEvents([]);
    setLiveError('');
    setLiveState('connecting');
    setSelectedNodeId(null);
    setEventKindFilter('all');
    void loadAll(true);
    return () => {
      refreshControllerRef.current?.abort();
      refreshControllerRef.current = null;
      refreshSeqRef.current += 1;
    };
  }, [ready, token, loadAll]);

  // Run events SSE: collect the latest events for the timeline and trigger a
  // debounced refresh of the run snapshot, nodes, case items, approvals and
  // report. subscribeSSE handles reconnect backoff with Last-Event-ID /
  // after_seq using the cursor it tracks internally; lastSeqRef keeps the
  // starting cursor when this effect re-subscribes for a new run.
  useEffect(() => {
    if (!ready || !token) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const subscription = subscribeSSE(apiPaths.runEvents(runId), {
      afterSeq: lastSeqRef.current,
      onOpen: () => {
        if (cancelled) return;
        setLiveError('');
        setLiveState('live');
      },
      onReconnect: () => {
        if (!cancelled) setLiveState('reconnecting');
      },
      onEvent: (data, id) => {
        if (cancelled) return;
        setLiveError('');
        let parsed: EventRecord | null = null;
        try {
          const candidate = JSON.parse(data) as EventRecord;
          if (candidate && typeof candidate.seq === 'number') {
            parsed = candidate;
          }
        } catch {
          // Ignore malformed event payloads; still advance a numeric id cursor.
        }
        if (parsed) {
          const record = parsed;
          lastSeqRef.current = Math.max(lastSeqRef.current, record.seq);
          setEvents((previous) => {
            const next = previous.filter((item) => item.seq !== record.seq);
            next.push(record);
            next.sort((a, b) => a.seq - b.seq);
            return next.slice(-50);
          });
        } else if (id !== undefined) {
          const numeric = Number(id);
          if (Number.isFinite(numeric)) {
            lastSeqRef.current = Math.max(lastSeqRef.current, numeric);
          }
        }
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          timer = null;
          if (!cancelled) {
            void loadAll(false);
          }
        }, 400);
      },
      onError: (err) => {
        if (cancelled) return;
        setLiveError(err.message);
        setLiveState('error');
      },
    });
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      subscription.close();
    };
  }, [ready, token, runId, loadAll]);

  async function controlRun(action: 'pause' | 'resume' | 'stop') {
    setControlAction(action);
    try {
      const updated =
        action === 'pause'
          ? await pauseRun(runId)
          : action === 'resume'
            ? await resumeRun(runId)
            : await stopRun(runId);
      setRun(updated);
      toast({
        title: t(
          action === 'pause'
            ? 'pauseRequested'
            : action === 'resume'
              ? 'resumeRequested'
              : 'stopRequested',
        ),
        tone: 'success',
      });
      void loadAll(false);
    } catch (err) {
      toast({title: t('actionError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setControlAction(null);
      setConfirmStopOpen(false);
    }
  }

  const selectedNode = useMemo(
    () => nodes.find((node) => node.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId],
  );
  const safeChains = useMemo(
    () =>
      safeChainsForScope(chains, runFindings, {
        engagementId: run?.engagement_id ?? '',
        runId,
      }),
    [chains, runFindings, run?.engagement_id, runId],
  );
  const selectedChain = useMemo(
    () => safeChains.find((chain) => chain.id === selectedChainId) ?? null,
    [safeChains, selectedChainId],
  );

  function selectChain(chainId: string | null) {
    setSelectedChainId(chainId);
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
  const caseGroups = useMemo(() => groupCaseItems(caseItems), [caseItems]);
  const sortedSnapshots = useMemo(
    () => [...snapshots].sort((a, b) => b.seq - a.seq),
    [snapshots],
  );
  const eventKinds = useMemo(
    () => Array.from(new Set(events.map((event) => event.kind))).sort(),
    [events],
  );
  const filteredEvents = useMemo(
    () => (eventKindFilter === 'all' ? events : events.filter((event) => event.kind === eventKindFilter)),
    [events, eventKindFilter],
  );

  const currentStatus = run?.status ?? '';
  const isTerminal =
    currentStatus === 'completed' || currentStatus === 'stopped' || currentStatus === 'failed';
  const canPause =
    !!run &&
    !isTerminal &&
    (currentStatus === 'queued' || currentStatus === 'running') &&
    !run.pause_requested &&
    !run.stop_requested;
  const canResume =
    !!run &&
    !isTerminal &&
    !run.stop_requested &&
    (currentStatus === 'paused' || currentStatus === 'pausing' || run.pause_requested);
  const canStop = !!run && !isTerminal && !run.stop_requested;
  const controlsBusy = controlAction !== null || loading;
  const reportContent = report ? reportFields(report) : null;

  if (!ready) {
    return <RunSkeleton label={t('runLoading')} />;
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  if (loading && !run) {
    return <RunSkeleton label={t('runLoading')} />;
  }

  if (loadError && !run) {
    return (
      <ErrorState
        title={t('runErrorTitle')}
        message={loadError}
        onRetry={() => {
          void loadAll(true);
        }}
        retryLabel={t('retry')}
      />
    );
  }

  if (!run) {
    return <EmptyState title={t('runEmpty')} />;
  }

  const liveTone: BadgeTone =
    liveState === 'live'
      ? 'success'
      : liveState === 'reconnecting'
        ? 'warning'
        : liveState === 'error'
          ? 'danger'
          : 'neutral';
  const liveLabel =
    liveState === 'live'
      ? t('timelineLive')
      : liveState === 'reconnecting'
        ? t('timelineReconnecting')
        : liveState === 'error'
          ? t('timelineDisconnected')
          : t('timelineConnecting');

  return (
    <div className="space-y-6">
      {loadError ? (
        <ErrorState
          title={t('runErrorTitle')}
          message={loadError}
          onRetry={() => {
            void loadAll(true);
          }}
          retryLabel={t('retry')}
          className="py-4"
        />
      ) : null}

      <div role="tablist" aria-label={t('runTabsLabel')} data-testid="run-tabs" className="flex flex-wrap gap-1 border-b border-border">
        {[
          ['overview', t('tabOverview')],
          ['graph', t('tabGraph')],
          ['activity', t('tabActivity')],
          ['findings', t('tabFindings')],
          ['approvals', t('tabApprovals')],
          ['report', t('tabReport')],
        ].map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            id={`run-tab-button-${key}`}
            aria-selected={runTab === key}
            aria-controls={`run-tab-${key}`}
            data-testid={`run-tab-${key}`}
            onClick={() => {
              setRunTab(key);
              window.setTimeout(() => {
                const panel = document.getElementById(`run-tab-${key}`);
                if (panel) {
                  panel.scrollIntoView?.({block: 'start'});
                  panel.focus?.();
                }
              }, 0);
            }}
            className={
              runTab === key
                ? 'border-b-2 border-primary px-3 py-2 text-sm font-medium text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring'
                : 'border-b-2 border-transparent px-3 py-2 text-sm font-medium text-muted hover:text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring'
            }
          >
            {label}
          </button>
        ))}
      </div>

      <Card id="run-tab-overview" tabIndex={-1} data-run-panel="overview">
        <CardHeader>
          <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <CardTitle className="text-lg">{t('runHeading')}</CardTitle>
                <Badge tone={statusTone(run.status)}>{statusText(run.status)}</Badge>
                {run.pause_requested ? (
                  <Badge tone="warning">{t('pausePending')}</Badge>
                ) : null}
                {run.stop_requested ? (
                  <Badge tone="warning">{t('stopPending')}</Badge>
                ) : null}
              </div>
              <p className="break-all font-mono text-xs text-muted">
                {t('runId')}: {run.id}
              </p>
              <p className="whitespace-pre-wrap break-words text-sm text-text">{run.goal || '—'}</p>
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                loading={loading}
                onClick={() => {
                  void loadAll(true);
                }}
              >
                {t('refresh')}
              </Button>
              <Button
                size="sm"
                loading={controlAction === 'pause'}
                disabled={!canPause || controlsBusy}
                title={!canPause ? t('pauseUnavailable') : undefined}
                onClick={() => {
                  void controlRun('pause');
                }}
              >
                {t('pause')}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                loading={controlAction === 'resume'}
                disabled={!canResume || controlsBusy}
                title={!canResume ? t('resumeUnavailable') : undefined}
                onClick={() => {
                  void controlRun('resume');
                }}
              >
                {t('resume')}
              </Button>
              <Button
                variant="danger"
                size="sm"
                loading={controlAction === 'stop'}
                disabled={!canStop || controlsBusy}
                title={!canStop ? t('stopUnavailable') : undefined}
                onClick={() => setConfirmStopOpen(true)}
              >
                {t('stop')}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {run.error ? (
            <p
              role="alert"
              className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
            >
              <span className="font-medium">{t('runErrorLabel')}: </span>
              <span className="break-words">{run.error}</span>
            </p>
          ) : null}
          <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2 xl:grid-cols-3">
            <DetailItem label={t('engagementId')}>
              {run.engagement_id ? (
                <Link
                  href={{pathname: '/engagements', query: {id: run.engagement_id}}}
                  className="break-all font-mono text-xs text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {run.engagement_id}
                </Link>
              ) : (
                '—'
              )}
            </DetailItem>
            <DetailItem label={t('origin')}>{originLabel(run.origin)}</DetailItem>
            <DetailItem label={t('budgetTokens')}>
              {formatTokens(run.budget_tokens, locale)}
            </DetailItem>
            <DetailItem label={t('createdAt')}>{dateText(run.created_at)}</DetailItem>
            <DetailItem label={t('startedAt')}>{dateText(run.started_at)}</DetailItem>
            <DetailItem label={t('endedAt')}>{dateText(run.ended_at)}</DetailItem>
          </dl>
        </CardContent>
      </Card>

      <RunWorkersPanel runId={runId} active={!isTerminal} />

      <Card id="run-tab-graph" tabIndex={-1} data-run-panel="graph">
        <CardHeader>
          <CardTitle>{t('graphTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <div
            className={
              selectedNode
                ? 'grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem] xl:items-start'
                : undefined
            }
          >
            <p role="status" className="sr-only">
              {selectedNode
                ? t('nodeInspectorAnnouncement', {
                    title: selectedNode.title || t('nodeUntitled'),
                  })
                : ''}
            </p>
            <GraphView
              nodes={nodes}
              edges={edges}
              selectedNodeId={selectedNodeId}
              onSelectNode={(nodeId) => setSelectedNodeId(nodeId)}
            />
            {selectedNode ? (
              <aside
                aria-label={t('nodeInspector')}
                className="min-w-0 space-y-3 rounded-none border border-border bg-surface-2/60 p-4"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                      {t('nodeInspector')}
                    </h3>
                    <p className="mt-1 break-words text-sm font-semibold text-text">
                      {selectedNode.title || t('nodeUntitled')}
                    </p>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setSelectedNodeId(null)}
                    aria-label={t('close')}
                  >
                    {t('close')}
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={statusTone(selectedNode.status)}>
                    {nodeStatusText(selectedNode.status)}
                  </Badge>
                  <Badge tone="neutral">{nodeTypeText(selectedNode.type)}</Badge>
                </div>
                <dl className="grid gap-x-4 gap-y-2 text-xs sm:grid-cols-2">
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('nodeRole')}
                    </dt>
                    <dd className="break-words text-text">
                      {selectedNode.agent_role ? roleText(selectedNode.agent_role) : '—'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('nodeAttempts')}
                    </dt>
                    <dd className="text-text">{selectedNode.attempts}</dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('nodeUpdated')}
                    </dt>
                    <dd className="break-words text-text">{dateText(selectedNode.updated_at)}</dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('nodeCreated')}
                    </dt>
                    <dd className="break-words text-text">{dateText(selectedNode.created_at)}</dd>
                  </div>
                  <div className="min-w-0 sm:col-span-2">
                    <dt className="font-medium uppercase tracking-wide text-muted">{t('nodeId')}</dt>
                    <dd className="break-all font-mono text-text">{selectedNode.id}</dd>
                  </div>
                </dl>
                {mode === 'advanced' ? (
                  <>
                    <div>
                      <div className="text-xs font-medium uppercase tracking-wide text-muted">
                        {t('nodeInput')}
                      </div>
                      <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface p-2.5 font-mono text-xs text-text">
                        {prettyJSON(selectedNode.input_json) || '—'}
                      </pre>
                    </div>
                    <div>
                      <div className="text-xs font-medium uppercase tracking-wide text-muted">
                        {t('nodeOutput')}
                      </div>
                      <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface p-2.5 font-mono text-xs text-text">
                        {prettyJSON(selectedNode.output_json) || '—'}
                      </pre>
                    </div>
                  </>
                ) : null}
              </aside>
            ) : null}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('attackTitle')}</CardTitle>
          <p className="text-sm text-muted">{t('attackSubtitle')}</p>
          {run?.engagement_id ? (
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Link
                href={{
                  pathname: '/sessions',
                  query: {engagement_id: run.engagement_id, run_id: runId},
                }}
                className="text-xs font-medium text-primary hover:underline"
              >
                {t('openSessionsC2')}
              </Link>
              <Link
                href={{
                  pathname: '/cloud',
                  query: {engagement_id: run.engagement_id, run_id: runId},
                }}
                className="text-xs font-medium text-primary hover:underline"
              >
                {t('openCloudResources')}
              </Link>
            </div>
          ) : null}
        </CardHeader>
        <CardContent>
          <AttackTimeline runId={runId} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('nodesTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          {nodes.length === 0 ? (
            <EmptyState title={t('nodesEmpty')} className="py-6" />
          ) : (
            <div className="grid gap-3 md:grid-cols-2">
              {nodes.map((node) => (
                <article
                  key={node.id}
                  className="space-y-2 rounded-none border border-border bg-surface p-3 shadow-none"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={statusTone(node.status)}>{nodeStatusText(node.status)}</Badge>
                    <Badge tone="neutral">{nodeTypeText(node.type)}</Badge>
                    <strong className="min-w-0 break-words text-sm font-semibold text-text">
                      {node.title || t('nodeUntitled')}
                    </strong>
                  </div>
                  <p className="text-xs text-muted">
                    {node.agent_role ? roleText(node.agent_role) : '—'} · {t('nodeAttempts')}:{' '}
                    {node.attempts}
                  </p>
                  <p className="break-all font-mono text-[11px] text-muted">
                    {t('id')}: {node.id} · {t('nodeUpdated')}: {dateText(node.updated_at)}
                  </p>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="-ml-2"
                    onClick={() => setSelectedNodeId(node.id)}
                  >
                    {t('nodeInspector')}
                  </Button>
                  <details>
                    <summary className="cursor-pointer text-xs font-medium text-text">
                      {t('nodeDetails')}
                    </summary>
                    <div className="mt-2 space-y-2">
                      <div>
                        <div className="text-xs font-medium uppercase tracking-wide text-muted">
                          {t('nodeInput')}
                        </div>
                        <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                          {prettyJSON(node.input_json) || '—'}
                        </pre>
                      </div>
                      <div>
                        <div className="text-xs font-medium uppercase tracking-wide text-muted">
                          {t('nodeOutput')}
                        </div>
                        <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                          {prettyJSON(node.output_json) || '—'}
                        </pre>
                      </div>
                    </div>
                  </details>
                </article>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card id="run-tab-activity" tabIndex={-1} data-run-panel="activity">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle>{t('timelineTitle')}</CardTitle>
              <Badge tone={liveTone}>{liveLabel}</Badge>
            </div>
            <div className="flex items-center gap-2">
              <label htmlFor="timeline-kind-filter" className="text-xs font-medium text-muted">
                {t('timelineFilterKind')}
              </label>
              <Select
                id="timeline-kind-filter"
                value={eventKindFilter}
                onChange={(event) => setEventKindFilter(event.target.value)}
                className="h-8 w-auto py-0 text-xs"
              >
                <option value="all">{t('timelineAllKinds')}</option>
                {eventKinds.map((kind) => (
                  <option key={kind} value={kind}>
                    {eventKindText(kind)}
                  </option>
                ))}
              </Select>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {liveError ? (
            <p className="text-xs text-warning">
              {t('liveErrorPrefix')}: {liveError}
            </p>
          ) : null}
          {events.length === 0 ? (
            <EmptyState title={t('timelineEmpty')} className="py-6" />
          ) : (
            <>
              <p className="text-xs text-muted">{t('timelineHint')}</p>
              {filteredEvents.length === 0 ? (
                <EmptyState title={t('timelineEmpty')} className="py-6" />
              ) : (
                <ul className="space-y-2">
                  {[...filteredEvents].reverse().map((event) => {
                    const payload = prettyJSON(event.payload_json);
                    return (
                      <li
                        key={event.seq}
                        className="space-y-1.5 rounded-none border border-border bg-surface p-3"
                      >
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-mono text-muted">#{event.seq}</span>
                          <Badge tone="neutral">{eventKindText(event.kind)}</Badge>
                          <span className="text-muted">
                            {event.actor_type ? actorText(event.actor_type) : '—'}
                            {event.actor_id ? `:${event.actor_id}` : ''}
                          </span>
                          {event.node_id ? (
                            <span className="break-all font-mono text-muted">{event.node_id}</span>
                          ) : null}
                          <span className="text-muted">{dateText(event.ts)}</span>
                        </div>
                        {payload ? (
                          <>
                            <p className="break-words font-mono text-xs text-muted">
                              {truncateText(payload.replace(/\s+/g, ' '), 160)}
                            </p>
                            <details>
                              <summary className="cursor-pointer text-xs font-medium text-text">
                                {t('timelinePayload')}
                              </summary>
                              <pre className="mt-1 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                                {truncateText(payload, 4000)}
                              </pre>
                            </details>
                          </>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              )}
            </>
          )}
        </CardContent>
      </Card>

      <Card id="run-tab-findings" tabIndex={-1} data-run-panel="findings">
        <CardHeader>
          <CardTitle>{t('caseTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-5">
          {caseItems.length === 0 ? (
            <EmptyState title={t('caseEmpty')} className="py-6" />
          ) : (
            caseGroups.map((group) => (
              <section key={group.kind} className="space-y-2">
                <div className="flex items-center gap-2">
                  <Badge tone={CASE_KIND_TONES[group.kind] ?? 'neutral'}>
                    {kindText(group.kind)}
                  </Badge>
                  <span className="text-xs text-muted">{group.items.length}</span>
                </div>
                <div className="space-y-2">
                  {group.items.map((item) => (
                    <article
                      key={item.id}
                      className="space-y-2 rounded-none border border-border bg-surface p-3 shadow-none"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={trustTone(item.trust)}>{trustText(item.trust)}</Badge>
                        <Badge tone={statusTone(item.status)}>{caseStatusText(item.status)}</Badge>
                        <strong className="min-w-0 break-words text-sm font-semibold text-text">
                          {item.title || '—'}
                        </strong>
                      </div>
                      <p className="whitespace-pre-wrap break-words text-sm text-text">
                        {textValue(item.content_json, 600) || '—'}
                      </p>
                      <p className="text-xs text-muted">
                        {t('caseProvenance')}: {item.provenance_agent || '—'} ·{' '}
                        {item.provenance_node || '—'} · {item.provenance_source || '—'}
                      </p>
                      <p className="text-xs text-muted">
                        {t('caseUpdated')}: {dateText(item.updated_at)}
                      </p>
                    </article>
                  ))}
                </div>
              </section>
            ))
          )}
        </CardContent>
      </Card>

      <Card id="run-tab-approvals" tabIndex={-1} data-run-panel="approvals">
        <CardHeader>
          <CardTitle>{t('approvalsTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('approvalsSummaryHint')}</p>
        </CardHeader>
        <CardContent className="space-y-3">
          <ApprovalList
            approvals={runApprovals}
            readOnly
            showRunLink
            onDecided={() => loadAll(false)}
            emptyLabel={t('approvalsEmpty')}
          />
          <Link
            href={{pathname: '/approvals', query: run.engagement_id ? {engagement_id: run.engagement_id} : undefined}}
            data-testid="run-approvals-link"
            className="inline-flex items-center rounded-none border border-border bg-surface-2 px-3 py-1.5 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t('openApprovals')}
          </Link>
        </CardContent>
      </Card>

      <Card id="run-tab-report" tabIndex={-1} data-run-panel="report">
        <CardHeader>
          <CardTitle>{t('reportTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {report && reportContent ? (
            <>
              <div className="flex flex-wrap items-center gap-2">
                {report.status ? (
                  <Badge tone={statusTone(report.status)}>
                    {t('caseStatus')}: {caseStatusText(report.status)}
                  </Badge>
                ) : null}
                <Badge tone={trustTone(report.trust)}>
                  {t('caseTrust')}: {trustText(report.trust)}
                </Badge>
                <Badge tone="neutral">
                  {t('caseKind')}: {kindText(report.kind)}
                </Badge>
                <span className="text-xs text-muted">
                  {t('caseUpdated')}: {dateText(report.updated_at)}
                </span>
              </div>
              {reportContent.markdown && reportContent.summary ? (
                <p className="whitespace-pre-wrap break-words text-sm text-text">
                  {reportContent.summary}
                </p>
              ) : null}
              {reportContent.markdown ? (
                <div>
                  <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">
                    {t('reportPreview')}
                  </div>
                  <div className="max-h-[32rem] overflow-auto rounded-none border border-border bg-surface-2/40 p-4">
                    <SafeMarkdown markdown={reportContent.markdown} headingBase={3} />
                  </div>
                </div>
              ) : reportContent.summary ? (
                <div>
                  <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">
                    {t('reportPreview')}
                  </div>
                  <div className="rounded-none border border-border bg-surface-2/40 p-4">
                    <p className="whitespace-pre-wrap break-words text-sm text-text">
                      {reportContent.summary}
                    </p>
                  </div>
                </div>
              ) : (
                <p className="text-sm text-muted">—</p>
              )}
              <div className="rounded-none border border-border bg-surface p-4">
                <h3 className="text-sm font-semibold text-text">{t('tokenBudgetPanelTitle')}</h3>
                <dl className="mt-3 grid gap-x-6 gap-y-3 sm:grid-cols-2">
                  <DetailItem label={t('budgetTokens')}>
                    {formatTokens(run.budget_tokens, locale)}
                  </DetailItem>
                  <DetailItem label={t('checkpoint')}>
                    <span className="break-all font-mono text-xs">
                      {run.checkpoint_id || '—'}
                    </span>
                  </DetailItem>
                </dl>
                {mode === 'advanced' && prettyJSON(run.model_routing) ? (
                  <div className="mt-3">
                    <div className="text-xs font-medium uppercase tracking-wide text-muted">
                      {t('modelRouting')}
                    </div>
                    <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                      {prettyJSON(run.model_routing)}
                    </pre>
                  </div>
                ) : null}
                <p className="mt-2 text-xs text-muted">{t('tokenBudgetHint')}</p>
              </div>
            </>
          ) : (
            <EmptyState title={t('reportEmpty')} className="py-6" />
          )}
        </CardContent>
      </Card>

      {safeChains.length > 0 ? (
        <Card data-testid="run-chains-card">
          <CardHeader>
            <CardTitle>{tChains('title')}</CardTitle>
            <p className="text-sm text-muted">{tChains('subtitle')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <ChainList
              chains={safeChains}
              findings={runFindings}
              engagementId={run.engagement_id}
              runId={runId}
              selectedChainId={selectedChain?.id ?? null}
              onSelectChain={(chainId) => {
                selectChain(chainId === selectedChainId ? null : chainId);
              }}
              onChanged={() => loadAll(false)}
            />
            {selectedChain ? (
              <ChainGraph
                chain={selectedChain}
                findings={runFindings}
                engagementId={run.engagement_id}
                runId={runId}
              />
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('snapshotsTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          {sortedSnapshots.length === 0 ? (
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
                              {t('graphNodesLabel')}: {nodeCount}
                            </Badge>
                          ) : null}
                          {edgeCount !== null ? (
                            <Badge tone="neutral">
                              {t('graphEdgesLabel')}: {edgeCount}
                            </Badge>
                          ) : null}
                        </div>
                        <p className="break-all font-mono text-[11px] text-muted">
                          {t('id')}: {snapshot.id}
                          {snapshot.artifact_id ? ` · ${snapshot.artifact_id}` : ''} ·{' '}
                          {dateText(snapshot.created_at)}
                        </p>
                      </div>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() =>
                          downloadJSON(`run-${runId}-snapshot-${snapshot.seq}.json`, {
                            id: snapshot.id,
                            run_id: snapshot.run_id,
                            seq: snapshot.seq,
                            label: snapshot.label,
                            artifact_id: snapshot.artifact_id,
                            created_at: snapshot.created_at,
                            nodes: parseMaybeJSON(snapshot.nodes),
                            edges: parseMaybeJSON(snapshot.edges),
                          })
                        }
                      >
                        {t('snapshotsDownload')}
                      </Button>
                    </div>
                    <details>
                      <summary className="cursor-pointer text-xs font-medium text-text">
                        {t('snapshotsJson')}
                      </summary>
                      <pre className="mt-1 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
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

      <ConfirmDialog
        open={confirmStopOpen}
        title={t('confirmStopTitle')}
        description={t('confirmStop')}
        confirmLabel={t('stop')}
        cancelLabel={t('cancel')}
        loading={controlAction === 'stop'}
        onConfirm={() => {
          void controlRun('stop');
        }}
        onCancel={() => setConfirmStopOpen(false)}
      />
    </div>
  );
}
