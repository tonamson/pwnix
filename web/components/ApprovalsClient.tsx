'use client';

import {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import ApprovalList, {ApprovalProposalSummary} from '@/components/ApprovalList';
import {useUiMode} from '@/components/use-ui-mode';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Input,
  Pagination,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {pageWindow} from '@/lib/pageWindow.mjs';
import {approveApproval, clearApprovals, denyApproval, listApprovals} from '@/lib/api';
import {parseApprovalProposalAction} from '@/lib/m6Ui.mjs';
import {
  formatDateTimeLocal,
  humanizeEnum,
  severityTone,
  statusTone,
  truncate,
} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Approval, ApprovalStatus} from '@/lib/types';

const STATUSES: ApprovalStatus[] = ['pending', 'approved', 'denied', 'expired'];
const POLL_INTERVAL_MS = 12000;
const APPROVALS_PAGE_SIZE = 25;

type ApprovalsByStatus = Record<ApprovalStatus, Approval[]>;
type DecisionAction = 'approve' | 'deny';

export type ApprovalsClientProps = {
  embedded?: boolean;
  engagementId?: string;
  onDecided?: () => void | Promise<void>;
};

const APPROVAL_KIND_KEYS: Record<string, string> = {
  tool_invocation: 'kindToolInvocation',
  session_action: 'kindSessionAction',
  batch: 'kindBatch',
  phase: 'kindPhase',
  cloud_action: 'kindCloudAction',
  service_action: 'kindServiceAction',
  poc_replay: 'kindPocReplay',
  research_action: 'kindResearchAction',
  report_export: 'kindReportExport',
};

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQueryParam(name: string, value: string | null) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  if (value === null || value === '') params.delete(name);
  else params.set(name, value);
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function hasTimestamp(value: string | null | undefined): boolean {
  if (!value) return false;
  return !value.startsWith('0001-01-01') && !Number.isNaN(Date.parse(value));
}

function emptyByStatus(): ApprovalsByStatus {
  return {pending: [], approved: [], denied: [], expired: []};
}

function hasExpiry(value: string | null | undefined): boolean {
  if (!value) return false;
  return !value.startsWith('0001-01-01') && !Number.isNaN(Date.parse(value));
}

function formatRemaining(ms: number): string {
  const totalSeconds = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const pad = (value: number) => String(value).padStart(2, '0');
  return hours > 0
    ? `${hours}:${pad(minutes)}:${pad(seconds)}`
    : `${pad(minutes)}:${pad(seconds)}`;
}

const RISK_KEYS: Record<string, string> = {
  low: 'riskLow',
  medium: 'riskMedium',
  high: 'riskHigh',
  critical: 'riskCritical',
};

function ApprovalsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-12 w-72 max-w-full" />
      <Skeleton className="h-20" />
      <Skeleton className="h-32" />
      <Skeleton className="h-32" />
    </div>
  );
}

export default function ApprovalsClient({
  embedded = false,
  engagementId = '',
  onDecided,
}: ApprovalsClientProps = {}) {
  const t = useTranslations('Approvals');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();
  const [mode] = useUiMode();

  const [activeTab, setActiveTab] = useState<ApprovalStatus>('pending');
  const [page, setPage] = useState(1);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearBusy, setClearBusy] = useState(false);
  const [queryEngagementId, setQueryEngagementId] = useState('');
  const effectiveEngagementId = engagementId.trim() || queryEngagementId.trim();
  const [dataScope, setDataScope] = useState(effectiveEngagementId);
  const [byStatus, setByStatus] = useState<ApprovalsByStatus>(emptyByStatus);
  const [rawLoaded, setRawLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const [confirmAction, setConfirmAction] = useState<DecisionAction | null>(null);
  const [pendingAction, setPendingAction] = useState<{
    id: string;
    action: DecisionAction;
  } | null>(null);
  const [now, setNow] = useState(() => Date.now());

  const controllerRef = useRef<AbortController | null>(null);
  const seqRef = useRef(0);
  const loadedRef = useRef(false);
  const detailRef = useRef<HTMLElement | null>(null);
  const previousScopeRef = useRef(effectiveEngagementId);
  const scopeRef = useRef(effectiveEngagementId);
  scopeRef.current = effectiveEngagementId;

  const statusLabels: Record<string, string> = {
    pending: t('statusPending'),
    approved: t('statusApproved'),
    denied: t('statusDenied'),
    expired: t('statusExpired'),
  };
  const statusText = (status: string) => statusLabels[status] ?? humanizeEnum(status);
  const riskText = (risk: string) => {
    const key = RISK_KEYS[risk.trim().toLowerCase()];
    return key ? t(key) : humanizeEnum(risk);
  };
  const approvalKindText = (kind: string | undefined) => {
    const key = APPROVAL_KIND_KEYS[(kind ?? '').trim().toLowerCase()];
    return key ? t(key) : humanizeEnum(kind || 'tool_invocation');
  };

  useEffect(() => {
    const sync = () => {
      const id = queryParam('id');
      setSelectedId(id.trim() === '' ? null : id);
      setQueryEngagementId(queryParam('engagement_id'));
    };
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, []);

  const load = useCallback(
    async (showLoading: boolean) => {
      if (!token) return;
      const scope = effectiveEngagementId;
      if (scopeRef.current !== scope) return;
      controllerRef.current?.abort();
      const controller = new AbortController();
      controllerRef.current = controller;
      const requestId = seqRef.current + 1;
      seqRef.current = requestId;
      const {signal} = controller;
      const initial = showLoading || !loadedRef.current;
      if (initial) setLoading(true);
      else setRefreshing(true);
      const listOptions = {
        signal,
        engagementId: scope || undefined,
      };
      try {
        const pending = await listApprovals('pending', listOptions);
        if (signal.aborted || requestId !== seqRef.current || scopeRef.current !== scope) return;
        const [approved, denied, expired] = await Promise.all([
          listApprovals('approved', listOptions),
          listApprovals('denied', listOptions),
          listApprovals('expired', listOptions),
        ]);
        if (signal.aborted || requestId !== seqRef.current || scopeRef.current !== scope) return;
        setByStatus({pending, approved, denied, expired});
        setDataScope(scope);
        loadedRef.current = true;
        setRawLoaded(true);
        setError('');
      } catch (err) {
        if (signal.aborted || requestId !== seqRef.current || scopeRef.current !== scope) return;
        setSelectedId(null);
        updateQueryParam('id', null);
        setError(errorMessage(err));
      } finally {
        if (requestId === seqRef.current) {
          if (controllerRef.current === controller) controllerRef.current = null;
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [token, effectiveEngagementId],
  );

  useEffect(() => {
    if (previousScopeRef.current === effectiveEngagementId) return;
    const previousScope = previousScopeRef.current;
    previousScopeRef.current = effectiveEngagementId;
    controllerRef.current?.abort();
    controllerRef.current = null;
    seqRef.current += 1;
    loadedRef.current = false;
    setRawLoaded(false);
    setLoading(false);
    setRefreshing(false);
    setByStatus(emptyByStatus());
    setDataScope(effectiveEngagementId);
    setError('');
    if (previousScope !== '') {
      setSelectedId(null);
      updateQueryParam('id', null);
    }
    setReason('');
    setConfirmAction(null);
    setPendingAction(null);
  }, [effectiveEngagementId]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      controllerRef.current?.abort();
      controllerRef.current = null;
      seqRef.current += 1;
      loadedRef.current = false;
      setByStatus(emptyByStatus());
      setRawLoaded(false);
      setLoading(false);
      setRefreshing(false);
      setError('');
      setSelectedId(null);
      setReason('');
      setConfirmAction(null);
      setPendingAction(null);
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
    if (!ready || !token) return;
    const id = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      void load(false);
    }, POLL_INTERVAL_MS);
    return () => clearInterval(id);
  }, [ready, token, load]);

  // Reset to the first page when the tab or engagement scope changes; the render
  // clamps the page if the active list shrinks after an approval is decided.
  useEffect(() => {
    setPage(1);
  }, [activeTab, effectiveEngagementId]);

  const scopeMatches = dataScope === effectiveEngagementId;
  const loaded = rawLoaded && scopeMatches;
  const visibleError = scopeMatches ? error : '';
  const allApprovals = useMemo(
    () =>
      scopeMatches
        ? STATUSES.flatMap((status) => byStatus[status]).filter(
            (approval) =>
              !effectiveEngagementId ||
              !approval.engagement_id ||
              approval.engagement_id === effectiveEngagementId,
          )
        : [],
    [byStatus, scopeMatches, effectiveEngagementId],
  );
  const selected = useMemo(
    () => allApprovals.find((approval) => approval.id === selectedId) ?? null,
    [allApprovals, selectedId],
  );
  const proposalView = useMemo(
    () => (selected ? parseApprovalProposalAction(selected.proposed_action_json) : null),
    [selected],
  );
  const isGateway =
    !!proposalView?.valid &&
    (proposalView.networkMode ?? '').trim().toLowerCase() === 'gateway';
  const selectedExpiring =
    !!selected && selected.status === 'pending' && hasExpiry(selected.expires_at);

  useEffect(() => {
    if (!selectedExpiring) return;
    setNow(Date.now());
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [selectedExpiring, selected?.id, selected?.expires_at]);

  useEffect(() => {
    if (!selectedId) return;
    if (
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(max-width: 1023px)').matches
    ) {
      detailRef.current?.scrollIntoView({behavior: 'smooth', block: 'start'});
    }
  }, [selectedId]);

  useEffect(() => {
    if (!loaded || !selectedId) return;
    if (allApprovals.some((approval) => approval.id === selectedId)) return;
    setSelectedId(null);
    updateQueryParam('id', null);
  }, [loaded, selectedId, allApprovals]);

  const counts = useMemo(() => {
    const next: Record<ApprovalStatus, number> = {
      pending: 0,
      approved: 0,
      denied: 0,
      expired: 0,
    };
    if (!scopeMatches) return next;
    for (const status of STATUSES) next[status] = byStatus[status].length;
    return next;
  }, [byStatus, scopeMatches]);

  async function handleClear() {
    if (clearBusy || activeTab === 'pending') return;
    const scope = effectiveEngagementId;
    setClearBusy(true);
    try {
      const {deleted} = await clearApprovals(activeTab, scope);
      if (scopeRef.current !== scope) return;
      toast({title: t('clearDone', {count: deleted}), tone: 'success'});
      setSelectedId(null);
      updateQueryParam('id', null);
      setPage(1);
      void load(true);
    } catch (err) {
      if (scopeRef.current === scope) {
        toast({title: t('clearError'), description: errorMessage(err), tone: 'danger'});
      }
    } finally {
      setClearBusy(false);
      setConfirmClear(false);
    }
  }

  async function decide(action: DecisionAction) {
    if (!scopeMatches || !selected || pendingAction !== null) return;
    if (
      effectiveEngagementId &&
      selected.engagement_id &&
      selected.engagement_id !== effectiveEngagementId
    ) {
      return;
    }
    const scope = effectiveEngagementId;
    const id = selected.id;
    setPendingAction({id, action});
    try {
      const trimmedReason = reason.trim();
      if (action === 'approve') {
        await approveApproval(id, trimmedReason);
      } else {
        await denyApproval(id, trimmedReason);
      }
      if (scopeRef.current !== scope) return;
      toast({
        title: t(action === 'approve' ? 'approved' : 'denied'),
        tone: 'success',
      });
      setReason('');
      setSelectedId(null);
      updateQueryParam('id', null);
      if (onDecided) await onDecided();
      if (scopeRef.current !== scope) return;
      void load(false);
    } catch (err) {
      if (scopeRef.current === scope) {
        toast({
          title: t('decisionError'),
          description: errorMessage(err),
          tone: 'danger',
        });
      }
    } finally {
      if (scopeRef.current === scope) {
        setPendingAction(null);
        setConfirmAction(null);
      }
    }
  }

  async function copyHash(hash: string) {
    if (typeof navigator === 'undefined' || !navigator.clipboard) {
      toast({
        title: t('copyError'),
        description: t('clipboardUnavailable'),
        tone: 'danger',
      });
      return;
    }
    try {
      await navigator.clipboard.writeText(hash);
      toast({title: t('copied'), tone: 'success'});
    } catch (err) {
      toast({title: t('copyError'), description: errorMessage(err), tone: 'danger'});
    }
  }

  const header = embedded ? (
    <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
      <p className="text-sm text-muted">{t('subtitle')}</p>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={loading || refreshing}
          onClick={() => {
            void load(true);
          }}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </div>
  ) : (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={loading || refreshing}
          onClick={() => {
            void load(true);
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
        <ApprovalsSkeleton label={t('loading')} />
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

  if (visibleError && !loaded) {
    return (
      <div className="space-y-6">
        {header}
        <ErrorState
          title={t('loadError')}
          message={visibleError}
          onRetry={() => {
            void load(true);
          }}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  if (!loaded) {
    return (
      <div className="space-y-6">
        {header}
        <ApprovalsSkeleton label={t('loading')} />
      </div>
    );
  }

  const activeList = scopeMatches ? byStatus[activeTab] : [];
  const pageState = pageWindow(activeList.length, page, APPROVALS_PAGE_SIZE);
  const pagedList = activeList.slice(pageState.start, pageState.end);
  const remainingMs = selected ? Date.parse(selected.expires_at) - now : 0;
  const hasDecided = selected
    ? !!selected.decided_at && !selected.decided_at.startsWith('0001-01-01')
    : false;

  return (
    <div className="space-y-6">
      {header}

      <div
        className={
          selected
            ? 'grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(20rem,27rem)] lg:items-start'
            : undefined
        }
      >
        <Card className="min-w-0">
          <Tabs
            value={activeTab}
            onValueChange={(value) => {
              setActiveTab(value as ApprovalStatus);
              setSelectedId(null);
              updateQueryParam('id', null);
              setReason('');
              setConfirmAction(null);
            }}
          >
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <TabsList aria-label={t('statusFilter')}>
                  {STATUSES.map((status) => (
                    <TabsTrigger key={status} value={status}>
                      {statusText(status)}
                      {loaded ? (
                        <span className="ml-1 text-xs text-muted tabular-nums">
                          ({counts[status]})
                        </span>
                      ) : null}
                    </TabsTrigger>
                  ))}
                </TabsList>
                <div className="flex items-center gap-2">
                  {refreshing ? (
                    <span role="status" className="text-xs text-muted">
                      {t('loading')}
                    </span>
                  ) : null}
                  {loaded && activeTab !== 'pending' && counts[activeTab] > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setConfirmClear(true)}
                      disabled={clearBusy}
                    >
                      {t('clearAll')}
                    </Button>
                  ) : null}
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {visibleError ? (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
                >
                  <span className="min-w-0 break-words">{visibleError}</span>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      void load(true);
                    }}
                  >
                    {t('retry')}
                  </Button>
                </div>
              ) : null}
              <TabsContent value={activeTab} className="mt-0 space-y-4">
                {activeList.length === 0 ? (
                  <EmptyState
                    title={activeTab === 'pending' ? t('emptyPendingTitle') : t('empty')}
                    description={activeTab === 'pending' ? t('emptyPendingHint') : undefined}
                    className="py-8"
                  />
                ) : (
                  <>
                  <ApprovalList
                    approvals={pagedList}
                    selectable
                    selectedId={selectedId}
                    onSelect={(approval) => {
                      if (selectedId !== approval.id) {
                        setSelectedId(approval.id);
                        updateQueryParam('id', approval.id);
                        setReason('');
                        setConfirmAction(null);
                      }
                    }}
                    onDecided={async () => {
                      // A one-click approve from the list clears any open detail
                      // for that item and refreshes the queue.
                      setSelectedId(null);
                      updateQueryParam('id', null);
                      if (onDecided) await onDecided();
                      void load(false);
                    }}
                    showRunLink
                  />
                  {activeList.length > APPROVALS_PAGE_SIZE ? (
                    <Pagination
                      page={pageState.page}
                      pageSize={APPROVALS_PAGE_SIZE}
                      total={activeList.length}
                      onPageChange={setPage}
                      className="pt-2"
                    />
                  ) : null}
                  </>
                )}
              </TabsContent>
            </CardContent>
          </Tabs>
        </Card>

        {selected ? (
          <aside
            ref={detailRef}
            aria-label={t('detailTitle')}
            className="min-w-0 space-y-4 rounded-none border border-border bg-surface p-4 shadow-none lg:sticky lg:top-20"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0 space-y-1">
                <h2 className="text-base font-semibold text-text">{t('detailTitle')}</h2>
                <p className="break-words text-sm font-medium text-text">
                  {selected.description || '—'}
                </p>
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSelectedId(null);
                  updateQueryParam('id', null);
                  setReason('');
                  setConfirmAction(null);
                }}
              >
                {t('close')}
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={severityTone(selected.risk)}>
                {t('risk')}: {riskText(selected.risk)}
              </Badge>
              <Badge tone={statusTone(selected.status)}>
                {t('status')}: {statusText(selected.status)}
              </Badge>
            </div>

            {selected.status === 'pending' ? (
              <p
                data-testid="approval-detail-expiry"
                className={
                  !hasExpiry(selected.expires_at)
                    ? 'text-xs font-medium text-muted'
                    : remainingMs > 0
                      ? 'text-xs font-medium text-warning'
                      : 'text-xs font-medium text-danger'
                }
              >
                {!hasExpiry(selected.expires_at)
                  ? t('noExpiry')
                  : remainingMs > 0
                    ? t('expiresIn', {time: formatRemaining(remainingMs)})
                    : t('expiredCountdown')}
              </p>
            ) : null}

            {proposalView &&
            (!proposalView.valid || proposalView.tool || isGateway) ? (
              <section className="space-y-2">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('proposedAction')}
                </div>
                {proposalView.valid ? (
                  <>
                    {proposalView.tool ? (
                      <p className="break-words text-sm text-text">
                        {t('toolLabel')}:{' '}
                        <code className="break-all font-mono text-text">{proposalView.tool}</code>
                      </p>
                    ) : null}
                    {isGateway ? (
                      <p
                        role="note"
                        data-testid="approval-gateway-warning"
                        className="rounded-none border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning"
                      >
                        {t('gatewayWarning')}
                      </p>
                    ) : null}
                  </>
                ) : (
                  <p className="text-xs text-muted">
                    {proposalView.rawText ? t('proposedActionMalformed') : t('proposedActionEmpty')}
                  </p>
                )}
              </section>
            ) : null}

            {selected.status === 'pending' ? (
              <div className="space-y-3 rounded-none border border-border bg-surface-2/40 p-3">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('decisionTitle')}
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="approval-decision-reason"
                    className="block text-xs font-medium text-muted"
                  >
                    {t('reasonExisting')}
                  </label>
                  <Input
                    id="approval-decision-reason"
                    value={reason}
                    onChange={(event) => setReason(event.target.value)}
                    placeholder={t('reasonPlaceholder')}
                    disabled={pendingAction !== null}
                  />
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    data-testid="approval-approve"
                    disabled={pendingAction !== null}
                    loading={pendingAction?.action === 'approve'}
                    onClick={() => void decide('approve')}
                  >
                    {t('approve')}
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    data-testid="approval-deny"
                    disabled={pendingAction !== null}
                    loading={pendingAction?.action === 'deny'}
                    onClick={() => setConfirmAction('deny')}
                  >
                    {t('deny')}
                  </Button>
                </div>
              </div>
            ) : (
              <div className="rounded-none border border-border bg-surface-2/40 p-3">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('reason')}
                </div>
                <p className="mt-1 whitespace-pre-wrap break-words text-sm text-text">
                  {selected.reason || '—'}
                </p>
              </div>
            )}

            <details
              open={mode === 'advanced'}
              className="rounded-none border border-border bg-surface-2/40"
            >
              <summary className="cursor-pointer select-none px-3 py-2 text-xs font-medium uppercase tracking-wide text-muted">
                {t('technicalDetails')}
              </summary>
              <div className="space-y-4 px-3 pb-3">
                <dl className="grid gap-x-4 gap-y-2 text-xs">
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">{t('approvalId')}</dt>
                    <dd
                      data-testid="approval-detail-id"
                      className="mt-0.5 break-all font-mono text-text"
                    >
                      {selected.approval_id || selected.id || '—'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">{t('approvalKind')}</dt>
                    <dd
                      data-testid="approval-detail-kind"
                      className="mt-0.5 break-words text-text"
                    >
                      {approvalKindText(selected.approval_kind || 'tool_invocation')}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('requiredClasses')}
                    </dt>
                    <dd
                      data-testid="approval-detail-required-classes"
                      className="mt-0.5 break-words text-text"
                    >
                      {(selected.required_classes ?? []).length > 0
                        ? (selected.required_classes ?? []).join(', ')
                        : '—'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">{t('run')}</dt>
                    <dd className="mt-0.5 break-all font-mono text-text">
                      {selected.run_id ? (
                        <Link
                          href={{pathname: '/runs', query: {id: selected.run_id}}}
                          className="text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          {selected.run_id}
                        </Link>
                      ) : (
                        '—'
                      )}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">{t('node')}</dt>
                    <dd className="mt-0.5 break-all font-mono text-text">
                      {selected.node_id || '—'}
                    </dd>
                  </div>
                  {selected.session_id ? (
                    <div className="min-w-0">
                      <dt className="font-medium uppercase tracking-wide text-muted">
                        {t('sessionId')}
                      </dt>
                      <dd
                        data-testid="approval-detail-session"
                        className="mt-0.5 break-all font-mono text-text"
                      >
                        {selected.session_id}
                      </dd>
                    </div>
                  ) : null}
                  {selected.session_action_id ? (
                    <div className="min-w-0">
                      <dt className="font-medium uppercase tracking-wide text-muted">
                        {t('sessionActionId')}
                      </dt>
                      <dd
                        data-testid="approval-detail-session-action"
                        className="mt-0.5 break-all font-mono text-text"
                      >
                        {selected.session_action_id}
                      </dd>
                    </div>
                  ) : null}
                  {selected.tool_invocation_id ? (
                    <div className="min-w-0">
                      <dt className="font-medium uppercase tracking-wide text-muted">
                        {t('toolInvocation')}
                      </dt>
                      <dd className="mt-0.5 break-all font-mono text-text">
                        {selected.tool_invocation_id}
                      </dd>
                    </div>
                  ) : null}
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('requestedAt')}
                    </dt>
                    <dd className="mt-0.5 break-words text-text">
                      {formatDateTimeLocal(selected.requested_at, locale)}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('expiresAt')}
                    </dt>
                    <dd className="mt-0.5 break-words text-text">
                      {formatDateTimeLocal(selected.expires_at, locale)}
                    </dd>
                  </div>
                  {hasDecided ? (
                    <div className="min-w-0">
                      <dt className="font-medium uppercase tracking-wide text-muted">
                        {t('decidedAt')}
                      </dt>
                      <dd className="mt-0.5 break-words text-text">
                        {formatDateTimeLocal(selected.decided_at, locale)}
                      </dd>
                    </div>
                  ) : null}
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('consumedAt')}
                    </dt>
                    <dd
                      data-testid="approval-detail-consumed-at"
                      className="mt-0.5 break-words text-text"
                    >
                      {hasTimestamp(selected.consumed_at)
                        ? formatDateTimeLocal(selected.consumed_at, locale)
                        : t('notConsumed')}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="font-medium uppercase tracking-wide text-muted">
                      {t('consumedRef')}
                    </dt>
                    <dd
                      data-testid="approval-detail-consumed-ref"
                      className="mt-0.5 break-all font-mono text-text"
                    >
                      {selected.consumed_ref || '—'}
                    </dd>
                  </div>
                </dl>

                {selected.approval_hash || selected.invocation_hash ? (
                  <div className="space-y-1">
                    <div className="text-xs font-medium uppercase tracking-wide text-muted">
                      {selected.approval_hash ? t('approvalHash') : t('invocationHash')}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <code
                        data-testid="approval-detail-hash"
                        title={selected.approval_hash || selected.invocation_hash}
                        className="break-all rounded-none border border-border bg-surface-2 px-2 py-1 font-mono text-xs text-text"
                      >
                        {truncate(selected.approval_hash || selected.invocation_hash, 24)}
                      </code>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => {
                          void copyHash(selected.approval_hash || selected.invocation_hash);
                        }}
                      >
                        {t('copy')}
                      </Button>
                    </div>
                  </div>
                ) : null}

                <div>
                  <ApprovalProposalSummary approval={selected} />
                </div>
              </div>
            </details>
          </aside>
        ) : null}
      </div>

      <ConfirmDialog
        open={confirmAction !== null}
        title={
          confirmAction === 'deny'
            ? t('confirmDenyTitle')
            : t('confirmApproveTitle')
        }
        description={
          confirmAction === 'deny' ? t('confirmDeny') : t('confirmApprove')
        }
        confirmLabel={confirmAction === 'deny' ? t('deny') : t('approve')}
        cancelLabel={t('cancel')}
        tone={confirmAction === 'deny' ? 'danger' : 'primary'}
        loading={pendingAction !== null}
        onConfirm={() => {
          if (confirmAction) void decide(confirmAction);
        }}
        onCancel={() => {
          if (pendingAction === null) setConfirmAction(null);
        }}
      />

      <ConfirmDialog
        open={confirmClear}
        title={t('confirmClearTitle')}
        description={t('confirmClear', {
          count: counts[activeTab],
          status: statusText(activeTab),
        })}
        confirmLabel={t('clearAll')}
        cancelLabel={t('cancel')}
        tone="danger"
        loading={clearBusy}
        onConfirm={() => void handleClear()}
        onCancel={() => {
          if (!clearBusy) setConfirmClear(false);
        }}
      />
    </div>
  );
}
