'use client';

import {useCallback, useEffect, useState, type FormEvent} from 'react';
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
  Input,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ImpactScorecard from '@/components/ImpactScorecard';
import {StepUpNotice} from '@/components/ResearchShared';
import {
  ApiError,
  getEngagementImpactGoals,
  getImpactCampaign,
  getImpactCampaignScorecard,
  listEngagements,
  listImpactCampaignIterations,
  listRunsByEngagement,
  startImpactCampaign,
  stopImpactCampaign,
} from '@/lib/api';
import {formatDateTimeLocal, formatNumber, humanizeEnum} from '@/lib/format';
import {
  formatImpactDurationMs,
  formatImpactPercent,
  impactAlertKind,
  impactBudgetPercent,
  impactGoalKey,
  impactStatusKey,
  impactStatusTone,
  impactStopReasonKey,
  impactStopReasonTone,
  normalizeImpactReasonInput,
} from '@/lib/impactUi.mjs';
import {sanitizeErrorText} from '@/lib/notificationsUi.mjs';
import {errorMessage} from '@/lib/run';
import {stepUpFromError} from '@/lib/servicesCloudUi.mjs';
import {useToken} from '@/lib/token';
import type {
  Engagement,
  ImpactBudgetConfig,
  ImpactCampaignStartInput,
  ImpactCampaignStatus,
  ImpactGoalsResponse,
  ImpactIteration,
  ImpactIterationsResponse,
  ImpactScorecardResponse,
  Run,
} from '@/lib/types';

const ITERATION_PAGE_SIZE = 25;

const GAP_REASON_KEYS: Record<string, string> = {
  impact_goal_missing: 'gapReasonMissing',
  impact_goal_unproven: 'gapReasonUnproven',
  impact_goal_skipped: 'gapReasonSkipped',
  impact_goal_capability_skip_unwaived: 'gapReasonSkipped',
  impact_goal_open: 'gapReasonOpen',
};

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateImpactQuery(updates: Record<string, string | null>) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  for (const key of Object.keys(updates)) {
    const value = updates[key];
    if (value === null || value === '') params.delete(key);
    else params.set(key, value);
  }
  // Never persist approval IDs/hashes/tokens or raw evidence in the URL.
  params.delete('approval_id');
  params.delete('approval_hash');
  params.delete('token');
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function isUnauthorized(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

type BudgetDraft = {
  maxIterations: string;
  maxActions: string;
  maxNoProgress: string;
  maxWallClock: string;
  maxTokens: string;
};

const EMPTY_BUDGET: BudgetDraft = {
  maxIterations: '',
  maxActions: '',
  maxNoProgress: '',
  maxWallClock: '',
  maxTokens: '',
};

function budgetDraftFromConfig(config: Partial<ImpactBudgetConfig>): BudgetDraft {
  const value = (raw: unknown) =>
    typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? String(raw) : '';
  return {
    maxIterations: value(config.max_iterations),
    maxActions: value(config.max_actions),
    maxNoProgress: value(config.max_no_progress),
    maxWallClock: value(config.max_wall_clock_seconds),
    maxTokens: value(config.max_tokens),
  };
}

function buildBudget(
  draft: BudgetDraft,
  restored?: ImpactBudgetConfig | null,
): {ok: true; budget?: Partial<ImpactBudgetConfig>} | {ok: false} {
  const entries: Array<[keyof BudgetDraft, keyof ImpactBudgetConfig]> = [
    ['maxIterations', 'max_iterations'],
    ['maxActions', 'max_actions'],
    ['maxNoProgress', 'max_no_progress'],
    ['maxWallClock', 'max_wall_clock_seconds'],
    ['maxTokens', 'max_tokens'],
  ];
  const budget: Partial<ImpactBudgetConfig> = restored ? {...restored} : {};
  for (const [draftKey, field] of entries) {
    const raw = draft[draftKey].trim();
    if (raw === '') {
      delete budget[field];
      continue;
    }
    if (!/^[0-9]+$/.test(raw)) return {ok: false};
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value <= 0) return {ok: false};
    budget[field] = value;
  }
  return Object.keys(budget).length === 0 ? {ok: true} : {ok: true, budget};
}

export default function ImpactCampaignClient() {
  const t = useTranslations('Impact');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [reloadTick, setReloadTick] = useState(0);
  const [campaignReloadTick, setCampaignReloadTick] = useState(0);
  const [unauthorized, setUnauthorized] = useState(false);

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [engagementId, setEngagementId] = useState('');

  const [runs, setRuns] = useState<Run[]>([]);
  const [runsLoading, setRunsLoading] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [runId, setRunId] = useState('');

  const [goalsResp, setGoalsResp] = useState<ImpactGoalsResponse | null>(null);
  const [goalsLoading, setGoalsLoading] = useState(false);
  const [goalsError, setGoalsError] = useState('');
  const [selectedGoals, setSelectedGoals] = useState<string[]>([]);
  const [confirmGoals, setConfirmGoals] = useState(false);

  const [budgetDraft, setBudgetDraft] = useState<BudgetDraft>(EMPTY_BUDGET);
  const [restoredBudgetConfig, setRestoredBudgetConfig] = useState<ImpactBudgetConfig | null>(null);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState('');
  const [stepUpError, setStepUpError] = useState<unknown>(null);
  const [stepUpApprovalId, setStepUpApprovalId] = useState('');
  const [stepUpApprovalHash, setStepUpApprovalHash] = useState('');
  const [actionApprovalId, setActionApprovalId] = useState('');
  const [actionApprovalHash, setActionApprovalHash] = useState('');

  const [campaignId, setCampaignId] = useState<string | null>(null);
  const [campaign, setCampaign] = useState<ImpactCampaignStatus | null>(null);
  const [scorecard, setScorecard] = useState<ImpactScorecardResponse | null>(null);
  const [iterations, setIterations] = useState<ImpactIteration[]>([]);
  const [iterationsPagination, setIterationsPagination] =
    useState<ImpactIterationsResponse['pagination'] | null>(null);
  const [campaignLoading, setCampaignLoading] = useState(false);
  const [campaignError, setCampaignError] = useState('');
  const [iterationsLoading, setIterationsLoading] = useState(false);
  const [iterationsError, setIterationsError] = useState('');

  const [stopDialogOpen, setStopDialogOpen] = useState(false);
  const [stopReason, setStopReason] = useState('');
  const [stopping, setStopping] = useState(false);
  const [stopError, setStopError] = useState('');

  const authMissing = ready && !token;

  useEffect(() => {
    const qEngagement = queryParam('engagement').trim();
    const qCampaign = queryParam('campaign').trim();
    if (qEngagement) setEngagementId(qEngagement);
    if (qCampaign) setCampaignId(qCampaign);
  }, []);

  useEffect(() => {
    if (!ready || !token) {
      setEngagementsLoading(false);
      return;
    }
    let cancelled = false;
    setEngagementsLoading(true);
    setEngagementsError('');
    listEngagements()
      .then((list) => {
        if (cancelled) return;
        const items = Array.isArray(list) ? list : [];
        setEngagements(items);
        setEngagementId((prev) => {
          if (prev && items.some((item) => item.id === prev)) return prev;
          const fromQuery = queryParam('engagement').trim();
          if (fromQuery && items.some((item) => item.id === fromQuery)) return fromQuery;
          return items[0]?.id ?? '';
        });
      })
      .catch((err) => {
        if (cancelled) return;
        if (isUnauthorized(err)) {
          setUnauthorized(true);
          return;
        }
        setEngagementsError(sanitizeErrorText(errorMessage(err)));
      })
      .finally(() => {
        if (!cancelled) setEngagementsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [ready, token, reloadTick]);

  useEffect(() => {
    if (!ready || !token || !engagementId) {
      setRuns([]);
      setRunsLoading(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setRunsLoading(true);
    setRunsError('');
    listRunsByEngagement(engagementId, {signal: controller.signal})
      .then((list) => {
        if (cancelled) return;
        const items = Array.isArray(list) ? list : [];
        setRuns(items);
        setRunId((prev) => {
          if (prev && items.some((item) => item.id === prev)) return prev;
          return items[0]?.id ?? '';
        });
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        if (isUnauthorized(err)) {
          setUnauthorized(true);
          return;
        }
        setRunsError(sanitizeErrorText(errorMessage(err)));
      })
      .finally(() => {
        if (!cancelled) setRunsLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [ready, token, engagementId, reloadTick]);

  useEffect(() => {
    if (!ready || !token || !engagementId) {
      setGoalsResp(null);
      setSelectedGoals([]);
      setConfirmGoals(false);
      setGoalsLoading(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setGoalsLoading(true);
    setGoalsError('');
    getEngagementImpactGoals(engagementId, {signal: controller.signal})
      .then((resp) => {
        if (cancelled) return;
        setGoalsResp(resp);
        setSelectedGoals(Array.isArray(resp.confirmed_goals) ? [...resp.confirmed_goals] : []);
        setConfirmGoals(false);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        if (isUnauthorized(err)) {
          setUnauthorized(true);
          return;
        }
        setGoalsError(sanitizeErrorText(errorMessage(err)));
      })
      .finally(() => {
        if (!cancelled) setGoalsLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [ready, token, engagementId, reloadTick]);

  useEffect(() => {
    if (!ready || !token || !campaignId) {
      setCampaign(null);
      setScorecard(null);
      setIterations([]);
      setIterationsPagination(null);
      setCampaignLoading(false);
      setCampaignError('');
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setCampaignLoading(true);
    setCampaignError('');
    setIterationsError('');
    Promise.all([
      getImpactCampaign(campaignId, {}, {signal: controller.signal}),
      getImpactCampaignScorecard(campaignId, {}, {signal: controller.signal}),
      listImpactCampaignIterations(
        campaignId,
        {limit: ITERATION_PAGE_SIZE},
        {signal: controller.signal},
      ),
    ])
      .then(([camp, sc, it]) => {
        if (cancelled) return;
        setCampaign(camp);
        setScorecard(sc);
        setIterations(Array.isArray(it.data) ? it.data : []);
        setIterationsPagination(it.pagination ?? null);
        if (camp.engagement_id) {
          setEngagementId((prev) => prev || camp.engagement_id);
        }
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        if (isUnauthorized(err)) {
          setUnauthorized(true);
          return;
        }
        setCampaignError(sanitizeErrorText(errorMessage(err)));
      })
      .finally(() => {
        if (!cancelled) setCampaignLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [ready, token, campaignId, campaignReloadTick]);

  useEffect(() => {
    if (!campaign) return;
    if (Array.isArray(campaign.goals) && campaign.goals.length > 0) {
      setSelectedGoals([...campaign.goals]);
    }
    if (campaign.run_id) setRunId(campaign.run_id);
    const budgetConfig = campaign.budget_config ?? campaign.pending_approval?.budget_config;
    if (budgetConfig) {
      setRestoredBudgetConfig(budgetConfig);
      setBudgetDraft(budgetDraftFromConfig(budgetConfig));
    }
  }, [campaign?.campaign_id]);

  useEffect(() => {
    if (campaign?.status !== 'approval_wait') {
      setActionApprovalId('');
      setActionApprovalHash('');
      return;
    }
    const pending = campaign.pending_approval;
    if (pending?.id && pending?.hash) {
      setActionApprovalId(pending.id);
      setActionApprovalHash(pending.hash);
    }
  }, [campaign?.status, campaign?.pending_approval?.id, campaign?.pending_approval?.hash]);

  const goalText = useCallback(
    (goal: string) => {
      const key = impactGoalKey(goal);
      return key ? t(key) : humanizeEnum(goal);
    },
    [t],
  );

  const statusText = useCallback(
    (status: string) => {
      const key = impactStatusKey(status);
      return key ? t(key) : humanizeEnum(status);
    },
    [t],
  );

  const stopReasonText = useCallback(
    (reason: string) => {
      if (!reason) return t('na');
      const key = impactStopReasonKey(reason);
      return key ? t(key) : humanizeEnum(reason);
    },
    [t],
  );

  const gapReasonText = useCallback(
    (reason: string) => {
      const key = GAP_REASON_KEYS[reason] ?? 'gapReasonUnknown';
      return t(key);
    },
    [t],
  );

  function toggleGoal(goal: string, checked: boolean) {
    setConfirmGoals(false);
    setSelectedGoals((current) => {
      if (checked) return current.includes(goal) ? current : [...current, goal];
      return current.filter((item) => item !== goal);
    });
  }

  function handleEngagementChange(nextId: string) {
    setEngagementId(nextId);
    setRunId('');
    setGoalsResp(null);
    setSelectedGoals([]);
    setConfirmGoals(false);
    setStepUpError(null);
    setStepUpApprovalId('');
    setStepUpApprovalHash('');
    setStartError('');
    setStopError('');
    setCampaignId(null);
    setCampaign(null);
    setScorecard(null);
    setRestoredBudgetConfig(null);
    setBudgetDraft(EMPTY_BUDGET);
    setIterations([]);
    setIterationsPagination(null);
    updateImpactQuery({engagement: nextId, campaign: null});
  }

  async function submitStart(approval?: {id: string; hash: string}) {
    if (!engagementId) return;
    if (!runId) {
      setStartError(t('runRequired'));
      return;
    }
    if (selectedGoals.length === 0) {
      setStartError(t('selectAtLeastOneGoal'));
      return;
    }
    if (!confirmGoals && !approval) return;
    if (approval && (!approval.id.trim() || !approval.hash.trim())) {
      setStartError(t('pendingActionApprovalMissing'));
      return;
    }
    const budgetResult = buildBudget(budgetDraft, restoredBudgetConfig);
    if (!budgetResult.ok) {
      setStartError(t('budgetInvalid'));
      return;
    }
    const input: ImpactCampaignStartInput = {
      run_id: runId,
      goals: selectedGoals,
      ...(budgetResult.budget ? {budget: budgetResult.budget} : {}),
      ...(approval ? {approval_id: approval.id, approval_hash: approval.hash} : {}),
    };
    setStarting(true);
    setStartError('');
    try {
      const started = await startImpactCampaign(engagementId, input);
      setCampaign(started);
      const startedBudget = started.budget_config ?? started.pending_approval?.budget_config;
      if (startedBudget) {
        setRestoredBudgetConfig(startedBudget);
        setBudgetDraft(budgetDraftFromConfig(startedBudget));
      }
      setScorecard(started.scorecard);
      setCampaignId(started.campaign_id);
      setConfirmGoals(false);
      setStepUpError(null);
      setStepUpApprovalId('');
      setStepUpApprovalHash('');
      setActionApprovalId('');
      setActionApprovalHash('');
      setStopError('');
      updateImpactQuery({campaign: started.campaign_id, engagement: engagementId});
      setCampaignReloadTick((tick) => tick + 1);
      toast({title: t('started'), tone: 'success'});
    } catch (err) {
      if (isUnauthorized(err)) {
        setUnauthorized(true);
        return;
      }
      const step = stepUpFromError(err);
      if (step) {
        setStepUpError(err);
        setStepUpApprovalId(step.approvalId);
        setStepUpApprovalHash(step.approvalHash);
        return;
      }
      setStartError(sanitizeErrorText(errorMessage(err)));
    } finally {
      setStarting(false);
    }
  }

  function handleStartSubmit(event: FormEvent) {
    event.preventDefault();
    void submitStart();
  }

  async function confirmStop() {
    if (!campaignId || stopping) return;
    setStopping(true);
    setStopError('');
    try {
      const stopped = await stopImpactCampaign(campaignId, normalizeImpactReasonInput(stopReason));
      setCampaign(stopped);
      setScorecard(stopped.scorecard);
      setStopDialogOpen(false);
      setStopReason('');
      setCampaignReloadTick((tick) => tick + 1);
      toast({title: t('stoppedToast'), tone: 'success'});
    } catch (err) {
      if (isUnauthorized(err)) {
        setUnauthorized(true);
        setStopDialogOpen(false);
        return;
      }
      const code = err instanceof ApiError ? err.code : '';
      setStopError(
        code === 'cleanup_pending'
          ? t('stopCleanupPending')
          : sanitizeErrorText(errorMessage(err)),
      );
      setStopDialogOpen(false);
      setCampaignReloadTick((tick) => tick + 1);
    } finally {
      setStopping(false);
    }
  }

  async function loadMoreIterations() {
    if (!campaignId || !iterationsPagination?.next_cursor || iterationsLoading) return;
    setIterationsLoading(true);
    setIterationsError('');
    try {
      const page = await listImpactCampaignIterations(campaignId, {
        limit: ITERATION_PAGE_SIZE,
        cursor: iterationsPagination.next_cursor,
      });
      setIterations((current) => [...current, ...(Array.isArray(page.data) ? page.data : [])]);
      setIterationsPagination(page.pagination ?? null);
    } catch (err) {
      if (isUnauthorized(err)) {
        setUnauthorized(true);
        return;
      }
      setIterationsError(sanitizeErrorText(errorMessage(err)));
    } finally {
      setIterationsLoading(false);
    }
  }

  if (!ready) {
    return (
      <div className="space-y-4" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-10 w-64" />
        <Skeleton className="h-40" />
        <Skeleton className="h-40" />
      </div>
    );
  }

  if (authMissing || unauthorized) {
    return (
      <Card role="alert">
        <CardContent className="space-y-3 p-6">
          <h1 className="text-xl font-semibold text-text">{t('authRequiredTitle')}</h1>
          <p className="text-sm text-muted">{t('authRequiredDescription')}</p>
          <Button type="button" variant="secondary" onClick={() => window.location.reload()}>
            {t('retry')}
          </Button>
        </CardContent>
      </Card>
    );
  }

  const confirmedGoals = goalsResp?.confirmed_goals ?? [];
  const goalDetails = goalsResp?.goal_details ?? [];
  const verifiedComponents = goalsResp?.verified_components ?? [];
  const candidateComponents = goalsResp?.candidate_components ?? [];
  const selectedEngagement = engagements.find((item) => item.id === engagementId) ?? null;
  const alertKind = campaign
    ? impactAlertKind(campaign.status, campaign.stop_reason, campaign.cleanup_attestation_complete)
    : '';
  const terminalCleanupComplete =
    !!campaign &&
    campaign.cleanup_attestation_complete &&
    (campaign.status === 'completed' || campaign.status === 'stopped');
  const stopDisabled = starting || stopping || !campaign || terminalCleanupComplete;
  const pendingApproval = campaign?.pending_approval;
  const pendingApprovalId = pendingApproval?.id || campaign?.approval_id || '';
  const pendingApprovalHash = pendingApproval?.hash || campaign?.approval_hash || '';
  const pendingApprovalKind = pendingApproval?.kind || campaign?.approval_kind || '';
  const pendingApprovalActionId = pendingApproval?.action_id || campaign?.approval_action_id || '';
  const pendingApprovalRequiredClass =
    pendingApproval?.required_class || campaign?.required_approval_class || '';
  const pendingApprovalClasses =
    pendingApproval?.required_classes ?? campaign?.required_classes ?? [];
  const startDisabled =
    starting ||
    !engagementId ||
    !runId ||
    selectedGoals.length === 0 ||
    !confirmGoals ||
    goalsLoading ||
    confirmedGoals.length === 0;
  const budget = campaign?.budget;
  const iterationsUsed = budget?.iterations_used ?? campaign?.iterations ?? 0;
  const iterationsLimit = iterationsUsed + (budget?.iterations_remaining ?? 0);
  const actionsUsed = budget?.actions_used ?? campaign?.actions ?? 0;
  const actionsLimit = actionsUsed + (budget?.actions_remaining ?? 0);
  const tokensUsed = budget?.tokens_used ?? 0;
  const tokensLimit = tokensUsed + (budget?.tokens_remaining ?? 0);
  const noProgress = budget?.no_progress ?? 0;
  const maxNoProgress = budget?.max_no_progress ?? 0;
  const wallRemaining = budget?.wall_clock_remaining_ms ?? 0;

  return (
    <div className="space-y-6" data-testid="impact-page">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="max-w-4xl text-sm text-muted">{t('subtitle')}</p>
        <p className="text-xs text-muted">{t('noRawEvidenceNote')}</p>
        <p
          role="note"
          data-testid="impact-executor-limitation"
          className="max-w-4xl rounded-none border border-warning/40 bg-warning/5 p-2 text-xs text-muted"
        >
          {t('executorLimitation')}
        </p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle>{t('engagementLabel')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="impact-engagement" className="text-xs font-medium text-muted">
                {t('engagementLabel')}
              </label>
              {engagementsLoading ? (
                <Skeleton className="h-10" />
              ) : (
                <Select
                  id="impact-engagement"
                  value={engagementId}
                  onChange={(event) => handleEngagementChange(event.target.value)}
                  aria-label={t('selectEngagement')}
                >
                  <option value="">{t('selectEngagement')}</option>
                  {engagements.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name} ({humanizeEnum(item.status)})
                    </option>
                  ))}
                </Select>
              )}
              {engagementsError ? (
                <ErrorState
                  title={t('requestFailed')}
                  message={engagementsError}
                  onRetry={() => setReloadTick((tick) => tick + 1)}
                  retryLabel={t('retry')}
                />
              ) : null}
            </div>
            <div className="space-y-1">
              <label htmlFor="impact-run" className="text-xs font-medium text-muted">
                {t('runsLabel')}
              </label>
              {runsLoading ? (
                <Skeleton className="h-10" />
              ) : runs.length === 0 ? (
                <p className="rounded-none border border-border bg-surface-2 px-3 py-2 text-xs text-muted">
                  {t('noRuns')} — {t('noRunsHint')}
                </p>
              ) : (
                <Select
                  id="impact-run"
                  value={runId}
                  onChange={(event) => setRunId(event.target.value)}
                  aria-label={t('selectRun')}
                >
                  <option value="">{t('selectRun')}</option>
                  {runs.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.id} — {item.goal || humanizeEnum(item.status)}
                    </option>
                  ))}
                </Select>
              )}
              {runsError ? (
                <p role="alert" className="text-xs text-danger">
                  {runsError}
                </p>
              ) : null}
            </div>
          </div>
        </CardContent>
      </Card>

      {!engagementId ? (
        <EmptyState
          title={t('noEngagement')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle>{t('goalsTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {goalsLoading ? (
                <div className="space-y-2" aria-busy="true">
                  <Skeleton className="h-8" />
                  <Skeleton className="h-24" />
                </div>
              ) : goalsError ? (
                <ErrorState
                  title={t('requestFailed')}
                  message={goalsError}
                  onRetry={() => setReloadTick((tick) => tick + 1)}
                  retryLabel={t('retry')}
                />
              ) : confirmedGoals.length === 0 ? (
                <EmptyState title={t('goalsEmpty')} description={t('goalsEmptyHint')} />
              ) : (
                <form className="space-y-4" onSubmit={handleStartSubmit}>
                  <fieldset className="space-y-3">
                    <legend className="text-sm font-semibold text-text">{t('selectGoals')}</legend>
                    {confirmedGoals.map((goal, index) => {
                      const detail = goalDetails.find((item) => item.goal === goal);
                      const checked = selectedGoals.includes(goal);
                      const inputId = `impact-goal-${index}`;
                      return (
                        <div key={goal} className="rounded-none border border-border bg-surface-2 p-3">
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <label htmlFor={inputId} className="flex items-start gap-2 text-sm text-text">
                              <input
                                id={inputId}
                                type="checkbox"
                                className="mt-0.5 h-4 w-4 accent-primary"
                                checked={checked}
                                disabled={starting}
                                onChange={(event) => toggleGoal(goal, event.target.checked)}
                              />
                              <span>
                                <span className="font-medium">{goalText(goal)}</span>{' '}
                                <span className="font-mono text-xs text-muted">{goal}</span>
                              </span>
                            </label>
                            <Badge tone={detail?.gap ? 'warning' : 'success'}>
                              {detail?.gap ? t('openGap') : t('goalConfirmed')}
                            </Badge>
                          </div>
                          {detail?.gap ? (
                            <div className="mt-2 space-y-1 pl-6 text-xs text-muted">
                              <p>{gapReasonText(detail.reason)}</p>
                              {detail.backing_refs.length > 0 ? (
                                <p className="break-all font-mono">
                                  {t('backingRefs')}: {detail.backing_refs.join(', ')}
                                </p>
                              ) : null}
                            </div>
                          ) : null}
                        </div>
                      );
                    })}
                  </fieldset>

                  <label htmlFor="impact-confirm-goals" className="flex items-start gap-2 text-sm text-text">
                    <input
                      id="impact-confirm-goals"
                      type="checkbox"
                      className="mt-0.5 h-4 w-4 accent-primary"
                      checked={confirmGoals}
                      disabled={starting}
                      onChange={(event) => setConfirmGoals(event.target.checked)}
                    />
                    <span>
                      {t('confirmGoalsLabel')}
                      <span className="mt-1 block text-xs text-muted">{t('confirmGoalsHint')}</span>
                    </span>
                  </label>

                  <div className="space-y-2">
                    <h3 className="text-sm font-semibold text-text">{t('budgetTitle')}</h3>
                    <p className="text-xs text-muted">{t('budgetHint')}</p>
                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                      <div className="space-y-1">
                        <label htmlFor="impact-max-iterations" className="text-xs text-muted">
                          {t('maxIterations')}
                        </label>
                        <Input
                          id="impact-max-iterations"
                          type="number"
                          min={1}
                          value={budgetDraft.maxIterations}
                          disabled={starting}
                          onChange={(event) =>
                            setBudgetDraft((current) => ({...current, maxIterations: event.target.value}))
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="impact-max-actions" className="text-xs text-muted">
                          {t('maxActions')}
                        </label>
                        <Input
                          id="impact-max-actions"
                          type="number"
                          min={1}
                          value={budgetDraft.maxActions}
                          disabled={starting}
                          onChange={(event) =>
                            setBudgetDraft((current) => ({...current, maxActions: event.target.value}))
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="impact-max-no-progress" className="text-xs text-muted">
                          {t('maxNoProgress')}
                        </label>
                        <Input
                          id="impact-max-no-progress"
                          type="number"
                          min={1}
                          value={budgetDraft.maxNoProgress}
                          disabled={starting}
                          onChange={(event) =>
                            setBudgetDraft((current) => ({...current, maxNoProgress: event.target.value}))
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="impact-max-wall-clock" className="text-xs text-muted">
                          {t('maxWallClock')}
                        </label>
                        <Input
                          id="impact-max-wall-clock"
                          type="number"
                          min={1}
                          value={budgetDraft.maxWallClock}
                          disabled={starting}
                          onChange={(event) =>
                            setBudgetDraft((current) => ({...current, maxWallClock: event.target.value}))
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="impact-max-tokens" className="text-xs text-muted">
                          {t('maxTokens')}
                        </label>
                        <Input
                          id="impact-max-tokens"
                          type="number"
                          min={1}
                          value={budgetDraft.maxTokens}
                          disabled={starting}
                          onChange={(event) =>
                            setBudgetDraft((current) => ({...current, maxTokens: event.target.value}))
                          }
                        />
                      </div>
                    </div>
                  </div>

                  {startError ? (
                    <div role="alert" className="rounded-none border border-danger/40 bg-danger/10 p-3 text-xs text-danger">
                      {startError}
                    </div>
                  ) : null}
                  <div className="flex flex-wrap items-center gap-2">
                    <Button type="submit" loading={starting} disabled={startDisabled}>
                      {starting ? t('starting') : t('startCampaign')}
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      onClick={() => setReloadTick((tick) => tick + 1)}
                      disabled={starting}
                    >
                      {t('refresh')}
                    </Button>
                  </div>
                </form>
              )}

              {stepUpError ? (
                <div className="space-y-2" data-testid="impact-step-up">
                  <h3 className="text-sm font-semibold text-warning">{t('stepUpTitle')}</h3>
                  <p className="text-xs text-muted">{t('stepUpHint')}</p>
                  <StepUpNotice
                    error={stepUpError}
                    engagementId={engagementId}
                    approvalId={stepUpApprovalId}
                    approvalHash={stepUpApprovalHash}
                    onApprovalIdChange={setStepUpApprovalId}
                    onApprovalHashChange={setStepUpApprovalHash}
                    onRetry={() =>
                      void submitStart({id: stepUpApprovalId, hash: stepUpApprovalHash})
                    }
                    onClear={() => {
                      setStepUpError(null);
                      setStepUpApprovalId('');
                      setStepUpApprovalHash('');
                    }}
                    retrying={starting}
                    idPrefix="impact-step-up"
                  />
                </div>
              ) : null}
            </CardContent>
          </Card>

          {goalsResp ? (
            <div className="grid gap-4 lg:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle>
                    {t('verifiedComponents')} — {formatNumber(goalsResp.verified_impact)}
                  </CardTitle>
                  <p className="text-xs text-muted">{t('verifiedCardHint')}</p>
                </CardHeader>
                <CardContent className="space-y-2">
                  {verifiedComponents.length === 0 ? (
                    <EmptyState title={t('componentsEmpty')} />
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('verifiedLabel')}</TableHead>
                          <TableHead>{t('evidenceRefs')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {verifiedComponents.map((component, index) => (
                          <TableRow key={`${component.ref_id}-${index}`}>
                            <TableCell>
                              <div className="flex flex-wrap items-center gap-2">
                                <Badge tone="success">{t('verifiedLabel')}</Badge>
                                <span className="font-mono text-xs">{component.ref_id}</span>
                                <span className="text-xs text-muted">{humanizeEnum(component.kind)}</span>
                              </div>
                              <div className="mt-1 text-xs text-muted">
                                {t('verifiedImpact')}: {formatNumber(component.weight)}
                              </div>
                            </TableCell>
                            <TableCell className="break-all font-mono text-xs">
                              {component.evidence_refs.length > 0
                                ? component.evidence_refs.join(', ')
                                : t('na')}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle>
                    {t('candidateComponents')} — {formatNumber(goalsResp.candidate_impact)}
                  </CardTitle>
                  <p className="text-xs text-muted">{t('candidateCardHint')}</p>
                </CardHeader>
                <CardContent className="space-y-2">
                  {candidateComponents.length === 0 ? (
                    <EmptyState title={t('componentsEmpty')} />
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('candidateLabel')}</TableHead>
                          <TableHead>{t('evidenceRefs')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {candidateComponents.map((component, index) => (
                          <TableRow key={`${component.ref_id}-${index}`}>
                            <TableCell>
                              <div className="flex flex-wrap items-center gap-2">
                                <Badge tone="warning">{t('candidateLabel')}</Badge>
                                <span className="font-mono text-xs">{component.ref_id}</span>
                                <span className="text-xs text-muted">{humanizeEnum(component.kind)}</span>
                              </div>
                              <div className="mt-1 text-xs text-muted">
                                {t('candidateImpact')}: {formatNumber(component.weight)}
                              </div>
                            </TableCell>
                            <TableCell className="break-all font-mono text-xs">
                              {component.evidence_refs.length > 0
                                ? component.evidence_refs.join(', ')
                                : t('na')}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </div>
          ) : null}
        </>
      )}

      <section className="space-y-4" data-testid="impact-campaign-section">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold tracking-tight text-text">{t('campaignTitle')}</h2>
            {campaign ? (
              <p className="font-mono text-xs text-muted">
                {campaign.campaign_id} · {selectedEngagement?.name || campaign.engagement_id}
              </p>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setCampaignReloadTick((tick) => tick + 1)}
              disabled={campaignLoading || !campaignId}
            >
              {t('refresh')}
            </Button>
            <Button
              type="button"
              variant="danger"
              size="sm"
              onClick={() => {
                setStopError('');
                setStopDialogOpen(true);
              }}
              disabled={stopDisabled}
            >
              {t('stopCampaign')}
            </Button>
          </div>
        </div>

        {!campaignId ? (
          <EmptyState title={t('noCampaign')} description={t('noCampaignHint')} />
        ) : campaignLoading && !campaign ? (
          <div className="space-y-3" aria-busy="true">
            <p role="status" className="sr-only">
              {t('loading')}
            </p>
            <Skeleton className="h-32" />
            <Skeleton className="h-48" />
          </div>
        ) : campaignError ? (
          <ErrorState
            title={t('requestFailed')}
            message={campaignError}
            onRetry={() => setCampaignReloadTick((tick) => tick + 1)}
            retryLabel={t('retry')}
          />
        ) : !campaign ? (
          <EmptyState title={t('noCampaign')} description={t('noCampaignHint')} />
        ) : (
          <div className="space-y-4">
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle>{t('campaignStatus')}</CardTitle>
                  <Badge tone={impactStatusTone(campaign.status)} data-testid="impact-campaign-status">
                    {statusText(campaign.status)}
                  </Badge>
                  <Badge tone={impactStopReasonTone(campaign.stop_reason)}>
                    {t('stopReason')}: {stopReasonText(campaign.stop_reason)}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                {alertKind ? (
                  <div
                    role="alert"
                    data-testid={`impact-alert-${alertKind}`}
                    className={
                      alertKind === 'budget'
                        ? 'rounded-none border border-danger/40 bg-danger/10 p-3 text-xs'
                        : 'rounded-none border border-warning/40 bg-warning/10 p-3 text-xs'
                    }
                  >
                    <p className="font-semibold text-text">
                      {alertKind === 'stalled'
                        ? t('titleStalled')
                        : alertKind === 'budget'
                          ? t('titleBudgetExhausted')
                          : alertKind === 'approval'
                            ? t('titleApprovalWait')
                            : t('titleCleanupPending')}
                    </p>
                    <p className="mt-1 text-muted">
                      {alertKind === 'stalled'
                        ? t('stalledDescription')
                        : alertKind === 'budget'
                          ? t('budgetExhaustedDescription')
                          : alertKind === 'approval'
                            ? t('approvalWaitDescription')
                            : t('cleanupPendingDescription')}
                    </p>
                    {alertKind === 'approval' ? (
                      <Link
                        href={{
                          pathname: '/approvals',
                          query: pendingApprovalId
                            ? {engagement_id: campaign.engagement_id, id: pendingApprovalId}
                            : {engagement_id: campaign.engagement_id},
                        }}
                        className="mt-2 inline-flex text-xs font-medium text-primary hover:underline"
                      >
                        {t('openApprovals')}
                      </Link>
                    ) : null}
                  </div>
                ) : null}

                {alertKind === 'approval' && pendingApprovalId && pendingApprovalHash ? (
                  <div
                    data-testid="impact-pending-approval"
                    className="space-y-3 rounded-none border border-warning/40 bg-warning/10 p-3 text-xs"
                  >
                    <div>
                      <p className="font-semibold text-text">
                        {t('pendingActionApprovalTitle')}
                      </p>
                      <p className="mt-1 text-muted">
                        {t('pendingActionApprovalDescription')}
                      </p>
                    </div>
                    <dl className="grid gap-2 sm:grid-cols-2">
                      <div>
                        <dt className="text-muted">{t('pendingActionApprovalId')}</dt>
                        <dd className="break-all font-mono text-text" data-testid="impact-pending-approval-id">
                          {pendingApprovalId}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-muted">{t('pendingActionApprovalHash')}</dt>
                        <dd className="break-all font-mono text-text" data-testid="impact-pending-approval-hash">
                          {pendingApprovalHash}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-muted">{t('pendingActionApprovalKind')}</dt>
                        <dd className="text-text">
                          {pendingApprovalKind ? humanizeEnum(pendingApprovalKind) : t('na')}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-muted">{t('pendingActionApprovalAction')}</dt>
                        <dd className="font-mono text-text">
                          {pendingApprovalActionId || t('na')}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-muted">{t('pendingActionApprovalClass')}</dt>
                        <dd className="break-words text-text">
                          {pendingApprovalClasses.length > 0
                            ? pendingApprovalClasses.join(', ')
                            : pendingApprovalRequiredClass || t('na')}
                        </dd>
                      </div>
                    </dl>
                    <div className="grid gap-2 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label
                          htmlFor="impact-pending-approval-id"
                          className="font-medium text-text"
                        >
                          {t('pendingActionApprovalId')}
                        </label>
                        <Input
                          id="impact-pending-approval-id"
                          value={actionApprovalId}
                          onChange={(event) => setActionApprovalId(event.target.value)}
                          autoComplete="off"
                          spellCheck={false}
                          disabled={starting}
                        />
                      </div>
                      <div className="space-y-1">
                        <label
                          htmlFor="impact-pending-approval-hash"
                          className="font-medium text-text"
                        >
                          {t('pendingActionApprovalHash')}
                        </label>
                        <Input
                          id="impact-pending-approval-hash"
                          value={actionApprovalHash}
                          onChange={(event) => setActionApprovalHash(event.target.value)}
                          autoComplete="off"
                          spellCheck={false}
                          disabled={starting}
                        />
                      </div>
                    </div>
                    <p className="text-muted">{t('pendingActionApprovalHint')}</p>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        size="sm"
                        loading={starting}
                        disabled={
                          starting ||
                          !actionApprovalId.trim() ||
                          !actionApprovalHash.trim()
                        }
                        onClick={() =>
                          void submitStart({
                            id: actionApprovalId.trim(),
                            hash: actionApprovalHash.trim(),
                          })
                        }
                      >
                        {starting ? t('starting') : t('pendingActionApprovalRetry')}
                      </Button>
                    </div>
                    {startError ? (
                      <p role="alert" data-testid="impact-action-approval-error" className="text-danger">
                        {startError}
                      </p>
                    ) : null}
                  </div>
                ) : null}

                {stopError ? (
                  <div
                    role="alert"
                    data-testid="impact-stop-error"
                    className="rounded-none border border-danger/40 bg-danger/10 p-3 text-xs text-danger"
                  >
                    {stopError}
                  </div>
                ) : null}

                <dl className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                  <div className="rounded-none border border-border bg-surface-2 p-3">
                    <dt className="text-muted">{t('iterationsUsed')}</dt>
                    <dd className="mt-1 font-mono text-sm text-text">
                      {formatNumber(iterationsUsed)} / {formatNumber(iterationsLimit)}
                    </dd>
                  </div>
                  <div className="rounded-none border border-border bg-surface-2 p-3">
                    <dt className="text-muted">{t('actionsUsed')}</dt>
                    <dd className="mt-1 font-mono text-sm text-text">
                      {formatNumber(actionsUsed)} / {formatNumber(actionsLimit)}
                    </dd>
                  </div>
                  <div className="rounded-none border border-border bg-surface-2 p-3">
                    <dt className="text-muted">{t('tokensUsed')}</dt>
                    <dd className="mt-1 font-mono text-sm text-text">
                      {formatNumber(tokensUsed)} / {formatNumber(tokensLimit)}
                    </dd>
                  </div>
                  <div className="rounded-none border border-border bg-surface-2 p-3">
                    <dt className="text-muted">{t('wallClockRemaining')}</dt>
                    <dd className="mt-1 font-mono text-sm text-text">
                      {formatImpactDurationMs(wallRemaining)}
                    </dd>
                  </div>
                  <div className="rounded-none border border-border bg-surface-2 p-3">
                    <dt className="text-muted">{t('noProgress')}</dt>
                    <dd className="mt-1 font-mono text-sm text-text">
                      {formatNumber(noProgress)} / {formatNumber(maxNoProgress)}
                    </dd>
                  </div>
                  <div className="rounded-none border border-border bg-surface-2 p-3">
                    <dt className="text-muted">{t('cleanupAttestation')}</dt>
                    <dd className="mt-1 flex flex-wrap items-center gap-2">
                      <Badge tone={campaign.cleanup_attestation_complete ? 'success' : 'danger'}>
                        {campaign.cleanup_attestation_complete
                          ? t('cleanupComplete')
                          : t('cleanupPending')}
                      </Badge>
                      {campaign.cleanup_attestation_ref ? (
                        <span className="break-all font-mono text-[11px] text-muted">
                          {campaign.cleanup_attestation_ref}
                        </span>
                      ) : null}
                    </dd>
                  </div>
                  <div className="rounded-none border border-border bg-surface-2 p-3">
                    <dt className="text-muted">{t('budgetTitleShort')}</dt>
                    <dd className="mt-2 space-y-2">
                      <div
                        role="progressbar"
                        aria-label={`${t('iterationsUsed')} ${formatImpactPercent(
                          impactBudgetPercent(iterationsUsed, iterationsLimit) / 100,
                        )}`}
                        aria-valuemin={0}
                        aria-valuemax={100}
                        aria-valuenow={impactBudgetPercent(iterationsUsed, iterationsLimit)}
                        className="h-2 overflow-hidden rounded-none bg-bg"
                      >
                        <div
                          className="h-full bg-primary"
                          style={{width: `${impactBudgetPercent(iterationsUsed, iterationsLimit)}%`}}
                        />
                      </div>
                      <div
                        role="progressbar"
                        aria-label={`${t('actionsUsed')} ${impactBudgetPercent(actionsUsed, actionsLimit)}%`}
                        aria-valuemin={0}
                        aria-valuemax={100}
                        aria-valuenow={impactBudgetPercent(actionsUsed, actionsLimit)}
                        className="h-2 overflow-hidden rounded-none bg-bg"
                      >
                        <div
                          className="h-full bg-primary"
                          style={{width: `${impactBudgetPercent(actionsUsed, actionsLimit)}%`}}
                        />
                      </div>
                    </dd>
                  </div>
                </dl>
              </CardContent>
            </Card>

            {scorecard ? <ImpactScorecard scorecard={scorecard} /> : null}

            <Card>
              <CardHeader>
                <CardTitle>{t('iterationsTitle')}</CardTitle>
                <p className="text-xs text-muted">{t('iterationsHint')}</p>
              </CardHeader>
              <CardContent className="space-y-3">
                {iterationsError ? (
                  <div role="alert" className="text-xs text-danger">
                    {iterationsError}
                  </div>
                ) : null}
                {iterations.length === 0 ? (
                  <EmptyState title={t('iterationsEmpty')} />
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('goal')}</TableHead>
                        <TableHead>{t('actionId')}</TableHead>
                        <TableHead>{t('planHash')}</TableHead>
                        <TableHead>{t('resultHash')}</TableHead>
                        <TableHead>{t('stateHashBefore')}</TableHead>
                        <TableHead>{t('stateHashAfter')}</TableHead>
                        <TableHead>{t('progressDelta')}</TableHead>
                        <TableHead>{t('evidenceRefs')}</TableHead>
                        <TableHead>{t('stopReasonColumn')}</TableHead>
                        <TableHead>{t('createdAt')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {iterations.map((it) => (
                        <TableRow key={it.id} data-testid="impact-iteration-row">
                          <TableCell className="text-xs">{goalText(it.goal)}</TableCell>
                          <TableCell className="font-mono text-xs">{it.action_id || t('na')}</TableCell>
                          <TableCell className="break-all font-mono text-[11px]">
                            {it.plan_hash || t('na')}
                          </TableCell>
                          <TableCell className="break-all font-mono text-[11px]">
                            {it.result_hash || t('na')}
                          </TableCell>
                          <TableCell className="break-all font-mono text-[11px]">
                            {it.state_hash_before || t('na')}
                          </TableCell>
                          <TableCell className="break-all font-mono text-[11px]">
                            {it.state_hash_after || t('na')}
                          </TableCell>
                          <TableCell className="font-mono text-xs">{it.progress_delta || '0'}</TableCell>
                          <TableCell className="break-all font-mono text-[11px]">
                            {it.evidence_refs.length > 0 ? it.evidence_refs.join(', ') : t('na')}
                          </TableCell>
                          <TableCell className="text-xs">{stopReasonText(it.stop_reason)}</TableCell>
                          <TableCell className="text-xs">
                            {formatDateTimeLocal(it.created_at, locale)}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
                {iterationsPagination?.has_more ? (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    loading={iterationsLoading}
                    onClick={() => void loadMoreIterations()}
                  >
                    {iterationsLoading ? t('loadingMore') : t('loadMore')}
                  </Button>
                ) : null}
                <p className="text-xs text-muted">{t('rawEvidenceHint')}</p>
              </CardContent>
            </Card>
          </div>
        )}
      </section>

      <ConfirmDialog
        open={stopDialogOpen}
        title={t('stopTitle')}
        description={t('stopDescription')}
        confirmLabel={stopping ? t('stopping') : t('stopConfirm')}
        cancelLabel={t('cancel')}
        tone="danger"
        loading={stopping}
        onConfirm={() => void confirmStop()}
        onCancel={() => {
          if (!stopping) setStopDialogOpen(false);
        }}
      >
        <div className="space-y-1">
          <label htmlFor="impact-stop-reason" className="text-xs font-medium text-muted">
            {t('stopReasonLabel')}
          </label>
          <Input
            id="impact-stop-reason"
            value={stopReason}
            maxLength={128}
            disabled={stopping}
            placeholder={t('stopReasonPlaceholder')}
            onChange={(event) => setStopReason(normalizeImpactReasonInput(event.target.value))}
          />
        </div>
      </ConfirmDialog>
    </div>
  );
}
