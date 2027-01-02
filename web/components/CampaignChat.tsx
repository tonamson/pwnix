'use client';

import {useCallback, useEffect, useState} from 'react';
import type {FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  ApiError,
  confirmCampaignBrief,
  confirmCampaignPlan,
  confirmCampaignScopeProposal,
  createCampaign,
  getCampaign,
  listCampaignBriefs,
  listCampaignPlans,
  listCampaigns,
  postSupervisorMessage,
  waiveCampaignReport,
} from '@/lib/api';
import {formatDateTimeUTC, humanizeEnum, statusTone} from '@/lib/format';
import {planConfirmGate} from '@/lib/campaignGate.mjs';
import {
  briefField,
  convergenceSummary,
  createAbortableTask,
  isAbortError,
  planGoalText,
} from '@/lib/campaign.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  CampaignBrief,
  CampaignDetail,
  CampaignPlan,
  CampaignScopeProposal,
  CampaignSummary,
  Engagement,
  Run,
} from '@/lib/types';
import {
  downloadEngagementReportExport,
  getEngagement,
  listRunsByEngagement,
  rescanCampaign,
  stopRun,
} from '@/lib/api';
import {triggerBlobDownload} from '@/lib/download.mjs';
import {activeRun, canRunActions, isLab} from '@/lib/safetyGate.mjs';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import CampaignResultSummary from '@/components/CampaignResultSummary';
import {useUiMode} from '@/components/use-ui-mode';
import SeverityStats from '@/components/SeverityStats';
import CoveragePanel from '@/components/CoveragePanel';
import LiveProgressPanel from '@/components/LiveProgressPanel';
import EngagementAttackGraph from '@/components/EngagementAttackGraph';
import {useLiveRefetch} from '@/lib/useLiveRefetch';
import {apiPaths} from '@/lib/apiPaths.mjs';
import EvidenceViewer from '@/components/EvidenceViewer';
import LabReplayPanel from '@/components/LabReplayPanel';
import SupervisorChat from '@/components/SupervisorChat';
import TriggerPanel from '@/components/TriggerPanel';

// Evidence semantics surface: target proof values (SecretClassTargetEvidence)
// are revealed only through the authenticated EvidenceViewer below; operator
// secrets (SecretClassOperator) are never rendered; lab seeds
// (SecretClassLabSeed) stay masked unless promoted as target proof.
const EVIDENCE_CLASSES = [
  'SecretClassOperator',
  'SecretClassTargetEvidence',
  'SecretClassLabSeed',
] as const;

type CampaignChatProps = {
  mode?: 'list' | 'new';
  initialEngagementId?: string | null;
  // When embedded inside the engagement detail page the component drives a
  // single, fixed engagement: it hides the page header, the engagement picker
  // and the create/new links, and never reads or writes the URL. The workflow
  // is then simply part of the project rather than a separate "campaign" page.
  embedded?: boolean;
};

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '';
  }
}

function readQueryEngagementId(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    const value = new URLSearchParams(window.location.search).get('engagement_id');
    return value && value.trim() !== '' ? value.trim() : null;
  } catch {
    return null;
  }
}

export default function CampaignChat({
  mode = 'list',
  initialEngagementId = null,
  embedded = false,
}: CampaignChatProps) {
  const t = useTranslations('campaign');
  const locale = useLocale();
  const [uiMode] = useUiMode();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [campaigns, setCampaigns] = useState<CampaignSummary[]>([]);
  const [listLoading, setListLoading] = useState(mode !== 'new');
  const [listError, setListError] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(
    mode === 'new' ? null : initialEngagementId || null,
  );
  const [detail, setDetail] = useState<CampaignDetail | null>(null);
  const [briefs, setBriefs] = useState<CampaignBrief[]>([]);
  const [plans, setPlans] = useState<CampaignPlan[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [tick, setTick] = useState(0);

  // Chat-first campaign creation: one prompt creates the draft campaign and
  // its Supervisor thread, posts the first message, then keeps chatting.
  const [chatPrompt, setChatPrompt] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState('');

  // Operator confirmation inputs.
  const [briefConfirmText, setBriefConfirmText] = useState('');
  const [planConfirmText, setPlanConfirmText] = useState('');
  const [actionBusy, setActionBusy] = useState('');
  const [actionError, setActionError] = useState('');
  const [waiverReason, setWaiverReason] = useState('');
  const [waiverBusy, setWaiverBusy] = useState(false);
  const [waiverError, setWaiverError] = useState('');
  const [focusEvidenceId, setFocusEvidenceId] = useState<string>('');
  const [campaignTab, setCampaignTab] = useState('concierge');

  const refresh = useCallback(() => setTick((value) => value + 1), []);

  // Live signal: campaign SSE stream → debounced refetch + liveness. Payloads
  // are ignored; the stream only nudges the existing tick-driven refetch.
  const live = useLiveRefetch(
    selectedId ? apiPaths.campaignEvents(selectedId) : null,
    refresh,
  );

  // Runs feed the attack graph (surface → CVE → finding). Refetched on the live
  // tick so the graph stays current without a page reload.
  const [runs, setRuns] = useState<Run[]>([]);
  useEffect(() => {
    if (!ready || !token || !selectedId) {
      setRuns([]);
      return;
    }
    let cancelled = false;
    listRunsByEngagement(selectedId)
      .then((res) => {
        if (!cancelled) setRuns(res ?? []);
      })
      .catch(() => {
        if (!cancelled) setRuns([]);
      });
    return () => {
      cancelled = true;
    };
  }, [ready, token, selectedId, tick]);

  // Engagement carries the authoritative status + environment for the safety
  // gate (only an active engagement may act; lab vs production drives Tor etc.).
  const [engagement, setEngagement] = useState<Engagement | null>(null);
  useEffect(() => {
    if (!ready || !token || !selectedId) {
      setEngagement(null);
      return;
    }
    let cancelled = false;
    getEngagement(selectedId)
      .then((e) => {
        if (!cancelled) setEngagement(e);
      })
      .catch(() => {
        if (!cancelled) setEngagement(null);
      });
    return () => {
      cancelled = true;
    };
  }, [ready, token, selectedId, tick]);

  const running = activeRun(runs);
  const canAct = canRunActions(engagement);
  const lab = isLab(engagement);

  const handleStop = useCallback(async () => {
    if (!running) return;
    if (!window.confirm(t('stopRunConfirm'))) return;
    try {
      await stopRun(running.id);
      refresh();
    } catch (err) {
      setDetailError(errorMessage(err));
    }
  }, [running, refresh, t]);

  const handleRescan = useCallback(async () => {
    if (!selectedId) return;
    try {
      await rescanCampaign(selectedId);
      refresh();
    } catch (err) {
      const msg = errorMessage(err);
      setDetailError(
        /rescan_no_prior_run/.test(msg) ? t('rescanNoPriorRun') : msg,
      );
    }
  }, [selectedId, refresh, t]);

  const handleExport = useCallback(async () => {
    if (!selectedId) return;
    try {
      const {blob, filename} = await downloadEngagementReportExport(
        selectedId,
        locale === 'vi' ? 'vi' : 'en',
      );
      triggerBlobDownload(blob, filename);
    } catch (err) {
      setDetailError(errorMessage(err));
    }
  }, [selectedId, locale]);

  useEffect(() => {
    // Embedded in the engagement page: the engagement id is fixed by the prop,
    // so never read it from (or react to) the URL.
    if (embedded) return;
    const sync = () => {
      const queryId = readQueryEngagementId();
      if (queryId) setSelectedId(queryId);
    };
    sync();
    if (!initialEngagementId) sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, [embedded, initialEngagementId]);

  const selectCampaign = useCallback((nextId: string | null) => {
    setSelectedId(nextId);
    setDetail(null);
    setActionError('');
    setBriefConfirmText('');
    setPlanConfirmText('');
    setWaiverReason('');
    setWaiverError('');
    setFocusEvidenceId('');
    if (!embedded && typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (nextId) params.set('engagement_id', nextId);
      else params.delete('engagement_id');
      const query = params.toString();
      const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
      window.history.replaceState(null, '', next);
    }
  }, [embedded]);

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      if (mode === 'new') return;
      if (!token) {
        setCampaigns([]);
        setListLoading(false);
        setListError('');
        return;
      }
      setListLoading(true);
      try {
        const list = await listCampaigns({signal});
        if (signal?.aborted) return;
        setCampaigns(Array.isArray(list) ? list : []);
        setListError('');
      } catch (err) {
        if (signal?.aborted) return;
        if (isAbortError(err, signal)) return;
        setListError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setListLoading(false);
      }
    },
    [mode, token],
  );

  useEffect(() => {
    if (!ready) return;
    const task = createAbortableTask((signal) => loadList(signal));
    return () => task.abort();
  }, [ready, loadList, tick]);

  const loadDetail = useCallback(
    async (engagementId: string, signal?: AbortSignal) => {
      if (!token) return;
      setDetailLoading(true);
      try {
        const [campaignDetail, briefList, planList] = await Promise.all([
          getCampaign(engagementId, {signal}),
          listCampaignBriefs(engagementId, {signal}),
          listCampaignPlans(engagementId, {signal}),
        ]);
        if (signal?.aborted) return;
        setDetail(campaignDetail);
        setBriefs(Array.isArray(briefList) ? briefList : []);
        setPlans(Array.isArray(planList) ? planList : []);
        setDetailError('');
      } catch (err) {
        if (signal?.aborted) return;
        if (isAbortError(err, signal)) return;
        setDetailError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setDetailLoading(false);
      }
    },
    [token],
  );

  useEffect(() => {
    if (!ready || !token || !selectedId) return;
    const task = createAbortableTask((signal) => loadDetail(selectedId, signal));
    return () => task.abort();
  }, [ready, token, selectedId, loadDetail, tick]);

  function deriveCampaignName(text: string): string {
    const firstLine = text
      .split(/\r?\n/)
      .map((line) => line.replace(/^[#>*\-\s]+/, '').trim())
      .find((line) => line.length > 0);
    if (!firstLine) return '';
    const collapsed = firstLine.replace(/\s+/g, ' ').trim();
    return collapsed.length > 80 ? `${collapsed.slice(0, 77).trim()}...` : collapsed;
  }

  async function handleCreateDraft(event: FormEvent) {
    event.preventDefault();
    if (!token) return;
    const text = chatPrompt.trim();
    if (!text) {
      setCreateError(t('chatPromptRequired'));
      return;
    }
    setCreating(true);
    setCreateError('');
    try {
      const created = await createCampaign({
        name: deriveCampaignName(text),
        notes: text,
      });
      try {
        await postSupervisorMessage(created.thread_id, text);
      } catch (postErr) {
        toast({
          title: t('chatStartError'),
          description: errorMessage(postErr),
          tone: 'warning',
        });
      }
      setDetail(null);
      selectCampaign(created.engagement_id);
      setChatPrompt('');
      toast({title: t('created'), tone: 'success'});
      setTick((value) => value + 1);
    } catch (err) {
      setCreateError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  }

  async function copyCampaignId() {
    if (!selectedId || typeof navigator === 'undefined' || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(selectedId);
      toast({title: t('campaignIdCopied'), tone: 'success'});
    } catch {
      // Clipboard may be unavailable; the ID remains visible and selectable.
    }
  }

  function conflictAwareError(err: unknown): string {
    if (err instanceof ApiError && err.status === 409) {
      const message = err.message ?? '';
      // Map the backend's precondition conflicts to the same actionable hints
      // the disabled-button gate shows, so a stale click still explains itself.
      if (/approved brief/i.test(message)) return t('needsApprovedBrief');
      if (/planned campaign state|initial plan requires planned/i.test(message)) {
        return t('needsPlannedState');
      }
      if (/active authorized engagement|outside its authorized/i.test(message)) {
        return t('needsActiveEngagement');
      }
      return t('conflict', {message});
    }
    return errorMessage(err);
  }

  async function handleConfirmBrief(brief: CampaignBrief) {
    if (!selectedId || !token) return;
    // Approve-style: no typed attestation required. An optional note is sent as
    // the confirmation text; the backend only needs it to be non-empty.
    const text = briefConfirmText.trim() || 'Approved by operator';
    setActionBusy(`brief:${brief.id}`);
    setActionError('');
    try {
      await confirmCampaignBrief(selectedId, brief.version, {
        confirmation_text: text,
        target_snapshot_hash: brief.target_snapshot_hash,
      });
      setBriefConfirmText('');
      toast({title: t('approved'), tone: 'success'});
      refresh();
    } catch (err) {
      setActionError(conflictAwareError(err));
    } finally {
      setActionBusy('');
    }
  }

  async function handleConfirmPlan(plan: CampaignPlan) {
    if (!selectedId || !token) return;
    // Approve-style: a single click confirms. The backend identifies the plan by
    // its content hash; no typed attestation is required.
    setActionBusy(`plan:${plan.id}`);
    setActionError('');
    try {
      await confirmCampaignPlan(selectedId, plan.id, {content_hash: plan.content_hash});
      setPlanConfirmText('');
      toast({title: t('approved'), tone: 'success'});
      refresh();
    } catch (err) {
      setActionError(conflictAwareError(err));
    } finally {
      setActionBusy('');
    }
  }

  async function handleConfirmScope(proposal: CampaignScopeProposal) {
    if (!selectedId || !token) return;
    // Approve-style: the operator reads the displayed attestation and clicks
    // Approve. The FE echoes the exact stored attestation the backend requires,
    // so the security meaning is preserved without the operator retyping it.
    const attestation = (proposal.attestation_text ?? '').trim();
    if (!attestation) {
      setActionError(t('scopeConfirmRequired'));
      return;
    }
    setActionBusy(`scope:${proposal.id}`);
    setActionError('');
    try {
      await confirmCampaignScopeProposal(selectedId, proposal.id, {
        attestation,
      });
      toast({title: t('approved'), tone: 'success'});
      refresh();
    } catch (err) {
      setActionError(conflictAwareError(err));
    } finally {
      setActionBusy('');
    }
  }

  async function handleWaiver(event: FormEvent) {
    event.preventDefault();
    if (!selectedId || !token) return;
    const reason = waiverReason.trim();
    if (reason.length < 10) {
      setWaiverError(t('waiverReasonRequired'));
      return;
    }
    setWaiverBusy(true);
    setWaiverError('');
    try {
      await waiveCampaignReport(selectedId, {reason});
      setWaiverReason('');
      toast({title: t('waiverRecorded'), tone: 'success'});
      refresh();
    } catch (err) {
      setWaiverError(conflictAwareError(err));
    } finally {
      setWaiverBusy(false);
    }
  }

  const latestBrief = detail?.latest_brief ?? detail?.approved_brief ?? null;
  const latestPlan = detail?.latest_plan ?? detail?.approved_plan ?? null;
  // Gate the plan Approve button by the same preconditions the backend
  // enforces (engagement active → brief approved → campaign state planned), so
  // the operator is told the missing step instead of hitting a silent 409.
  const planGate = planConfirmGate({
    engagementActive: detail?.engagement_status === 'active',
    briefApproved: latestBrief?.status === 'approved',
    campaignState: detail?.state ?? '',
    planKind: latestPlan?.kind ?? 'initial',
    planBriefCurrent: Boolean(latestBrief?.id) && (latestPlan?.brief_id ?? '') === latestBrief?.id,
  });
  const scopeProposals = detail?.scope_proposals ?? [];
  const pendingScopeProposals = scopeProposals.filter((proposal) => proposal.status === 'proposed');
  const convergence = convergenceSummary(detail?.convergence);
  const waiverRecorded = Boolean(detail?.waiver_recorded ?? detail?.waiver?.recorded);

  const newCampaignForm = (
    <Card data-testid="campaign-chat-onboarding">
      <CardHeader>
        <CardTitle as="h2">{t('newCampaignTitle')}</CardTitle>
        <p className="text-xs text-muted">{t('newCampaignHint')}</p>
        <p className="text-xs text-muted">{t('chatFirstHint')}</p>
      </CardHeader>
      <CardContent>
        <form className="space-y-3" onSubmit={handleCreateDraft}>
          <label className="block space-y-1 text-xs text-muted" htmlFor="campaign-chat-prompt">
            <span>{t('chatPromptLabel')}</span>
            <Textarea
              id="campaign-chat-prompt"
              rows={4}
              value={chatPrompt}
              placeholder={t('chatPromptPlaceholder')}
              onChange={(event) => {
                setChatPrompt(event.target.value);
                if (createError) setCreateError('');
              }}
              disabled={creating}
            />
          </label>
          <div className="flex flex-wrap items-center gap-1.5" data-testid="campaign-chat-examples">
            <span className="text-xs text-muted">{t('chatExamplesLabel')}</span>
            {[t('chatExampleScan'), t('chatExampleFocus'), t('chatExampleApi')].map((example) => (
              <button
                key={example}
                type="button"
                disabled={creating}
                onClick={() => {
                  setChatPrompt(example);
                  if (createError) setCreateError('');
                }}
                className="rounded-none border border-border bg-surface-2 px-2 py-1 text-xs text-text transition-colors hover:border-primary/50 hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
              >
                {example}
              </button>
            ))}
          </div>
          {createError ? (
            <p role="alert" className="text-xs text-danger">
              {createError}
            </p>
          ) : null}
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" loading={creating} disabled={!token || creating}>
              {creating ? t('creating') : t('createAndChat')}
            </Button>
            <Link
              href="/campaigns"
              className="text-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('backToList')}
            </Link>
          </div>
        </form>
      </CardContent>
    </Card>
  );

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        {embedded ? null : (
          <>
            <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
            <p className="text-sm text-muted">{t('subtitle')}</p>
          </>
        )}
        {selectedId ? (
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
            <span>{t('campaignId')}:</span>
            <code
              className="break-all font-mono text-xs text-text"
              data-testid="campaign-id"
            >
              {selectedId}
            </code>
            <button
              type="button"
              className="rounded-none border border-border bg-surface-2 px-2 py-0.5 text-[11px] font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              onClick={() => void copyCampaignId()}
            >
              {t('copyCampaignId')}
            </button>
          </div>
        ) : null}
      </div>
      {embedded ? null : (
        <div className="flex flex-wrap items-center gap-2">
          {mode === 'new' ? (
            <Link
              href="/campaigns"
              className="text-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('backToList')}
            </Link>
          ) : (
            <Link
              href="/campaigns/new"
              className="inline-flex items-center rounded-none bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('newCampaign')}
            </Link>
          )}
        </div>
      )}
    </header>
  );

  if (mode === 'new' && !selectedId) {
    return (
      <div className="space-y-6">
        {header}
        {!ready ? (
          <div aria-busy="true" className="space-y-2">
            <p role="status" className="sr-only">
              {t('loading')}
            </p>
            <Skeleton className="h-36" />
          </div>
        ) : !token ? (
          <ApiUnavailable />
        ) : (
          newCampaignForm
        )}
      </div>
    );
  }

  if (mode === 'list' && !selectedId) {
    return (
      <div className="space-y-6">
        {header}
        {!ready ? (
          <div aria-busy="true" className="space-y-2">
            <p role="status" className="sr-only">
              {t('loading')}
            </p>
            <Skeleton className="h-28" />
          </div>
        ) : !token ? (
          <ApiUnavailable />
        ) : (
          <Card>
            <CardHeader>
              <CardTitle as="h2">{t('selectCampaign')}</CardTitle>
              <p className="text-xs text-muted">{t('selectHint')}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              {listError ? (
                <ErrorState title={t('loadError')} message={listError} onRetry={refresh} />
              ) : listLoading && campaigns.length === 0 ? (
                <div aria-busy="true" className="space-y-2">
                  <p role="status" className="sr-only">
                    {t('loading')}
                  </p>
                  <Skeleton className="h-20" />
                </div>
              ) : campaigns.length === 0 ? (
                <EmptyState title={t('empty')} description={t('emptyHint')} />
              ) : (
                <label className="block space-y-1 text-xs text-muted">
                  <span>{t('selectCampaign')}</span>
                  <select
                    className="w-full rounded-none border border-border bg-surface px-2 py-1.5 text-sm text-text"
                    value=""
                    onChange={(event) => {
                      if (event.target.value) selectCampaign(event.target.value);
                    }}
                  >
                    <option value="">{t('noSelection')}</option>
                    {campaigns.map((item) => (
                      <option key={item.engagement_id} value={item.engagement_id}>
                        {item.name} — {humanizeEnum(item.state)}
                        {uiMode === 'advanced' ? ` (${item.engagement_id})` : ''}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <Link
                  href="/campaigns/new"
                  className="inline-flex items-center rounded-none bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {t('newCampaign')}
                </Link>
                <Button size="sm" variant="secondary" onClick={refresh} disabled={!token}>
                  {t('refresh')}
                </Button>
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    );
  }

  if (!selectedId) {
    return (
      <div className="space-y-6">
        {header}
        {newCampaignForm}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {header}

      {mode === 'list' && !embedded ? (
        <Card>
          <CardContent className="flex flex-wrap items-center gap-3 py-3">
            <label className="flex min-w-0 flex-1 flex-col gap-1 text-xs text-muted sm:flex-row sm:items-center sm:gap-2">
              <span className="shrink-0">{t('selectCampaign')}</span>
              <select
                className="min-w-0 flex-1 rounded-none border border-border bg-surface px-2 py-1.5 text-sm text-text"
                value={selectedId}
                onChange={(event) => selectCampaign(event.target.value || null)}
              >
                {campaigns.map((item) => (
                  <option key={item.engagement_id} value={item.engagement_id}>
                    {item.name} — {humanizeEnum(item.state)}
                    {uiMode === 'advanced' ? ` (${item.engagement_id})` : ''}
                  </option>
                ))}
                {!campaigns.some((item) => item.engagement_id === selectedId) ? (
                  <option value={selectedId}>{selectedId}</option>
                ) : null}
              </select>
            </label>
            <Button size="sm" variant="secondary" onClick={refresh} disabled={!token}>
              {t('refresh')}
            </Button>
          </CardContent>
        </Card>
      ) : null}

      {!token ? (
        <ApiUnavailable />
      ) : detailError && !detail ? (
        /not[_ ]found/i.test(detailError) || detailError.toLowerCase().includes('campaign not found') ? (
          <Card data-testid="campaign-not-found">
            <CardHeader>
              <CardTitle as="h2">{t('campaignNotFoundTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="text-sm text-muted">{t('campaignNotFoundMessage')}</p>
              <p className="break-all font-mono text-xs text-muted">{selectedId}</p>
              <div className="flex flex-wrap items-center gap-3">
                <Link
                  href="/campaigns"
                  className="inline-flex items-center rounded-none bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {t('backToList')}
                </Link>
                <Link
                  href="/campaigns/new"
                  className="text-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {t('newCampaign')}
                </Link>
              </div>
            </CardContent>
          </Card>
        ) : (
          <ErrorState title={t('loadError')} message={detailError} onRetry={refresh} />
        )
      ) : detailLoading && !detail ? (
        <div aria-busy="true" className="space-y-2">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-28" />
          <Skeleton className="h-44" />
        </div>
      ) : detail ? (
        <>
          <div className="flex flex-wrap items-center gap-2 rounded-none border border-border p-2 text-sm">
            <Badge tone={lab ? 'info' : 'warning'}>{lab ? 'LAB' : 'PRODUCTION'}</Badge>
            <Badge tone={canAct ? 'success' : 'neutral'}>{engagement?.status ?? '—'}</Badge>
            {running ? (
              <>
                <span className="text-muted">{t('runningRun', {id: running.id.slice(0, 8)})}</span>
                <Button variant="danger" onClick={handleStop} disabled={!canAct}>
                  ■ {t('stopRun')}
                </Button>
              </>
            ) : (
              <span className="text-muted">{t('noActiveRun')}</span>
            )}
            <Button variant="secondary" onClick={handleRescan} disabled={!canAct}>
              ↻ {t('rescan')}
            </Button>
            <Button variant="ghost" onClick={handleExport} disabled={!selectedId}>
              ⬇ {t('exportReport')}
            </Button>
          </div>

          {selectedId ? <SeverityStats engagementId={selectedId} tick={detail} /> : null}

          <div className="grid items-start gap-4 lg:grid-cols-2">
          <Card data-testid="campaign-supervisor-chat">
            <CardHeader>
              <CardTitle as="h3">{t('chatTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('chatHint')}</p>
            </CardHeader>
            <CardContent>
              <SupervisorChat engagementId={selectedId} />
            </CardContent>
          </Card>

            <div className="space-y-4">
              <EngagementAttackGraph runs={runs} />
              <LiveProgressPanel
                engagementId={selectedId}
                runId={latestPlan?.run_id}
                live={live}
                tick={tick}
              />
            </div>
          </div>

          <CampaignResultSummary engagementId={selectedId} state={detail.state} tick={tick} />

          {uiMode === 'advanced' ? (
          <div
            role="tablist"
            aria-label={t('tabsLabel')}
            data-testid="campaign-tabs"
            className="flex flex-wrap gap-1 border-b border-border"
          >
            {[
              ['concierge', t('tabConcierge')],
              ['coverage', t('coverageTitle')],
              ['labs', t('labTitle')],
              ['triggers', t('triggersTitle')],
              ['plans', t('planTitle')],
            ].map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                id={`campaign-tab-button-${key}`}
                aria-selected={campaignTab === key}
                aria-controls={`campaign-tab-${key}`}
                data-testid={`campaign-tab-${key}`}
                onClick={() => {
                  setCampaignTab(key);
                  window.setTimeout(() => {
                    const panel = document.getElementById(`campaign-tab-${key}`);
                    if (panel) {
                      panel.scrollIntoView?.({block: 'start'});
                      panel.focus?.();
                    }
                  }, 0);
                }}
                className={
                  campaignTab === key
                    ? 'border-b-2 border-primary px-3 py-2 text-sm font-medium text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring'
                    : 'border-b-2 border-transparent px-3 py-2 text-sm font-medium text-muted hover:text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring'
                }
              >
                {label}
              </button>
            ))}
          </div>
          ) : null}
          <Card id="campaign-tab-concierge" tabIndex={-1} data-campaign-panel="concierge">
            <CardHeader>
              <div className="flex flex-wrap items-center gap-2">
                <CardTitle as="h2">{detail.name || detail.engagement_id}</CardTitle>
                <Badge tone={statusTone(detail.state)}>{humanizeEnum(detail.state)}</Badge>
                {detail.incomplete ? <Badge tone="warning">{t('waiverIncomplete')}</Badge> : null}
              </div>
              {uiMode === 'advanced' ? (
                <p className="break-all font-mono text-[11px] text-muted">{detail.engagement_id}</p>
              ) : null}
            </CardHeader>
            {/* Simple mode drops the state/engagement/authorized/updated grid
                (the result card already carries the status) and keeps only the
                operator's own notes. Advanced keeps the full metadata. */}
            {uiMode === 'advanced' ? (
              <CardContent>
                <dl className="grid gap-2 text-xs sm:grid-cols-3">
                  <div>
                    <dt className="text-muted">{t('state')}</dt>
                    <dd className="text-text">{humanizeEnum(detail.state)}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('engagementStatus')}</dt>
                    <dd className="text-text">{humanizeEnum(detail.engagement_status)}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('authorizedBy')}</dt>
                    <dd className="text-text">{detail.authorized_by || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('updated')}</dt>
                    <dd className="text-text">{formatDateTimeUTC(detail.updated_at, locale)}</dd>
                  </div>
                  {detail.notes ? (
                    <div className="sm:col-span-2">
                      <dt className="text-muted">{t('notesLabel')}</dt>
                      <dd className="whitespace-pre-wrap break-words text-text">{detail.notes}</dd>
                    </div>
                  ) : null}
                </dl>
              </CardContent>
            ) : detail.notes ? (
              <CardContent>
                <div className="text-xs">
                  <div className="text-muted">{t('notesLabel')}</div>
                  <p className="whitespace-pre-wrap break-words text-text">{detail.notes}</p>
                </div>
              </CardContent>
            ) : null}
          </Card>

          {actionError ? (
            <p role="alert" className="rounded-none border border-danger/40 bg-danger/10 p-3 text-sm text-danger">
              {actionError}
            </p>
          ) : null}

          {latestBrief ? (
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle as="h3">{uiMode === 'advanced' ? t('briefTitle') : t('briefTitleSimple')}</CardTitle>
                  {uiMode === 'advanced' ? (
                    <Badge tone="neutral">{t('briefVersion', {version: latestBrief.version})}</Badge>
                  ) : null}
                  <Badge tone={statusTone(latestBrief.status)}>
                    {t('briefStatus', {status: humanizeEnum(latestBrief.status)})}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div className="space-y-1">
                  <div className="text-xs text-muted">{t('briefObjective')}</div>
                  <div className="whitespace-pre-wrap break-words text-text">
                    {briefField(latestBrief, 'objective') || '—'}
                  </div>
                </div>
                <div className="grid gap-2 text-xs sm:grid-cols-2">
                  {uiMode === 'advanced' ? (
                    <div>
                      <div className="text-muted">{t('briefTargets')}</div>
                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                        {briefField(latestBrief, 'targets') || '[]'}
                      </pre>
                    </div>
                  ) : null}
                  {uiMode === 'advanced' ? (
                    <div>
                      <div className="text-muted">{t('briefScope')}</div>
                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                        {briefField(latestBrief, 'scope') || pretty(latestBrief.scope)}
                      </pre>
                    </div>
                  ) : null}
                  <div>
                    <div className="text-muted">{t('briefImpactGoals')}</div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {(latestBrief.impact_goals ?? []).map((goal) => (
                        <Badge key={goal} tone="info">
                          {humanizeEnum(goal)}
                        </Badge>
                      ))}
                    </div>
                  </div>
                  {uiMode === 'advanced' ? (
                    <div>
                      <div className="text-muted">{t('briefLabSpec')}</div>
                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                        {briefField(latestBrief, 'lab_spec') || '{}'}
                      </pre>
                    </div>
                  ) : null}
                </div>
                {uiMode === 'advanced' ? (
                  <div className="break-all font-mono text-[11px] text-muted">
                    {t('targetSnapshotHash')}: {latestBrief.target_snapshot_hash}
                  </div>
                ) : null}
                {latestBrief.status === 'proposed' ? (
                  <div className="space-y-2 rounded-none border border-border bg-surface-2/30 p-3" data-testid="campaign-brief-confirm">
                    {uiMode === 'advanced' ? (
                    <dl className="grid gap-1 text-[11px] text-muted sm:grid-cols-2">
                      <div className="break-all"><dt className="inline">{t('proposalHash')}: </dt><dd className="inline font-mono">{latestBrief.content_hash || '—'}</dd></div>
                      <div className="break-all"><dt className="inline">{t('targetSnapshotHash')}: </dt><dd className="inline font-mono">{latestBrief.target_snapshot_hash || '—'}</dd></div>
                    </dl>
                    ) : null}
                    <p className="text-[11px] text-muted">{t('confirmConsequences')}</p>
                    <label className="block space-y-1 text-xs text-muted">
                      <span>{t('approveReasonPlaceholder')}</span>
                      <Textarea
                        rows={2}
                        value={briefConfirmText}
                        placeholder={t('approveReasonPlaceholder')}
                        onChange={(event) => setBriefConfirmText(event.target.value)}
                        disabled={actionBusy !== ''}
                      />
                    </label>
                    <Button
                      size="sm"
                      loading={actionBusy === `brief:${latestBrief.id}`}
                      disabled={!token || actionBusy !== ''}
                      onClick={() => void handleConfirmBrief(latestBrief)}
                    >
                      {t('confirmBrief')}
                    </Button>
                  </div>
                ) : null}
                {uiMode === 'advanced' ? (
                <details>
                  <summary className="cursor-pointer text-xs text-muted hover:text-text">
                    {t('briefDetails')}
                  </summary>
                  <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                    {pretty(latestBrief.brief)}
                  </pre>
                </details>
                ) : null}
              </CardContent>
            </Card>
          ) : null}

          {latestPlan ? (
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle as="h3">{uiMode === 'advanced' ? t('planTitle') : t('planTitleSimple')}</CardTitle>
                  {uiMode === 'advanced' ? (
                    <Badge tone="neutral">{t('planIteration', {iteration: latestPlan.iteration})}</Badge>
                  ) : null}
                  <Badge tone={statusTone(latestPlan.status)}>
                    {t('planStatus', {status: humanizeEnum(latestPlan.status)})}
                  </Badge>
                  {uiMode === 'advanced' ? (
                    <Badge tone="info">{t('planKind', {kind: humanizeEnum(latestPlan.kind)})}</Badge>
                  ) : null}
                </div>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div className="space-y-1">
                  <div className="text-xs text-muted">{t('planGoal')}</div>
                  <div className="whitespace-pre-wrap break-words text-text">{planGoalText(latestPlan) || '—'}</div>
                </div>
                {uiMode === 'advanced' ? (
                <div className="grid gap-2 text-xs sm:grid-cols-2">
                  <div>
                    <div className="text-muted">{t('planDetails')}</div>
                    <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                      {pretty(latestPlan.plan)}
                    </pre>
                  </div>
                  <div>
                    <div className="text-muted">{t('planReason')}</div>
                    <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                      {pretty(latestPlan.reason)}
                    </pre>
                  </div>
                </div>
                ) : null}
                {uiMode === 'advanced' ? (
                  <div className="break-all font-mono text-[11px] text-muted">
                    {t('planContentHash')}: {latestPlan.content_hash}
                    {latestPlan.run_id ? ` · ${t('runId')}: ${latestPlan.run_id}` : ''}
                  </div>
                ) : null}
                {latestPlan.status === 'proposed' ? (
                  <div className="space-y-2 rounded-none border border-border bg-surface-2/30 p-3" data-testid="campaign-plan-confirm">
                    {uiMode === 'advanced' ? (
                    <dl className="grid gap-1 text-[11px] text-muted sm:grid-cols-2">
                      <div className="break-all"><dt className="inline">{t('proposalHash')}: </dt><dd className="inline font-mono">{latestPlan.content_hash || '—'}</dd></div>
                      <div className="break-all"><dt className="inline">{t('targetSnapshotHash')}: </dt><dd className="inline font-mono">{latestBrief?.target_snapshot_hash || '—'}</dd></div>
                    </dl>
                    ) : null}
                    <p className="text-[11px] text-muted">{t('confirmConsequences')}</p>
                    <label className="block space-y-1 text-xs text-muted">
                      <span>{t('approveReasonPlaceholder')}</span>
                      <Textarea
                        rows={2}
                        value={planConfirmText}
                        placeholder={t('approveReasonPlaceholder')}
                        onChange={(event) => setPlanConfirmText(event.target.value)}
                        disabled={actionBusy !== ''}
                      />
                    </label>
                    {!planGate.enabled && planGate.reasonKey ? (
                      <p className="text-[11px] text-warning">{t(planGate.reasonKey)}</p>
                    ) : null}
                    <Button
                      size="sm"
                      loading={actionBusy === `plan:${latestPlan.id}`}
                      disabled={!planGate.enabled || !token || actionBusy !== ''}
                      onClick={() => void handleConfirmPlan(latestPlan)}
                    >
                      {t('approve')}
                    </Button>
                  </div>
                ) : null}
              </CardContent>
            </Card>
          ) : null}

          {pendingScopeProposals.length > 0 ? (
            <Card>
              <CardHeader>
                <CardTitle as="h3">{t('scopeTitle')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {pendingScopeProposals.map((proposal) => (
                  <div key={proposal.id} className="space-y-2 rounded-none border border-border bg-surface-2/30 p-3 text-sm" data-testid="campaign-scope-confirm">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="warning">{humanizeEnum(proposal.status)}</Badge>
                      {uiMode === 'advanced' ? (
                        <span className="break-all font-mono text-[11px] text-muted">{t('proposalHash')}: {proposal.id}</span>
                      ) : null}
                    </div>
                    {uiMode === 'advanced' ? (
                    <dl className="grid gap-1 text-[11px] text-muted sm:grid-cols-2">
                      <div className="break-all"><dt className="inline">{t('proposalHash')}: </dt><dd className="inline font-mono">{proposal.id}</dd></div>
                      <div className="break-all"><dt className="inline">{t('targetSnapshotHash')}: </dt><dd className="inline font-mono">{latestBrief?.target_snapshot_hash || '—'}</dd></div>
                    </dl>
                    ) : null}
                    <p className="text-[11px] text-muted">{t('confirmConsequences')}</p>
                    {uiMode === 'advanced' ? (
                    <div>
                      <div className="text-xs text-muted">{t('scopeDelta')}</div>
                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                        {pretty(proposal.delta)}
                      </pre>
                    </div>
                    ) : null}
                    <div>
                      <div className="text-xs text-muted">{t('scopeAttestation')}</div>
                      <div className="whitespace-pre-wrap break-words text-text">{proposal.attestation_text}</div>
                    </div>
                    <Button
                      size="sm"
                      loading={actionBusy === `scope:${proposal.id}`}
                      disabled={!token || actionBusy !== ''}
                      onClick={() => void handleConfirmScope(proposal)}
                    >
                      {t('approve')}
                    </Button>
                  </div>
                ))}
              </CardContent>
            </Card>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle as="h3">{uiMode === 'advanced' ? t('convergenceTitle') : t('convergenceTitleSimple')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={statusTone(detail.state)}>{humanizeEnum(detail.state)}</Badge>
                {convergence ? (
                  <Badge tone={convergence.passed ? 'success' : 'warning'}>
                    {convergence.passed ? t('convergencePassed') : t('convergenceFailed')}
                  </Badge>
                ) : null}
                {convergence && uiMode === 'advanced' ? (
                  <span className="text-xs text-muted">{t('convergenceGaps', {count: convergence.gaps})}</span>
                ) : null}
                {waiverRecorded ? <Badge tone="warning">{t('waiverIncomplete')}</Badge> : null}
              </div>
              {uiMode === 'advanced' && convergence?.hash ? (
                <div className="break-all font-mono text-[11px] text-muted">
                  {t('convergenceAudit')}: {convergence.hash}
                </div>
              ) : null}
              {waiverRecorded ? (
                <p className="text-xs text-muted">{t('waiverIncomplete')}</p>
              ) : uiMode === 'advanced' ? (
                <form className="space-y-2 rounded-none border border-border bg-surface-2/30 p-3" onSubmit={handleWaiver}>
                  <div className="text-xs font-medium text-text">{t('waiverTitle')}</div>
                  <p className="text-[11px] text-muted">{t('waiverHint')}</p>
                  <label className="block space-y-1 text-xs text-muted">
                    <span>{t('waiverReason')}</span>
                    <Textarea
                      rows={2}
                      value={waiverReason}
                      placeholder={t('waiverReasonPlaceholder')}
                      onChange={(event) => setWaiverReason(event.target.value)}
                      disabled={waiverBusy}
                    />
                  </label>
                  {waiverError ? (
                    <p role="alert" className="text-xs text-danger">
                      {waiverError}
                    </p>
                  ) : null}
                  <Button
                    type="submit"
                    size="sm"
                    loading={waiverBusy}
                    disabled={!token || waiverBusy || waiverReason.trim().length < 10}
                  >
                    {waiverBusy ? t('waiverSubmitting') : t('waiverSubmit')}
                  </Button>
                </form>
              ) : null}
            </CardContent>
          </Card>

          {(() => {
            const advancedPanels = (
              <>
          <div id="campaign-tab-coverage" tabIndex={-1} data-campaign-panel="coverage">
            <CoveragePanel engagementId={selectedId} onEvidenceSelect={setFocusEvidenceId} />
          </div>
          <div id="campaign-tab-labs" tabIndex={-1} data-campaign-panel="labs">
            <LabReplayPanel engagementId={selectedId} />
          </div>
          <div id="campaign-tab-triggers" tabIndex={-1} data-campaign-panel="triggers">
            <TriggerPanel engagementId={selectedId} />
          </div>

          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('evidenceTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('evidenceHint')}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              <div data-testid="evidenceReveal" className="rounded-none border border-border bg-surface-2/30 p-3 text-xs">
                <div className="font-medium text-text">{t('evidenceReveal')}</div>
                <p className="mt-1 text-muted">{t('evidenceMaskedNote')}</p>
                <div className="mt-2 flex flex-wrap gap-1">
                  {EVIDENCE_CLASSES.map((secretClass) => (
                    <Badge key={secretClass} tone="neutral">
                      {secretClass}
                    </Badge>
                  ))}
                </div>
              </div>
              <EvidenceViewer engagementId={selectedId} focusEvidenceId={focusEvidenceId} />
            </CardContent>
          </Card>

          <Card id="campaign-tab-plans" tabIndex={-1} data-campaign-panel="plans">
            <CardHeader>
              <CardTitle as="h3">{t('detailsTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              <details>
                <summary className="cursor-pointer text-muted hover:text-text">
                  {t('briefTitle')} ({briefs.length})
                </summary>
                <ul className="mt-2 space-y-1">
                  {briefs.map((brief) => (
                    <li key={brief.id} className="break-all font-mono text-[11px]">
                      {t('briefVersion', {version: brief.version})} · {humanizeEnum(brief.status)} · {brief.content_hash}
                    </li>
                  ))}
                </ul>
              </details>
              <details>
                <summary className="cursor-pointer text-muted hover:text-text">
                  {t('planTitle')} ({plans.length})
                </summary>
                <ul className="mt-2 space-y-1">
                  {plans.map((plan) => (
                    <li key={plan.id} className="break-all font-mono text-[11px]">
                      {t('planIteration', {iteration: plan.iteration})} · {humanizeEnum(plan.kind)} ·{' '}
                      {humanizeEnum(plan.status)} {plan.run_id ? `· ${plan.run_id}` : ''}
                    </li>
                  ))}
                </ul>
              </details>
            </CardContent>
          </Card>
              </>
            );
            return uiMode === 'advanced' ? (
              advancedPanels
            ) : (
              <details
                className="rounded-none border border-border bg-surface"
                data-testid="campaign-advanced-details"
              >
                <summary className="cursor-pointer px-3 py-2.5 text-sm font-medium text-muted hover:text-text">
                  {t('advancedDetails')}
                </summary>
                <div className="space-y-6 p-3 pt-0">{advancedPanels}</div>
              </details>
            );
          })()}
        </>
      ) : null}
    </div>
  );
}
