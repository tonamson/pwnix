'use client';

import {useCallback, useEffect, useId, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  activateEngagement,
  archiveEngagement,
  createRun,
  deleteEngagement,
  getEngagement,
  listRunsByEngagement,
  updateEngagement,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Engagement, EngagementInput, Run} from '@/lib/types';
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
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import AppArtifactPanel from '@/components/AppArtifactPanel';
import CampaignChat from '@/components/CampaignChat';
import EngagementFormModal from '@/components/EngagementFormModal';
import EngagementWorkersCard from '@/components/EngagementWorkersCard';
import EngagementInsights from '@/components/EngagementInsights';
import {useUiMode} from '@/components/use-ui-mode';
import EngagementNetworkPanel from '@/components/EngagementNetworkPanel';
import EvidenceViewer from '@/components/EvidenceViewer';
import IAPLedgerPanel from '@/components/IAPLedgerPanel';
import PentestMapView from '@/components/PentestMapView';
import MITMPanel from '@/components/MITMPanel';
import PlatformLabPanel from '@/components/PlatformLabPanel';
import REAAnalysisPanel from '@/components/REAAnalysisPanel';
import RunWorkersPanel from '@/components/RunWorkersPanel';
import ScopePolicyPanel from '@/components/ScopePolicyPanel';
import SupervisorChat from '@/components/SupervisorChat';

type EngagementDetailProps = {
  engagementId: string;
  onBack: () => void;
  onChanged?: () => void;
  onDeleted?: () => void;
};

type RunFormErrors = Partial<Record<'goal' | 'routing', string>>;

function isUnsetDate(value: string): boolean {
  return !value || value.startsWith('0001-01-01');
}

function runStatusKey(status: string): string {
  const map: Record<string, string> = {
    queued: 'statusQueued',
    running: 'statusRunning',
    pausing: 'statusPausing',
    paused: 'statusPaused',
    stopping: 'statusStopping',
    stopped: 'statusStopped',
    completed: 'statusCompleted',
    failed: 'statusFailed',
  };
  return map[status] ?? '';
}

function DetailItem({label, children}: {label: string; children: React.ReactNode}) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-0.5 whitespace-pre-wrap break-words text-sm text-text">{children}</dd>
    </div>
  );
}

function DetailSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-9 w-40" />
      <Skeleton className="h-20" />
      <Skeleton className="h-64" />
    </div>
  );
}

function EngagementRunsPanel({engagementId}: {engagementId: string}) {
  const t = useTranslations('Engagements');
  const tRuns = useTranslations('Runs');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();
  const baseId = useId();

  const [runs, setRuns] = useState<Run[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [goal, setGoal] = useState('');
  const [routing, setRouting] = useState('');
  const [formErrors, setFormErrors] = useState<RunFormErrors>({});
  const [starting, setStarting] = useState(false);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setRuns([]);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const list = await listRunsByEngagement(engagementId, {signal});
        if (signal?.aborted) return;
        setRuns(list);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, load, retryTick]);

  const statusText = (status: string) => {
    const key = runStatusKey(status);
    return key ? tRuns(key) : humanizeEnum(status);
  };

  const originLabel = (origin: string) => {
    if (origin === 'api') return t('originApi');
    if (origin === 'supervisor') return t('originSupervisor');
    return humanizeEnum(origin);
  };

  async function startRun(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextErrors: RunFormErrors = {};
    const trimmedGoal = goal.trim();
    const trimmedRouting = routing.trim();
    let parsedRouting: Record<string, unknown> | undefined;

    if (trimmedGoal === '') nextErrors.goal = t('runGoalRequired');
    if (trimmedRouting !== '') {
      try {
        const parsed: unknown = JSON.parse(trimmedRouting);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          nextErrors.routing = t('modelRoutingInvalid');
        } else {
          parsedRouting = parsed as Record<string, unknown>;
        }
      } catch {
        nextErrors.routing = t('modelRoutingInvalid');
      }
    }
    setFormErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    setStarting(true);
    try {
      const input = parsedRouting
        ? {goal: trimmedGoal, model_routing: parsedRouting}
        : {goal: trimmedGoal};
      const created = await createRun(engagementId, input);
      setGoal('');
      setRouting('');
      setFormErrors({});
      toast({
        title: t('runStarted'),
        description: created?.id ? `${t('runId')}: ${created.id}` : undefined,
        tone: 'success',
      });
      await load();
    } catch (err) {
      toast({title: t('runStartError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setStarting(false);
    }
  }

  if (!ready || (loading && runs.length === 0 && !error)) {
    return (
      <div className="space-y-4" aria-busy="true">
        <p role="status" className="sr-only">
          {t('runsLoading')}
        </p>
        <Skeleton className="h-40" />
        <Skeleton className="h-48" />
      </div>
    );
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  const liveRun = runs.find((run) => {
    const status = run.status as string;
    return status === 'running' || status === 'queued' || status === 'pausing' || status === 'paused' || status === 'stopping';
  }) ?? runs[0];

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>{t('startRunTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('startRunIntro')}</p>
        </CardHeader>
        <CardContent>
          <form onSubmit={startRun} noValidate className="space-y-4">
            <div className="space-y-1">
              <label htmlFor={`${baseId}-goal`} className="text-xs font-medium text-muted">
                {t('runGoal')}
              </label>
              <Textarea
                id={`${baseId}-goal`}
                value={goal}
                onChange={(event) => {
                  setGoal(event.target.value);
                  if (formErrors.goal) {
                    setFormErrors((current) => ({...current, goal: undefined}));
                  }
                }}
                placeholder={t('runGoalPlaceholder')}
                rows={3}
                aria-invalid={formErrors.goal ? true : undefined}
                aria-describedby={formErrors.goal ? `${baseId}-goal-error` : undefined}
              />
              {formErrors.goal ? (
                <p id={`${baseId}-goal-error`} className="text-xs text-danger">
                  {formErrors.goal}
                </p>
              ) : null}
            </div>

            <div className="space-y-1">
              <label htmlFor={`${baseId}-routing`} className="text-xs font-medium text-muted">
                {t('modelRouting')}
              </label>
              <Textarea
                id={`${baseId}-routing`}
                value={routing}
                onChange={(event) => {
                  setRouting(event.target.value);
                  if (formErrors.routing) {
                    setFormErrors((current) => ({...current, routing: undefined}));
                  }
                }}
                rows={3}
                className="min-h-20 font-mono text-xs"
                placeholder={t('modelRoutingPlaceholder')}
                aria-invalid={formErrors.routing ? true : undefined}
                aria-describedby={formErrors.routing ? `${baseId}-routing-error` : `${baseId}-routing-hint`}
              />
              {formErrors.routing ? (
                <p id={`${baseId}-routing-error`} className="text-xs text-danger">
                  {formErrors.routing}
                </p>
              ) : (
                <p id={`${baseId}-routing-hint`} className="text-xs text-muted">
                  {t('modelRoutingHint')}
                </p>
              )}
            </div>

            <Button type="submit" loading={starting}>
              {starting ? t('startingRun') : t('startRun')}
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle>{t('runsTitle')}</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setRetryTick((value) => value + 1)}
              disabled={loading}
            >
              {t('refresh')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {error ? (
            <ErrorState
              title={t('runsLoadError')}
              message={error}
              onRetry={() => setRetryTick((value) => value + 1)}
              retryLabel={t('retry')}
            />
          ) : runs.length === 0 ? (
            <EmptyState title={t('runsEmpty')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('runStatus')}</TableHead>
                  <TableHead>{t('runGoal')}</TableHead>
                  <TableHead>{t('runOrigin')}</TableHead>
                  <TableHead>{t('runCreated')}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t('runAction')}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((run) => (
                  <TableRow key={run.id}>
                    <TableCell>
                      <Badge tone={statusTone(run.status)}>{statusText(run.status)}</Badge>
                    </TableCell>
                    <TableCell className="min-w-[12rem] max-w-md">
                      <div className="break-words font-medium text-text">{run.goal || '—'}</div>
                      <div className="mt-0.5 break-all font-mono text-xs text-muted">{run.id}</div>
                    </TableCell>
                    <TableCell>
                      <Badge tone="neutral">{originLabel(run.origin)}</Badge>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-muted">
                      {formatDateTimeLocal(run.created_at, locale)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Link
                        href={{pathname: '/runs', query: {engagement_id: engagementId, id: run.id}}}
                        className="text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        {t('openRun')}
                      </Link>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {liveRun ? (
        <RunWorkersPanel
          runId={liveRun.id}
          active={liveRun.status === 'running' || liveRun.status === 'queued' || liveRun.status === 'pausing'}
        />
      ) : null}
    </div>
  );
}

export default function EngagementDetail({
  engagementId,
  onBack,
  onChanged,
  onDeleted,
}: EngagementDetailProps) {
  const t = useTranslations('Engagements');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [engagement, setEngagement] = useState<Engagement | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [activeTab, setActiveTab] = useState('overview');
  const [uiMode] = useUiMode();
  const [actionBusy, setActionBusy] = useState<'activate' | 'archive' | null>(null);
  const [editOpen, setEditOpen] = useState(false);
  const [editError, setEditError] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    setEngagement(null);
    setActiveTab('overview');
    setEditOpen(false);
    setEditError('');
    setDeleteOpen(false);
    setError('');
  }, [engagementId]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagement(null);
      setLoading(false);
      setError('');
      return;
    }
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      try {
        const data = await getEngagement(engagementId, {signal: controller.signal});
        if (controller.signal.aborted) return;
        setEngagement(data);
        setError('');
      } catch (err) {
        if (controller.signal.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [engagementId, ready, token, retryTick]);

  const statusLabels: Record<string, string> = {
    draft: t('statusDraft'),
    active: t('statusActive'),
    archived: t('statusArchived'),
  };
  const statusText = (status: string) => statusLabels[status] ?? humanizeEnum(status);

  function boundaryText(value: string): string {
    if (isUnsetDate(value)) return t('unbounded');
    return formatDateTimeLocal(value, locale);
  }

  async function transition(action: 'activate' | 'archive') {
    if (!engagement) return;
    setActionBusy(action);
    try {
      const updated =
        action === 'activate'
          ? await activateEngagement(engagement.id)
          : await archiveEngagement(engagement.id);
      setEngagement(updated);
      toast({
        title: t(action === 'activate' ? 'activated' : 'archived'),
        tone: 'success',
      });
      onChanged?.();
    } catch (err) {
      toast({title: t('actionError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setActionBusy(null);
    }
  }

  async function saveEdit(input: EngagementInput) {
    if (!engagement) return;
    setSavingEdit(true);
    setEditError('');
    try {
      const updated = await updateEngagement(engagement.id, input);
      setEngagement(updated);
      setEditOpen(false);
      toast({title: t('saved'), tone: 'success'});
      onChanged?.();
    } catch (err) {
      setEditError(errorMessage(err));
    } finally {
      setSavingEdit(false);
    }
  }

  async function confirmDelete() {
    if (!engagement) return;
    setDeleting(true);
    try {
      await deleteEngagement(engagement.id);
      setDeleteOpen(false);
      toast({title: t('deleted'), tone: 'success'});
      onDeleted?.();
    } catch (err) {
      setDeleteOpen(false);
      toast({title: t('deleteError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setDeleting(false);
    }
  }

  const backButton = (
    <Button variant="ghost" size="sm" onClick={onBack} className="-ml-2">
      <span aria-hidden="true">←</span>
      {t('backToList')}
    </Button>
  );

  if (!ready) {
    return <DetailSkeleton label={t('loading')} />;
  }

  if (!token) {
    return (
      <div className="space-y-4">
        {backButton}
        <ApiUnavailable />
      </div>
    );
  }

  if (loading && !engagement) {
    return (
      <div className="space-y-2">
        {backButton}
        <DetailSkeleton label={t('loading')} />
      </div>
    );
  }

  if (error && !engagement) {
    return (
      <div className="space-y-4">
        {backButton}
        <ErrorState
          title={t('loadDetailError')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  if (!engagement) return null;

  return (
    <div className="space-y-4">
      <div>{backButton}</div>

      <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="break-words text-2xl font-semibold tracking-tight text-text">
              {engagement.name}
            </h1>
            <Badge tone={statusTone(engagement.status)}>{statusText(engagement.status)}</Badge>
          </div>
          <p className="text-sm text-muted">{t('detailSubtitle')}</p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              setEditError('');
              setEditOpen(true);
            }}
          >
            {t('edit')}
          </Button>
          <Button
            size="sm"
            loading={actionBusy === 'activate'}
            disabled={engagement.status === 'active' || actionBusy !== null}
            onClick={() => {
              void transition('activate');
            }}
          >
            {t('activate')}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            loading={actionBusy === 'archive'}
            disabled={engagement.status === 'archived' || actionBusy !== null}
            onClick={() => {
              void transition('archive');
            }}
          >
            {t('archive')}
          </Button>
          <Button variant="danger" size="sm" onClick={() => setDeleteOpen(true)}>
            {t('delete')}
          </Button>
        </div>
      </header>

      {/* Simple mode keeps the four tabs an operator actually uses before and
          during a run (Overview, Scope & Policy, Supervisor, Runs). The rest
          (Network map, Graph, Evidence, Platforms, Workflow) are power-user
          surfaces and only show in Advanced. */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="overview">{t('tabOverview')}</TabsTrigger>
          <TabsTrigger value="scope">{t('tabScopePolicy')}</TabsTrigger>
          <TabsTrigger value="supervisor">{t('tabSupervisor')}</TabsTrigger>
          <TabsTrigger value="runs">{t('tabRuns')}</TabsTrigger>
          {uiMode === 'advanced' ? (
            <>
              <TabsTrigger value="network">{t('tabNetwork')}</TabsTrigger>
              <TabsTrigger value="graph">{t('tabGraph')}</TabsTrigger>
              <TabsTrigger value="evidence">{t('tabEvidence')}</TabsTrigger>
              <TabsTrigger value="platforms">{t('tabPlatforms')}</TabsTrigger>
              <TabsTrigger value="campaign">{t('tabCampaign')}</TabsTrigger>
            </>
          ) : null}
        </TabsList>

        <TabsContent value="overview">
          {/* Compact at-a-glance strip so the key facts read without scrolling. */}
          <dl className="grid grid-cols-2 gap-px border border-border bg-border sm:grid-cols-4">
            <div className="min-w-0 bg-surface p-3">
              <dt className="text-[0.6875rem] font-medium uppercase tracking-wide text-muted">
                {t('client')}
              </dt>
              <dd className="mt-1 break-words text-sm font-medium text-text">
                {engagement.client || '—'}
              </dd>
            </div>
            <div className="min-w-0 bg-surface p-3">
              <dt className="text-[0.6875rem] font-medium uppercase tracking-wide text-muted">
                {t('authorizationWindow')}
              </dt>
              <dd className="mt-1 break-words text-sm text-text">
                {boundaryText(engagement.valid_from)} → {boundaryText(engagement.valid_to)}
              </dd>
            </div>
            <div className="min-w-0 bg-surface p-3">
              <dt className="text-[0.6875rem] font-medium uppercase tracking-wide text-muted">
                {t('status')}
              </dt>
              <dd className="mt-1">
                <Badge tone={statusTone(engagement.status)}>{statusText(engagement.status)}</Badge>
              </dd>
            </div>
            <div className="min-w-0 bg-surface p-3">
              <dt className="text-[0.6875rem] font-medium uppercase tracking-wide text-muted">
                {t('updatedAt')}
              </dt>
              <dd className="mt-1 break-words text-sm text-text">
                {formatDateTimeLocal(engagement.updated_at, locale)}
              </dd>
            </div>
          </dl>

          <div className="mt-6 grid items-start gap-6 lg:grid-cols-3">
            <div className="space-y-6 lg:col-span-2">
              {/* The card itself renders a compact one-line-per-worker summary
                  in simple mode and the full live panel in Advanced. */}
              <EngagementWorkersCard engagementId={engagement.id} />
              {/* A draft project has never run, so the insights card would
                  render "Runs: 0 / Findings: none / No tool executions / ..."
                  across every section — pure noise. Replace it with a single
                  hint until activation. */}
              {engagement.status === 'draft' ? (
                <Card>
                  <CardHeader>
                    <CardTitle>{t('draftOverviewTitle')}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm text-muted">{t('draftOverviewBody')}</p>
                  </CardContent>
                </Card>
              ) : (
                <EngagementInsights engagementId={engagement.id} />
              )}
            </div>

            <aside className="space-y-6">
              <Card>
                <CardHeader>
                  <CardTitle>{t('quickLinksTitle')}</CardTitle>
                </CardHeader>
                <CardContent className="flex flex-col gap-2">
                  <Button
                    variant="secondary"
                    className="h-auto w-full flex-col items-start gap-0.5 whitespace-normal py-3 text-left"
                    onClick={() => setActiveTab('scope')}
                  >
                    <span className="text-sm font-medium text-primary">{t('quickScopePolicy')}</span>
                    <span className="text-xs text-muted">{t('quickScopePolicyDescription')}</span>
                  </Button>
                  <Button
                    variant="secondary"
                    className="h-auto w-full flex-col items-start gap-0.5 whitespace-normal py-3 text-left"
                    onClick={() => setActiveTab('supervisor')}
                  >
                    <span className="text-sm font-medium text-primary">{t('quickSupervisor')}</span>
                    <span className="text-xs text-muted">{t('quickSupervisorDescription')}</span>
                  </Button>
                  <Button
                    variant="secondary"
                    className="h-auto w-full flex-col items-start gap-0.5 whitespace-normal py-3 text-left"
                    onClick={() => setActiveTab('runs')}
                  >
                    <span className="text-sm font-medium text-primary">{t('quickRuns')}</span>
                    <span className="text-xs text-muted">{t('quickRunsDescription')}</span>
                  </Button>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle>{t('overviewTitle')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="space-y-4">
                    <DetailItem label={t('contractRef')}>{engagement.contract_ref || '—'}</DetailItem>
                    <DetailItem label={t('authorizedBy')}>{engagement.authorized_by || '—'}</DetailItem>
                    <DetailItem label={t('notes')}>{engagement.notes || '—'}</DetailItem>
                    <DetailItem label={t('createdAt')}>
                      {formatDateTimeLocal(engagement.created_at, locale)}
                    </DetailItem>
                    <DetailItem label={t('engagementId')}>
                      <span className="break-all font-mono text-xs">{engagement.id}</span>
                    </DetailItem>
                  </dl>
                </CardContent>
              </Card>
            </aside>
          </div>
        </TabsContent>

        <TabsContent value="scope">
          <p className="mb-4 rounded-none border border-border bg-surface-2/40 p-3 text-xs text-muted">
            {t('scopePolicyL3Notice')}
          </p>
          <ScopePolicyPanel engagementId={engagement.id} />
        </TabsContent>

        <TabsContent value="supervisor">
          <SupervisorChat engagementId={engagement.id} />
        </TabsContent>

        <TabsContent value="runs">
          <EngagementRunsPanel engagementId={engagement.id} />
        </TabsContent>

        <TabsContent value="network">
          <div className="space-y-3">
            <h2 className="text-base font-semibold text-text">{t('tabNetwork')}</h2>
            <p className="text-sm text-muted">{t('networkTabHint')}</p>
            <EngagementNetworkPanel engagementId={engagement.id} />
          </div>
        </TabsContent>

        <TabsContent value="graph">
          <PentestMapView engagementId={engagement.id} />
        </TabsContent>

        <TabsContent value="evidence">
          <div className="space-y-3">
            <h2 className="text-base font-semibold text-text">{t('tabEvidence')}</h2>
            <EvidenceViewer engagementId={engagement.id} />
          </div>
        </TabsContent>

        <TabsContent value="platforms">
          <div className="space-y-6">
            <AppArtifactPanel engagementId={engagement.id} />
            <REAAnalysisPanel engagementId={engagement.id} />
            <PlatformLabPanel engagementId={engagement.id} />
            <MITMPanel engagementId={engagement.id} />
            <IAPLedgerPanel engagementId={engagement.id} />
            <EvidenceViewer engagementId={engagement.id} />
          </div>
        </TabsContent>

        <TabsContent value="campaign">
          {/* The automated workflow (formerly the separate "campaign" page) now
              lives inside the engagement it belongs to. The backend creates an
              implicit draft on demand, so this never 404s for a valid project. */}
          <CampaignChat mode="list" initialEngagementId={engagement.id} embedded />
        </TabsContent>
      </Tabs>

      <EngagementFormModal
        open={editOpen}
        mode="edit"
        initial={engagement}
        submitting={savingEdit}
        serverError={editError}
        onClose={() => {
          if (savingEdit) return;
          setEditOpen(false);
          setEditError('');
        }}
        onSubmit={(input) => {
          void saveEdit(input);
        }}
      />

      <ConfirmDialog
        open={deleteOpen}
        title={t('deleteConfirmTitle')}
        description={t('confirmDelete')}
        confirmLabel={t('delete')}
        cancelLabel={t('cancel')}
        loading={deleting}
        onConfirm={() => {
          void confirmDelete();
        }}
        onCancel={() => setDeleteOpen(false)}
      />
    </div>
  );
}
