'use client';

import {useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  getHealth,
  getUsageStats,
  listApprovals,
  listEngagements,
  listRunsByEngagement,
} from '@/lib/api';
import {
  formatDateTimeLocal,
  formatNumber,
  formatTokens,
  humanizeEnum,
  severityTone,
  statusTone,
  truncate,
} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Approval, Engagement, Health, Run, UsageStats} from '@/lib/types';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
  StatCard,
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';

const ACTIVE_RUN_STATUSES = new Set(['queued', 'running', 'pausing', 'paused', 'stopping']);
const RECENT_RUNS_LIMIT = 10;
const RECENT_APPROVALS_LIMIT = 5;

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

function timeValue(value: string | null | undefined): number {
  if (!value) return 0;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

const PRIMARY_LINK_CLASS =
  'inline-flex h-10 items-center justify-center gap-2 rounded-card border border-transparent bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg';

const SECONDARY_LINK_CLASS =
  'inline-flex h-8 items-center justify-center gap-2 rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text transition-colors hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg';

function DashboardSkeleton({label}: {label: string}) {
  return (
    <div className="@container/dashboard space-y-6" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <div className="space-y-2">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-4 w-80 max-w-full" />
      </div>
      <div className="dashboard-metrics grid grid-cols-2 gap-px @min-[56rem]/dashboard:grid-cols-4">
        {Array.from({length: 4}).map((_, index) => (
          <Skeleton key={index} className="h-28" />
        ))}
      </div>
      <div className="grid gap-6 @min-[58rem]/dashboard:grid-cols-3">
        <div className="space-y-4 @min-[58rem]/dashboard:col-span-2">
          <Skeleton className="h-12" />
          <Skeleton className="h-64" />
        </div>
        <div className="space-y-4">
          <Skeleton className="h-48" />
          <Skeleton className="h-56" />
        </div>
      </div>
    </div>
  );
}

export default function DashboardClient() {
  const t = useTranslations('Dashboard');
  const tRuns = useTranslations('Runs');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [health, setHealth] = useState<Health | null>(null);
  const [healthUnavailable, setHealthUnavailable] = useState(false);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [usage, setUsage] = useState<UsageStats[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [runsError, setRunsError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setLoading(false);
      setError('');
      setHealth(null);
      setHealthUnavailable(false);
      setEngagements([]);
      setApprovals([]);
      setUsage([]);
      setRuns([]);
      setRunsError('');
      return;
    }

    const controller = new AbortController();
    const signal = controller.signal;

    async function load() {
      setLoading(true);
      setError('');
      setRunsError('');
      try {
        const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const [healthRes, engagementsRes, approvalsRes, usageRes] = await Promise.allSettled([
          getHealth({signal}),
          listEngagements({signal}),
          listApprovals('pending', {signal}),
          getUsageStats({since}, {signal}),
        ]);
        if (signal.aborted) return;

        if (healthRes.status === 'fulfilled') {
          setHealth(healthRes.value);
          setHealthUnavailable(false);
        } else {
          setHealth(null);
          setHealthUnavailable(true);
        }

        const coreErrors: string[] = [];
        if (engagementsRes.status === 'rejected') {
          coreErrors.push(errorMessage(engagementsRes.reason));
        }
        if (approvalsRes.status === 'rejected') {
          coreErrors.push(errorMessage(approvalsRes.reason));
        }
        if (usageRes.status === 'rejected') {
          coreErrors.push(errorMessage(usageRes.reason));
        }

        if (coreErrors.length > 0) {
          setError(Array.from(new Set(coreErrors)).join(' · '));
          setLoading(false);
          return;
        }

        const engagementList =
          engagementsRes.status === 'fulfilled' ? engagementsRes.value : [];
        const approvalList = approvalsRes.status === 'fulfilled' ? approvalsRes.value : [];
        const usageList = usageRes.status === 'fulfilled' ? usageRes.value : [];

        const collectedRuns: Run[] = [];
        const runErrors: string[] = [];

        if (engagementList.length > 0) {
          const settledRuns = await Promise.allSettled(
            engagementList.map((engagement) =>
              listRunsByEngagement(engagement.id, {signal}),
            ),
          );
          if (signal.aborted) return;
          settledRuns.forEach((result, index) => {
            const engagement = engagementList[index];
            if (result.status === 'fulfilled') {
              for (const run of result.value) {
                collectedRuns.push({
                  ...run,
                  engagement_id: run.engagement_id || engagement.id,
                });
              }
            } else if (!signal.aborted) {
              runErrors.push(errorMessage(result.reason));
            }
          });
        }

        setEngagements(engagementList);
        setApprovals(approvalList);
        setUsage(usageList);
        setRuns(collectedRuns);
        setRunsError(runErrors.length > 0 ? runErrors[0] : '');
        setLoading(false);
      } catch (err) {
        if (signal.aborted) return;
        setError(errorMessage(err));
        setLoading(false);
      }
    }

    void load();
    return () => controller.abort();
  }, [ready, token, retryTick]);

  const activeEngagementCount = useMemo(
    () => engagements.filter((engagement) => engagement.status === 'active').length,
    [engagements],
  );

  const activeRunCount = useMemo(
    () => runs.filter((run) => ACTIVE_RUN_STATUSES.has(run.status)).length,
    [runs],
  );

  const totalTokens = useMemo(
    () => usage.reduce((sum, row) => sum + (Number(row.total_tokens) || 0), 0),
    [usage],
  );

  const totalRequests = useMemo(
    () => usage.reduce((sum, row) => sum + (Number(row.requests) || 0), 0),
    [usage],
  );

  const engagementNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const engagement of engagements) {
      map.set(engagement.id, engagement.name || engagement.id);
    }
    return map;
  }, [engagements]);

  const recentRuns = useMemo(
    () =>
      [...runs]
        .sort((a, b) => timeValue(b.created_at) - timeValue(a.created_at))
        .slice(0, RECENT_RUNS_LIMIT),
    [runs],
  );

  const recentApprovals = useMemo(
    () =>
      [...approvals]
        .sort((a, b) => timeValue(b.requested_at) - timeValue(a.requested_at))
        .slice(0, RECENT_APPROVALS_LIMIT),
    [approvals],
  );

  function retry() {
    setRetryTick((value) => value + 1);
  }

  function healthBadge() {
    if (healthUnavailable) {
      return (
        <Badge tone="neutral">
          <span>{t('healthLabel')}: </span>
          <span className="ml-1">{t('healthUnavailable')}</span>
        </Badge>
      );
    }
    if (!health) return null;
    const status = (health.status ?? '').trim();
    const normalized = status.toLowerCase();
    let label = status ? humanizeEnum(status) : t('healthUnknown');
    if (['ok', 'healthy', 'up'].includes(normalized)) label = t('healthHealthy');
    else if (normalized === 'degraded') label = t('healthDegraded');
    else if (['unhealthy', 'down', 'error', 'offline'].includes(normalized)) {
      label = t('healthUnhealthy');
    }
    return (
      <Badge tone={statusTone(status || 'unknown')}>
        <span>{t('healthLabel')}: </span>
        <span className="ml-1">{label}</span>
      </Badge>
    );
  }

  function riskLabel(risk: string): string {
    const normalized = (risk ?? '').trim().toLowerCase();
    switch (normalized) {
      case 'low':
        return t('riskLow');
      case 'medium':
      case 'moderate':
        return t('riskMedium');
      case 'high':
        return t('riskHigh');
      case 'critical':
        return t('riskCritical');
      default:
        return humanizeEnum(risk);
    }
  }

  function originLabel(origin: string): string {
    if (origin === 'api') return t('originApi');
    if (origin === 'supervisor') return t('originSupervisor');
    return humanizeEnum(origin);
  }

  if (!ready || (loading && token)) {
    return <DashboardSkeleton label={t('loading')} />;
  }

  if (!token) {
    return (
      <div className="@container/dashboard space-y-6">
        <header className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </header>
        <ApiUnavailable />
      </div>
    );
  }

  if (error) {
    return (
      <div className="@container/dashboard space-y-6">
        <header className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </header>
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={retry}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  return (
    <div className="@container/dashboard space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-2">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">{healthBadge()}</div>
      </header>

      <h2 id="dashboard-summary-heading" className="sr-only">
        {t('summaryLabel')}
      </h2>
      <section
        aria-labelledby="dashboard-summary-heading"
        className="dashboard-metrics grid grid-cols-2 gap-px @min-[56rem]/dashboard:grid-cols-4"
      >
        <StatCard
          label={t('statActiveEngagements')}
          value={formatNumber(activeEngagementCount, locale)}
          hint={t('statActiveEngagementsHint', {
            total: formatNumber(engagements.length, locale),
          })}
          tone="info"
        />
        <StatCard
          label={t('statActiveRuns')}
          value={formatNumber(activeRunCount, locale)}
          hint={t('statActiveRunsHint')}
          tone={activeRunCount > 0 ? 'info' : 'neutral'}
        />
        <StatCard
          label={t('statPendingApprovals')}
          value={formatNumber(approvals.length, locale)}
          hint={t('statPendingApprovalsHint')}
          tone={approvals.length > 0 ? 'warning' : 'neutral'}
        />
        <StatCard
          label={t('statTokens')}
          value={formatTokens(totalTokens, locale)}
          hint={t('statTokensHint', {requests: formatNumber(totalRequests, locale)})}
        />
      </section>

      <div className="grid gap-6 @min-[58rem]/dashboard:grid-cols-3">
        <section
          className="min-w-0 @min-[58rem]/dashboard:col-span-2"
          aria-labelledby="dashboard-recent-runs-heading"
        >
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle id="dashboard-recent-runs-heading">{t('recentRunsTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('recentRunsDescription')}</p>
                </div>
                <Link href="/runs" className={SECONDARY_LINK_CLASS}>
                  {t('viewAllRuns')}
                </Link>
              </div>
            </CardHeader>
            <CardContent className="@container">
              {runsError ? (
                <ErrorState
                  className="mb-4"
                  title={t('runsLoadError')}
                  message={t('runsLoadErrorPartial', {message: runsError})}
                  onRetry={retry}
                  retryLabel={t('retry')}
                />
              ) : null}

              {engagements.length === 0 && !runsError ? (
                <EmptyState
                  icon={<span aria-hidden="true" className="block h-24 w-28 bg-[url('/brand/flight.svg')] bg-contain bg-center bg-no-repeat" />}
                  title={t('noEngagementsTitle')}
                  description={t('noEngagementsDescription')}
                  action={
                    <Link href="/engagements" className={PRIMARY_LINK_CLASS}>
                      {t('quickNewEngagement')}
                    </Link>
                  }
                />
              ) : recentRuns.length === 0 && !runsError ? (
                <EmptyState
                  title={t('recentRunsEmptyTitle')}
                  description={t('recentRunsEmptyDescription')}
                  action={
                    <Link href="/engagements" className={PRIMARY_LINK_CLASS}>
                      {t('quickNewEngagement')}
                    </Link>
                  }
                />
              ) : recentRuns.length === 0 ? null : (
                <Table>
                  <TableCaption className="sr-only">{t('recentRunsTitle')}</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('colStatus')}</TableHead>
                      <TableHead>{t('colGoal')}</TableHead>
                      <TableHead className="hidden @2xl:table-cell">{t('colEngagement')}</TableHead>
                      <TableHead className="hidden @3xl:table-cell">{t('colOrigin')}</TableHead>
                      <TableHead className="hidden @lg:table-cell">{t('colCreated')}</TableHead>
                      <TableHead className="hidden @4xl:table-cell">
                        <span className="sr-only">{t('colAction')}</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {recentRuns.map((run) => {
                      const statusKey = runStatusKey(run.status);
                      const statusLabel = statusKey ? tRuns(statusKey) : humanizeEnum(run.status);
                      const goalText = truncate(run.goal || t('untitled'), 80);
                      const engagementName =
                        engagementNames.get(run.engagement_id) ?? run.engagement_id;
                      return (
                        <TableRow key={run.id}>
                          <TableCell>
                            <Badge tone={statusTone(run.status)}>{statusLabel}</Badge>
                          </TableCell>
                          <TableCell className="max-w-md wrap-anywhere">
                            <Link
                              href={{
                                pathname: '/runs',
                                query: {engagement_id: run.engagement_id, id: run.id},
                              }}
                              title={run.goal || undefined}
                              className="font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {goalText}
                            </Link>
                            <div className="mt-1 text-xs leading-relaxed text-muted @3xl:hidden">
                              <span className="@2xl:hidden">{engagementName} · </span>
                              {originLabel(run.origin)}
                              <span className="block @lg:hidden">{formatDateTimeLocal(run.created_at, locale)}</span>
                            </div>
                          </TableCell>
                          <TableCell className="hidden max-w-[12rem] truncate @2xl:table-cell">
                            {engagementName}
                          </TableCell>
                          <TableCell className="hidden @3xl:table-cell">
                            <Badge tone="neutral">{originLabel(run.origin)}</Badge>
                          </TableCell>
                          <TableCell className="hidden whitespace-nowrap text-muted @lg:table-cell">
                            {formatDateTimeLocal(run.created_at, locale)}
                          </TableCell>
                          <TableCell className="hidden whitespace-nowrap @4xl:table-cell">
                            <Link
                              href={{
                                pathname: '/runs',
                                query: {engagement_id: run.engagement_id, id: run.id},
                              }}
                              aria-label={`${t('viewRun')}: ${goalText}`}
                              className="text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {t('viewRun')}
                            </Link>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </section>

        <aside className="min-w-0 space-y-6">
          <section aria-labelledby="dashboard-quick-actions-heading">
            <Card>
              <CardHeader>
                <CardTitle id="dashboard-quick-actions-heading">{t('quickActionsTitle')}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y divide-border pt-0">
                <QuickActionLink
                  href="/engagements"
                  title={t('quickNewEngagement')}
                  description={t('quickNewEngagementDescription')}
                />
                <QuickActionLink
                  href="/approvals"
                  title={t('quickApprovals')}
                  description={t('quickApprovalsDescription')}
                />
                <QuickActionLink
                  href="/providers"
                  title={t('quickProviders')}
                  description={t('quickProvidersDescription')}
                />
                <QuickActionLink
                  href="/stats"
                  title={t('quickStats')}
                  description={t('quickStatsDescription')}
                />
              </CardContent>
            </Card>
          </section>

          <section aria-labelledby="dashboard-approvals-heading">
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <CardTitle id="dashboard-approvals-heading">{t('approvalsTitle')}</CardTitle>
                  <Link href="/approvals" className={SECONDARY_LINK_CLASS}>
                    {t('approvalsViewAll')}
                  </Link>
                </div>
              </CardHeader>
              <CardContent className="pt-0">
                {recentApprovals.length === 0 ? (
                  <EmptyState
                    title={t('approvalsEmptyTitle')}
                    description={t('approvalsEmptyDescription')}
                  />
                ) : (
                  <ul className="divide-y divide-border">
                    {recentApprovals.map((approval) => (
                      <li key={approval.id} className="space-y-1.5 py-3 first:pt-0 last:pb-0">
                        <div className="flex items-start justify-between gap-2">
                          <p className="text-sm font-medium text-text">
                            {approval.description || t('untitled')}
                          </p>
                          <Badge tone={severityTone(approval.risk)}>
                            {riskLabel(approval.risk)}
                          </Badge>
                        </div>
                        <p className="text-xs text-muted">
                          {t('approvalRun', {id: truncate(approval.run_id, 12)})}
                        </p>
                        <p className="text-xs text-muted">
                          {t('approvalRequested', {
                            time: formatDateTimeLocal(approval.requested_at, locale),
                          })}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </CardContent>
            </Card>
          </section>
        </aside>
      </div>
    </div>
  );
}

function QuickActionLink({
  href,
  title,
  description,
}: {
  href: string;
  title: string;
  description: string;
}) {
  return (
    <Link
      href={href}
      className="group grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1 py-3 transition-colors hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
    >
      <span className="text-sm font-semibold">{title}</span>
      <svg aria-hidden="true" className="row-span-2 size-4 text-muted transition-transform group-hover:text-primary motion-safe:group-hover:translate-x-0.5" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
        <path d="M2 8h12m-5-5 5 5-5 5" />
      </svg>
      <span className="text-xs leading-relaxed text-muted">{description}</span>
    </Link>
  );
}
