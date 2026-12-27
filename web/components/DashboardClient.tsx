'use client';

// Dashboard answers one question (spec §8.1): "What needs me now?"
// 1. Action queue: pending approvals, paused runs, runs failed in the last 24h.
// 2. Running now: compact list of in-flight runs.
// Health shows only when something is wrong. Totals/token usage live in Stats.

import {useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {getHealth, listApprovals, listEngagements, listRunsByEngagement} from '@/lib/api';
import {
  formatDateTimeLocal,
  humanizeEnum,
  severityTone,
  statusTone,
  truncate,
} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Approval, Engagement, Run} from '@/lib/types';
import {
  Badge,
  type BadgeTone,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {useUiMode} from '@/components/use-ui-mode';

const RUNNING_STATUSES = new Set(['queued', 'running', 'pausing', 'stopping']);
const FAILED_WINDOW_MS = 24 * 60 * 60 * 1000;
const QUEUE_LIMIT = 8;
const RUNNING_LIMIT = 5;
const RISK_ORDER: Record<string, number> = {critical: 0, high: 1, medium: 2, moderate: 2, low: 3};

const PRIMARY_LINK_CLASS =
  'inline-flex h-10 items-center justify-center gap-2 rounded-none border border-transparent bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg';

const SECONDARY_LINK_CLASS =
  'inline-flex h-8 items-center justify-center gap-2 rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text transition-colors hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg';

type LinkHref = string | {pathname: string; query?: Record<string, string>};

type QueueItem = {
  key: string;
  tone: BadgeTone;
  badge: string;
  title: string;
  detail: string;
  href: LinkHref;
};

function timeValue(value: string | null | undefined): number {
  if (!value) return 0;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function runHref(run: Run): LinkHref {
  return {pathname: '/runs', query: {engagement_id: run.engagement_id, id: run.id}};
}

function DashboardSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-6" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <div className="space-y-2">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-4 w-80 max-w-full" />
      </div>
      <Skeleton className="h-64" />
      <Skeleton className="h-40" />
    </div>
  );
}

export default function DashboardClient() {
  const t = useTranslations('Dashboard');
  const [mode] = useUiMode();
  const tRuns = useTranslations('Runs');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [healthStatus, setHealthStatus] = useState<string | null>(null);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [runsError, setRunsError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setLoading(false);
      setError('');
      setHealthStatus(null);
      setEngagements([]);
      setApprovals([]);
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
        const [healthRes, engagementsRes, approvalsRes] = await Promise.allSettled([
          getHealth({signal}),
          listEngagements({signal}),
          listApprovals('pending', {signal}),
        ]);
        if (signal.aborted) return;

        // '' = health endpoint unreachable; shown as a banner, not a page error.
        setHealthStatus(
          healthRes.status === 'fulfilled' ? (healthRes.value.status ?? '').trim().toLowerCase() : '',
        );

        const coreErrors: string[] = [];
        if (engagementsRes.status === 'rejected') coreErrors.push(errorMessage(engagementsRes.reason));
        if (approvalsRes.status === 'rejected') coreErrors.push(errorMessage(approvalsRes.reason));
        if (coreErrors.length > 0) {
          setError(Array.from(new Set(coreErrors)).join(' · '));
          setLoading(false);
          return;
        }

        const engagementList = engagementsRes.status === 'fulfilled' ? engagementsRes.value : [];
        const approvalList = approvalsRes.status === 'fulfilled' ? approvalsRes.value : [];

        const collectedRuns: Run[] = [];
        const runErrors: string[] = [];
        if (engagementList.length > 0) {
          const settledRuns = await Promise.allSettled(
            engagementList.map((engagement) => listRunsByEngagement(engagement.id, {signal})),
          );
          if (signal.aborted) return;
          settledRuns.forEach((result, index) => {
            const engagement = engagementList[index];
            if (result.status === 'fulfilled') {
              for (const run of result.value) {
                collectedRuns.push({...run, engagement_id: run.engagement_id || engagement.id});
              }
            } else if (!signal.aborted) {
              runErrors.push(errorMessage(result.reason));
            }
          });
        }

        setEngagements(engagementList);
        setApprovals(approvalList);
        setRuns(collectedRuns);
        setRunsError(runErrors[0] ?? '');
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

  const engagementNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const engagement of engagements) map.set(engagement.id, engagement.name || engagement.id);
    return map;
  }, [engagements]);

  function engagementName(id: string | undefined): string {
    if (!id) return '';
    return engagementNames.get(id) ?? id;
  }

  function riskLabel(risk: string): string {
    switch ((risk ?? '').trim().toLowerCase()) {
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

  function runStatusLabel(status: string): string {
    const key = `status${status.charAt(0).toUpperCase()}${status.slice(1)}`;
    return tRuns.has(key) ? tRuns(key) : humanizeEnum(status);
  }

  // Priority: approvals (risk, then soonest expiry) > paused runs > recent failures.
  const queue = useMemo<QueueItem[]>(() => {
    const approvalItems = [...approvals]
      .sort(
        (a, b) =>
          (RISK_ORDER[a.risk?.toLowerCase()] ?? 9) - (RISK_ORDER[b.risk?.toLowerCase()] ?? 9) ||
          (timeValue(a.expires_at) || Infinity) - (timeValue(b.expires_at) || Infinity),
      )
      .map<QueueItem>((approval) => {
        const parts = [t('queueApprovalAction')];
        const name = engagementName(approval.engagement_id);
        if (name) parts.push(name);
        if (approval.expires_at) {
          parts.push(t('queueExpires', {time: formatDateTimeLocal(approval.expires_at, locale)}));
        }
        return {
          key: `approval-${approval.id}`,
          tone: severityTone(approval.risk),
          badge: t('queueApprovalBadge', {risk: riskLabel(approval.risk)}),
          title: approval.description || t('untitled'),
          detail: parts.join(' · '),
          href: approval.engagement_id
            ? {pathname: '/approvals', query: {engagement_id: approval.engagement_id}}
            : '/approvals',
        };
      });

    const pausedItems = runs
      .filter((run) => run.status === 'paused')
      .sort((a, b) => timeValue(b.created_at) - timeValue(a.created_at))
      .map<QueueItem>((run) => ({
        key: `paused-${run.id}`,
        tone: statusTone(run.status),
        badge: runStatusLabel(run.status),
        title: truncate(run.goal || t('untitled'), 100),
        detail: [t('queuePausedAction'), engagementName(run.engagement_id)].filter(Boolean).join(' · '),
        href: runHref(run),
      }));

    const failedSince = Date.now() - FAILED_WINDOW_MS;
    const failedItems = runs
      .filter(
        (run) =>
          run.status === 'failed' && timeValue(run.ended_at || run.created_at) >= failedSince,
      )
      .sort((a, b) => timeValue(b.ended_at || b.created_at) - timeValue(a.ended_at || a.created_at))
      .map<QueueItem>((run) => ({
        key: `failed-${run.id}`,
        tone: statusTone(run.status),
        badge: runStatusLabel(run.status),
        title: truncate(run.goal || t('untitled'), 100),
        detail: [run.error ? truncate(run.error, 120) : t('queueFailedAction'), engagementName(run.engagement_id)]
          .filter(Boolean)
          .join(' · '),
        href: runHref(run),
      }));

    return [...approvalItems, ...pausedItems, ...failedItems];
  }, [approvals, runs, engagementNames, locale, t, tRuns]);

  const runningRuns = useMemo(
    () =>
      runs
        .filter((run) => RUNNING_STATUSES.has(run.status))
        .sort((a, b) => timeValue(b.created_at) - timeValue(a.created_at)),
    [runs],
  );

  function retry() {
    setRetryTick((value) => value + 1);
  }

  const header = (
    <header className="space-y-1">
      <h1 className="text-2xl font-semibold tracking-tight text-text">
        {mode === 'advanced' ? t('title') : t('simpleTitle')}
      </h1>
      <p className="text-sm text-muted">{t('subtitle')}</p>
    </header>
  );

  if (!ready || (loading && token)) return <DashboardSkeleton label={t('loading')} />;

  if (!token) {
    return (
      <div className="space-y-6">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6">
        {header}
        <ErrorState title={t('loadErrorTitle')} message={error} onRetry={retry} retryLabel={t('retry')} />
      </div>
    );
  }

  // Health banner only when it changes what the operator should do.
  let healthWarning = '';
  if (healthStatus === '') healthWarning = t('healthUnavailable');
  else if (healthStatus === 'degraded') healthWarning = t('healthDegraded');
  else if (healthStatus && !['ok', 'healthy', 'up'].includes(healthStatus)) {
    healthWarning = t('healthUnhealthy');
  }

  if (engagements.length === 0) {
    return (
      <div className="space-y-6">
        {header}
        <EmptyState
          icon={<span aria-hidden="true" className="block h-24 w-28 bg-[url('/brand/flight.svg')] bg-contain bg-center bg-no-repeat" />}
          title={t('noEngagementsTitle')}
          description={t('noEngagementsDescription')}
          action={
            <Link href="/engagements" className={PRIMARY_LINK_CLASS}>
              {t('createEngagement')}
            </Link>
          }
        />
      </div>
    );
  }

  const visibleQueue = queue.slice(0, QUEUE_LIMIT);
  const hiddenQueue = queue.length - visibleQueue.length;

  return (
    <div className="space-y-6">
      {header}

      {runsError ? (
        <ErrorState
          title={t('runsLoadError')}
          message={t('runsLoadErrorPartial', {message: runsError})}
          onRetry={retry}
          retryLabel={t('retry')}
        />
      ) : null}

      <section className="min-w-0" aria-labelledby="dashboard-queue-heading">
        <Card>
          <CardHeader>
            <div className="space-y-1">
              <CardTitle id="dashboard-queue-heading">
                {t('queueTitle')}
                {queue.length > 0 ? (
                  <Badge tone="warning" className="ml-2 align-middle">
                    {queue.length}
                  </Badge>
                ) : null}
              </CardTitle>
              <p className="text-xs text-muted">{t('queueDescription')}</p>
            </div>
          </CardHeader>
          <CardContent className="pt-0">
            {queue.length === 0 ? (
              <EmptyState title={t('queueEmptyTitle')} description={t('queueEmptyDescription')} />
            ) : (
              <ul className="divide-y divide-border">
                {visibleQueue.map((item) => (
                  <li key={item.key}>
                    <Link
                      href={item.href}
                      className="group flex items-start gap-3 py-3 transition-colors hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <Badge tone={item.tone} className="mt-0.5 shrink-0">
                        {item.badge}
                      </Badge>
                      <span className="min-w-0 flex-1 space-y-0.5">
                        <span className="block text-sm font-medium wrap-anywhere">{item.title}</span>
                        <span className="block text-xs text-muted wrap-anywhere">{item.detail}</span>
                      </span>
                      <span aria-hidden="true" className="shrink-0 text-muted group-hover:text-primary">
                        →
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
            {hiddenQueue > 0 ? (
              <p className="pt-3 text-xs text-muted">{t('queueMore', {count: hiddenQueue})}</p>
            ) : null}
          </CardContent>
        </Card>
      </section>

      <section className="min-w-0" aria-labelledby="dashboard-running-heading" data-section="active-campaigns">
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <CardTitle id="dashboard-running-heading">{t('runningTitle')}</CardTitle>
              <Link href="/runs" className={SECONDARY_LINK_CLASS}>
                {t('viewAllRuns')}
              </Link>
            </div>
          </CardHeader>
          <CardContent className="pt-0">
            {runningRuns.length === 0 ? (
              <p className="text-sm text-muted">{t('runningEmpty')}</p>
            ) : (
              <ul className="divide-y divide-border">
                {runningRuns.slice(0, RUNNING_LIMIT).map((run) => (
                  <li key={run.id}>
                    <Link
                      href={runHref(run)}
                      className="flex items-start gap-3 py-3 transition-colors hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <Badge tone={statusTone(run.status)} className="mt-0.5 shrink-0">
                        {runStatusLabel(run.status)}
                      </Badge>
                      <span className="min-w-0 flex-1 space-y-0.5">
                        <span className="block text-sm font-medium wrap-anywhere">
                          {truncate(run.goal || t('untitled'), 100)}
                        </span>
                        <span className="block text-xs text-muted">
                          {engagementName(run.engagement_id)} ·{' '}
                          {t('runningStarted', {
                            time: formatDateTimeLocal(run.started_at || run.created_at, locale),
                          })}
                        </span>
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </section>

      {healthWarning ? (
        <p
          role="status"
          className="rounded-none border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-text"
        >
          {healthWarning}
        </p>
      ) : null}
    </div>
  );
}
