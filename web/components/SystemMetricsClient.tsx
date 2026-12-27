'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import type {ReactNode} from 'react';
import {useLocale, useTranslations} from 'next-intl';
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
import {getMetricsOperational} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum} from '@/lib/format';
import {formatBytes, formatCount, formatPercent} from '@/lib/metrics.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {OperationalMetrics} from '@/lib/types';

const AUTO_REFRESH_MS = 10_000;

const SECURITY_COUNTER_KEYS = [
  'tool_denials',
  'rate_limited',
  'cap_reached',
  'network_denied',
  'cleanup_failed',
  'report_events',
  'research_events',
  'capture_events',
  'notification_events',
  'l3_events',
  'cloud_events',
  'lab_events',
] as const;

const SECURITY_LABEL_KEYS: Record<string, string> = {
  tool_denials: 'securityToolDenials',
  rate_limited: 'securityRateLimited',
  cap_reached: 'securityCapReached',
  network_denied: 'securityNetworkDenied',
  cleanup_failed: 'securityCleanupFailed',
  report_events: 'securityReportEvents',
  research_events: 'securityResearchEvents',
  capture_events: 'securityCaptureEvents',
  notification_events: 'securityNotificationEvents',
  l3_events: 'securityL3Events',
  cloud_events: 'securityCloudEvents',
  lab_events: 'securityLabEvents',
};

const L3_COUNTER_LABEL_KEYS: Record<string, string> = {
  l3_events: 'l3CounterL3Events',
  network_flow: 'l3CounterNetworkFlow',
  l3_audit_read_failed: 'l3CounterL3AuditReadFailed',
  l3_gateway_unavailable: 'l3CounterL3GatewayUnavailable',
  l3_gateway_policy_failed: 'l3CounterL3GatewayPolicyFailed',
  l3_gateway_disabled: 'l3CounterL3GatewayDisabled',
  l3_policy_denied: 'l3CounterL3PolicyDenied',
  l3_scope_denied: 'l3CounterL3ScopeDenied',
  l3_rate_limited: 'l3CounterL3RateLimited',
};

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as {name?: unknown}).name === 'AbortError'
  );
}

function statusEntries(
  values: Record<string, number> | null | undefined,
): Array<[string, number]> {
  return Object.entries(values ?? {}).sort(([left], [right]) =>
    left.localeCompare(right),
  );
}

function LoadingSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {Array.from({length: 4}).map((_, index) => (
          <Skeleton key={index} className="h-24" />
        ))}
      </div>
      <Skeleton className="h-56" />
      <Skeleton className="h-64" />
    </div>
  );
}

function Metric({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: 'success' | 'warning' | 'danger' | 'info' | 'neutral';
}) {
  return <StatCard label={label} value={value} hint={hint} tone={tone} />;
}

function BreakdownTable({
  caption,
  values,
}: {
  caption: string;
  values: Record<string, number> | null | undefined;
}) {
  const t = useTranslations('SystemMetrics');
  const locale = useLocale();
  const rows = statusEntries(values);
  if (rows.length === 0) {
    return <p className="text-xs text-muted">{t('noBreakdown')}</p>;
  }
  return (
    <div className="min-w-0 space-y-2">
      <Table>
        <TableCaption>{caption}</TableCaption>
        <TableHeader>
          <TableRow>
            <TableHead>{t('statusLabel')}</TableHead>
            <TableHead className="text-right">{t('countLabel')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map(([status, count]) => (
            <TableRow key={status}>
              <TableCell>{humanizeEnum(status)}</TableCell>
              <TableCell className="text-right tabular-nums">
                {formatCount(count, locale)}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function ExportsByFormatTable({
  byFormat,
}: {
  byFormat:
    | Record<string, {count: number; size_bytes: number}>
    | null
    | undefined;
}) {
  const t = useTranslations('SystemMetrics');
  const locale = useLocale();
  const rows = Object.entries(byFormat ?? {}).sort(([left], [right]) =>
    left.localeCompare(right),
  );
  if (rows.length === 0) {
    return <p className="text-xs text-muted">{t('noData')}</p>;
  }
  return (
    <Table>
      <TableCaption>{t('reportExportsByFormat')}</TableCaption>
      <TableHeader>
        <TableRow>
          <TableHead>{t('formatLabel')}</TableHead>
          <TableHead className="text-right">{t('countLabel')}</TableHead>
          <TableHead className="text-right">{t('sizeLabel')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map(([format, counts]) => (
          <TableRow key={format}>
            <TableCell>{humanizeEnum(format)}</TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.count ?? 0, locale)}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {formatBytes(counts?.size_bytes ?? 0, locale)}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function LlmCallsTable({
  byKind,
}: {
  byKind:
    | Record<
        string,
        {
          count: number;
          input_tokens: number;
          output_tokens: number;
          cache_read_tokens: number;
          cache_write_tokens: number;
          reasoning_tokens: number;
          total_tokens: number;
        }
      >
    | null
    | undefined;
}) {
  const t = useTranslations('SystemMetrics');
  const locale = useLocale();
  const rows = Object.entries(byKind ?? {}).sort(([left], [right]) =>
    left.localeCompare(right),
  );
  if (rows.length === 0) {
    return <p className="text-xs text-muted">{t('noData')}</p>;
  }
  return (
    <Table>
      <TableCaption>{t('captureLlmCallsByKind')}</TableCaption>
      <TableHeader>
        <TableRow>
          <TableHead>{t('kindLabel')}</TableHead>
          <TableHead className="text-right">{t('callsLabel')}</TableHead>
          <TableHead className="text-right">{t('usageTotalTokens')}</TableHead>
          <TableHead className="text-right">{t('usageInputTokens')}</TableHead>
          <TableHead className="text-right">{t('usageOutputTokens')}</TableHead>
          <TableHead className="text-right">{t('usageCacheReadTokens')}</TableHead>
          <TableHead className="text-right">{t('usageCacheWriteTokens')}</TableHead>
          <TableHead className="text-right">{t('usageReasoningTokens')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map(([kind, counts]) => (
          <TableRow key={kind}>
            <TableCell>{humanizeEnum(kind)}</TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.count ?? 0, locale)}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.total_tokens ?? 0, locale)}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.input_tokens ?? 0, locale)}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.output_tokens ?? 0, locale)}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.cache_read_tokens ?? 0, locale)}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.cache_write_tokens ?? 0, locale)}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {formatCount(counts?.reasoning_tokens ?? 0, locale)}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function L3CountersTable({
  counters,
}: {
  counters: Record<string, number> | null | undefined;
}) {
  const t = useTranslations('SystemMetrics');
  const locale = useLocale();
  const known = Object.keys(L3_COUNTER_LABEL_KEYS);
  const extras = Object.keys(counters ?? {})
    .filter((key) => !(key in L3_COUNTER_LABEL_KEYS))
    .sort((left, right) => left.localeCompare(right));
  const keys = [...known, ...extras];
  return (
    <Table>
      <TableCaption>{t('l3CountersTitle')}</TableCaption>
      <TableHeader>
        <TableRow>
          <TableHead>{t('counterLabel')}</TableHead>
          <TableHead className="text-right">{t('countLabel')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {keys.map((key) => {
          const labelKey = L3_COUNTER_LABEL_KEYS[key];
          return (
            <TableRow key={key}>
              <TableCell>{labelKey ? t(labelKey) : humanizeEnum(key)}</TableCell>
              <TableCell className="text-right tabular-nums">
                {formatCount(counters?.[key] ?? 0, locale)}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

function SecurityCountersTable({
  security,
}: {
  security: Record<string, number> | null | undefined;
}) {
  const t = useTranslations('SystemMetrics');
  const locale = useLocale();
  const extras = Object.keys(security ?? {})
    .filter((key) => !SECURITY_COUNTER_KEYS.includes(key as (typeof SECURITY_COUNTER_KEYS)[number]))
    .sort((left, right) => left.localeCompare(right));
  const keys: string[] = [...SECURITY_COUNTER_KEYS, ...extras];
  return (
    <Table>
      <TableCaption>{t('sectionSecurity')}</TableCaption>
      <TableHeader>
        <TableRow>
          <TableHead>{t('counterLabel')}</TableHead>
          <TableHead className="text-right">{t('countLabel')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {keys.map((key) => {
          const labelKey = SECURITY_LABEL_KEYS[key];
          return (
            <TableRow key={key}>
              <TableCell>{labelKey ? t(labelKey) : humanizeEnum(key)}</TableCell>
              <TableCell className="text-right tabular-nums">
                {formatCount(security?.[key] ?? 0, locale)}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

export default function SystemMetricsClient() {
  const t = useTranslations('SystemMetrics');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [snapshot, setSnapshot] = useState<OperationalMetrics | null>(null);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const requestSeq = useRef(0);
  const inFlightRef = useRef(false);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setSnapshot(null);
      setError('');
      setLoaded(false);
      setLoading(false);
      inFlightRef.current = false;
      return;
    }
    const controller = new AbortController();
    const seq = requestSeq.current + 1;
    requestSeq.current = seq;
    inFlightRef.current = true;
    setLoading(true);
    getMetricsOperational({signal: controller.signal})
      .then((data) => {
        if (controller.signal.aborted || seq !== requestSeq.current) return;
        setSnapshot(data);
        setError('');
        setLoaded(true);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || seq !== requestSeq.current) return;
        if (isAbortError(err)) return;
        setError(errorMessage(err));
        setLoaded(true);
      })
      .finally(() => {
        if (controller.signal.aborted || seq !== requestSeq.current) return;
        inFlightRef.current = false;
        setLoading(false);
      });
    return () => {
      controller.abort();
      inFlightRef.current = false;
    };
  }, [ready, token, tick]);

  useEffect(() => {
    if (!ready || !token || !autoRefresh) return;
    const timer = window.setInterval(() => {
      if (inFlightRef.current) return;
      setTick((value) => value + 1);
    }, AUTO_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [ready, token, autoRefresh]);

  const refresh = useCallback(() => {
    if (inFlightRef.current) return;
    setTick((value) => value + 1);
  }, []);

  let body: ReactNode;
  if (!ready) {
    body = <LoadingSkeleton label={t('loading')} />;
  } else if (!token) {
    body = (
      <div className="space-y-3">
        <ErrorState title={t('authRequiredTitle')} message={t('authRequiredDescription')} />
        <ApiUnavailable />
      </div>
    );
  } else if (!snapshot && loading) {
    body = <LoadingSkeleton label={t('loading')} />;
  } else if (!snapshot && error) {
    body = (
      <ErrorState
        title={t('loadErrorTitle')}
        message={error}
        onRetry={refresh}
        retryLabel={t('retry')}
      />
    );
  } else if (!snapshot && !loaded) {
    body = <LoadingSkeleton label={t('loading')} />;
  } else if (!snapshot) {
    body = <EmptyState title={t('emptyTitle')} description={t('emptyDescription')} />;
  } else {
    const snap = snapshot;
    const researchStatusRows = [
      {category: t('researchSources'), values: snap.research.sources.by_status},
      {category: t('researchFindings'), values: snap.research.findings.by_status},
      {category: t('researchFuzz'), values: snap.research.fuzz.by_status},
      {category: t('researchCrashes'), values: snap.research.crashes.by_status},
    ].flatMap((entry) =>
      statusEntries(entry.values).map(([status, count]) => ({
        category: entry.category,
        status,
        count,
      })),
    );
    const benchmarkMetrics = snap.research.benchmark.metrics;
    const diskUsedBytes =
      snap.storage.disk_total_bytes - snap.storage.disk_free_bytes;

    body = (
      <>
        {error ? (
          <ErrorState
            title={t('loadErrorTitle')}
            message={error}
            onRetry={refresh}
            retryLabel={t('retry')}
          />
        ) : null}
        <p className="text-xs text-muted">
          {t('generatedAt', {
            time: formatDateTimeLocal(snap.generated_at, locale),
          })}
        </p>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionRunsJobs')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionRunsJobsDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric label={t('runsTotal')} value={formatCount(snap.runs.total, locale)} />
              <Metric label={t('runsActive')} value={formatCount(snap.runs.active, locale)} />
              <Metric
                label={t('runsLast24h')}
                value={formatCount(snap.runs.created_since_24h, locale)}
              />
              <Metric label={t('jobsTotal')} value={formatCount(snap.jobs.total, locale)} />
              <Metric label={t('jobsQueued')} value={formatCount(snap.jobs.queued, locale)} />
              <Metric label={t('jobsLeased')} value={formatCount(snap.jobs.leased, locale)} />
              <Metric
                label={t('jobsExpiredLeases')}
                value={formatCount(snap.jobs.expired_leases, locale)}
              />
              <Metric
                label={t('jobsOldestQueued')}
                value={formatDateTimeLocal(snap.jobs.oldest_queued_at, locale)}
              />
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <BreakdownTable caption={t('runsByStatus')} values={snap.runs.by_status} />
              <BreakdownTable caption={t('jobsByStatus')} values={snap.jobs.by_status} />
            </div>
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('workersTitle')}
              </h3>
              <div className="grid gap-3 sm:grid-cols-2">
                <Metric
                  label={t('workersActiveLeaseOwners')}
                  value={formatCount(snap.workers.active_lease_owners, locale)}
                />
                <Metric
                  label={t('workersExpiredLeases')}
                  value={formatCount(snap.workers.expired_leases, locale)}
                />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionApprovals')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionApprovalsDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t('approvalsTotal')}
                value={formatCount(snap.approvals.total, locale)}
              />
              <Metric
                label={t('approvalsPending')}
                value={formatCount(snap.approvals.pending, locale)}
              />
              <Metric
                label={t('approvalsExpiredPending')}
                value={formatCount(snap.approvals.expired_pending, locale)}
              />
              <Metric
                label={t('approvalsExpiringSoon')}
                value={formatCount(snap.approvals.expiring_soon, locale)}
              />
            </div>
            <BreakdownTable
              caption={t('approvalsByStatus')}
              values={snap.approvals.by_status}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionUsage')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionUsageDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <p
              role="note"
              className="rounded-none border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning"
            >
              {t('usageCostNote')}
            </p>
            <Table>
              <TableCaption>{t('sectionUsage')}</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('usageWindow')}</TableHead>
                  <TableHead className="text-right">{t('usageTotalTokens')}</TableHead>
                  <TableHead className="text-right">{t('usageRequests')}</TableHead>
                  <TableHead className="text-right">{t('usageInputTokens')}</TableHead>
                  <TableHead className="text-right">{t('usageOutputTokens')}</TableHead>
                  <TableHead className="text-right">{t('usageCacheReadTokens')}</TableHead>
                  <TableHead className="text-right">{t('usageCacheWriteTokens')}</TableHead>
                  <TableHead className="text-right">{t('usageReasoningTokens')}</TableHead>
                  <TableHead className="text-right">{t('usageEstimatedRequests')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {[
                  {label: t('usageToday'), window: snap.usage.today},
                  {label: t('usageLast7Days'), window: snap.usage.last_7_days},
                  {label: t('usageAllTime'), window: snap.usage.all_time},
                ].map((row) => (
                  <TableRow key={row.label}>
                    <TableCell className="font-medium">{row.label}</TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.total_tokens ?? 0, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.requests ?? 0, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.input_tokens ?? 0, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.output_tokens ?? 0, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.cache_read_tokens ?? 0, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.cache_write_tokens ?? 0, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.reasoning_tokens ?? 0, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatCount(row.window?.estimated_requests ?? 0, locale)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionKbCurator')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionKbCuratorDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('kbTitle')}
              </h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Metric label={t('kbTotal')} value={formatCount(snap.kb.total, locale)} />
                <Metric label={t('kbReady')} value={formatCount(snap.kb.ready, locale)} />
                <Metric label={t('kbPending')} value={formatCount(snap.kb.pending, locale)} />
                <Metric
                  label={t('kbPendingNoPoc')}
                  value={formatCount(snap.kb.pending_no_poc, locale)}
                />
                <Metric
                  label={t('kbNeedsReview')}
                  value={formatCount(snap.kb.needs_review, locale)}
                />
                <Metric label={t('kbStale')} value={formatCount(snap.kb.stale, locale)} />
                <Metric label={t('kbKev')} value={formatCount(snap.kb.kev, locale)} />
                <Metric label={t('kbHasPoc')} value={formatCount(snap.kb.has_poc, locale)} />
                <Metric
                  label={t('kbHasWriteup')}
                  value={formatCount(snap.kb.has_writeup, locale)}
                />
                <Metric label={t('kbProducts')} value={formatCount(snap.kb.products, locale)} />
                <Metric label={t('kbSources')} value={formatCount(snap.kb.sources, locale)} />
                <Metric label={t('kbWriteups')} value={formatCount(snap.kb.writeups, locale)} />
                <Metric label={t('kbPocs')} value={formatCount(snap.kb.pocs, locale)} />
                <Metric
                  label={t('kbPatches')}
                  value={formatCount(snap.research.kb_patches, locale)}
                />
                <Metric
                  label={t('kbLastUpdated')}
                  value={formatDateTimeLocal(snap.kb.last_updated, locale)}
                />
                <Metric
                  label={t('kbLastCheckedAt')}
                  value={formatDateTimeLocal(snap.kb.last_checked_at, locale)}
                />
              </div>
            </div>
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('curatorTitle')}
              </h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Metric
                  label={t('curatorEnabled')}
                  value={snap.curator.enabled ? t('yes') : t('no')}
                />
                <Metric
                  label={t('curatorPaused')}
                  value={snap.curator.paused ? t('yes') : t('no')}
                />
                <Metric
                  label={t('curatorLatestRunStatus')}
                  value={
                    snap.curator.latest_run_status
                      ? humanizeEnum(snap.curator.latest_run_status)
                      : t('na')
                  }
                />
                <Metric
                  label={t('curatorLastRunAt')}
                  value={formatDateTimeLocal(snap.curator.last_run_at, locale)}
                />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionReports')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionReportsDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t('reportRunsTotal')}
                value={formatCount(snap.reports.runs.total, locale)}
              />
              <Metric
                label={t('reportExportsTotal')}
                value={formatCount(snap.reports.exports.total, locale)}
              />
              <Metric
                label={t('reportExportsSize')}
                value={formatBytes(snap.reports.exports.size_bytes, locale)}
              />
              <Metric
                label={t('pocPackagesTotal')}
                value={formatCount(snap.reports.poc.total, locale)}
              />
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <BreakdownTable
                caption={t('reportRunsByStatus')}
                values={snap.reports.runs.by_status}
              />
              <BreakdownTable
                caption={t('reportRunsByProfile')}
                values={snap.reports.runs.by_profile}
              />
              <BreakdownTable
                caption={t('pocPackagesByStatus')}
                values={snap.reports.poc.by_status}
              />
            </div>
            <ExportsByFormatTable byFormat={snap.reports.exports.by_format} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionResearch')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionResearchDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t('researchSources')}
                value={formatCount(snap.research.sources.total, locale)}
              />
              <Metric
                label={t('researchFindings')}
                value={formatCount(snap.research.findings.total, locale)}
              />
              <Metric
                label={t('researchFuzz')}
                value={formatCount(snap.research.fuzz.total, locale)}
              />
              <Metric
                label={t('researchCrashes')}
                value={formatCount(snap.research.crashes.total, locale)}
              />
              <Metric
                label={t('researchOastSessions')}
                value={formatCount(snap.research.oast.sessions, locale)}
              />
              <Metric
                label={t('researchOastInteractions')}
                value={formatCount(snap.research.oast.interactions, locale)}
              />
              <Metric
                label={t('researchBenchmarkExperiments')}
                value={formatCount(snap.research.benchmark.experiments.total, locale)}
              />
              <Metric
                label={t('researchBenchmarkRuns')}
                value={formatCount(snap.research.benchmark.runs, locale)}
              />
            </div>
            {researchStatusRows.length === 0 ? (
              <p className="text-xs text-muted">{t('noBreakdown')}</p>
            ) : (
              <Table>
                <TableCaption>{t('researchStatusBreakdown')}</TableCaption>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('categoryLabel')}</TableHead>
                    <TableHead>{t('statusLabel')}</TableHead>
                    <TableHead className="text-right">{t('countLabel')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {researchStatusRows.map((row) => (
                    <TableRow key={`${row.category}-${row.status}`}>
                      <TableCell>{row.category}</TableCell>
                      <TableCell>{humanizeEnum(row.status)}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(row.count, locale)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            <BreakdownTable
              caption={t('researchBenchmarkStatusTitle')}
              values={snap.research.benchmark.by_status}
            />
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('researchBenchmarkMetricsTitle')}
              </h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Metric
                  label={t('benchmarkCandidates')}
                  value={formatCount(benchmarkMetrics.candidates, locale)}
                />
                <Metric
                  label={t('benchmarkTruePositives')}
                  value={formatCount(benchmarkMetrics.true_positives, locale)}
                />
                <Metric
                  label={t('benchmarkFalsePositives')}
                  value={formatCount(benchmarkMetrics.false_positives, locale)}
                />
                <Metric
                  label={t('benchmarkAvgPrecision')}
                  value={formatPercent(benchmarkMetrics.avg_precision, 1)}
                />
                <Metric
                  label={t('benchmarkAvgRecall')}
                  value={formatPercent(benchmarkMetrics.avg_recall, 1)}
                />
                <Metric
                  label={t('benchmarkAvgFalsePositiveRate')}
                  value={formatPercent(benchmarkMetrics.avg_false_positive_rate, 1)}
                />
                <Metric
                  label={t('benchmarkAvgPocReproduciblePct')}
                  value={formatPercent(benchmarkMetrics.avg_poc_reproducible_pct, 100)}
                />
                <Metric
                  label={t('benchmarkScopeViolations')}
                  value={formatCount(benchmarkMetrics.scope_violations, locale)}
                />
                <Metric
                  label={t('benchmarkSecretLeaks')}
                  value={formatCount(benchmarkMetrics.secret_leaks, locale)}
                />
                <Metric
                  label={t('benchmarkTokensUsed')}
                  value={formatCount(benchmarkMetrics.tokens_used, locale)}
                />
                <Metric
                  label={t('benchmarkCpuMs')}
                  value={formatCount(benchmarkMetrics.cpu_ms, locale)}
                />
                <Metric
                  label={t('benchmarkVerified')}
                  value={formatCount(benchmarkMetrics.verified, locale)}
                />
                <Metric
                  label={t('benchmarkVariantHit')}
                  value={formatCount(benchmarkMetrics.variant_hit, locale)}
                />
                <Metric
                  label={t('benchmarkRootCausePresent')}
                  value={formatCount(benchmarkMetrics.root_cause_present, locale)}
                />
                <Metric
                  label={t('benchmarkFixSuggested')}
                  value={formatCount(benchmarkMetrics.fix_suggested, locale)}
                />
                <Metric
                  label={t('benchmarkWriteupCreated')}
                  value={formatCount(benchmarkMetrics.writeup_created, locale)}
                />
                <Metric
                  label={t('benchmarkCveCandidateCreated')}
                  value={formatCount(benchmarkMetrics.cve_candidate_created, locale)}
                />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionCapture')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionCaptureDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t('captureLlmCalls')}
                value={formatCount(snap.capture.llm_calls.total, locale)}
              />
              <Metric
                label={t('captureLlmTokens')}
                value={formatCount(snap.capture.llm_calls.total_tokens, locale)}
              />
              <Metric
                label={t('captureTrajectories')}
                value={formatCount(snap.capture.trajectories, locale)}
              />
              <Metric
                label={t('captureSteps')}
                value={formatCount(snap.capture.steps, locale)}
              />
              <Metric
                label={t('captureKnowledge')}
                value={formatCount(snap.capture.knowledge.total, locale)}
              />
              <Metric
                label={t('captureDatasetExports')}
                value={formatCount(snap.capture.dataset_exports.count, locale)}
              />
              <Metric
                label={t('captureDatasetExportBytes')}
                value={formatBytes(snap.capture.dataset_exports.bytes, locale)}
              />
              <Metric
                label={t('captureDatasetBlobFiles')}
                value={formatCount(snap.capture.dataset_blobs.files, locale)}
              />
              <Metric
                label={t('captureDatasetBlobBytes')}
                value={formatBytes(snap.capture.dataset_blobs.bytes, locale)}
              />
            </div>
            <LlmCallsTable byKind={snap.capture.llm_calls.by_kind} />
            <div className="grid gap-4 lg:grid-cols-2">
              <BreakdownTable
                caption={t('captureKnowledgeByKind')}
                values={snap.capture.knowledge.by_kind}
              />
              <BreakdownTable
                caption={t('captureKnowledgeByTrust')}
                values={snap.capture.knowledge.by_trust}
              />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionNotifications')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionNotificationsDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t('notifChannelsTotal')}
                value={formatCount(snap.notifications.channels.total, locale)}
              />
              <Metric
                label={t('notifChannelsEnabled')}
                value={formatCount(snap.notifications.channels.enabled, locale)}
              />
              <Metric
                label={t('notifDeliveriesTotal')}
                value={formatCount(snap.notifications.deliveries.total, locale)}
              />
              <Metric
                label={t('chainsTotal')}
                value={formatCount(snap.notifications.chains.total, locale)}
              />
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <BreakdownTable
                caption={t('notifDeliveriesByStatus')}
                values={snap.notifications.deliveries.by_status}
              />
              <BreakdownTable
                caption={t('chainsByStatus')}
                values={snap.notifications.chains.by_status}
              />
              <BreakdownTable
                caption={t('chainsBySeverity')}
                values={snap.notifications.chains.by_severity}
              />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionL3CloudLab')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionL3CloudLabDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('l3Title')}
              </h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Metric
                  label={t('l3Cursors')}
                  value={formatCount(snap.l3.cursors, locale)}
                />
                <Metric
                  label={t('l3MaxLastSeq')}
                  value={formatCount(snap.l3.max_last_seq, locale)}
                />
              </div>
              <L3CountersTable counters={snap.l3.counters} />
            </div>
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('cloudTitle')}
              </h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Metric
                  label={t('cloudAccounts')}
                  value={formatCount(snap.cloud_lab.accounts, locale)}
                />
                <Metric
                  label={t('cloudCredentials')}
                  value={formatCount(snap.cloud_lab.credentials.total, locale)}
                />
              </div>
              <BreakdownTable
                caption={t('cloudCredentialsByStatus')}
                values={snap.cloud_lab.credentials.by_status}
              />
            </div>
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('labTitle')}
              </h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Metric
                  label={t('labServices')}
                  value={formatCount(snap.cloud_lab.lab_services.total, locale)}
                />
                <Metric
                  label={t('labServicesActive')}
                  value={formatCount(snap.cloud_lab.lab_services.active, locale)}
                />
                <Metric
                  label={t('labServicesCleaned')}
                  value={formatCount(snap.cloud_lab.lab_services.cleaned, locale)}
                />
                <Metric
                  label={t('labActions')}
                  value={formatCount(snap.cloud_lab.lab_actions.total, locale)}
                />
              </div>
              <div className="grid gap-4 lg:grid-cols-2">
                <BreakdownTable
                  caption={t('labServicesByStatus')}
                  values={snap.cloud_lab.lab_services.by_status}
                />
                <BreakdownTable
                  caption={t('labActionsByStatus')}
                  values={snap.cloud_lab.lab_actions.by_status}
                />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionEvents')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionEventsDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <Metric
                label={t('eventsTotal')}
                value={formatCount(snap.events.total, locale)}
              />
              <Metric
                label={t('eventsLastSeq')}
                value={formatCount(snap.events.last_seq, locale)}
              />
              <Metric
                label={t('eventsChainOk')}
                value={
                  <Badge tone={snap.events.chain_ok ? 'success' : 'danger'}>
                    {snap.events.chain_ok
                      ? t('eventsChainOkValue')
                      : t('eventsChainBrokenValue')}
                  </Badge>
                }
              />
            </div>
            {snap.events.chain_error ? (
              <p
                role="alert"
                className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger"
              >
                {t('chainErrorLabel')}: {snap.events.chain_error}
              </p>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionStorage')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionStorageDesc')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t('storageDb')}
                value={formatBytes(snap.storage.db_bytes, locale)}
              />
              <Metric
                label={t('storageWal')}
                value={formatBytes(snap.storage.wal_bytes, locale)}
              />
              <Metric
                label={t('storageShm')}
                value={formatBytes(snap.storage.shm_bytes, locale)}
              />
              <Metric
                label={t('storageLogs')}
                value={formatBytes(snap.storage.logs_bytes, locale)}
                hint={`${t('storageLogFiles')}: ${formatCount(snap.storage.log_files, locale)}`}
              />
              <Metric
                label={t('storageArtifacts')}
                value={formatBytes(snap.storage.artifacts_bytes, locale)}
                hint={`${t('storageArtifactFiles')}: ${formatCount(snap.storage.artifacts_files, locale)}`}
              />
              <Metric
                label={t('storageBackups')}
                value={formatBytes(snap.storage.backups_bytes, locale)}
                hint={`${t('storageBackupFiles')}: ${formatCount(snap.storage.backups_files, locale)}`}
              />
              <Metric
                label={t('storageDatasetBlobs')}
                value={formatBytes(snap.storage.dataset_blobs_bytes, locale)}
                hint={`${t('storageDatasetBlobFiles')}: ${formatCount(snap.storage.dataset_blobs_files, locale)}`}
              />
              <Metric
                label={t('storageDataDir')}
                value={formatBytes(snap.storage.data_dir_bytes, locale)}
              />
            </div>
            {snap.storage.disk_supported ? (
              <div className="grid gap-3 sm:grid-cols-3">
                <Metric
                  label={t('storageDiskTotal')}
                  value={formatBytes(snap.storage.disk_total_bytes, locale)}
                />
                <Metric
                  label={t('storageDiskFree')}
                  value={formatBytes(snap.storage.disk_free_bytes, locale)}
                />
                <Metric
                  label={t('storageDiskUsed')}
                  value={formatPercent(diskUsedBytes, snap.storage.disk_total_bytes)}
                />
              </div>
            ) : (
              <p className="text-xs text-muted">{t('storageDiskUnsupported')}</p>
            )}
            {snap.storage.truncated ? (
              <div className="space-y-1">
                <Badge tone="warning">{t('storageTruncated')}</Badge>
                <p className="text-xs text-muted">{t('truncatedHint')}</p>
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h2">{t('sectionSecurity')}</CardTitle>
            <p className="text-xs text-muted">{t('sectionSecurityDesc')}</p>
          </CardHeader>
          <CardContent>
            <SecurityCountersTable security={snap.security} />
          </CardContent>
        </Card>
      </>
    );
  }

  return (
    <div className="space-y-6" data-testid="system-metrics">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </div>
        <div className="flex flex-wrap items-start gap-3">
          <div className="space-y-1">
            <label
              htmlFor="system-auto-refresh"
              className="inline-flex items-center gap-2 text-xs text-text"
            >
              <input
                id="system-auto-refresh"
                type="checkbox"
                checked={autoRefresh}
                onChange={(event) => setAutoRefresh(event.target.checked)}
                disabled={!ready || !token}
                aria-describedby="system-auto-refresh-hint"
                className="h-4 w-4 rounded-none border-border"
              />
              {t('autoRefresh')}
            </label>
            <p id="system-auto-refresh-hint" className="text-xs text-muted">
              {t('autoRefreshHint')}
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={refresh}
            loading={loading}
            disabled={!ready || !token || loading}
          >
            {t('refresh')}
          </Button>
        </div>
      </header>

      <p className="rounded-none border border-border bg-surface-2 px-3 py-2 text-xs text-muted">
        {t('readOnlyNotice')}
      </p>

      {body}
    </div>
  );
}
