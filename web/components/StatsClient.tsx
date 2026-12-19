'use client';

import {useEffect, useMemo, useState, type FormEvent} from 'react';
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
  Input,
  Select,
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
import {getStatsOverview, getStatsUsageBreakdown} from '@/lib/api';
import type {UsageStatsQuery} from '@/lib/api';
import {formatDateTimeLocal, formatNumber, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage, truncateText} from '@/lib/run';
import {paginateRows} from '@/lib/stats.mjs';
import {useToken} from '@/lib/token';
import type {StatsOverview, UsageBucket, UsageMetrics} from '@/lib/types';

type UsageGroupBy = 'model' | 'provider' | 'agent_role' | 'run' | 'day';

const AGENT_ROLES = [
  'supervisor',
  'assistant',
  'planner',
  'recon',
  'analyst',
  'exploit',
  'verifier',
  'reporter',
  'curator',
] as const;

const ROLE_KEYS: Record<string, string> = {
  supervisor: 'roleSupervisor',
  assistant: 'roleAssistant',
  planner: 'rolePlanner',
  recon: 'roleRecon',
  analyst: 'roleAnalyst',
  exploit: 'roleExploit',
  verifier: 'roleVerifier',
  reporter: 'roleReporter',
  curator: 'roleCurator',
};

const GROUP_BY_OPTIONS: Array<{value: UsageGroupBy; labelKey: string}> = [
  {value: 'agent_role', labelKey: 'groupByAgentRole'},
  {value: 'model', labelKey: 'groupByModel'},
  {value: 'provider', labelKey: 'groupByProvider'},
  {value: 'run', labelKey: 'groupByRun'},
  {value: 'day', labelKey: 'groupByDay'},
];

const GROUP_COLUMN_KEYS: Record<UsageGroupBy, string> = {
  model: 'colModel',
  provider: 'colProviderProfile',
  agent_role: 'colAgentRole',
  run: 'colRunId',
  day: 'colDay',
};

const PAGE_LIMIT = 100;

type DraftFilters = {
  model: string;
  agent_role: string;
  provider_profile_id: string;
  run_id: string;
  since: string;
  until: string;
};

function emptyDraft(): DraftFilters {
  return {
    model: '',
    agent_role: 'all',
    provider_profile_id: '',
    run_id: '',
    since: '',
    until: '',
  };
}

function toNumber(value: unknown): number {
  const numeric = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(numeric) ? numeric : 0;
}

function parseLocalInput(value: string): number | null {
  if (value.trim() === '') return null;
  const parsed = new Date(value).getTime();
  return Number.isNaN(parsed) ? Number.NaN : parsed;
}

function emptyMetrics(): UsageMetrics {
  return {
    input_tokens: 0,
    output_tokens: 0,
    cache_read_tokens: 0,
    cache_write_tokens: 0,
    reasoning_tokens: 0,
    total_tokens: 0,
    requests: 0,
    estimated_requests: 0,
    latency_ms: 0,
    avg_latency_ms: 0,
  };
}

function bucketKey(row: UsageBucket, groupBy: UsageGroupBy): string {
  switch (groupBy) {
    case 'model':
      return row.model ?? '';
    case 'provider':
      return row.provider_profile_id ?? '';
    case 'agent_role':
      return row.agent_role ?? '';
    case 'run':
      return row.run_id ?? '';
    case 'day':
      return row.day ?? '';
    default:
      return '';
  }
}

function StatsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({length: 4}).map((_, index) => (
          <Skeleton key={index} className="h-28" />
        ))}
      </div>
      <Skeleton className="h-64" />
      <Skeleton className="h-56" />
    </div>
  );
}

function UsageBarChart({
  data,
  title,
  ariaLabel,
  formatValue,
}: {
  data: Array<{label: string; value: number}>;
  title: string;
  ariaLabel: string;
  formatValue: (value: number) => string;
}) {
  const width = 720;
  const rowHeight = 34;
  const topPad = 10;
  const leftPad = 160;
  const rightPad = 100;
  const chartWidth = width - leftPad - rightPad;
  const height = data.length * rowHeight + topPad * 2;
  const max = Math.max(1, ...data.map((item) => item.value));
  const barHeight = 16;

  return (
    <figure className="space-y-2">
      <svg
        role="img"
        aria-label={ariaLabel}
        viewBox={`0 0 ${width} ${height}`}
        className="h-auto w-full"
        preserveAspectRatio="xMinYMin meet"
      >
        <title>{title}</title>
        {data.map((item, index) => {
          const y = topPad + index * rowHeight;
          const barWidth = item.value > 0 ? Math.max(2, (item.value / max) * chartWidth) : 0;
          return (
            <g key={item.label}>
              <title>
                {item.label}: {formatValue(item.value)}
              </title>
              <text
                x={0}
                y={y + 12}
                fill="var(--muted)"
                fontSize="12"
                textAnchor="start"
              >
                {truncateText(item.label, 22)}
              </text>
              <rect
                x={leftPad}
                y={y}
                width={chartWidth}
                height={barHeight}
                rx="4"
                fill="var(--surface-2)"
              />
              {barWidth > 0 ? (
                <rect
                  x={leftPad}
                  y={y}
                  width={barWidth}
                  height={barHeight}
                  rx="4"
                  fill="var(--primary)"
                />
              ) : null}
              <text
                x={width}
                y={y + 12}
                fill="var(--text)"
                fontSize="12"
                textAnchor="end"
              >
                {formatValue(item.value)}
              </text>
            </g>
          );
        })}
      </svg>
      <ul className="sr-only">
        {data.map((item) => (
          <li key={item.label}>
            {item.label}: {formatValue(item.value)}
          </li>
        ))}
      </ul>
    </figure>
  );
}

export default function StatsClient() {
  const t = useTranslations('Stats');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [draft, setDraft] = useState<DraftFilters>(emptyDraft);
  const [applied, setApplied] = useState<UsageStatsQuery>({});
  const [formError, setFormError] = useState('');
  const [groupBy, setGroupBy] = useState<UsageGroupBy>('agent_role');
  const [offset, setOffset] = useState(0);
  const [rows, setRows] = useState<UsageBucket[]>([]);
  const [hasNextPage, setHasNextPage] = useState(false);
  const [totals, setTotals] = useState<UsageMetrics | null>(null);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const [overview, setOverview] = useState<StatsOverview | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [overviewLoaded, setOverviewLoaded] = useState(false);
  const [overviewError, setOverviewError] = useState('');
  const [overviewTick, setOverviewTick] = useState(0);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setRows([]);
      setHasNextPage(false);
      setTotals(null);
      setLoading(false);
      setLoaded(false);
      setError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const query: UsageStatsQuery = {
          ...applied,
          group_by: groupBy,
          limit: PAGE_LIMIT + 1,
          offset,
        };
        const body = await getStatsUsageBreakdown(query, {signal});
        if (signal.aborted) return;
        const page = paginateRows(body?.data, PAGE_LIMIT);
        setRows(page.visible);
        setHasNextPage(page.hasNext);
        setTotals(body?.totals ?? null);
        setLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        setHasNextPage(false);
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, applied, groupBy, offset, retryTick]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setOverview(null);
      setOverviewLoading(false);
      setOverviewLoaded(false);
      setOverviewError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function loadOverview() {
      setOverviewLoading(true);
      setOverviewError('');
      try {
        const data = await getStatsOverview({signal});
        if (signal.aborted) return;
        setOverview(data);
        setOverviewLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        setOverviewError(errorMessage(err));
        setOverviewLoaded(true);
      } finally {
        if (!signal.aborted) setOverviewLoading(false);
      }
    }
    void loadOverview();
    return () => controller.abort();
  }, [ready, token, retryTick, overviewTick]);

  const roleText = (role: string) => {
    const key = ROLE_KEYS[role];
    return key ? t(key) : humanizeEnum(role);
  };

  function handleApply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const sinceMs = parseLocalInput(draft.since);
    const untilMs = parseLocalInput(draft.until);
    if (sinceMs !== null && Number.isNaN(sinceMs)) {
      setFormError(t('invalidDate'));
      return;
    }
    if (untilMs !== null && Number.isNaN(untilMs)) {
      setFormError(t('invalidDate'));
      return;
    }
    if (sinceMs !== null && untilMs !== null && sinceMs > untilMs) {
      setFormError(t('invalidRange'));
      return;
    }
    setFormError('');
    const next: UsageStatsQuery = {};
    const model = draft.model.trim();
    if (model !== '') next.model = model;
    if (draft.agent_role !== 'all') next.agent_role = draft.agent_role;
    const provider = draft.provider_profile_id.trim();
    if (provider !== '') next.provider_profile_id = provider;
    const runId = draft.run_id.trim();
    if (runId !== '') next.run_id = runId;
    if (sinceMs !== null) next.since = new Date(sinceMs).toISOString();
    if (untilMs !== null) next.until = new Date(untilMs).toISOString();
    setApplied(next);
    setOffset(0);
  }

  function handleReset() {
    setDraft(emptyDraft());
    setFormError('');
    setApplied({});
    setGroupBy('agent_role');
    setOffset(0);
  }

  const effectiveTotals = useMemo(() => {
    if (totals) return totals;
    return rows.reduce((acc, row) => {
      acc.requests += toNumber(row.requests);
      acc.input_tokens += toNumber(row.input_tokens);
      acc.output_tokens += toNumber(row.output_tokens);
      acc.cache_read_tokens += toNumber(row.cache_read_tokens);
      acc.cache_write_tokens += toNumber(row.cache_write_tokens);
      acc.reasoning_tokens += toNumber(row.reasoning_tokens);
      acc.total_tokens += toNumber(row.total_tokens);
      acc.estimated_requests += toNumber(row.estimated_requests);
      acc.latency_ms += toNumber(row.latency_ms);
      return acc;
    }, emptyMetrics());
  }, [totals, rows]);

  const chartData = useMemo(() => {
    const map = new Map<string, number>();
    for (const row of rows) {
      const raw = bucketKey(row, groupBy);
      let label: string;
      if (!raw || raw.trim() === '') {
        label = t('unknown');
      } else if (groupBy === 'agent_role') {
        const key = ROLE_KEYS[raw];
        label = key ? t(key) : raw;
      } else {
        label = raw;
      }
      map.set(label, (map.get(label) ?? 0) + toNumber(row.total_tokens));
    }
    return Array.from(map.entries())
      .map(([label, value]) => ({label, value}))
      .sort((a, b) => b.value - a.value || a.label.localeCompare(b.label));
  }, [rows, groupBy, t]);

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
          loading={loading || overviewLoading}
          onClick={() => {
            setRetryTick((value) => value + 1);
            setOverviewTick((value) => value + 1);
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
        <StatsSkeleton label={t('loading')} />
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

  const chartTitle =
    groupBy === 'agent_role'
      ? t('chartTitleRole')
      : groupBy === 'model'
        ? t('chartTitleModel')
        : t('chartTitle');
  const chartAriaLabel =
    groupBy === 'agent_role'
      ? t('chartAriaRole')
      : groupBy === 'model'
        ? t('chartAriaModel')
        : `${t('chartTitle')} — ${GROUP_BY_OPTIONS.find((option) => option.value === groupBy)?.labelKey
            ? t(GROUP_BY_OPTIONS.find((option) => option.value === groupBy)!.labelKey)
            : groupBy}`;
  const paginationFrom = offset + 1;
  const paginationTo = offset + rows.length;
  const canNextPage = hasNextPage && !loading;
  const showPagination = rows.length > 0 || offset > 0 || hasNextPage;

  return (
    <div className="space-y-6">
      {header}

      <Card>
        <CardHeader>
          <CardTitle>{t('filtersTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={handleApply}>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
              <div className="space-y-1">
                <label
                  htmlFor="stats-model-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('model')}
                </label>
                <Input
                  id="stats-model-filter"
                  value={draft.model}
                  onChange={(event) =>
                    setDraft((current) => ({...current, model: event.target.value}))
                  }
                  placeholder={t('modelPlaceholder')}
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="stats-role-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('agentRole')}
                </label>
                <Select
                  id="stats-role-filter"
                  value={draft.agent_role}
                  onChange={(event) =>
                    setDraft((current) => ({...current, agent_role: event.target.value}))
                  }
                >
                  <option value="all">{t('allRoles')}</option>
                  {AGENT_ROLES.map((role) => (
                    <option key={role} value={role}>
                      {roleText(role)}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="stats-provider-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('providerProfile')}
                </label>
                <Input
                  id="stats-provider-filter"
                  value={draft.provider_profile_id}
                  onChange={(event) =>
                    setDraft((current) => ({
                      ...current,
                      provider_profile_id: event.target.value,
                    }))
                  }
                  placeholder={t('providerProfilePlaceholder')}
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="stats-run-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('runId')}
                </label>
                <Input
                  id="stats-run-filter"
                  value={draft.run_id}
                  onChange={(event) =>
                    setDraft((current) => ({...current, run_id: event.target.value}))
                  }
                  placeholder={t('runIdPlaceholder')}
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="stats-since-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('since')}
                </label>
                <Input
                  id="stats-since-filter"
                  type="datetime-local"
                  value={draft.since}
                  onChange={(event) =>
                    setDraft((current) => ({...current, since: event.target.value}))
                  }
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="stats-until-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('until')}
                </label>
                <Input
                  id="stats-until-filter"
                  type="datetime-local"
                  value={draft.until}
                  onChange={(event) =>
                    setDraft((current) => ({...current, until: event.target.value}))
                  }
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="stats-group-filter"
                  className="block text-xs font-medium text-muted"
                >
                  {t('groupByLabel')}
                </label>
                <Select
                  id="stats-group-filter"
                  value={groupBy}
                  onChange={(event) => {
                    setGroupBy(event.target.value as UsageGroupBy);
                    setOffset(0);
                  }}
                >
                  {GROUP_BY_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {t(option.labelKey)}
                    </option>
                  ))}
                </Select>
                <p className="text-xs text-muted">{t('groupByHint')}</p>
              </div>
            </div>
            <p className="text-xs text-muted">{t('timeHint')}</p>
            {formError ? (
              <p role="alert" className="text-sm text-danger">
                {formError}
              </p>
            ) : null}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" size="sm" loading={loading && rows.length === 0}>
                {t('apply')}
              </Button>
              <Button type="button" variant="secondary" size="sm" onClick={handleReset}>
                {t('reset')}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {error ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded || (loading && rows.length === 0) ? (
        <StatsSkeleton label={t('loading')} />
      ) : (
        <>
          <section
            aria-label={t('summaryLabel')}
            className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5"
          >
            <StatCard
              label={t('statRequests')}
              value={formatNumber(effectiveTotals.requests, locale)}
              hint={t('statTotalsHint')}
            />
            <StatCard
              label={t('statInputTokens')}
              value={formatNumber(effectiveTotals.input_tokens, locale)}
              tone="info"
            />
            <StatCard
              label={t('statOutputTokens')}
              value={formatNumber(effectiveTotals.output_tokens, locale)}
              tone="info"
            />
            <StatCard
              label={t('statCacheReadTokens')}
              value={formatNumber(effectiveTotals.cache_read_tokens, locale)}
              tone="info"
            />
            <StatCard
              label={t('statCacheWriteTokens')}
              value={formatNumber(effectiveTotals.cache_write_tokens, locale)}
              tone="info"
            />
            <StatCard
              label={t('statReasoningTokens')}
              value={formatNumber(effectiveTotals.reasoning_tokens, locale)}
              tone="info"
            />
            <StatCard
              label={t('statTotalTokens')}
              value={formatNumber(effectiveTotals.total_tokens, locale)}
              tone="success"
              hint={t('statBreakdownHint', {
                count: formatNumber(rows.length, locale),
              })}
            />
            <StatCard
              label={t('statEstimatedRequests')}
              value={formatNumber(effectiveTotals.estimated_requests, locale)}
              tone="warning"
            />
            <StatCard
              label={t('statAvgLatency')}
              value={t('avgLatencyMs', {
                value: formatNumber(effectiveTotals.avg_latency_ms, locale),
              })}
              tone="neutral"
            />
          </section>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <CardTitle>{t('chartTitle')}</CardTitle>
                <Badge tone="neutral">
                  {t('groupByLabel')}:{' '}
                  {GROUP_BY_OPTIONS.find((option) => option.value === groupBy)
                    ? t(
                        GROUP_BY_OPTIONS.find((option) => option.value === groupBy)!.labelKey,
                      )
                    : groupBy}
                </Badge>
              </div>
              <p className="text-xs text-muted">{t('chartHint')}</p>
            </CardHeader>
            <CardContent>
              {chartData.length === 0 ? (
                <EmptyState title={t('chartEmpty')} className="py-6" />
              ) : (
                <UsageBarChart
                  data={chartData}
                  title={chartTitle}
                  ariaLabel={chartAriaLabel}
                  formatValue={(value) => formatNumber(value, locale)}
                />
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t('tableTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {rows.length === 0 ? (
                <EmptyState
                  title={t('emptyTitle')}
                  description={t('emptyDescription')}
                  className="py-10"
                />
              ) : (
                <Table>
                  <TableCaption>{t('tableCaption')}</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t(GROUP_COLUMN_KEYS[groupBy])}</TableHead>
                      <TableHead className="text-right">{t('colRequests')}</TableHead>
                      <TableHead className="text-right">{t('colEstimated')}</TableHead>
                      <TableHead className="text-right">{t('colInputTokens')}</TableHead>
                      <TableHead className="text-right">{t('colOutputTokens')}</TableHead>
                      <TableHead className="text-right">{t('colCacheRead')}</TableHead>
                      <TableHead className="text-right">{t('colCacheWrite')}</TableHead>
                      <TableHead className="text-right">{t('colReasoning')}</TableHead>
                      <TableHead className="text-right">{t('colTotalTokens')}</TableHead>
                      <TableHead className="text-right">{t('colAvgLatency')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rows.map((row, index) => {
                      const rawKey = bucketKey(row, groupBy);
                      const label =
                        groupBy === 'agent_role'
                          ? roleText(rawKey)
                          : rawKey || t('unknown');
                      return (
                        <TableRow
                          key={`${groupBy}|${rawKey}|${offset}|${index}`}
                        >
                          <TableCell className="break-all font-mono text-xs">
                            {label}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.requests, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.estimated_requests, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.input_tokens, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.output_tokens, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.cache_read_tokens, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.cache_write_tokens, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.reasoning_tokens, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.total_tokens, locale)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(row.avg_latency_ms, locale)}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
              {showPagination ? (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs text-muted">
                    {rows.length > 0
                      ? t('paginationRange', {
                          from: formatNumber(paginationFrom, locale),
                          to: formatNumber(paginationTo, locale),
                        })
                      : null}
                  </p>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={offset === 0 || loading}
                      onClick={() => setOffset(Math.max(0, offset - PAGE_LIMIT))}
                    >
                      {t('paginationPrev')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={!canNextPage}
                      onClick={() => setOffset(offset + PAGE_LIMIT)}
                    >
                      {t('paginationNext')}
                    </Button>
                  </div>
                </div>
              ) : null}
            </CardContent>
          </Card>
        </>
      )}

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-1">
              <CardTitle>{t('overviewTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('overviewHint')}</p>
            </div>
            {overview ? (
              <Badge tone="neutral">
                {t('overviewGeneratedAt')}:{' '}
                {formatDateTimeLocal(overview.generated_at, locale)}
              </Badge>
            ) : null}
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {overviewError ? (
            <ErrorState
              title={t('overviewLoadError')}
              message={overviewError}
              onRetry={() => setOverviewTick((value) => value + 1)}
              retryLabel={t('retry')}
            />
          ) : !overviewLoaded || (overviewLoading && !overview) ? (
            <StatsSkeleton label={t('overviewLoading')} />
          ) : !overview ? (
            <EmptyState title={t('overviewLoadError')} className="py-6" />
          ) : (
            <>
              <section aria-label={t('overviewRunsTotal')} className="space-y-2">
                <h3 className="text-sm font-semibold text-text">
                  {t('overviewRunsByStatus')}
                </h3>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  <StatCard
                    label={t('overviewRunsTotal')}
                    value={formatNumber(overview.runs.total, locale)}
                    tone="info"
                  />
                </div>
                {Object.keys(overview.runs.by_status ?? {}).length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2">
                    {Object.entries(overview.runs.by_status).map(([status, count]) => (
                      <Badge key={status} tone={statusTone(status)}>
                        {humanizeEnum(status)}: {formatNumber(count, locale)}
                      </Badge>
                    ))}
                  </div>
                ) : null}
              </section>

              <section aria-label={t('overviewKBTotal')} className="space-y-2">
                <h3 className="text-sm font-semibold text-text">{t('overviewKBTotal')}</h3>
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
                  <StatCard
                    label={t('overviewKBTotal')}
                    value={formatNumber(overview.kb.total, locale)}
                  />
                  <StatCard
                    label={t('overviewKBReady')}
                    value={formatNumber(overview.kb.ready, locale)}
                    tone="success"
                  />
                  <StatCard
                    label={t('overviewKBPending')}
                    value={formatNumber(overview.kb.pending, locale)}
                    tone="warning"
                  />
                  <StatCard
                    label={t('overviewKBNeedsReview')}
                    value={formatNumber(overview.kb.needs_review, locale)}
                    tone="warning"
                  />
                  <StatCard
                    label={t('overviewKBStale')}
                    value={formatNumber(overview.kb.stale, locale)}
                    tone="danger"
                  />
                  <StatCard
                    label={t('overviewKBKEV')}
                    value={formatNumber(overview.kb.kev, locale)}
                    tone="danger"
                  />
                  <StatCard
                    label={t('overviewKBHasPoc')}
                    value={formatNumber(overview.kb.has_poc, locale)}
                    tone="info"
                  />
                  <StatCard
                    label={t('overviewKBHasWriteup')}
                    value={formatNumber(overview.kb.has_writeup, locale)}
                    tone="info"
                  />
                  <StatCard
                    label={t('overviewKBProducts')}
                    value={formatNumber(overview.kb.products, locale)}
                  />
                  <StatCard
                    label={t('overviewKBSources')}
                    value={formatNumber(overview.kb.sources, locale)}
                  />
                  <StatCard
                    label={t('overviewKBWriteups')}
                    value={formatNumber(overview.kb.writeups, locale)}
                  />
                  <StatCard
                    label={t('overviewKBPocs')}
                    value={formatNumber(overview.kb.pocs, locale)}
                  />
                </div>
              </section>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('roleBreakdownTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('roleBreakdownHint')}</p>
        </CardHeader>
        <CardContent>
          {overviewError ? (
            <ErrorState
              title={t('overviewLoadError')}
              message={overviewError}
              onRetry={() => setOverviewTick((value) => value + 1)}
              retryLabel={t('retry')}
            />
          ) : !overviewLoaded || (overviewLoading && !overview) ? (
            <StatsSkeleton label={t('overviewLoading')} />
          ) : !overview || !Array.isArray(overview.usage?.by_role) || overview.usage.by_role.length === 0 ? (
            <EmptyState title={t('roleBreakdownEmpty')} className="py-6" />
          ) : (
            <Table>
              <TableCaption>{t('roleBreakdownHint')}</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('colAgentRole')}</TableHead>
                  <TableHead className="text-right">{t('colRequests')}</TableHead>
                  <TableHead className="text-right">{t('colInputTokens')}</TableHead>
                  <TableHead className="text-right">{t('colOutputTokens')}</TableHead>
                  <TableHead className="text-right">{t('colTotalTokens')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {overview.usage.by_role.map((bucket) => (
                  <TableRow key={bucket.agent_role || 'unknown'}>
                    <TableCell>{roleText(bucket.agent_role || '')}</TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatNumber(bucket.requests, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatNumber(bucket.input_tokens, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatNumber(bucket.output_tokens, locale)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {formatNumber(bucket.total_tokens, locale)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
