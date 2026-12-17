'use client';

import {useEffect, useMemo, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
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
import {getUsageStats} from '@/lib/api';
import type {UsageStatsQuery} from '@/lib/api';
import {formatNumber, humanizeEnum} from '@/lib/format';
import {errorMessage, truncateText} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {UsageStats} from '@/lib/types';

const AGENT_ROLES = [
  'supervisor',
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
  planner: 'rolePlanner',
  recon: 'roleRecon',
  analyst: 'roleAnalyst',
  exploit: 'roleExploit',
  verifier: 'roleVerifier',
  reporter: 'roleReporter',
  curator: 'roleCurator',
};

type DraftFilters = {
  model: string;
  agent_role: string;
  since: string;
  until: string;
};

function emptyDraft(): DraftFilters {
  return {model: '', agent_role: 'all', since: '', until: ''};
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
  const [rows, setRows] = useState<UsageStats[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [groupBy, setGroupBy] = useState<'role' | 'model'>('role');

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setRows([]);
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
        const data = await getUsageStats(applied, {signal});
        if (signal.aborted) return;
        setRows(data);
        setLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, applied, retryTick]);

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
    if (sinceMs !== null) next.since = new Date(sinceMs).toISOString();
    if (untilMs !== null) next.until = new Date(untilMs).toISOString();
    setApplied(next);
  }

  function handleReset() {
    setDraft(emptyDraft());
    setFormError('');
    setApplied({});
  }

  const totals = useMemo(() => {
    return rows.reduce(
      (acc, row) => {
        acc.requests += toNumber(row.requests);
        acc.inputTokens += toNumber(row.input_tokens);
        acc.outputTokens += toNumber(row.output_tokens);
        acc.totalTokens += toNumber(row.total_tokens);
        return acc;
      },
      {requests: 0, inputTokens: 0, outputTokens: 0, totalTokens: 0},
    );
  }, [rows]);

  const chartData = useMemo(() => {
    const map = new Map<string, number>();
    for (const row of rows) {
      const raw = groupBy === 'role' ? row.agent_role : row.model;
      let label: string;
      if (!raw || raw.trim() === '') {
        label = t('unknown');
      } else if (groupBy === 'role') {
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
          loading={loading}
          onClick={() => setRetryTick((value) => value + 1)}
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
        <EmptyState title={t('tokenRequiredTitle')} description={t('tokenRequired')} />
      </div>
    );
  }

  const chartTitle = groupBy === 'role' ? t('chartTitleRole') : t('chartTitleModel');
  const chartAriaLabel = groupBy === 'role' ? t('chartAriaRole') : t('chartAriaModel');

  return (
    <div className="space-y-6">
      {header}

      <Card>
        <CardHeader>
          <CardTitle>{t('filtersTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={handleApply}>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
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
      ) : rows.length === 0 ? (
        <EmptyState
          title={t('emptyTitle')}
          description={t('emptyDescription')}
          className="py-10"
        />
      ) : (
        <>
          <section
            aria-label={t('summaryLabel')}
            className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"
          >
            <StatCard
              label={t('statRequests')}
              value={formatNumber(totals.requests, locale)}
            />
            <StatCard
              label={t('statInputTokens')}
              value={formatNumber(totals.inputTokens, locale)}
              tone="info"
            />
            <StatCard
              label={t('statOutputTokens')}
              value={formatNumber(totals.outputTokens, locale)}
              tone="info"
            />
            <StatCard
              label={t('statTotalTokens')}
              value={formatNumber(totals.totalTokens, locale)}
              tone="success"
              hint={t('statBreakdownHint', {count: formatNumber(rows.length, locale)})}
            />
          </section>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <CardTitle>{t('chartTitle')}</CardTitle>
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="stats-chart-group"
                    className="text-xs font-medium text-muted"
                  >
                    {t('groupByLabel')}
                  </label>
                  <Select
                    id="stats-chart-group"
                    value={groupBy}
                    onChange={(event) =>
                      setGroupBy(event.target.value === 'model' ? 'model' : 'role')
                    }
                    className="h-8 w-auto py-0 text-xs"
                  >
                    <option value="role">{t('groupByRole')}</option>
                    <option value="model">{t('groupByModel')}</option>
                  </Select>
                </div>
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
            <CardContent>
              <Table>
                <TableCaption>{t('tableCaption')}</TableCaption>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('colAgentRole')}</TableHead>
                    <TableHead>{t('colModel')}</TableHead>
                    <TableHead>{t('colProviderProfile')}</TableHead>
                    <TableHead className="text-right">{t('colRequests')}</TableHead>
                    <TableHead className="text-right">{t('colInputTokens')}</TableHead>
                    <TableHead className="text-right">{t('colOutputTokens')}</TableHead>
                    <TableHead className="text-right">{t('colTotalTokens')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((row, index) => (
                    <TableRow
                      key={`${row.agent_role}|${row.model}|${row.provider_profile_id}|${index}`}
                    >
                      <TableCell className="whitespace-nowrap">
                        {roleText(row.agent_role)}
                      </TableCell>
                      <TableCell className="break-all font-mono text-xs">
                        {row.model || '—'}
                      </TableCell>
                      <TableCell className="break-all font-mono text-xs">
                        {row.provider_profile_id || '—'}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatNumber(row.requests, locale)}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatNumber(row.input_tokens, locale)}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatNumber(row.output_tokens, locale)}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatNumber(row.total_tokens, locale)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
