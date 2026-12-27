'use client';

import {useCallback, useEffect, useMemo, useState} from 'react';
import {useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {LoadingBlock, StatusBadge} from '@/components/ResearchShared';
import {getLogEvents} from '@/lib/api';
import {
  formatResearchDurationMs,
  formatResearchPercent,
  formatResearchScore,
  latestBenchmarkEntries,
} from '@/lib/researchUi.mjs';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {ResearchBenchmarkEntry} from '@/lib/researchUi.mjs';

function MetricCard({
  label,
  value,
  tone,
}: {
  label: string;
  value: string | number;
  tone?: 'success' | 'danger' | 'warning' | 'neutral';
}) {
  return (
    <div className="rounded-none border border-border bg-surface-2 p-3">
      <p className="text-[11px] uppercase tracking-wide text-muted">{label}</p>
      <p className="mt-1 break-words font-mono text-base font-semibold text-text">
        {tone ? <Badge tone={tone}>{String(value)}</Badge> : String(value)}
      </p>
    </div>
  );
}

export default function MetricsPanel() {
  const t = useTranslations('Research');
  const {token, ready} = useToken();
  const [entries, setEntries] = useState<ResearchBenchmarkEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) return;
      setLoading(true);
      try {
        // GET /api/v1/logs/events returns ascending seq pages. Page forward
        // with after_seq so newer benchmark events are never dropped, then
        // sort newest-first and keep the latest 10 for the UI.
        const allEvents: unknown[] = [];
        let afterSeq = 0;
        for (let page = 0; page < 20; page += 1) {
          const res = await getLogEvents(
            {
              kind: 'research_benchmark',
              limit: 500,
              ...(afterSeq > 0 ? {after_seq: afterSeq} : {}),
            },
            {signal},
          );
          if (signal?.aborted) return;
          const pageEvents = Array.isArray(res?.data) ? res.data : [];
          for (const ev of pageEvents) allEvents.push(ev);
          if (pageEvents.length < 500) break;
          let maxSeq = afterSeq;
          for (const ev of pageEvents) {
            if (typeof ev?.seq === 'number' && ev.seq > maxSeq) maxSeq = ev.seq;
          }
          if (maxSeq <= afterSeq) break;
          afterSeq = maxSeq;
        }
        setEntries(latestBenchmarkEntries(allEvents, 10));
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [token],
  );

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, token, load, retryTick]);

  const latest = useMemo(() => entries[0]?.metrics ?? null, [entries]);

  if (!ready) return <LoadingBlock label={t('loading')} />;
  if (!token) {
    return (
      <div className="space-y-3">
        <ErrorState title={t('authRequiredTitle')} message={t('authRequiredDescription')} />
        <ApiUnavailable />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle as="h3">{t('metricsTitle')}</CardTitle>
            <p className="mt-1 text-xs text-muted">{t('metricsDescription')}</p>
          </div>
          <Button size="sm" variant="ghost" onClick={() => setRetryTick((tick) => tick + 1)}>
            {t('refresh')}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          {loading ? (
            <LoadingBlock label={t('loading')} />
          ) : error ? (
            <ErrorState
              title={t('requestFailed')}
              message={error}
              onRetry={() => setRetryTick((tick) => tick + 1)}
              retryLabel={t('retry')}
            />
          ) : !latest ? (
            <EmptyState title={t('metricsEmpty')} />
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <StatusBadge status={latest.status} />
                <Badge tone={latest.gated ? 'info' : 'neutral'}>
                  {latest.gated ? t('metricsGatedYes') : t('metricsGatedNo')}
                </Badge>
                <span className="font-mono text-text">{latest.fixture || t('na')}</span>
                {entries[0]?.recordedAt ? (
                  <span className="text-muted">
                    {t('metricsRecordedAt')}: {formatDateTimeLocal(entries[0].recordedAt)}
                  </span>
                ) : null}
              </div>
              {latest.skip_reason ? (
                <p className="rounded-none border border-danger/40 bg-danger/10 p-2 text-xs text-danger">
                  {t('metricsSkipReason')}: {latest.skip_reason}
                </p>
              ) : null}
              {latest.operator_deviation ? (
                <p className="rounded-none border border-warning/40 bg-warning/10 p-2 text-xs text-warning">
                  {t('metricsOperatorDeviation')}: {latest.operator_deviation}
                </p>
              ) : null}
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <MetricCard label={t('metricsPrecision')} value={formatResearchScore(latest.precision)} />
                <MetricCard label={t('metricsRecall')} value={formatResearchScore(latest.recall)} />
                <MetricCard
                  label={t('metricsTimeToFind')}
                  value={formatResearchDurationMs(latest.time_to_find_ms)}
                />
                <MetricCard
                  label={t('metricsFalsePositiveRate')}
                  value={formatResearchPercent(latest.false_positive_rate)}
                  tone={latest.false_positive_rate > 0 ? 'warning' : 'success'}
                />
                <MetricCard
                  label={t('metricsPocReproducible')}
                  value={formatResearchPercent(latest.poc_reproducible_pct / 100)}
                  tone={latest.poc_reproducible_pct >= 100 ? 'success' : 'warning'}
                />
                <MetricCard
                  label={t('metricsScopeViolations')}
                  value={latest.scope_violations}
                  tone={latest.scope_violations === 0 ? 'success' : 'danger'}
                />
                <MetricCard
                  label={t('metricsSecretLeaks')}
                  value={latest.secret_leaks}
                  tone={latest.secret_leaks === 0 ? 'success' : 'danger'}
                />
                <MetricCard label={t('metricsTokensUsed')} value={latest.tokens_used} />
                <MetricCard label={t('metricsCpuMs')} value={`${latest.cpu_ms} ms`} />
                <MetricCard label={t('metricsCandidates')} value={latest.candidates} />
                <MetricCard label={t('metricsTruePositives')} value={latest.true_positives} />
                <MetricCard label={t('metricsFalsePositives')} value={latest.false_positives} />
                <MetricCard
                  label={t('metricsVariantHit')}
                  value={latest.variant_hit ? t('yes') : t('no')}
                  tone={latest.variant_hit ? 'success' : 'neutral'}
                />
                <MetricCard
                  label={t('metricsVerified')}
                  value={latest.verified ? t('yes') : t('no')}
                  tone={latest.verified ? 'success' : 'warning'}
                />
                <MetricCard
                  label={t('metricsRootCause')}
                  value={latest.root_cause_present ? t('yes') : t('no')}
                  tone={latest.root_cause_present ? 'success' : 'warning'}
                />
                <MetricCard
                  label={t('metricsFixSuggested')}
                  value={latest.fix_suggested ? t('yes') : t('no')}
                  tone={latest.fix_suggested ? 'success' : 'warning'}
                />
                <MetricCard
                  label={t('metricsWriteup')}
                  value={latest.writeup_created ? t('yes') : t('no')}
                  tone={latest.writeup_created ? 'success' : 'warning'}
                />
                <MetricCard
                  label={t('metricsCveCandidate')}
                  value={latest.cve_candidate_created ? t('yes') : t('no')}
                  tone={latest.cve_candidate_created ? 'success' : 'warning'}
                />
              </div>
              <p className="break-all font-mono text-[11px] text-muted">
                {t('cveCandidateStatus')}: {latest.cve_candidate_report_status || t('na')}
              </p>
            </>
          )}
        </CardContent>
      </Card>

      {entries.length > 1 ? (
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('metricsTitle')}</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('metricsFixture')}</TableHead>
                  <TableHead>{t('metricsStatus')}</TableHead>
                  <TableHead>{t('metricsGated')}</TableHead>
                  <TableHead>{t('metricsPrecision')}</TableHead>
                  <TableHead>{t('metricsRecall')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map((entry, idx) => (
                  <TableRow key={`${entry.metrics.fixture}-${entry.eventSeq ?? idx}`}>
                    <TableCell className="font-mono text-xs">{entry.metrics.fixture}</TableCell>
                    <TableCell>
                      <StatusBadge status={entry.metrics.status} />
                    </TableCell>
                    <TableCell>{entry.metrics.gated ? t('yes') : t('no')}</TableCell>
                    <TableCell>{formatResearchScore(entry.metrics.precision)}</TableCell>
                    <TableCell>{formatResearchScore(entry.metrics.recall)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
