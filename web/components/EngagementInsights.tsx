'use client';

import {useEffect, useMemo, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {ApiError, getEngagementReport} from '@/lib/api';
import type {Tone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {useUiMode} from '@/components/use-ui-mode';
import type {EngagementReportResponse, ReportFinding} from '@/lib/types';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
} from '@/components/ui';
import {StatCard} from '@/components/ui/StatCard';

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_TILE_KEYS: Record<string, string> = {
  critical: 'sevCritical',
  high: 'sevHigh',
  medium: 'sevMedium',
  low: 'sevLow',
  info: 'sevInfo',
};

function normalizeSeverity(value: string): string {
  const key = (value ?? '').trim().toLowerCase();
  return SEVERITY_ORDER.includes(key) ? key : 'info';
}

function severityRank(value: string): number {
  const idx = SEVERITY_ORDER.indexOf(normalizeSeverity(value));
  return idx === -1 ? SEVERITY_ORDER.length : idx;
}

// A clear hot→cool scale so severity reads at a glance:
// critical/high = red, medium = yellow, low/info = calm grey.
function severityDisplayTone(value: string): Tone {
  switch (normalizeSeverity(value)) {
    case 'critical':
    case 'high':
      return 'danger';
    case 'medium':
      return 'warning';
    default:
      return 'neutral';
  }
}

function asFindings(value: unknown): ReportFinding[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is ReportFinding =>
      !!item && typeof item === 'object' && typeof (item as {title?: unknown}).title === 'string',
  );
}

function sortBySeverity(findings: ReportFinding[]): ReportFinding[] {
  return [...findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
}

function FindingCard({
  finding,
  severityLabel,
  affectedLabel,
}: {
  finding: ReportFinding;
  severityLabel: (sev: string) => string;
  affectedLabel: string;
}) {
  const refs = Array.isArray(finding.cve_refs) ? finding.cve_refs : [];
  return (
    <div className="flex flex-col gap-1.5 rounded-none border border-border bg-surface p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={severityDisplayTone(finding.severity)}>{severityLabel(finding.severity)}</Badge>
        <span className="min-w-0 break-words text-sm font-semibold text-text">{finding.title}</span>
      </div>
      {finding.affected_asset ? (
        <div className="text-xs text-muted">
          <span className="font-medium">{affectedLabel}:</span>{' '}
          <span className="break-all text-text">{finding.affected_asset}</span>
        </div>
      ) : null}
      {finding.summary ? (
        <p className="line-clamp-2 text-xs text-muted">{finding.summary}</p>
      ) : null}
      {refs.length > 0 ? (
        <div className="flex flex-wrap gap-1.5 pt-0.5">
          {refs.map((ref) => (
            <a
              key={ref.id || ref.cve_id || ref.url}
              href={ref.url}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-none border border-border bg-surface-2 px-1.5 py-0.5 text-[11px] font-medium text-primary hover:bg-surface-2/80"
            >
              {ref.label || ref.cve_id}
            </a>
          ))}
        </div>
      ) : null}
    </div>
  );
}

export default function EngagementInsights({engagementId}: {engagementId: string}) {
  const t = useTranslations('Engagements');
  const {ready, token} = useToken();
  const [mode] = useUiMode();
  const [report, setReport] = useState<EngagementReportResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [noReport, setNoReport] = useState(false);
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    setLoading(true);
    setError('');
    setNoReport(false);
    getEngagementReport(engagementId, {signal: controller.signal})
      .then((data) => {
        if (controller.signal.aborted) return;
        setReport(data);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 404) {
          setReport(null);
          setNoReport(true);
          return;
        }
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, engagementId, retryTick]);

  const verified = useMemo(() => asFindings(report?.model?.verified_findings), [report]);
  const unverified = useMemo(() => asFindings(report?.model?.unverified_findings), [report]);

  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {critical: 0, high: 0, medium: 0, low: 0, info: 0};
    for (const finding of verified) counts[normalizeSeverity(finding.severity)] += 1;
    return counts;
  }, [verified]);

  const severityLabel = (sev: string) => t(SEVERITY_TILE_KEYS[normalizeSeverity(sev)]);
  const affectedLabel = t('findingsAffectedLabel');

  const viewAllLink = (
    <Link
      href={{pathname: '/findings', query: {engagement_id: engagementId}}}
      className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80"
    >
      {t('findingsViewAll')}
    </Link>
  );

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle>{t('findingsSummaryTitle')}</CardTitle>
        {!loading && !error && (verified.length > 0 || unverified.length > 0) ? viewAllLink : null}
      </CardHeader>
      <CardContent className="space-y-4">
        {loading ? (
          <div className="space-y-3" aria-busy="true">
            <p role="status" className="sr-only">
              {t('findingsLoading')}
            </p>
            <Skeleton className="h-20" />
            <Skeleton className="h-24" />
          </div>
        ) : error ? (
          <ErrorState
            title={t('findingsError')}
            message={error}
            onRetry={() => setRetryTick((value) => value + 1)}
            retryLabel={t('retry')}
          />
        ) : noReport ? (
          <EmptyState
            title={t('findingsEmptyNoReport')}
            description={t('findingsEmptyNoReportHint')}
            action={
              <Link
                href={{pathname: '/campaigns', query: {engagement_id: engagementId}}}
                className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80"
              >
                {t('findingsEmptyNoReportCta')}
              </Link>
            }
          />
        ) : verified.length === 0 && unverified.length === 0 ? (
          <EmptyState title={t('findingsEmptyZero')} description={t('findingsEmptyZeroHint')} />
        ) : (
          <>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {(['critical', 'high', 'medium', 'low'] as const).map((sev) => (
                <StatCard
                  key={sev}
                  label={severityLabel(sev)}
                  value={severityCounts[sev]}
                  tone={severityCounts[sev] > 0 ? severityDisplayTone(sev) : 'neutral'}
                />
              ))}
            </div>

            {verified.length > 0 ? (
              <div className="space-y-2">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('findingsConfirmedLabel')}
                </div>
                <div className="grid gap-2">
                  {sortBySeverity(verified).map((finding) => (
                    <FindingCard
                      key={finding.id}
                      finding={finding}
                      severityLabel={severityLabel}
                      affectedLabel={affectedLabel}
                    />
                  ))}
                </div>
              </div>
            ) : null}

            {mode === 'advanced' && unverified.length > 0 ? (
              <div className="space-y-2">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('findingsUnverifiedLabel')}
                </div>
                <div className="grid gap-2">
                  {sortBySeverity(unverified).map((finding) => (
                    <FindingCard
                      key={finding.id}
                      finding={finding}
                      severityLabel={severityLabel}
                      affectedLabel={affectedLabel}
                    />
                  ))}
                </div>
              </div>
            ) : null}

            {mode !== 'advanced' && unverified.length > 0 ? (
              <p className="text-xs text-muted">
                {t('findingsUnverifiedHint', {count: unverified.length})}
              </p>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
