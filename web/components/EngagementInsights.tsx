'use client';

import {useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  ApiError,
  downloadEngagementReportExport,
  getEngagementReport,
  listRunsByEngagement,
} from '@/lib/api';
import {formatDateTimeLocal, type Tone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {useUiMode} from '@/components/use-ui-mode';
import type {EngagementReportResponse, ReportFinding, Run} from '@/lib/types';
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
  useToast,
} from '@/components/ui';
import {StatCard} from '@/components/ui/StatCard';
import SafeMarkdown from '@/components/SafeMarkdown';
import EngagementAttackGraph from '@/components/EngagementAttackGraph';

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

function asWarnings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
}

const TONE_VAR: Record<Tone, string> = {
  danger: 'var(--danger)',
  warning: 'var(--warning)',
  success: 'var(--success)',
  info: 'var(--primary)',
  neutral: 'var(--muted)',
};

function BarRow({
  label,
  count,
  max,
  tone,
}: {
  label: string;
  count: number;
  max: number;
  tone: Tone;
}) {
  const pct = max > 0 ? Math.max(count > 0 ? 6 : 0, Math.round((count / max) * 100)) : 0;
  return (
    <div className="flex items-center gap-3">
      <div className="w-24 shrink-0 truncate text-xs text-muted">{label}</div>
      <div className="h-2 flex-1 bg-surface-2">
        <div className="h-2" style={{width: `${pct}%`, backgroundColor: TONE_VAR[tone]}} />
      </div>
      <div className="w-8 shrink-0 text-right text-xs tabular-nums text-text">{count}</div>
    </div>
  );
}

function runStatusGroup(status: string): 'completed' | 'failed' | 'running' | 'stopped' {
  const key = (status ?? '').trim().toLowerCase();
  if (key === 'completed') return 'completed';
  if (key === 'failed') return 'failed';
  if (key === 'stopped') return 'stopped';
  return 'running';
}

function triggerBlobDownload(filename: string, blob: Blob): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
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

// Compact, clickable finding row for the simplified (simple-mode) overview.
// Each row links straight to the finding's own detail on the findings page, so
// the overview stays a scannable list instead of a wall of expanded cards.
function FindingRow({
  engagementId,
  finding,
  severityLabel,
}: {
  engagementId: string;
  finding: ReportFinding;
  severityLabel: (sev: string) => string;
}) {
  return (
    <Link
      href={{pathname: '/findings', query: {engagement_id: engagementId, finding_id: finding.id}}}
      className="flex items-center gap-3 rounded-none border border-border bg-surface p-3 hover:bg-surface-2/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <Badge tone={severityDisplayTone(finding.severity)}>{severityLabel(finding.severity)}</Badge>
      <span className="min-w-0 flex-1 break-words text-sm font-medium text-text">{finding.title}</span>
      <span aria-hidden="true" className="shrink-0 text-muted">
        →
      </span>
    </Link>
  );
}

export default function EngagementInsights({engagementId}: {engagementId: string}) {
  const t = useTranslations('Engagements');
  const locale = useLocale();
  const {toast} = useToast();
  const {ready, token} = useToken();
  const [mode] = useUiMode();
  const [downloading, setDownloading] = useState(false);
  const [report, setReport] = useState<EngagementReportResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [noReport, setNoReport] = useState(false);
  const [retryTick, setRetryTick] = useState(0);
  const [runs, setRuns] = useState<Run[]>([]);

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

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    listRunsByEngagement(engagementId, {signal: controller.signal})
      .then((list) => {
        if (controller.signal.aborted) return;
        setRuns(Array.isArray(list) ? list : []);
      })
      .catch(() => {
        // Run progress is a secondary signal; stay silent if it can't load.
        if (!controller.signal.aborted) setRuns([]);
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

  const runGroups = useMemo(() => {
    const counts = {completed: 0, running: 0, failed: 0, stopped: 0};
    for (const run of runs) counts[runStatusGroup(run.status)] += 1;
    return counts;
  }, [runs]);
  const runMax = Math.max(1, runGroups.completed, runGroups.running, runGroups.failed, runGroups.stopped);
  const showAnalysis = !loading && !error && runs.length > 0;

  const reportLang: 'en' | 'vi' = locale.startsWith('vi') ? 'vi' : 'en';
  const narrative =
    typeof report?.model?.narrative === 'string' ? report.model.narrative.trim() : '';
  const fullMarkdown = ((reportLang === 'vi' ? report?.markdown_vi : report?.markdown_en) ?? '').trim();
  const summaryMarkdown = narrative || fullMarkdown;
  const warnings = useMemo(() => asWarnings(report?.model?.warnings), [report]);
  const persistenceNote = report?.model?.persistence_not_performed === true;
  const hasReportContent =
    summaryMarkdown.length > 0 || warnings.length > 0 || persistenceNote;
  const hasReport = !loading && !error && !noReport && !!report;
  // Advanced mode renders the narrative inline; simple mode never dumps the
  // report body (incl. appendix) on the overview — it links out / downloads.
  const showReportCard = hasReport && hasReportContent;

  async function handleDownload() {
    if (downloading) return;
    setDownloading(true);
    try {
      const file = await downloadEngagementReportExport(engagementId, reportLang);
      triggerBlobDownload(file.filename, file.blob);
    } catch (err) {
      toast({title: t('reportDownloadError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setDownloading(false);
    }
  }

  const viewAllLink = (
    <Link
      href={{pathname: '/findings', query: {engagement_id: engagementId}}}
      className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80"
    >
      {t('findingsViewAll')}
    </Link>
  );

  const viewReportLink = (
    <Link
      href={{pathname: '/reports', query: {engagement_id: engagementId}}}
      className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80"
    >
      {t('reportViewFull')}
    </Link>
  );

  const downloadButton = (
    <Button
      variant="secondary"
      size="sm"
      loading={downloading}
      onClick={() => {
        void handleDownload();
      }}
    >
      {t('reportDownload')}
    </Button>
  );

  return (
    <div className="space-y-6">
    {mode === 'advanced' ? <EngagementAttackGraph runs={runs} /> : null}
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
        ) : mode !== 'advanced' ? (
          /* Simple mode: a scannable, clickable list. The operator sees a one-
             line verdict, then each finding links to its own detail — no stat
             grid, no expanded cards. */
          <>
            {verified.length > 0 ? (
              <p className="text-sm font-semibold text-text">
                {t('findingsFoundHeadline', {count: verified.length})}
              </p>
            ) : null}
            {verified.length > 0 ? (
              <div className="grid gap-2">
                {sortBySeverity(verified).map((finding) => (
                  <FindingRow
                    key={finding.id}
                    engagementId={engagementId}
                    finding={finding}
                    severityLabel={severityLabel}
                  />
                ))}
              </div>
            ) : null}
            {unverified.length > 0 ? (
              <p className="text-xs text-muted">
                {t('findingsUnverifiedHint', {count: unverified.length})}
              </p>
            ) : null}
          </>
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

            {unverified.length > 0 ? (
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
          </>
        )}
      </CardContent>
    </Card>

    {showAnalysis && mode === 'advanced' ? (
      <Card>
        <CardHeader>
          <CardTitle>{t('analysisTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-2">
            <p className="text-sm text-text">
              {t('analysisRunsHeadline', {done: runGroups.completed, total: runs.length})}
            </p>
            <div className="space-y-1.5">
              <BarRow label={t('runStatusCompleted')} count={runGroups.completed} max={runMax} tone="success" />
              <BarRow label={t('runStatusRunning')} count={runGroups.running} max={runMax} tone="warning" />
              <BarRow label={t('runStatusFailed')} count={runGroups.failed} max={runMax} tone="danger" />
              {runGroups.stopped > 0 ? (
                <BarRow label={t('runStatusStopped')} count={runGroups.stopped} max={runMax} tone="neutral" />
              ) : null}
            </div>
          </div>
        </CardContent>
      </Card>
    ) : null}

    {mode !== 'advanced' && hasReport ? (
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-2">
          <div className="space-y-0.5">
            <CardTitle>{t('reportSummaryTitle')}</CardTitle>
            {report?.generated_at ? (
              <p className="text-xs text-muted">
                {t('reportGeneratedAt', {time: formatDateTimeLocal(report.generated_at, locale)})}
              </p>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {viewReportLink}
            {downloadButton}
          </div>
        </CardHeader>
        {warnings.length > 0 || persistenceNote ? (
          <CardContent className="space-y-3">
            {warnings.length > 0 ? (
              <div className="space-y-1.5 rounded-none border border-warning/40 bg-warning/5 p-3">
                <div className="text-xs font-medium uppercase tracking-wide text-warning">
                  {t('reportWarningsTitle')}
                </div>
                <ul className="list-disc space-y-1 pl-5 text-xs text-text">
                  {warnings.map((warning, index) => (
                    <li key={index}>{warning}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {persistenceNote ? (
              <p className="text-xs text-muted">{t('reportPersistenceNote')}</p>
            ) : null}
          </CardContent>
        ) : null}
      </Card>
    ) : null}

    {mode === 'advanced' && showReportCard ? (
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-2">
          <div className="space-y-0.5">
            <CardTitle>{t('reportSummaryTitle')}</CardTitle>
            {report?.generated_at ? (
              <p className="text-xs text-muted">
                {t('reportGeneratedAt', {time: formatDateTimeLocal(report.generated_at, locale)})}
              </p>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {viewReportLink}
            {downloadButton}
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {summaryMarkdown ? (
            <SafeMarkdown
              markdown={summaryMarkdown}
              headingBase={4}
              className="text-sm leading-relaxed text-text"
            />
          ) : null}

          {warnings.length > 0 ? (
            <div className="space-y-1.5 rounded-none border border-warning/40 bg-warning/5 p-3">
              <div className="text-xs font-medium uppercase tracking-wide text-warning">
                {t('reportWarningsTitle')}
              </div>
              <ul className="list-disc space-y-1 pl-5 text-xs text-text">
                {warnings.map((warning, index) => (
                  <li key={index}>{warning}</li>
                ))}
              </ul>
            </div>
          ) : null}

          {persistenceNote ? (
            <p className="text-xs text-muted">{t('reportPersistenceNote')}</p>
          ) : null}

          {mode === 'advanced' && narrative && fullMarkdown && fullMarkdown !== narrative ? (
            <details className="rounded-none border border-border bg-surface-2/30 p-3">
              <summary className="cursor-pointer text-xs font-medium uppercase tracking-wide text-muted">
                {t('reportFullTitle')}
              </summary>
              <SafeMarkdown
                markdown={fullMarkdown}
                headingBase={4}
                className="mt-3 text-sm leading-relaxed text-text"
              />
            </details>
          ) : null}
        </CardContent>
      </Card>
    ) : null}
    </div>
  );
}
