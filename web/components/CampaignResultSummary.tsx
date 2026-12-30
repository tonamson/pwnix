'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {getEngagementReport} from '@/lib/api';
import {campaignVerdict, createAbortableTask, isAbortError} from '@/lib/campaign.mjs';
import type {CampaignVerdictKind} from '@/lib/campaign.mjs';
import {reportFindingSections} from '@/lib/report.mjs';
import {SEVERITY_COLOR} from '@/lib/severity.mjs';
import {humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {EngagementReportResponse, ReportModel} from '@/lib/types';
import {Badge, Card, CardContent, CardHeader, CardTitle, Skeleton} from '@/components/ui';
import ReportResultsSummary from '@/components/ReportResultsSummary';

const SEV_COLOR = SEVERITY_COLOR as Record<string, string>;

// Accent colour per verdict, reusing the shared design tokens.
const VERDICT_ACCENT: Record<CampaignVerdictKind, string> = {
  hacked: 'var(--danger)',
  inconclusive: 'var(--warning)',
  clean: 'var(--success)',
  running: 'var(--primary)',
  pending: 'var(--muted)',
  paused: 'var(--warning)',
  blocked: 'var(--danger)',
  unknown: 'var(--muted)',
};

type ReportFindingLite = {title?: string; severity?: string; affected_asset?: string};

type Props = {
  engagementId: string;
  // Campaign lifecycle state (draft/iterating/converged/...). Drives the
  // verdict when no report has been built yet.
  state?: string;
  // Bumped by the parent to force a re-fetch after a refresh.
  tick?: number;
};

// Compact "result at a glance" card pinned at the top of the chat result view:
// a one-line verdict (hacked / inconclusive / clean / running), the severity
// breakdown of confirmed findings, the top findings, and a single link to the
// full report. Replaces scanning the long stack of detail cards below.
export default function CampaignResultSummary({engagementId, state = '', tick = 0}: Props) {
  const t = useTranslations('campaign');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [report, setReport] = useState<EngagementReportResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!ready || !token || !engagementId) return;
    setLoading(true);
    const task = createAbortableTask(async (signal: AbortSignal) => {
      try {
        const data = await getEngagementReport(engagementId, {signal});
        if (signal.aborted) return;
        setReport(data);
        setError('');
      } catch (err) {
        if (isAbortError(err, signal)) return;
        // A report may not exist yet for a fresh campaign; treat as "no report"
        // rather than a hard error so the verdict still reflects the state.
        setReport(null);
        setError(errorMessage(err));
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    });
    return () => task.abort();
  }, [ready, token, engagementId, tick]);

  const model = (report?.model as ReportModel | null) ?? null;
  const sections = model ? reportFindingSections(model) : null;
  const persistence =
    model && typeof model.persistence_not_performed === 'boolean'
      ? model.persistence_not_performed
        ? 'not_performed'
        : 'present'
      : '';
  const verdict = campaignVerdict({state, sections});
  const accent = VERDICT_ACCENT[verdict.kind];

  const verdictText =
    verdict.kind === 'hacked'
      ? t('verdictHacked', {count: verdict.verifiedCount})
      : t(
          (
            {
              inconclusive: 'verdictInconclusive',
              clean: 'verdictClean',
              running: 'verdictRunning',
              pending: 'verdictPending',
              paused: 'verdictPaused',
              blocked: 'verdictBlocked',
              unknown: 'verdictUnknown',
            } as Record<CampaignVerdictKind, string>
          )[verdict.kind],
        );

  const topFindings = (((model?.verified_findings as ReportFindingLite[]) ?? [])
    .filter((f) => f && typeof f === 'object')
    .slice(0, 3));

  const persistenceText =
    persistence === 'present'
      ? t('persistencePresent')
      : persistence === 'not_performed'
        ? t('persistenceNotPerformed')
        : t('persistenceUnknown');

  return (
    <Card data-testid="campaign-result-summary">
      <CardHeader>
        <CardTitle as="h2">{t('resultTitle')}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div
          className="flex flex-wrap items-center gap-2 border-l-4 bg-surface-2/40 px-3 py-2.5"
          style={{borderColor: accent}}
          data-testid="campaign-verdict"
          data-verdict={verdict.kind}
        >
          <span
            aria-hidden="true"
            className="h-2.5 w-2.5 shrink-0"
            style={{backgroundColor: accent}}
          />
          <span className="text-sm font-semibold text-text">{verdictText}</span>
          {verdict.kind === 'hacked' && verdict.topSeverity ? (
            <Badge tone="danger">{humanizeEnum(verdict.topSeverity)}</Badge>
          ) : null}
        </div>

        {loading && !report ? (
          <Skeleton className="h-20" />
        ) : sections ? (
          <ReportResultsSummary
            sections={sections}
            labels={{
              found: t('verifiedFindings'),
              unverified: t('unverifiedFindings'),
              clean: t('rejectedFindings'),
              impact: t('persistenceLabel'),
              generatedAt: report?.generated_at
                ? `${t('rollupGeneratedAt')}: ${new Date(report.generated_at).toLocaleString(locale)}`
                : '',
              severityHeading: t('findingSeverity'),
            }}
            impactValue={persistenceText}
            impactTone={
              persistence === 'present'
                ? 'present'
                : persistence === 'not_performed'
                  ? 'not_performed'
                  : 'unknown'
            }
            severityLabel={(sev) => humanizeEnum(sev)}
          />
        ) : null}

        {topFindings.length > 0 ? (
          <ul className="space-y-1.5" data-testid="campaign-top-findings">
            {topFindings.map((f, i) => (
              <li
                key={f.title ? `${f.title}-${i}` : i}
                className="flex flex-wrap items-center gap-2 text-sm text-text"
              >
                <span
                  aria-hidden="true"
                  className="h-2 w-2 shrink-0"
                  style={{backgroundColor: SEV_COLOR[(f.severity ?? '').toLowerCase()] ?? 'var(--muted)'}}
                />
                <span className="font-medium">{f.title || '—'}</span>
                {f.severity ? (
                  <span className="text-xs uppercase tracking-wide text-muted">
                    {humanizeEnum(f.severity)}
                  </span>
                ) : null}
                {f.affected_asset ? (
                  <span className="break-all font-mono text-[11px] text-muted">{f.affected_asset}</span>
                ) : null}
              </li>
            ))}
          </ul>
        ) : null}

        <div className="flex flex-wrap items-center gap-3">
          <Link
            href={{pathname: '/reports', query: {engagement_id: engagementId}}}
            className="inline-flex items-center rounded-none border border-border bg-surface-2 px-3 py-1.5 text-sm font-medium text-text transition-colors hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            data-testid="campaign-view-report"
          >
            {t('resultViewReport')}
          </Link>
          {!sections && !loading ? (
            <span className="text-xs text-muted">{t('resultNoReport')}</span>
          ) : null}
        </div>
      </CardContent>
    </Card>
  );
}
