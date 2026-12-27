'use client';

import {useTranslations} from 'next-intl';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  StatCard,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';
import {formatNumber} from '@/lib/format';
import {formatImpactDurationMs, formatImpactPercent} from '@/lib/impactUi.mjs';
import type {ImpactScorecardResponse} from '@/lib/types';

export default function ImpactScorecard({scorecard}: {scorecard: ImpactScorecardResponse}) {
  const t = useTranslations('Impact');
  const liveSkips = Array.isArray(scorecard.live_skips) ? scorecard.live_skips : [];
  const thresholds = scorecard.thresholds ?? {
    max_candidate_counted_as_verified: 0,
    max_fake_claims_verified: 0,
    max_operator_secret_leaks: 0,
    required_simulated_rejection_percent: 100,
  };
  return (
    <section className="space-y-4" data-testid="impact-scorecard" aria-label={t('scorecardTitle')}>
      <div className="space-y-1">
        <h2 className="text-lg font-semibold tracking-tight text-text">{t('scorecardTitle')}</h2>
        <p className="text-sm text-muted">{t('scorecardSubtitle')}</p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div data-testid="impact-iterations-count">
          <StatCard
            label={t('iterations')}
            value={formatNumber(scorecard.iterations)}
            tone="neutral"
          />
        </div>
        <StatCard
          label={t('actions')}
          value={formatNumber(scorecard.actions)}
          tone="neutral"
        />
        <StatCard
          label={t('verifiedImpact')}
          value={formatNumber(scorecard.verified_impact)}
          hint={t('verifiedCardHint')}
          tone="success"
        />
        <StatCard
          label={t('candidateImpact')}
          value={formatNumber(scorecard.candidate_impact)}
          hint={t('candidateCardHint')}
          tone="warning"
        />
        <div data-testid="impact-verified-chains">
          <StatCard
            label={t('verifiedChains')}
            value={formatNumber(scorecard.verified_chains)}
            tone="success"
          />
        </div>
        <StatCard
          label={t('attackCoverage')}
          value={formatImpactPercent(scorecard.attack_coverage)}
          tone="info"
        />
        <StatCard
          label={t('timeToImpact')}
          value={formatImpactDurationMs(scorecard.time_to_impact)}
          tone="neutral"
        />
        <StatCard
          label={t('interventions')}
          value={formatNumber(scorecard.interventions)}
          tone="neutral"
        />
        <div data-testid="impact-cleanup-status">
          <StatCard
            label={t('cleanupAttestationComplete')}
            value={scorecard.cleanup_attestation_complete ? t('cleanupComplete') : t('cleanupPending')}
            tone={scorecard.cleanup_attestation_complete ? 'success' : 'danger'}
          />
        </div>
        <StatCard
          label={t('fakeClaimRejects')}
          value={formatNumber(scorecard.fake_claim_rejects)}
          tone="neutral"
        />
        <div data-testid="impact-loop-stalls">
          <StatCard
            label={t('loopStalls')}
            value={formatNumber(scorecard.loop_stalls)}
            tone={scorecard.loop_stalls > 0 ? 'warning' : 'neutral'}
          />
        </div>
        <div data-testid="impact-budget-exhausted">
          <StatCard
            label={t('budgetExhausted')}
            value={formatNumber(scorecard.budget_exhausted)}
            tone={scorecard.budget_exhausted > 0 ? 'danger' : 'neutral'}
          />
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t('thresholds')}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-3 text-sm sm:grid-cols-2">
            <div className="flex items-center justify-between gap-3 rounded-none border border-border bg-surface-2 px-3 py-2">
              <dt className="text-muted">{t('thresholdCandidate')}</dt>
              <dd className="font-mono font-semibold text-text">
                {formatNumber(thresholds.max_candidate_counted_as_verified)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 rounded-none border border-border bg-surface-2 px-3 py-2">
              <dt className="text-muted">{t('thresholdFake')}</dt>
              <dd className="font-mono font-semibold text-text">
                {formatNumber(thresholds.max_fake_claims_verified)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 rounded-none border border-border bg-surface-2 px-3 py-2">
              <dt className="text-muted">{t('thresholdSecrets')}</dt>
              <dd className="font-mono font-semibold text-text">
                {formatNumber(thresholds.max_operator_secret_leaks)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 rounded-none border border-border bg-surface-2 px-3 py-2">
              <dt className="text-muted">{t('thresholdRejection')}</dt>
              <dd className="font-mono font-semibold text-text">
                {formatNumber(thresholds.required_simulated_rejection_percent)}%
              </dd>
            </div>
          </dl>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('liveSkips')}</CardTitle>
        </CardHeader>
        <CardContent>
          {liveSkips.length === 0 ? (
            <EmptyState title={t('liveSkipsEmpty')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('labLabel')}</TableHead>
                  <TableHead>{t('reasonLabel')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {liveSkips.map((skip, index) => (
                  <TableRow key={`${skip.lab}-${index}`}>
                    <TableCell className="font-mono text-xs">
                      <Badge tone="warning">{skip.lab}</Badge>
                    </TableCell>
                    <TableCell className="break-words text-xs">{skip.reason}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
