'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import LazyList from '@/components/LazyList';
import {Card, CardContent, CardHeader, CardTitle, EmptyState, ErrorState, Skeleton, StatCard} from '@/components/ui';
import {listEngagementFindings} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import type {EngagementFinding} from '@/lib/types';

const LEVELS = [
  {severity: 'critical', label: 'sevCritical', tone: 'danger'},
  {severity: 'high', label: 'sevHigh', tone: 'danger'},
  {severity: 'medium', label: 'sevMedium', tone: 'warning'},
  {severity: 'low', label: 'sevLow', tone: 'neutral'},
] as const;

// Active findings of one project by severity; picking a level lists them.
export default function SeverityStats({engagementId, tick}: {engagementId: string; tick: unknown}) {
  const t = useTranslations('Runs');
  const tList = useTranslations('Engagements');
  const [findings, setFindings] = useState<EngagementFinding[] | null>(null);
  const [error, setError] = useState('');
  const [picked, setPicked] = useState<(typeof LEVELS)[number] | null>(null);

  useEffect(() => {
    setFindings(null);
    setPicked(null);
  }, [engagementId]);

  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    listEngagementFindings(engagementId, {signal})
      .then((list) => {
        if (signal.aborted) return;
        setFindings(list.filter((finding) => finding.active));
        setError('');
      })
      .catch((err) => {
        if (!signal.aborted) setError(errorMessage(err));
      });
    return () => controller.abort();
  }, [engagementId, tick]);

  if (error && !findings) return <ErrorState title={tList('severityListError')} message={error} />;
  if (!findings) return <Skeleton className="h-24" />;

  const rows = findings.filter((finding) => finding.severity === picked?.severity);

  return (
    <div className="space-y-3" data-testid="severity-stats">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {LEVELS.map((level) => {
          const total = findings.filter((finding) => finding.severity === level.severity).length;
          const selected = picked?.severity === level.severity;
          return (
            <button
              key={level.severity}
              type="button"
              aria-pressed={selected}
              onClick={() => setPicked(selected ? null : level)}
              className="text-left aria-pressed:outline aria-pressed:outline-2 aria-pressed:outline-primary focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring"
            >
              <StatCard label={t(level.label)} value={total} tone={total > 0 ? level.tone : 'neutral'} />
            </button>
          );
        })}
      </div>

      {picked ? (
        <Card>
          <CardHeader>
            <CardTitle as="h3">{tList('severityListTitle', {level: t(picked.label)})}</CardTitle>
          </CardHeader>
          <CardContent>
            {rows.length === 0 ? (
              <EmptyState title={tList('severityListEmpty')} className="py-6" />
            ) : (
              <LazyList key={picked.severity} items={rows} moreLabel={t('loadMore')}>
                {(finding) => (
                  <Link
                    key={finding.id}
                    href={{pathname: '/findings', query: {engagement_id: engagementId, finding_id: finding.id}}}
                    className="block break-words border border-border bg-surface p-3 text-sm text-text hover:bg-surface-2"
                  >
                    {finding.title}
                  </Link>
                )}
              </LazyList>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
