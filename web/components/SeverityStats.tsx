'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import LazyList from '@/components/LazyList';
import {Card, CardContent, CardHeader, CardTitle, EmptyState, ErrorState, Skeleton, StatCard} from '@/components/ui';
import {listEngagementFindings} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import type {Engagement, EngagementFinding} from '@/lib/types';

const LEVELS = [
  {severity: 'critical', bucket: 'c', label: 'sevCritical', tone: 'danger'},
  {severity: 'high', bucket: 'h', label: 'sevHigh', tone: 'danger'},
  {severity: 'medium', bucket: 'm', label: 'sevMedium', tone: 'warning'},
  {severity: 'low', bucket: 'l', label: 'sevLow', tone: 'neutral'},
] as const;

export type SeverityBucket = (typeof LEVELS)[number]['bucket'];
export type SeverityPick = {bucket: SeverityBucket; engagementId?: string} | null;

type Row = {finding: EngagementFinding; project: string};

// Active-finding totals for the listed projects; picking a level lists them.
export default function SeverityStats({
  engagements,
  pick,
  onPick,
}: {
  engagements: Engagement[];
  pick: SeverityPick;
  onPick: (pick: SeverityPick) => void;
}) {
  const t = useTranslations('Runs');
  const tList = useTranslations('Engagements');
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState('');
  const level = LEVELS.find((item) => item.bucket === pick?.bucket);

  useEffect(() => {
    setRows(null);
    setError('');
    if (!level) return;
    const controller = new AbortController();
    const {signal} = controller;
    const targets = engagements.filter(
      (item) =>
        (item.active_severity?.[level.bucket] ?? 0) > 0 &&
        (!pick?.engagementId || item.id === pick.engagementId),
    );
    Promise.all(
      targets.map(async (item) =>
        (await listEngagementFindings(item.id, {signal}))
          .filter((finding) => finding.active && finding.severity === level.severity)
          .map((finding) => ({finding, project: item.name})),
      ),
    )
      .then((lists) => {
        if (!signal.aborted) setRows(lists.flat());
      })
      .catch((err) => {
        if (!signal.aborted) setError(errorMessage(err));
      });
    return () => controller.abort();
  }, [engagements, level, pick?.engagementId]);

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {LEVELS.map((item) => {
          const total = engagements.reduce((sum, e) => sum + (e.active_severity?.[item.bucket] ?? 0), 0);
          const selected = pick?.bucket === item.bucket && !pick.engagementId;
          return (
            <button
              key={item.bucket}
              type="button"
              aria-pressed={selected}
              onClick={() => onPick(selected ? null : {bucket: item.bucket})}
              className="text-left aria-pressed:outline aria-pressed:outline-2 aria-pressed:outline-primary focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring"
            >
              <StatCard label={t(item.label)} value={total} tone={total > 0 ? item.tone : 'neutral'} />
            </button>
          );
        })}
      </div>

      {level ? (
        <Card>
          <CardHeader>
            <CardTitle>
              {tList('severityListTitle', {level: t(level.label)})}
              {pick?.engagementId
                ? ` · ${engagements.find((item) => item.id === pick.engagementId)?.name ?? ''}`
                : ''}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {error ? (
              <ErrorState title={tList('severityListError')} message={error} />
            ) : rows === null ? (
              <Skeleton className="h-24" />
            ) : rows.length === 0 ? (
              <EmptyState title={tList('severityListEmpty')} className="py-6" />
            ) : (
              <LazyList key={`${pick?.bucket}-${pick?.engagementId}`} items={rows} moreLabel={t('loadMore')}>
                {({finding, project}) => (
                  <Link
                    key={finding.id}
                    href={{
                      pathname: '/findings',
                      query: {engagement_id: finding.engagement_id, finding_id: finding.id},
                    }}
                    className="block border border-border bg-surface p-3 hover:bg-surface-2"
                  >
                    <span className="block break-words text-sm text-text">{finding.title}</span>
                    <span className="block text-xs text-muted">{project}</span>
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
