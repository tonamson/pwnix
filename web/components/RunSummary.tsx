'use client';

import {useTranslations} from 'next-intl';
import {Badge, Card, CardContent, CardHeader, CardTitle, type BadgeTone} from '@/components/ui';
import type {CaseItem, EventRecord, Finding, Node, Run} from '@/lib/types';

const SEVERITIES: [string, string, BadgeTone][] = [
  ['critical', 'sevCritical', 'danger'],
  ['high', 'sevHigh', 'danger'],
  ['medium', 'sevMedium', 'warning'],
  ['low', 'sevLow', 'neutral'],
  ['info', 'sevInfo', 'neutral'],
];

const STATUS_KEYS: Record<string, string> = {
  queued: 'summaryQueued',
  running: 'summaryRunning',
  pausing: 'summaryPaused',
  paused: 'summaryPaused',
  stopping: 'summaryStopped',
  stopped: 'summaryStopped',
  completed: 'summaryCompleted',
  failed: 'summaryFailed',
};

const PAUSE_KINDS = ['budget_exceeded', 'pause_requested', 'run_paused', 'run.paused'];

// Plain-language answer to "what is happening, what was found, what do I do".
export default function RunSummary({
  run,
  nodes,
  findings,
  caseItems,
  events,
  tokens,
}: {
  run: Run;
  nodes: Node[];
  findings: Finding[];
  caseItems: CaseItem[];
  events: EventRecord[];
  tokens: string;
}) {
  const t = useTranslations('Runs');
  const outOfBudget =
    run.status === 'paused' &&
    [...events].reverse().find((event) => PAUSE_KINDS.includes(event.kind))?.kind === 'budget_exceeded';

  const tasks = nodes.filter((node) => node.type !== 'plan');
  const done = tasks.filter((node) => node.status === 'done').length;

  const real = findings.filter((finding) => finding.status !== 'rejected');
  const verified = real.filter((finding) => finding.status === 'verified').length;
  const rank = (severity: string) => SEVERITIES.findIndex(([key]) => key === severity) >>> 0;
  const top = [...real].sort((a, b) => rank(a.severity) - rank(b.severity)).slice(0, 5);
  const suspected = caseItems.filter((item) => item.kind === 'finding' || item.kind === 'hypothesis').length;

  const next = outOfBudget
    ? 'nextBudget'
    : run.status === 'paused'
      ? 'nextPaused'
      : run.status === 'failed'
        ? 'nextFailed'
        : run.status === 'completed' || run.status === 'stopped'
          ? 'nextReview'
          : 'nextWait';

  return (
    <Card data-testid="run-summary">
      <CardHeader>
        <CardTitle>{t('summaryTitle')}</CardTitle>
        <p className="text-base text-text">
          {outOfBudget ? t('summaryBudget', {tokens}) : t(STATUS_KEYS[run.status] ?? 'summaryRunning')}
        </p>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-1">
          <p>{t('summaryProgress', {done, total: tasks.length})}</p>
          <progress className="h-2 w-full accent-primary" value={done} max={tasks.length || 1} />
        </div>
        <div className="space-y-2">
          <p className="font-semibold">
            {real.length
              ? t('summaryFound', {count: real.length, verified})
              : suspected
                ? t('summarySuspected', {count: suspected})
                : t('summaryNothing')}
          </p>
          <ul className="space-y-1">
            {top.map((finding) => {
              const [, key, tone] = SEVERITIES[rank(finding.severity)] ?? SEVERITIES[4];
              return (
                <li key={finding.id} className="flex items-start gap-2">
                  <Badge tone={tone}>{t(key)}</Badge>
                  <span className="min-w-0 break-words">{finding.title}</span>
                </li>
              );
            })}
          </ul>
        </div>
        <p className="border-l-2 border-primary pl-3">
          <strong>{t('nextTitle')}: </strong>
          {t(next)}
        </p>
      </CardContent>
    </Card>
  );
}
