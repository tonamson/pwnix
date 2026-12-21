'use client';

import {useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
  type BadgeTone,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  getRunCleanup,
  listRunAttackSteps,
  listRunCleanupActions,
  listRunPersistence,
  listRunPlaybookRuns,
} from '@/lib/api';
import {ATTACK_TACTICS, tacticKey} from '@/lib/servicesCloudUi.mjs';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage, prettyJSON} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  AttackStep,
  CleanupActionView,
  PersistenceItem,
  PlaybookRun,
  RunCleanupReport,
} from '@/lib/types';

type TimelineData = {
  playbookRuns: PlaybookRun[];
  attackSteps: AttackStep[];
  persistence: PersistenceItem[];
  cleanup: CleanupActionView[];
};

const EMPTY: TimelineData = {playbookRuns: [], attackSteps: [], persistence: [], cleanup: []};

function outcomeLabel(t: (key: string) => string, outcome: string): string {
  switch (outcome) {
    case 'success':
      return t('outcomeSuccess');
    case 'failure':
      return t('outcomeFailure');
    case 'denied':
      return t('outcomeDenied');
    case 'partial':
      return t('outcomePartial');
    case 'unknown':
      return t('outcomeUnknown');
    default:
      return humanizeEnum(outcome);
  }
}

function rollbackLabel(t: (key: string) => string, status: string): string {
  switch (status) {
    case 'pending':
      return t('rollbackPending');
    case 'done':
      return t('rollbackDone');
    case 'failed':
      return t('rollbackFailed');
    case 'not_required':
      return t('rollbackNotRequired');
    default:
      return humanizeEnum(status);
  }
}

function cleanupStatusLabel(t: (key: string) => string, status: string): string {
  switch (status) {
    case 'pending':
      return t('cleanupPending');
    case 'running':
      return t('cleanupRunning');
    case 'done':
      return t('cleanupDone');
    case 'failed':
      return t('cleanupFailed');
    case 'skipped':
      return t('cleanupSkipped');
    default:
      return humanizeEnum(status);
  }
}

function cleanupKindLabel(t: (key: string) => string, kind: string): string {
  switch (kind) {
    case 'session':
      return t('kindSession');
    case 'persistence':
      return t('kindPersistence');
    case 'account':
      return t('kindAccount');
    case 'cloud_resource':
      return t('kindCloudResource');
    case 'file':
      return t('kindFile');
    case 'dns':
      return t('kindDns');
    case 'other':
      return t('kindOther');
    default:
      return humanizeEnum(kind);
  }
}

function playbookRunStatusLabel(t: (key: string) => string, status: string): string {
  switch (status) {
    case 'pending':
      return t('runStatusPending');
    case 'running':
      return t('runStatusRunning');
    case 'completed':
      return t('runStatusCompleted');
    case 'failed':
      return t('runStatusFailed');
    case 'stopped':
      return t('runStatusStopped');
    default:
      return humanizeEnum(status);
  }
}

function outcomeTone(outcome: string): BadgeTone {
  if (outcome === 'success') return 'success';
  if (outcome === 'failure') return 'danger';
  if (outcome === 'denied') return 'warning';
  if (outcome === 'partial') return 'info';
  return 'neutral';
}

export default function AttackTimeline({runId}: {runId: string}) {
  const t = useTranslations('AttackTimeline');
  const tPlaybooks = useTranslations('Playbooks');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [data, setData] = useState<TimelineData>(EMPTY);
  const [cleanupReport, setCleanupReport] = useState<RunCleanupReport | null>(null);
  const [tacticFilter, setTacticFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    if (!ready || !token || !runId) {
      setData(EMPTY);
      setCleanupReport(null);
      setLoading(false);
      setLoadError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoading(true);
    setLoadError('');
    void Promise.all([
      listRunPlaybookRuns(runId, {signal}),
      listRunAttackSteps(runId, tacticFilter ? {tactic: tacticFilter} : {}, {signal}),
      listRunPersistence(runId, {signal}),
      listRunCleanupActions(runId, {signal}),
      getRunCleanup(runId, {signal}),
    ])
      .then(([playbookRuns, attackSteps, persistence, cleanup, cleanupData]) => {
        if (signal.aborted) return;
        setData({playbookRuns, attackSteps, persistence, cleanup});
        setCleanupReport(cleanupData);
      })
      .catch((err) => {
        if (signal.aborted) return;
        setLoadError(errorMessage(err));
        setData(EMPTY);
        setCleanupReport(null);
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, runId, tacticFilter, retryTick]);

  const tacticText = (tactic: string) => {
    const key = tacticKey(tactic);
    return key ? t(key as 'tacticDiscovery') : humanizeEnum(tactic);
  };

  const hasData = useMemo(
    () =>
      data.playbookRuns.length > 0 ||
      data.attackSteps.length > 0 ||
      data.persistence.length > 0 ||
      data.cleanup.length > 0,
    [data],
  );

  const attackGroups = useMemo(() => {
    const runsByID = new Map(data.playbookRuns.map((run) => [run.id, run]));
    const groups = new Map<string, {key: string; run?: PlaybookRun; steps: AttackStep[]}>();
    for (const step of data.attackSteps) {
      const key = step.playbook_run_id || 'unlinked';
      const group = groups.get(key) ?? {key, run: runsByID.get(key), steps: []};
      group.steps.push(step);
      groups.set(key, group);
    }
    return [...groups.values()];
  }, [data.attackSteps, data.playbookRuns]);

  if (!ready) {
    return <Skeleton className="h-32" />;
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-end gap-2">
        <div className="min-w-44 space-y-1">
          <label htmlFor="attack-tactic-filter" className="block text-xs font-medium text-muted">
            {t('filterTactic')}
          </label>
          <Select
            id="attack-tactic-filter"
            value={tacticFilter}
            onChange={(event) => setTacticFilter(event.target.value)}
          >
            <option value="">{t('allTactics')}</option>
            {ATTACK_TACTICS.map((tactic) => (
              <option key={tactic} value={tactic}>
                {tacticText(tactic)}
              </option>
            ))}
          </Select>
        </div>
        <Link
          href={{pathname: '/runs', query: {id: runId}}}
          className="text-sm text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {t('openGraph')}
        </Link>
        <Button
          type="button"
          variant="secondary"
          size="sm"
          loading={loading}
          onClick={() => setRetryTick((value) => value + 1)}
        >
          {t('retry')}
        </Button>
      </div>

      {loading && !hasData ? (
        <div className="space-y-2" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-24" />
          <Skeleton className="h-40" />
        </div>
      ) : loadError ? (
        <ErrorState
          title={t('loadError')}
          message={loadError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !hasData ? (
        <EmptyState title={t('emptyTitle')} description={t('emptyDescription')} />
      ) : (
        <div className="space-y-5">
          {data.playbookRuns.length > 0 ? (
            <section className="space-y-2" aria-label={t('playbookRuns')}>
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('playbookRuns')}
              </h3>
              <ul className="space-y-2">
                {data.playbookRuns.map((run) => (
                  <li
                    key={run.id}
                    className="rounded-card border border-border bg-surface-2/40 px-3 py-2.5"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="break-all text-sm font-semibold text-text">
                        {run.playbook_name || run.playbook_id}
                      </span>
                      <Badge tone={statusTone(run.status)}>
                        {playbookRunStatusLabel(tPlaybooks, run.status)}
                      </Badge>
                      {run.playbook_version ? (
                        <span className="text-xs text-muted">v{run.playbook_version}</span>
                      ) : null}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                      <span className="break-all font-mono">{run.id}</span>
                      {Object.keys(run.params ?? {}).length > 0 ? (
                        <span>
                          {t('params')}:{' '}
                          {Object.entries(run.params).map(([key, value]) => (
                            <span key={key} className="mr-2 break-all font-mono">
                              {key}={value}
                            </span>
                          ))}
                        </span>
                      ) : (
                        <span>{t('noParams')}</span>
                      )}
                    </div>
                    {run.error ? (
                      <p className="mt-1 break-words text-xs text-danger">{run.error}</p>
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          {data.attackSteps.length > 0 ? (
            <section className="space-y-2" aria-label={t('attackSteps')}>
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('attackSteps')}
              </h3>
              <div className="space-y-3">
                {attackGroups.map((group) => (
                  <div key={group.key} className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="break-words text-xs font-semibold text-text">
                        {group.run
                          ? group.run.playbook_name || group.run.playbook_id
                          : t('unlinkedSteps')}
                      </span>
                      {group.run ? (
                        <Badge tone={statusTone(group.run.status)}>
                          {playbookRunStatusLabel(tPlaybooks, group.run.status)}
                        </Badge>
                      ) : null}
                    </div>
                    <ol className="relative space-y-2 border-l border-border pl-4">
                      {group.steps.map((step) => (
                        <li key={step.id} className="rounded-card border border-border bg-surface px-3 py-2.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs text-primary">{step.technique_id}</span>
                            <span className="break-words text-sm font-medium text-text">
                              {step.technique_name || step.technique_id}
                            </span>
                            <Badge tone={outcomeTone(step.outcome)}>
                              {outcomeLabel(t, step.outcome)}
                            </Badge>
                            {step.defense_evasion || step.tactic === 'defense-evasion' ? (
                              <Badge tone="warning">{t('evasion')}</Badge>
                            ) : null}
                          </div>
                          <dl className="mt-1 grid gap-x-4 gap-y-1 text-xs sm:grid-cols-3">
                            <div>
                              <dt className="inline text-muted">{t('tactic')}: </dt>
                              <dd className="inline break-words text-text">{tacticText(step.tactic)}</dd>
                            </div>
                            <div>
                              <dt className="inline text-muted">{t('target')}: </dt>
                              <dd className="inline break-words text-text">{step.target || '—'}</dd>
                            </div>
                            <div>
                              <dt className="inline text-muted">{t('timestamp')}: </dt>
                              <dd className="inline text-text">
                                {formatDateTimeLocal(step.timestamp, locale)}
                              </dd>
                            </div>
                          </dl>
                          {step.evidence_refs.length > 0 ? (
                            <p className="mt-1 break-all text-xs text-muted">
                              {t('evidenceRefs')}: {step.evidence_refs.join(', ')}
                            </p>
                          ) : null}
                        </li>
                      ))}
                    </ol>
                  </div>
                ))}
              </div>
            </section>
          ) : null}

          {data.persistence.length > 0 ? (
            <section className="space-y-2" aria-label={t('persistence')}>
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('persistence')}
              </h3>
              <ul className="space-y-2">
                {data.persistence.map((item) => (
                  <li key={item.id} className="rounded-card border border-border bg-surface-2/40 px-3 py-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs text-primary">{item.technique_id}</span>
                      {item.technique_name ? (
                        <span className="break-words text-xs text-muted">{item.technique_name}</span>
                      ) : null}
                      <span className="break-words text-sm text-text">{item.target}</span>
                      {item.tactic ? (
                        <Badge tone={item.evasion ? 'warning' : 'neutral'}>
                          {tacticText(item.tactic)}
                        </Badge>
                      ) : null}
                      {item.evasion ? <Badge tone="warning">{t('evasion')}</Badge> : null}
                      <Badge tone={statusTone(item.rollback_status)}>
                        {t('rollbackStatus')}: {rollbackLabel(t, item.rollback_status)}
                      </Badge>
                      {item.cleanup_action_status ? (
                        <Badge tone={statusTone(item.cleanup_action_status)}>
                          {t('cleanupActionStatus')}: {cleanupStatusLabel(t, item.cleanup_action_status)}
                        </Badge>
                      ) : null}
                    </div>
                    {item.description ? (
                      <p className="mt-1 break-words text-xs text-muted">{item.description}</p>
                    ) : null}
                    {item.detection_guidance ? (
                      <p className="mt-1 break-words text-xs text-muted">
                        {item.detection_guidance}
                      </p>
                    ) : null}
                    {(item.detection_rules ?? []).length > 0 ? (
                      <div className="mt-1">
                        <p className="text-xs font-medium uppercase tracking-wide text-muted">
                          {t('detectionRules')}
                        </p>
                        <ul className="mt-0.5 space-y-1 text-xs text-muted">
                          {(item.detection_rules ?? []).map((rule) => (
                            <li key={rule.id} className="break-words">
                              <span className="font-mono text-text">{rule.source}</span>:{' '}
                              {rule.name}
                              {rule.description ? ` — ${rule.description}` : ''}
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          {data.cleanup.length > 0 ? (
            <section className="space-y-2" aria-label={t('cleanup')}>
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('cleanup')}
              </h3>
              {cleanupReport ? (
                <div className="flex flex-wrap items-center gap-2 rounded-card border border-border bg-surface-2/40 px-3 py-2 text-xs">
                  <Badge tone={cleanupReport.all_done ? 'success' : 'warning'}>
                    {cleanupReport.all_done ? t('cleanupAllDone') : t('cleanupIncomplete')}
                  </Badge>
                  <span className="text-muted">
                    {t('cleanupSummary')}: {t('cleanupTotal')} {cleanupReport.attestation?.total ?? data.cleanup.length}
                  </span>
                  <span className="text-muted">
                    {t('cleanupDoneCount')} {cleanupReport.attestation?.done ?? 0}
                  </span>
                  <span className="text-muted">
                    {t('cleanupFailedCount')} {cleanupReport.attestation?.failed ?? 0}
                  </span>
                </div>
              ) : null}
              <ul className="space-y-2">
                {data.cleanup.map((action) => (
                  <li key={action.id} className="rounded-card border border-border bg-surface-2/40 px-3 py-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-text">
                        {cleanupKindLabel(t, action.kind)}
                      </span>
                      <Badge tone={statusTone(action.status)}>
                        {cleanupStatusLabel(t, action.status)}
                      </Badge>
                      <span className="break-all text-xs text-muted">{action.target_ref}</span>
                    </div>
                    {Object.keys(action.attestation ?? {}).length > 0 ? (
                      <div className="mt-1">
                        <p className="text-xs font-medium uppercase tracking-wide text-muted">
                          {t('attestation')}
                        </p>
                        <pre className="mt-0.5 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface p-2 font-mono text-xs text-text">
                          {prettyJSON(action.attestation) || '—'}
                        </pre>
                      </div>
                    ) : null}
                    {Object.keys(action.command ?? {}).length > 0 ? (
                      <details className="mt-1">
                        <summary className="cursor-pointer text-xs text-muted">{t('command')}</summary>
                        <pre className="mt-0.5 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface p-2 font-mono text-xs text-text">
                          {prettyJSON(action.command) || '—'}
                        </pre>
                      </details>
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
        </div>
      )}
    </div>
  );
}
