'use client';

import {useCallback, useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Skeleton,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {getRunCleanup} from '@/lib/api';
import {
  cleanupReportSummary,
  cleanupStatusKey,
} from '@/lib/servicesCloudUi.mjs';
import {formatDateTimeLocal, humanizeEnum} from '@/lib/format';
import {errorMessage, prettyJSON} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {RunCleanupReport} from '@/lib/types';

function cleanupKindKey(kind: string): string {
  switch (kind) {
    case 'session':
      return 'cleanupKindSession';
    case 'persistence':
      return 'cleanupKindPersistence';
    case 'account':
      return 'cleanupKindAccount';
    case 'cloud_resource':
      return 'cleanupKindCloudResource';
    case 'file':
      return 'cleanupKindFile';
    case 'dns':
      return 'cleanupKindDns';
    case 'other':
      return 'cleanupKindOther';
    default:
      return '';
  }
}

export default function CleanupPanel({runId}: {runId: string}) {
  const t = useTranslations('Cleanup');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [report, setReport] = useState<RunCleanupReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!runId) return;
      setLoading(true);
      setLoadError('');
      try {
        const result = await getRunCleanup(runId, {signal});
        if (signal?.aborted) return;
        setReport(result);
      } catch (err) {
        if (signal?.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setReport(null);
        setLoadError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [runId],
  );

  useEffect(() => {
    if (!ready || !token || !runId) {
      setReport(null);
      setLoading(false);
      setLoadError('');
      return;
    }
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, token, runId, retryTick, load]);

  if (!ready) {
    return <Skeleton className="h-32" />;
  }
  if (!token) {
    return <ApiUnavailable />;
  }

  const summary = cleanupReportSummary(report);

  const statusText = (status: string) => {
    const key = cleanupStatusKey(status);
    return key ? t(key) : humanizeEnum(status);
  };
  const kindText = (kind: string) => {
    const key = cleanupKindKey(kind);
    return key ? t(key) : humanizeEnum(kind);
  };

  return (
    <section className="space-y-4" data-testid="cleanup-panel" aria-label={t('title')}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-text">{t('title')}</h3>
          <p className="text-xs text-muted">{t('subtitle')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            href={{pathname: '/runs', query: {id: runId}}}
            className="text-xs font-medium text-primary hover:underline"
          >
            {t('openRun')}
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
      </div>

      {loading && !report ? (
        <div className="space-y-2" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-20" />
          <Skeleton className="h-28" />
        </div>
      ) : loadError ? (
        <ErrorState
          title={t('loadError')}
          message={loadError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !report || summary.total === 0 ? (
        <EmptyState title={t('emptyTitle')} description={t('emptyDescription')} />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={summary.allDone ? 'success' : 'warning'}>
              {summary.allDone ? t('allDone') : t('incomplete')}
            </Badge>
            <span className="text-xs text-muted">
              {t('generatedAt')}: {formatDateTimeLocal(report.attestation?.generated_at, locale)}
            </span>
          </div>
          <dl className="grid gap-3 sm:grid-cols-6">
            {[
              ['total', summary.total],
              ['done', summary.done],
              ['failed', summary.failed],
              ['pending', summary.pending],
              ['running', summary.running],
              ['skipped', summary.skipped],
            ].map(([key, value]) => (
              <div key={String(key)} className="rounded-card border border-border bg-surface-2/40 p-2">
                <dt className="text-[11px] uppercase tracking-wide text-muted">
                  {t(key as 'total')}
                </dt>
                <dd className="mt-0.5 text-lg font-semibold tabular-nums text-text">{value}</dd>
              </div>
            ))}
          </dl>

          <div className="space-y-2">
            <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
              {t('actions')}
            </h3>
            <ul className="space-y-2">
              {summary.actions.map((rawAction) => {
                const action = rawAction as RunCleanupReport['actions'][number];
                const attestation = action.attestation ?? {};
                const command = action.command ?? {};
                return (
                  <li
                    key={action.id}
                    className="rounded-card border border-border bg-surface-2/40 px-3 py-2.5"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-text">
                        {kindText(action.kind)}
                      </span>
                      <Badge tone={action.status === 'done' ? 'success' : action.status === 'failed' ? 'danger' : 'warning'}>
                        {statusText(action.status)}
                      </Badge>
                      <span className="break-all text-xs text-muted">{action.target_ref}</span>
                    </div>
                    {Object.keys(attestation).length > 0 ? (
                      <div className="mt-1.5">
                        <p className="text-xs font-medium uppercase tracking-wide text-muted">
                          {t('attestation')}
                        </p>
                        <pre className="mt-0.5 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface p-2 font-mono text-xs text-text">
                          {prettyJSON(attestation) || '—'}
                        </pre>
                      </div>
                    ) : null}
                    {Object.keys(command).length > 0 ? (
                      <details className="mt-1">
                        <summary className="cursor-pointer text-xs text-muted">{t('command')}</summary>
                        <pre className="mt-0.5 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface p-2 font-mono text-xs text-text">
                          {prettyJSON(command) || '—'}
                        </pre>
                      </details>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </div>
        </div>
      )}
    </section>
  );
}
