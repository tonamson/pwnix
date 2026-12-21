'use client';

import {useCallback, useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {listCampaignTriggers} from '@/lib/api';
import {formatDateTimeUTC, humanizeEnum, statusTone} from '@/lib/format';
import {createAbortableTask, isAbortError} from '@/lib/campaign.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {CampaignTrigger} from '@/lib/types';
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
} from '@/components/ui';

type TriggerPanelProps = {
  engagementId: string;
};

function payloadRecord(payload: unknown): Record<string, unknown> | null {
  if (payload !== null && typeof payload === 'object' && !Array.isArray(payload)) {
    return payload as Record<string, unknown>;
  }
  return null;
}

export default function TriggerPanel({engagementId}: TriggerPanelProps) {
  const t = useTranslations('campaign');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [triggers, setTriggers] = useState<CampaignTrigger[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setTriggers([]);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const list = await listCampaignTriggers(engagementId, {signal});
        if (signal?.aborted) return;
        setTriggers(Array.isArray(list) ? list : []);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        if (isAbortError(err, signal)) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const task = createAbortableTask((signal) => load(signal));
    return () => task.abort();
  }, [ready, load, tick]);

  return (
    <Card>
      <CardHeader>
        <CardTitle as="h3">{t('triggersTitle')}</CardTitle>
        <p className="text-xs text-muted">{t('triggersHint')}</p>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex justify-end">
          <Button size="sm" variant="secondary" onClick={() => setTick((value) => value + 1)} disabled={!token}>
            {t('refresh')}
          </Button>
        </div>
        {error && triggers.length === 0 ? (
          <ErrorState title={t('triggersLoadError')} message={error} onRetry={() => setTick((value) => value + 1)} />
        ) : loading && triggers.length === 0 ? (
          <div aria-busy="true" className="space-y-2">
            <p role="status" className="sr-only">
              {t('loading')}
            </p>
            <Skeleton className="h-24" />
          </div>
        ) : triggers.length === 0 ? (
          <EmptyState title={t('triggersEmpty')} description={t('triggersHint')} />
        ) : (
          <ul className="space-y-2">
            {triggers.map((trig) => {
              const payload = payloadRecord(trig.payload) ?? {};
              const milestone = typeof payload.milestone === 'string' ? payload.milestone : trig.kind;
              return (
                <li key={trig.id} className="rounded-card border border-border bg-surface-2/30 p-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={trig.phase === 'live' ? 'warning' : 'info'}>
                      {trig.phase === 'live' ? t('triggerLive') : t('triggerLab')}
                    </Badge>
                    <Badge tone="neutral">{humanizeEnum(trig.kind)}</Badge>
                    <Badge tone={trig.notified ? 'success' : 'neutral'}>
                      {trig.notified ? t('triggerNotifiedYes') : t('triggerNotifiedNo')}
                    </Badge>
                    <span className="font-medium text-text">{milestone}</span>
                    <span className="text-muted">
                      {formatDateTimeUTC(trig.created_at, locale)}
                    </span>
                  </div>
                  <div className="mt-2 grid gap-1 text-[11px] text-muted sm:grid-cols-2">
                    <div>
                      {t('triggerPhase')}: {humanizeEnum(trig.phase)} · {t('triggerKind')}: {humanizeEnum(trig.kind)}
                    </div>
                    <div>
                      {t('triggerRun')}: {trig.run_id || '—'} · {t('triggerLabRef')}: {trig.lab_id || '—'}
                    </div>
                    <div>
                      {t('triggerNotified')}: {trig.notified ? t('triggerNotifiedYes') : t('triggerNotifiedNo')}
                    </div>
                    <div className="break-all">{trig.dedupe_key || '—'}</div>
                  </div>
                  {trig.notify_error ? (
                    <div className="mt-1 break-words text-[11px] text-danger">{trig.notify_error}</div>
                  ) : null}
                  <details className="mt-2">
                    <summary className="cursor-pointer text-[11px] text-muted hover:text-text">
                      {t('triggerPayload')}
                    </summary>
                    <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface-2 p-2 font-mono text-[11px]">
                      {JSON.stringify(payload, null, 2)}
                    </pre>
                  </details>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
