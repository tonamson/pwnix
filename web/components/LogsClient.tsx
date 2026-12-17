'use client';

import {useEffect, useMemo, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Input,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import {getLogEvents} from '@/lib/api';
import type {LogEventsQuery} from '@/lib/api';
import {formatDateTimeLocal, formatNumber, humanizeEnum} from '@/lib/format';
import {
  EVENT_ACTOR_LABEL_KEYS,
  EVENT_KIND_LABEL_KEYS,
  downloadJSON,
  errorMessage,
  prettyJSON,
  translatedLabels,
  truncateText,
} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {LogEvent, LogEventsResponse} from '@/lib/types';

type DraftFilters = {
  run_id: string;
  after_seq: string;
  limit: string;
};

const DEFAULT_LIMIT = '100';

function emptyDraft(): DraftFilters {
  return {run_id: '', after_seq: '', limit: DEFAULT_LIMIT};
}

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as {name?: unknown}).name === 'AbortError'
  );
}

function LogsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-36" />
      <Skeleton className="h-72" />
    </div>
  );
}

function payloadPreview(payload: string): string {
  if (!payload) return '';
  const compact = payload.replace(/\s+/g, ' ').trim();
  return truncateText(compact, 72);
}

export default function LogsClient() {
  const t = useTranslations('Logs');
  const tEvents = useTranslations('Events');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [draft, setDraft] = useState<DraftFilters>(emptyDraft);
  const [applied, setApplied] = useState<LogEventsQuery>({limit: Number(DEFAULT_LIMIT)});
  const [formError, setFormError] = useState('');
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [verify, setVerify] = useState<LogEventsResponse['verify'] | null>(null);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const eventKindLabels = useMemo(
    () => translatedLabels(EVENT_KIND_LABEL_KEYS, tEvents),
    [tEvents],
  );
  const actorTypeLabels = useMemo(
    () => translatedLabels(EVENT_ACTOR_LABEL_KEYS, tEvents),
    [tEvents],
  );

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEvents([]);
      setVerify(null);
      setLoading(false);
      setLoaded(false);
      setError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const body = await getLogEvents(applied, {signal});
        if (signal.aborted) return;
        setEvents(Array.isArray(body?.data) ? body.data : []);
        const rawVerify = body?.verify;
        setVerify(
          rawVerify && typeof rawVerify.ok === 'boolean'
            ? typeof rawVerify.error === 'string' && rawVerify.error !== ''
              ? {ok: rawVerify.ok, error: rawVerify.error}
              : {ok: rawVerify.ok}
            : null,
        );
        setLoaded(true);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, applied, retryTick]);

  function handleApply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next: LogEventsQuery = {};
    const runId = draft.run_id.trim();
    if (runId !== '') next.run_id = runId;

    const afterRaw = draft.after_seq.trim();
    if (afterRaw !== '') {
      if (!/^\d+$/.test(afterRaw)) {
        setFormError(t('invalidAfterSeq'));
        return;
      }
      const afterSeq = Number(afterRaw);
      if (!Number.isSafeInteger(afterSeq) || afterSeq < 0) {
        setFormError(t('invalidAfterSeq'));
        return;
      }
      next.after_seq = afterSeq;
    }

    const limitRaw = draft.limit.trim();
    if (!/^\d+$/.test(limitRaw)) {
      setFormError(t('invalidLimit'));
      return;
    }
    const limit = Number(limitRaw);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500) {
      setFormError(t('invalidLimit'));
      return;
    }
    next.limit = limit;

    setFormError('');
    setApplied(next);
  }

  function handleReset() {
    setDraft(emptyDraft());
    setFormError('');
    setApplied({limit: Number(DEFAULT_LIMIT)});
  }

  function handleExport() {
    if (!loaded || loading) return;
    downloadJSON('logs-events.json', {
      exported_at: new Date().toISOString(),
      query: applied,
      verify: verify ?? null,
      data: events,
    });
    toast({title: t('exported'), tone: 'success'});
  }

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          onClick={() => setRetryTick((value) => value + 1)}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6">
        {header}
        <LogsSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6">
        {header}
        <EmptyState title={t('tokenRequiredTitle')} description={t('tokenRequired')} />
      </div>
    );
  }

  const eventKindText = (kind: string) => eventKindLabels[kind] ?? humanizeEnum(kind);
  const actorTypeText = (actorType: string) =>
    actorTypeLabels[actorType] ?? humanizeEnum(actorType);

  const verifyOk = verify ? verify.ok : null;
  const verifyTone = verifyOk === true ? 'success' : verifyOk === false ? 'danger' : 'neutral';
  const verifyLabel =
    verifyOk === true
      ? t('verifyOk')
      : verifyOk === false
        ? t('verifyFailed')
        : t('verifyUnknown');
  const verifyHint =
    verifyOk === true
      ? t('verifyOkHint')
      : verifyOk === false
        ? t('verifyFailedHint')
        : t('verifyUnknownHint');

  return (
    <div className="space-y-6">
      {header}

      <Card>
        <CardHeader>
          <CardTitle>{t('filtersTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={handleApply}>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <div className="space-y-1">
                <label htmlFor="logs-run-filter" className="block text-xs font-medium text-muted">
                  {t('runId')}
                </label>
                <Input
                  id="logs-run-filter"
                  value={draft.run_id}
                  onChange={(event) =>
                    setDraft((current) => ({...current, run_id: event.target.value}))
                  }
                  placeholder={t('runIdPlaceholder')}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="logs-after-filter" className="block text-xs font-medium text-muted">
                  {t('afterSeq')}
                </label>
                <Input
                  id="logs-after-filter"
                  type="number"
                  min={0}
                  step={1}
                  value={draft.after_seq}
                  onChange={(event) =>
                    setDraft((current) => ({...current, after_seq: event.target.value}))
                  }
                  placeholder={t('afterSeqPlaceholder')}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="logs-limit-filter" className="block text-xs font-medium text-muted">
                  {t('limit')}
                </label>
                <Input
                  id="logs-limit-filter"
                  type="number"
                  min={1}
                  max={500}
                  step={1}
                  value={draft.limit}
                  onChange={(event) =>
                    setDraft((current) => ({...current, limit: event.target.value}))
                  }
                />
                <p className="text-xs text-muted">{t('limitHint')}</p>
              </div>
            </div>
            {formError ? (
              <p role="alert" className="text-sm text-danger">
                {formError}
              </p>
            ) : null}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" size="sm" loading={loading && events.length === 0}>
                {t('apply')}
              </Button>
              <Button type="button" variant="secondary" size="sm" onClick={handleReset}>
                {t('reset')}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {error ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded || (loading && events.length === 0) ? (
        <LogsSkeleton label={t('loading')} />
      ) : (
        <>
          <Card>
            <CardContent className="flex flex-wrap flex-col gap-3 p-5 sm:flex-row sm:items-center sm:justify-between">
              <div className="space-y-1">
                <div aria-live="polite" className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-text">{t('verifyTitle')}</span>
                  <Badge tone={verifyTone}>{verifyLabel}</Badge>
                </div>
                <p className="text-xs text-muted">{verifyHint}</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="neutral">
                  {t('eventsCount', {count: formatNumber(events.length, locale)})}
                </Badge>
                <Button variant="secondary" size="sm" onClick={() => setRetryTick((value) => value + 1)} loading={loading}>
                  {t('refresh')}
                </Button>
                <Button variant="secondary" size="sm" onClick={handleExport} disabled={loading}>
                  {t('exportJson')}
                </Button>
              </div>
              <p className="text-xs text-muted sm:basis-full">{t('exportCurrentPageHint')}</p>
            </CardContent>
          </Card>

          {events.length === 0 ? (
            <EmptyState
              title={t('emptyTitle')}
              description={t('emptyDescription')}
              className="py-10"
            />
          ) : (
            <Card>
              <CardHeader>
                <CardTitle>{t('eventsTitle')}</CardTitle>
              </CardHeader>
              <CardContent>
                <Table>
                  <caption className="sr-only">{t('tableCaption')}</caption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('colSeq')}</TableHead>
                      <TableHead>{t('colTime')}</TableHead>
                      <TableHead>{t('colKind')}</TableHead>
                      <TableHead>{t('colActor')}</TableHead>
                      <TableHead>{t('colRunNode')}</TableHead>
                      <TableHead>{t('colHash')}</TableHead>
                      <TableHead>{t('colPayload')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {events.map((ev) => {
                      const payload = prettyJSON(ev.payload_json);
                      const preview = payloadPreview(payload);
                      return (
                        <TableRow key={ev.seq}>
                          <TableCell className="font-mono text-xs tabular-nums">
                            {ev.seq}
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-xs">
                            <span title={ev.ts}>{formatDateTimeLocal(ev.ts, locale)}</span>
                          </TableCell>
                          <TableCell>
                            <code className="break-all rounded bg-surface-2 px-1.5 py-0.5 font-mono text-xs text-text">
                              {ev.kind ? eventKindText(ev.kind) : '—'}
                            </code>
                          </TableCell>
                          <TableCell className="text-xs">
                            <div className="text-text">
                              {ev.actor_type ? actorTypeText(ev.actor_type) : '—'}
                            </div>
                            <div className="break-all font-mono text-muted">
                              {ev.actor_id || '—'}
                            </div>
                          </TableCell>
                          <TableCell className="text-xs">
                            <div className="break-all">
                              <span className="text-muted">{t('runLabel')}: </span>
                              <span className="font-mono">{ev.run_id || '—'}</span>
                            </div>
                            <div className="break-all">
                              <span className="text-muted">{t('nodeLabel')}: </span>
                              <span className="font-mono">{ev.node_id || '—'}</span>
                            </div>
                          </TableCell>
                          <TableCell className="text-xs">
                            <div
                              className="whitespace-nowrap font-mono"
                              title={ev.hash || ''}
                            >
                              <span className="text-muted">{t('hashShort')}: </span>
                              <span>{truncateText(ev.hash || '—', 14)}</span>
                            </div>
                            <div
                              className="whitespace-nowrap font-mono"
                              title={ev.prev_hash || ''}
                            >
                              <span className="text-muted">{t('prevHashShort')}: </span>
                              <span>{truncateText(ev.prev_hash || '—', 14)}</span>
                            </div>
                          </TableCell>
                          <TableCell className="min-w-[14rem] max-w-md text-xs">
                            {payload ? (
                              <details className="group">
                                <summary className="cursor-pointer break-all font-mono text-muted hover:text-text">
                                  {preview}
                                </summary>
                                <pre className="mt-2 max-h-64 overflow-auto rounded-card border border-border bg-surface-2 p-2 font-mono text-xs text-text">
                                  {payload}
                                </pre>
                              </details>
                            ) : (
                              <span className="text-muted">{t('payloadEmpty')}</span>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
