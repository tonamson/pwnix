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
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  useToast,
  type BadgeTone,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import NodeLogsClient from '@/components/NodeLogsClient';
import {exportAuditLogs, exportSystemLogs, getLogEvents, getSystemLogs} from '@/lib/api';
import type {LogEventsQuery} from '@/lib/api';
import {triggerBlobDownload} from '@/lib/download.mjs';
import {formatDateTimeLocal, formatNumber, humanizeEnum} from '@/lib/format';
import {auditExportQuery} from '@/lib/logs.mjs';
import {
  EVENT_ACTOR_LABEL_KEYS,
  EVENT_KIND_LABEL_KEYS,
  asRecord,
  downloadJSON,
  errorMessage,
  prettyJSON,
  translatedLabels,
  truncateText,
} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {LogEvent, LogEventsResponse, SystemLogEntry} from '@/lib/types';

type DraftFilters = {
  run_id: string;
  after_seq: string;
  limit: string;
  kind: string;
  actor_type: string;
  actor_id: string;
  since: string;
  until: string;
};

const DEFAULT_LIMIT = '100';
const SYSTEM_DEFAULT_LIMIT = 100;
const SYSTEM_MAX_LIMIT = 500;
const ACTOR_TYPE_VALUES = [
  'operator',
  'supervisor',
  'agent',
  'tool',
  'system',
  'worker',
  'curator',
] as const;

function emptyDraft(): DraftFilters {
  return {
    run_id: '',
    after_seq: '',
    limit: DEFAULT_LIMIT,
    kind: '',
    actor_type: '',
    actor_id: '',
    since: '',
    until: '',
  };
}

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as {name?: unknown}).name === 'AbortError'
  );
}

function parseLocalInput(value: string): number | null {
  if (value.trim() === '') return null;
  const parsed = new Date(value).getTime();
  return Number.isNaN(parsed) ? Number.NaN : parsed;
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

function levelTone(level: string): BadgeTone {
  switch (level.trim().toLowerCase()) {
    case 'error':
      return 'danger';
    case 'warn':
    case 'warning':
      return 'warning';
    case 'info':
      return 'info';
    case 'debug':
      return 'neutral';
    default:
      return 'neutral';
  }
}

type SystemEntryView = {
  raw: string;
  time: string;
  level: string;
  message: string;
  fields: string;
};

function systemEntryView(entry: SystemLogEntry): SystemEntryView {
  const record = asRecord(entry);
  if (!record) {
    return {raw: String(entry ?? ''), time: '', level: '', message: '', fields: ''};
  }
  if (typeof record.raw === 'string') {
    return {raw: record.raw, time: '', level: '', message: '', fields: ''};
  }
  const time =
    typeof record.time === 'string'
      ? record.time
      : typeof record.ts === 'string'
        ? record.ts
        : '';
  const level = typeof record.level === 'string' ? record.level : '';
  const message =
    typeof record.msg === 'string'
      ? record.msg
      : typeof record.message === 'string'
        ? record.message
        : '';
  const rest: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (key === 'time' || key === 'ts' || key === 'level' || key === 'msg' || key === 'message') {
      continue;
    }
    rest[key] = value;
  }
  const fields = Object.keys(rest).length > 0 ? prettyJSON(rest) : '';
  return {raw: '', time, level, message, fields};
}

export default function LogsClient() {
  const t = useTranslations('Logs');
  const tEvents = useTranslations('Events');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [activeTab, setActiveTab] = useState<'audit' | 'system'>('audit');

  // Focused per-vector activity log: /logs?run_id=&node_id= deep-link, opened in
  // a new tab from the attack graph. Detected after mount to avoid a hydration
  // mismatch (window is absent during static export).
  const [focusVectorLog, setFocusVectorLog] = useState(false);
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    setFocusVectorLog(Boolean(params.get('run_id') && params.get('node_id')));
  }, []);

  const [draft, setDraft] = useState<DraftFilters>(emptyDraft);
  const [applied, setApplied] = useState<LogEventsQuery>({limit: Number(DEFAULT_LIMIT)});
  const [afterSeqHistory, setAfterSeqHistory] = useState<number[]>([]);
  const [formError, setFormError] = useState('');
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [verify, setVerify] = useState<LogEventsResponse['verify'] | null>(null);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [auditExporting, setAuditExporting] = useState(false);

  const [systemFiles, setSystemFiles] = useState<string[]>([]);
  const [systemFile, setSystemFile] = useState('');
  const [systemLevelDraft, setSystemLevelDraft] = useState('');
  const [systemLimitDraft, setSystemLimitDraft] = useState(String(SYSTEM_DEFAULT_LIMIT));
  const [systemLevel, setSystemLevel] = useState('');
  const [systemLimit, setSystemLimit] = useState(SYSTEM_DEFAULT_LIMIT);
  const [systemEntries, setSystemEntries] = useState<SystemLogEntry[]>([]);
  const [systemTruncated, setSystemTruncated] = useState(false);
  const [systemLoading, setSystemLoading] = useState(false);
  const [systemLoaded, setSystemLoaded] = useState(false);
  const [systemError, setSystemError] = useState('');
  const [systemFormError, setSystemFormError] = useState('');
  const [systemTick, setSystemTick] = useState(0);
  const [systemExporting, setSystemExporting] = useState(false);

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
      setAfterSeqHistory([]);
      setSystemFiles([]);
      setSystemFile('');
      setSystemEntries([]);
      setSystemTruncated(false);
      setSystemLoading(false);
      setSystemLoaded(false);
      setSystemError('');
      return;
    }
    if (focusVectorLog) return;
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
  }, [ready, token, applied, retryTick, focusVectorLog]);

  useEffect(() => {
    if (!ready || !token || activeTab !== 'system') return;
    const controller = new AbortController();
    const {signal} = controller;
    async function loadSystem() {
      setSystemLoading(true);
      setSystemError('');
      try {
        const body = await getSystemLogs(
          {
            file: systemFile || undefined,
            level: systemLevel || undefined,
            limit: systemLimit,
          },
          {signal},
        );
        if (signal.aborted) return;
        const files = Array.isArray(body?.files) ? body.files : [];
        setSystemFiles(files);
        setSystemEntries(Array.isArray(body?.entries) ? body.entries : []);
        setSystemTruncated(Boolean(body?.truncated));
        const active = typeof body?.file === 'string' ? body.file : '';
        if (active && active !== systemFile) setSystemFile(active);
        setSystemLoaded(true);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setSystemError(errorMessage(err));
        setSystemLoaded(true);
      } finally {
        if (!signal.aborted) setSystemLoading(false);
      }
    }
    void loadSystem();
    return () => controller.abort();
  }, [ready, token, activeTab, systemFile, systemLevel, systemLimit, systemTick]);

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

    const kind = draft.kind.trim();
    if (kind !== '') next.kind = kind;
    if (draft.actor_type !== '') next.actor_type = draft.actor_type;
    const actorId = draft.actor_id.trim();
    if (actorId !== '') next.actor_id = actorId;

    const sinceMs = parseLocalInput(draft.since);
    const untilMs = parseLocalInput(draft.until);
    if (sinceMs !== null && Number.isNaN(sinceMs)) {
      setFormError(t('invalidDate'));
      return;
    }
    if (untilMs !== null && Number.isNaN(untilMs)) {
      setFormError(t('invalidDate'));
      return;
    }
    if (sinceMs !== null && untilMs !== null && sinceMs > untilMs) {
      setFormError(t('invalidRange'));
      return;
    }
    if (sinceMs !== null) next.since = new Date(sinceMs).toISOString();
    if (untilMs !== null) next.until = new Date(untilMs).toISOString();

    setFormError('');
    setAfterSeqHistory([]);
    setApplied(next);
  }

  function handleReset() {
    setDraft(emptyDraft());
    setFormError('');
    setAfterSeqHistory([]);
    setApplied({limit: Number(DEFAULT_LIMIT)});
  }

  const auditLimit = Number(applied.limit ?? DEFAULT_LIMIT) || Number(DEFAULT_LIMIT);
  const eventsLastSeq = events.length > 0 ? Math.max(...events.map((ev) => ev.seq)) : 0;
  const canNextPage = events.length > 0 && events.length >= auditLimit && !loading;
  const canPrevPage = afterSeqHistory.length > 0 && !loading;

  function handleNextPage() {
    if (!canNextPage) return;
    const currentAfter = Number(applied.after_seq ?? 0) || 0;
    setAfterSeqHistory((history) => [...history, currentAfter]);
    setDraft((current) => ({...current, after_seq: String(eventsLastSeq)}));
    setApplied({...applied, after_seq: eventsLastSeq});
  }

  function handlePrevPage() {
    if (!canPrevPage) return;
    const history = [...afterSeqHistory];
    const previous = history.pop() ?? 0;
    setAfterSeqHistory(history);
    setDraft((current) => ({...current, after_seq: previous > 0 ? String(previous) : ''}));
    setApplied({...applied, after_seq: previous});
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

  async function handleAuditExport() {
    if (loading || auditExporting) return;
    setAuditExporting(true);
    try {
      const result = await exportAuditLogs(auditExportQuery(applied));
      triggerBlobDownload(result.blob, result.filename);
      const count = formatNumber(result.exported ?? events.length, locale);
      const truncated = result.truncated ? t('auditExportedTruncated') : '';
      toast({
        title: t('auditExported'),
        description: t('auditExportedCount', {count, truncated}),
        tone: result.truncated ? 'warning' : 'success',
      });
    } catch (err) {
      toast({
        title: t('auditExportError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      setAuditExporting(false);
    }
  }

  function refreshActive() {
    if (activeTab === 'system') {
      setSystemTick((value) => value + 1);
    } else {
      setRetryTick((value) => value + 1);
    }
  }

  function handleSystemApply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const raw = systemLimitDraft.trim();
    if (!/^\d+$/.test(raw)) {
      setSystemFormError(t('invalidSystemLimit'));
      return;
    }
    const limit = Number(raw);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > SYSTEM_MAX_LIMIT) {
      setSystemFormError(t('invalidSystemLimit'));
      return;
    }
    setSystemFormError('');
    setSystemLimit(limit);
    setSystemLevel(systemLevelDraft);
    setSystemTick((value) => value + 1);
  }

  function handleSystemLoadMore() {
    if (systemLimit >= SYSTEM_MAX_LIMIT) return;
    const next = Math.min(SYSTEM_MAX_LIMIT, systemLimit + 100);
    setSystemLimit(next);
    setSystemLimitDraft(String(next));
  }

  async function handleSystemExport() {
    if (!systemFile) {
      toast({title: t('systemFileRequired'), tone: 'warning'});
      return;
    }
    setSystemExporting(true);
    try {
      const file = await exportSystemLogs(systemFile);
      triggerBlobDownload(file.blob, file.filename);
      toast({title: t('systemExportSuccess'), tone: 'success'});
    } catch (err) {
      toast({
        title: t('systemExportError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      setSystemExporting(false);
    }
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
          loading={activeTab === 'system' ? systemLoading : loading}
          onClick={refreshActive}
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
        <ApiUnavailable />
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

  if (focusVectorLog) {
    return <NodeLogsClient />;
  }

  return (
    <div className="space-y-6">
      {header}

      <Tabs value={activeTab} onValueChange={(value) => setActiveTab(value === 'system' ? 'system' : 'audit')}>
        <TabsList aria-label={t('tabsLabel')}>
          <TabsTrigger value="audit">{t('tabAudit')}</TabsTrigger>
          <TabsTrigger value="system">{t('tabSystem')}</TabsTrigger>
        </TabsList>

        <TabsContent value="audit" className="space-y-6">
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
                  <div className="space-y-1">
                    <label htmlFor="logs-kind-filter" className="block text-xs font-medium text-muted">
                      {t('kind')}
                    </label>
                    <Input
                      id="logs-kind-filter"
                      value={draft.kind}
                      onChange={(event) =>
                        setDraft((current) => ({...current, kind: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="logs-actor-type-filter"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('actorType')}
                    </label>
                    <Select
                      id="logs-actor-type-filter"
                      value={draft.actor_type}
                      onChange={(event) =>
                        setDraft((current) => ({...current, actor_type: event.target.value}))
                      }
                    >
                      <option value="">{t('allActorTypes')}</option>
                      {ACTOR_TYPE_VALUES.map((actorType) => (
                        <option key={actorType} value={actorType}>
                          {actorTypeText(actorType)}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="logs-actor-id-filter" className="block text-xs font-medium text-muted">
                      {t('actorId')}
                    </label>
                    <Input
                      id="logs-actor-id-filter"
                      value={draft.actor_id}
                      onChange={(event) =>
                        setDraft((current) => ({...current, actor_id: event.target.value}))
                      }
                      placeholder={t('actorIdPlaceholder')}
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="logs-since-filter" className="block text-xs font-medium text-muted">
                      {t('since')}
                    </label>
                    <Input
                      id="logs-since-filter"
                      type="datetime-local"
                      value={draft.since}
                      onChange={(event) =>
                        setDraft((current) => ({...current, since: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="logs-until-filter" className="block text-xs font-medium text-muted">
                      {t('until')}
                    </label>
                    <Input
                      id="logs-until-filter"
                      type="datetime-local"
                      value={draft.until}
                      onChange={(event) =>
                        setDraft((current) => ({...current, until: event.target.value}))
                      }
                    />
                  </div>
                </div>
                <p className="text-xs text-muted">{t('timeHint')}</p>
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
                <CardContent className="flex flex-col gap-3 p-5 sm:flex-row sm:items-center sm:justify-between">
                  <div className="space-y-1">
                    <div aria-live="polite" className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-text">{t('verifyTitle')}</span>
                      <Badge tone={verifyTone} data-testid="logs-verify-status">{verifyLabel}</Badge>
                    </div>
                    <p className="text-xs text-muted">{verifyHint}</p>
                    {verify && verifyOk === false && verify.error ? (
                      <p role="alert" data-testid="logs-verify-failed" className="text-xs text-danger">
                        {t('verifyErrorLabel')}: {verify.error}
                      </p>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone="neutral">
                      {t('eventsCount', {count: formatNumber(events.length, locale)})}
                    </Badge>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setRetryTick((value) => value + 1)}
                      loading={loading}
                    >
                      {t('refresh')}
                    </Button>
                    <Button variant="secondary" size="sm" onClick={handleExport} disabled={loading}>
                      {t('exportJson')}
                    </Button>
                    <Button
                      size="sm"
                      onClick={() => void handleAuditExport()}
                      loading={auditExporting}
                      disabled={loading || auditExporting}
                    >
                      {auditExporting ? t('auditExporting') : t('auditExportJsonl')}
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
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                      <CardTitle>{t('eventsTitle')}</CardTitle>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs text-muted">
                          {t('pageInfo', {
                            count: formatNumber(events.length, locale),
                            after: String(applied.after_seq ?? 0),
                          })}
                        </span>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={!canPrevPage}
                          onClick={handlePrevPage}
                        >
                          {t('prevPage')}
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={!canNextPage}
                          onClick={handleNextPage}
                        >
                          {t('nextPage')}
                        </Button>
                      </div>
                    </div>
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
                                <code className="break-all rounded-none bg-surface-2 px-1.5 py-0.5 font-mono text-xs text-text">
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
                                    <pre className="mt-2 max-h-64 overflow-auto rounded-none border border-border bg-surface-2 p-2 font-mono text-xs text-text">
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
        </TabsContent>

        <TabsContent value="system" className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>{t('systemTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('systemHint')}</p>
            </CardHeader>
            <CardContent className="space-y-4">
              <form className="space-y-4" onSubmit={handleSystemApply}>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                  <div className="space-y-1">
                    <label
                      htmlFor="logs-system-file"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('systemFile')}
                    </label>
                    <Select
                      id="logs-system-file"
                      value={systemFile}
                      disabled={systemFiles.length === 0}
                      onChange={(event) => setSystemFile(event.target.value)}
                    >
                      {systemFiles.length === 0 ? (
                        <option value="">{t('systemNoFiles')}</option>
                      ) : null}
                      {systemFiles.map((file) => (
                        <option key={file} value={file}>
                          {file}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="logs-system-level"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('systemLevel')}
                    </label>
                    <Select
                      id="logs-system-level"
                      value={systemLevelDraft}
                      onChange={(event) => setSystemLevelDraft(event.target.value)}
                    >
                      <option value="">{t('allLevels')}</option>
                      <option value="debug">{t('levelDebug')}</option>
                      <option value="info">{t('levelInfo')}</option>
                      <option value="warn">{t('levelWarn')}</option>
                      <option value="error">{t('levelError')}</option>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="logs-system-limit"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('systemLimit')}
                    </label>
                    <Input
                      id="logs-system-limit"
                      type="number"
                      min={1}
                      max={SYSTEM_MAX_LIMIT}
                      step={1}
                      value={systemLimitDraft}
                      onChange={(event) => setSystemLimitDraft(event.target.value)}
                    />
                    <p className="text-xs text-muted">{t('systemLimitHint')}</p>
                  </div>
                </div>
                {systemFormError ? (
                  <p role="alert" className="text-sm text-danger">
                    {systemFormError}
                  </p>
                ) : null}
                <div className="flex flex-wrap gap-2">
                  <Button type="submit" size="sm" loading={systemLoading && systemEntries.length === 0}>
                    {t('systemApply')}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setSystemTick((value) => value + 1);
                    }}
                  >
                    {t('refresh')}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={handleSystemLoadMore}
                    disabled={systemLimit >= SYSTEM_MAX_LIMIT || systemLoading}
                  >
                    {t('systemLoadMore')}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => void handleSystemExport()}
                    loading={systemExporting}
                    disabled={!systemFile || systemExporting}
                  >
                    {systemExporting ? t('systemExporting') : t('systemExport')}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          {systemError ? (
            <ErrorState
              title={t('systemLoadError')}
              message={systemError}
              onRetry={() => setSystemTick((value) => value + 1)}
              retryLabel={t('retry')}
            />
          ) : !systemLoaded || (systemLoading && systemEntries.length === 0) ? (
            <LogsSkeleton label={t('systemLoading')} />
          ) : systemFiles.length === 0 ? (
            <EmptyState
              title={t('systemNoFiles')}
              description={t('systemNoFilesDescription')}
              className="py-10"
            />
          ) : (
            <>
              <Card>
                <CardContent className="flex flex-col gap-2 p-5 sm:flex-row sm:items-center sm:justify-between">
                  <div aria-live="polite" className="flex flex-wrap items-center gap-2">
                    <Badge tone="neutral">
                      {t('systemEntriesCount', {
                        count: formatNumber(systemEntries.length, locale),
                      })}
                    </Badge>
                    {systemFile ? <Badge tone="info">{systemFile}</Badge> : null}
                  </div>
                  <p className="text-xs text-muted">
                    {t('systemLevelLabel')}:{' '}
                    {systemLevel ? humanizeEnum(systemLevel) : t('allLevels')}
                  </p>
                </CardContent>
              </Card>
              {systemTruncated ? (
                <p role="status" className="text-xs text-warning">
                  {t('systemTruncated', {
                    count: formatNumber(systemEntries.length, locale),
                  })}
                </p>
              ) : null}
              {systemEntries.length === 0 ? (
                <EmptyState
                  title={t('systemEmptyTitle')}
                  description={t('systemEmptyDescription')}
                  className="py-10"
                />
              ) : (
                <Card>
                  <CardHeader>
                    <CardTitle>{t('systemTitle')}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <ul className="space-y-2">
                      {systemEntries.map((entry, index) => {
                        const view = systemEntryView(entry);
                        return (
                          <li
                            key={index}
                            className="space-y-2 rounded-none border border-border bg-surface p-3"
                          >
                            {view.raw ? (
                              <div className="space-y-1">
                                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                                  {t('systemRaw')}
                                </div>
                                <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-xs text-text">
                                  {view.raw}
                                </pre>
                              </div>
                            ) : (
                              <>
                                <div className="flex flex-wrap items-center gap-2 text-xs">
                                  {view.time ? (
                                    <span className="whitespace-nowrap text-muted" title={view.time}>
                                      {formatDateTimeLocal(view.time, locale)}
                                    </span>
                                  ) : null}
                                  {view.level ? (
                                    <Badge tone={levelTone(view.level)}>{humanizeEnum(view.level)}</Badge>
                                  ) : null}
                                  {view.message ? (
                                    <span className="break-words font-medium text-text">
                                      {view.message}
                                    </span>
                                  ) : null}
                                </div>
                                {view.fields ? (
                                  <div className="space-y-1">
                                    <div className="text-xs font-medium uppercase tracking-wide text-muted">
                                      {t('systemFields')}
                                    </div>
                                    <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-xs text-text">
                                      {view.fields}
                                    </pre>
                                  </div>
                                ) : null}
                              </>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  </CardContent>
                </Card>
              )}
            </>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
