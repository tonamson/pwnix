'use client';

import {useEffect, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorState,
  Input,
  Select,
  Skeleton,
  Textarea,
  useToast,
  type BadgeTone,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  batchDistill,
  compileDistill,
  getDistillSettings,
  getDistillStatus,
  listProviders,
  pauseDistill,
  resumeDistill,
  updateDistillSettings,
} from '@/lib/api';
import {
  DISTILL_PROMPT_VERSIONS,
  distillCompileErrorKey,
  distillDraftFromSettings,
  distillRunStatusKey,
  distillSettingsPatch,
  distillStatusCounts,
  normalizeCveId,
  parseBoundedInteger,
  parseCveIdList,
  validateDistillDraft,
  type DistillSettingsDraft,
} from '@/lib/distillerSettings.mjs';
import {formatDateTimeLocal, formatNumber} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  DistillBatchInput,
  DistillSettings,
  DistillSettingsInput,
  DistillStatus,
  ProviderProfile,
} from '@/lib/types';
import harness from './cveHarness.module.css';

type FieldErrors = Partial<Record<keyof DistillSettingsDraft, string>>;

type CompileNotice = {
  kind: 'queued' | 'skipped';
  runId: string;
  cveId: string;
};

function uniqueModels(...lists: Array<string[] | undefined>): string[] {
  const seen = new Set<string>();
  const models: string[] = [];
  for (const list of lists) {
    for (const value of list ?? []) {
      const model = typeof value === 'string' ? value.trim() : '';
      if (model && !seen.has(model)) {
        seen.add(model);
        models.push(model);
      }
    }
  }
  return models;
}

function statusTone(key: string): BadgeTone {
  switch (key) {
    case 'ready':
      return 'success';
    case 'failed':
      return 'danger';
    case 'running':
      return 'info';
    default:
      return 'warning';
  }
}

function realTimestamp(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') return '';
  return value.startsWith('0001-01-01') ? '' : value;
}

export default function DistillerSettingsCard() {
  const t = useTranslations('CveResearch');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [settings, setSettings] = useState<DistillSettings | null>(null);
  const [providers, setProviders] = useState<ProviderProfile[]>([]);
  const [form, setForm] = useState<DistillSettingsDraft>(() =>
    distillDraftFromSettings(null),
  );
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [loading, setLoading] = useState(true);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [providerError, setProviderError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');

  const [compileCve, setCompileCve] = useState('');
  const [compiling, setCompiling] = useState(false);
  const [compileErrorKey, setCompileErrorKey] = useState('');
  const [compileNotice, setCompileNotice] = useState<CompileNotice | null>(null);

  const [status, setStatus] = useState<DistillStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState('');
  const [statusTick, setStatusTick] = useState(0);

  const [batchIds, setBatchIds] = useState('');
  const [batchLimit, setBatchLimit] = useState('50');
  const [batchForce, setBatchForce] = useState(false);
  const [batchPending, setBatchPending] = useState(false);
  const [batchError, setBatchError] = useState('');
  const [batchNotice, setBatchNotice] = useState('');

  const [pausePending, setPausePending] = useState(false);
  const [pauseError, setPauseError] = useState('');

  const selectedProvider = providers.find(
    (provider) => provider.id === form.provider_profile_id,
  );
  const savedModelOptions =
    form.provider_profile_id &&
    settings?.provider_profile_id === form.provider_profile_id
      ? settings.models
      : undefined;
  const modelOptions = uniqueModels(selectedProvider?.models, savedModelOptions);
  const modelIsListed =
    modelOptions.length === 0 || modelOptions.includes(form.model);
  const providerIsKnown =
    !form.provider_profile_id ||
    providers.some((provider) => provider.id === form.provider_profile_id);
  const currentProviderName =
    selectedProvider?.name?.trim() ||
    (settings?.provider_profile_id === form.provider_profile_id
      ? settings.provider_name?.trim()
      : '') ||
    t('distiller.providerUnnamed');

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setLoadError('');
    setProviderError('');

    void Promise.allSettled([
      getDistillSettings({signal: controller.signal}),
      listProviders({signal: controller.signal}),
    ]).then(([settingsResult, providersResult]) => {
      if (!active || controller.signal.aborted) return;
      if (settingsResult.status === 'rejected') {
        setLoadError(errorMessage(settingsResult.reason));
        setLoaded(false);
      } else {
        setSettings(settingsResult.value);
        setForm(distillDraftFromSettings(settingsResult.value));
        setFieldErrors({});
        setLoaded(true);
      }
      if (providersResult.status === 'fulfilled') {
        setProviders(providersResult.value);
      } else {
        setProviderError(errorMessage(providersResult.reason));
      }
      setLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready || !token || !loaded) return;
    const controller = new AbortController();
    let active = true;
    setStatusLoading(true);
    setStatusError('');

    void getDistillStatus({signal: controller.signal})
      .then((next) => {
        if (active && !controller.signal.aborted) setStatus(next);
      })
      .catch((err) => {
        if (active && !controller.signal.aborted) {
          setStatusError(errorMessage(err));
        }
      })
      .finally(() => {
        if (active && !controller.signal.aborted) setStatusLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, loaded, statusTick]);

  function updateField<K extends keyof DistillSettingsDraft>(
    field: K,
    value: DistillSettingsDraft[K],
  ) {
    setForm((current) => ({...current, [field]: value}));
    setFieldErrors((current) => {
      if (!current[field]) return current;
      const next = {...current};
      delete next[field];
      return next;
    });
  }

  function handleProviderChange(id: string) {
    const provider = providers.find((item) => item.id === id);
    const models = uniqueModels(provider?.models);
    let model = form.model;
    if (models.length > 0 && !models.includes(model)) {
      model =
        provider?.default_model && models.includes(provider.default_model)
          ? provider.default_model
          : models[0];
    }
    setForm((current) => ({
      ...current,
      provider_profile_id: id,
      model,
    }));
    setFieldErrors((current) => {
      const next = {...current};
      delete next.provider_profile_id;
      delete next.model;
      return next;
    });
  }

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!settings || loading || saving) return;

    const errors = validateDistillDraft(form, modelOptions);
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      setSaveError('');
      return;
    }

    const patch = distillSettingsPatch(settings, form);
    if (Object.keys(patch).length === 0) {
      toast({title: t('distiller.noChanges'), tone: 'info'});
      return;
    }

    setSaving(true);
    setSaveError('');
    try {
      const updated = await updateDistillSettings(patch as DistillSettingsInput);
      const merged = {...settings, ...updated};
      setSettings(merged);
      setForm(distillDraftFromSettings(merged));
      setFieldErrors({});
      toast({title: t('distiller.saved'), tone: 'success'});
      setStatusTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      setSaveError(message);
      toast({
        title: t('distiller.saveError'),
        description: message,
        tone: 'danger',
      });
    } finally {
      setSaving(false);
    }
  }

  async function handleCompile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (compiling) return;
    const cveId = normalizeCveId(compileCve);
    if (!cveId) {
      setCompileNotice(null);
      setCompileErrorKey('distiller.compileInvalidCve');
      return;
    }

    setCompiling(true);
    setCompileErrorKey('');
    setCompileNotice(null);
    try {
      const result = await compileDistill({cve_id: cveId});
      const kind =
        String(result.status ?? '').toLowerCase() === 'skipped' ||
        String(result.status ?? '').toLowerCase() === 'ready'
          ? 'skipped'
          : 'queued';
      setCompileCve(cveId);
      setCompileNotice({kind, runId: result.run_id, cveId});
      toast({
        title:
          kind === 'skipped'
            ? t('distiller.compileSkipped')
            : t('distiller.compileQueued'),
        description:
          kind === 'skipped'
            ? t('distiller.compileSkippedDescription')
            : t('distiller.compileQueuedDescription', {
                runId: result.run_id,
                cveId,
              }),
        tone: kind === 'skipped' ? 'info' : 'success',
      });
      setStatusTick((value) => value + 1);
    } catch (err) {
      const messageKey = distillCompileErrorKey(err);
      setCompileErrorKey(messageKey);
      toast({
        title: t('distiller.compileErrorTitle'),
        description: t(messageKey),
        tone: 'danger',
      });
    } finally {
      setCompiling(false);
    }
  }

  async function handleBatch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (batchPending) return;

    const parsed = parseCveIdList(batchIds);
    const limit = parseBoundedInteger(batchLimit, 1, 50);
    if (limit === null) {
      setBatchError(t('distiller.batchLimitInvalid'));
      setBatchNotice('');
      return;
    }
    if (parsed.invalid.length > 0) {
      setBatchError(
        t('distiller.batchInvalidIds', {
          ids: parsed.invalid.slice(0, 5).join(', '),
        }),
      );
      setBatchNotice('');
      return;
    }

    const hints: string[] = [];
    if (parsed.overflow > 0) hints.push(t('distiller.batchCapped'));
    if (parsed.duplicates > 0) {
      hints.push(
        t('distiller.batchDuplicateCount', {count: parsed.duplicates}),
      );
    }

    setBatchPending(true);
    setBatchError('');
    setBatchNotice('');
    try {
      const input: DistillBatchInput = {limit, force: batchForce};
      if (parsed.ids.length > 0) input.cve_ids = parsed.ids;
      const result = await batchDistill(input);
      const summary = t('distiller.batchQueuedDescription', {
        runId: result.run_id,
        enqueued: result.enqueued ?? 0,
        skipped: result.skipped ?? 0,
      });
      setBatchNotice([`${t('distiller.batchQueued')}: ${summary}`, ...hints].join(' '));
      toast({
        title: t('distiller.batchQueued'),
        description: summary,
        tone: 'success',
      });
      setStatusTick((value) => value + 1);
    } catch (err) {
      const messageKey = distillCompileErrorKey(err);
      const message =
        messageKey === 'distiller.compileFailed'
          ? t('distiller.batchFailed')
          : t(messageKey);
      setBatchError(message);
      toast({
        title: t('distiller.batchFailed'),
        description: message,
        tone: 'danger',
      });
    } finally {
      setBatchPending(false);
    }
  }

  async function handlePauseToggle() {
    if (!settings || pausePending) return;
    const nextPaused = !settings.paused;
    setPausePending(true);
    setPauseError('');
    try {
      const result = nextPaused ? await pauseDistill() : await resumeDistill();
      const paused =
        typeof result.paused === 'boolean' ? result.paused : nextPaused;
      setSettings((current) => (current ? {...current, paused} : current));
      toast({
        title: paused
          ? t('distiller.pausedToast')
          : t('distiller.resumedToast'),
        tone: 'success',
      });
      setStatusTick((value) => value + 1);
    } catch (err) {
      setPauseError(errorMessage(err));
      toast({
        title: t('distiller.pauseFailed'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      setPausePending(false);
    }
  }

  if (!ready) {
    return (
      <Card>
        <CardHeader>
          <p className={harness.marker}>{t('distiller.marker')}</p>
          <CardTitle as="h3">{t('distiller.title')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3" aria-busy="true">
          <p role="status" className="sr-only">
            {t('distiller.loading')}
          </p>
          <Skeleton className="h-12" />
          <Skeleton className="h-24" />
        </CardContent>
      </Card>
    );
  }

  if (!token) return <ApiUnavailable />;

  return (
    <Card>
      <CardHeader>
        <p className={harness.marker}>{t('distiller.marker')}</p>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle as="h3">{t('distiller.title')}</CardTitle>
          {settings?.paused ? (
            <Badge tone="warning">{t('distiller.statusPaused')}</Badge>
          ) : null}
        </div>
        <p className="text-xs text-muted">{t('distiller.hint')}</p>
        {settings && realTimestamp(settings.updated_at) ? (
          <p className="text-xs text-muted">
            {t('distiller.updatedMeta', {
              time: formatDateTimeLocal(realTimestamp(settings.updated_at), locale),
              actor: settings.updated_by || '—',
            })}
          </p>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-5">
        {loadError ? (
          <ErrorState
            title={t('distiller.loadErrorTitle')}
            message={loadError}
            onRetry={() => setRetryTick((value) => value + 1)}
            retryLabel={t('distiller.retry')}
          />
        ) : loading || !loaded || !settings ? (
          <div className="space-y-3" aria-busy="true">
            <p role="status" className="sr-only">
              {t('distiller.loading')}
            </p>
            <Skeleton className="h-12" />
            <Skeleton className="h-24" />
          </div>
        ) : (
          <>
            <form onSubmit={handleSave} className="space-y-4" noValidate>
              <p className="text-xs text-muted">{t('distiller.simpleHint')}</p>

              <div className="flex items-start gap-2">
                <input
                  id="distiller-enabled"
                  type="checkbox"
                  className="mt-0.5 h-4 w-4"
                  checked={form.enabled}
                  disabled={saving}
                  onChange={(event) => updateField('enabled', event.target.checked)}
                />
                <div className="space-y-1">
                  <label htmlFor="distiller-enabled" className="text-sm font-medium text-text">
                    {t('distiller.enabled')}
                  </label>
                  <p className="text-xs text-muted">{t('distiller.enabledHint')}</p>
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1">
                  <label
                    htmlFor="distiller-provider"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('distiller.providerLabel')}
                  </label>
                  <Select
                    id="distiller-provider"
                    value={form.provider_profile_id}
                    disabled={saving}
                    aria-invalid={Boolean(fieldErrors.provider_profile_id)}
                    aria-describedby="distiller-provider-hint"
                    onChange={(event) => handleProviderChange(event.target.value)}
                  >
                    <option value="">{t('distiller.providerPlaceholder')}</option>
                    {providers.map((provider) => (
                      <option key={provider.id} value={provider.id}>
                        {provider.name || t('distiller.providerUnnamed')}
                      </option>
                    ))}
                    {!providerIsKnown && form.provider_profile_id ? (
                      <option value={form.provider_profile_id}>
                        {currentProviderName}
                      </option>
                    ) : null}
                  </Select>
                  <p id="distiller-provider-hint" className="text-xs text-muted">
                    {t('distiller.providerHint')}
                  </p>
                  {providerError ? (
                    <p role="alert" className="text-xs text-danger">
                      {t('distiller.providerListError', {message: providerError})}
                    </p>
                  ) : null}
                  {providers.length === 0 && !providerError ? (
                    <p className="text-xs text-muted">
                      {t('distiller.providerEmpty')}{' '}
                      <Link href="/providers" className="underline underline-offset-2">
                        {t('distiller.providerSetupLink')}
                      </Link>
                    </p>
                  ) : null}
                  {fieldErrors.provider_profile_id ? (
                    <p role="alert" className="text-xs text-danger">
                      {t(fieldErrors.provider_profile_id)}
                    </p>
                  ) : null}
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="distiller-model"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('distiller.modelLabel')}
                  </label>
                  {modelOptions.length > 0 ? (
                    <Select
                      id="distiller-model"
                      value={form.model}
                      disabled={saving}
                      aria-invalid={Boolean(fieldErrors.model)}
                      aria-describedby="distiller-model-hint"
                      onChange={(event) => updateField('model', event.target.value)}
                    >
                      <option value="">{t('distiller.modelPlaceholder')}</option>
                      {modelOptions.map((model) => (
                        <option key={model} value={model}>
                          {model}
                        </option>
                      ))}
                      {form.model && !modelIsListed ? (
                        <option value={form.model}>
                          {t('distiller.modelCurrent', {model: form.model})}
                        </option>
                      ) : null}
                    </Select>
                  ) : (
                    <Input
                      id="distiller-model"
                      value={form.model}
                      disabled={saving}
                      aria-invalid={Boolean(fieldErrors.model)}
                      aria-describedby="distiller-model-hint"
                      onChange={(event) => updateField('model', event.target.value)}
                    />
                  )}
                  <p id="distiller-model-hint" className="text-xs text-muted">
                    {t('distiller.modelHint')}
                  </p>
                  {fieldErrors.model ? (
                    <p role="alert" className="text-xs text-danger">
                      {t(fieldErrors.model)}
                    </p>
                  ) : null}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <Button
                  type="submit"
                  loading={saving}
                  disabled={loading || saving}
                >
                  {saving ? t('distiller.saving') : t('distiller.save')}
                </Button>
                {saveError ? (
                  <p role="alert" className="text-sm text-danger">
                    {saveError}
                  </p>
                ) : null}
              </div>
            </form>

            <section aria-labelledby="distiller-compile-heading" className="space-y-2">
              <h3 id="distiller-compile-heading" className={harness.marker}>
                {t('distiller.compileTitle')}
              </h3>
              <p className="text-xs text-muted">{t('distiller.compileHint')}</p>
              <form
                onSubmit={handleCompile}
                className="flex flex-col gap-2 sm:flex-row sm:items-end"
                noValidate
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <label
                    htmlFor="distiller-compile-cve"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('distiller.compileCveLabel')}
                  </label>
                  <Input
                    id="distiller-compile-cve"
                    value={compileCve}
                    placeholder={t('distiller.compileCvePlaceholder')}
                    aria-invalid={Boolean(compileErrorKey)}
                    onChange={(event) => {
                      setCompileCve(event.target.value);
                      if (compileErrorKey) setCompileErrorKey('');
                    }}
                  />
                </div>
                <Button
                  type="submit"
                  loading={compiling}
                  disabled={compiling}
                >
                  {compiling ? t('distiller.compiling') : t('distiller.compileNow')}
                </Button>
              </form>
              {compileErrorKey ? (
                <p role="alert" className="text-sm text-danger">
                  {t(compileErrorKey)}
                </p>
              ) : null}
              {compileNotice ? (
                <p role="status" className={harness.notice}>
                  {compileNotice.kind === 'skipped'
                    ? t('distiller.compileSkippedDescription')
                    : t('distiller.compileQueuedDescription', {
                        runId: compileNotice.runId,
                        cveId: compileNotice.cveId,
                      })}
                </p>
              ) : null}
            </section>

            <section aria-labelledby="distiller-status-heading" className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 id="distiller-status-heading" className={harness.marker}>
                  {t('distiller.statusTitle')}
                </h3>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setStatusTick((value) => value + 1)}
                  disabled={statusLoading}
                >
                  {statusLoading ? t('distiller.statusLoading') : t('distiller.statusRefresh')}
                </Button>
              </div>
              <p className="text-xs text-muted">{t('distiller.statusHint')}</p>
              {statusError ? (
                <div className="space-y-2">
                  <p role="alert" className="text-sm text-danger">
                    {t('distiller.statusError', {message: statusError})}
                  </p>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setStatusTick((value) => value + 1)}
                  >
                    {t('distiller.statusRetry')}
                  </Button>
                </div>
              ) : null}
              {(() => {
                const counts = distillStatusCounts(status, settings);
                const runQueue =
                  (status?.runs?.queued ?? 0) + (status?.runs?.running ?? 0);
                const freshQueue = status?.status?.queue_active;
                const hasFreshRuns = Boolean(status?.runs);
                const queueActive =
                  typeof freshQueue === 'number' && Number.isFinite(freshQueue)
                    ? freshQueue
                    : hasFreshRuns
                      ? runQueue
                      : counts.queue_active;
                const lastRun = status?.last_run;
                const lastRunAt = realTimestamp(
                  lastRun?.completed_at ||
                    lastRun?.started_at ||
                    lastRun?.updated_at ||
                    lastRun?.created_at ||
                    settings.last_run_at,
                );
                const runStatusKey = distillRunStatusKey(lastRun?.status);
                const items: Array<[string, string, number]> = [
                  ['ready', t('distiller.statusReady'), counts.ready],
                  ['pending', t('distiller.statusPending'), counts.pending],
                  ['running', t('distiller.statusRunning'), counts.running],
                  [
                    'needs_review',
                    t('distiller.statusNeedsReview'),
                    counts.needs_review,
                  ],
                  ['failed', t('distiller.statusFailed'), counts.failed],
                  ['stale', t('distiller.statusStale'), counts.stale],
                ];
                return (
                  <>
                    <dl
                      className={`${harness.readoutGrid} sm:grid-cols-3 lg:grid-cols-6`}
                    >
                      {items.map(([key, label, value]) => (
                        <div key={key} className={harness.readoutCell}>
                          <dt className="text-xs text-muted">
                            <Badge tone={statusTone(key)}>{label}</Badge>
                          </dt>
                          <dd className={`${harness.data} text-lg text-text`}>
                            {formatNumber(value, locale)}
                          </dd>
                        </div>
                      ))}
                    </dl>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-muted">
                      <span>
                        {t('distiller.statusQueue')}:{' '}
                        <span className={harness.data}>{formatNumber(queueActive, locale)}</span>
                      </span>
                      {lastRunAt ? (
                        <span>
                          {runStatusKey
                            ? t('distiller.statusLastRun', {
                                status: t(runStatusKey),
                                time: formatDateTimeLocal(lastRunAt, locale),
                              })
                            : t('distiller.statusLastRunTime', {
                                time: formatDateTimeLocal(lastRunAt, locale),
                              })}
                        </span>
                      ) : (
                        <span>{t('distiller.statusNeverRun')}</span>
                      )}
                    </div>
                  </>
                );
              })()}
            </section>

            <details>
              <summary>{t('distiller.advancedSummary')}</summary>
              <div className="space-y-5 p-3">
                <p className="text-xs text-muted">{t('distiller.advancedHint')}</p>

                <form onSubmit={handleSave} className="space-y-4" noValidate>
                  <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                    <div className="space-y-1">
                      <label
                        htmlFor="distiller-prompt-version"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('distiller.promptVersion')}
                      </label>
                      <Select
                        id="distiller-prompt-version"
                        value={form.prompt_version}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.prompt_version)}
                        aria-describedby="distiller-prompt-hint"
                        onChange={(event) =>
                          updateField('prompt_version', event.target.value)
                        }
                      >
                        {DISTILL_PROMPT_VERSIONS.map((version) => (
                          <option key={version} value={version}>
                            {version}
                          </option>
                        ))}
                      </Select>
                      <p id="distiller-prompt-hint" className="text-xs text-muted">
                        {t('distiller.promptVersionHint')}
                      </p>
                      {fieldErrors.prompt_version ? (
                        <p role="alert" className="text-xs text-danger">
                          {t(fieldErrors.prompt_version)}
                        </p>
                      ) : null}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="distiller-max-output"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('distiller.maxOutputTokens')}
                      </label>
                      <Input
                        id="distiller-max-output"
                        type="number"
                        min={1024}
                        max={32768}
                        value={form.max_output_tokens}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_output_tokens)}
                        aria-describedby="distiller-max-output-hint"
                        onChange={(event) =>
                          updateField('max_output_tokens', event.target.value)
                        }
                      />
                      <p id="distiller-max-output-hint" className="text-xs text-muted">
                        {t('distiller.maxOutputTokensHint')}
                      </p>
                      {fieldErrors.max_output_tokens ? (
                        <p role="alert" className="text-xs text-danger">
                          {t(fieldErrors.max_output_tokens)}
                        </p>
                      ) : null}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="distiller-token-budget"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('distiller.tokenBudget')}
                      </label>
                      <Input
                        id="distiller-token-budget"
                        type="number"
                        min={0}
                        value={form.token_budget_per_run}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.token_budget_per_run)}
                        aria-describedby="distiller-token-budget-hint"
                        onChange={(event) =>
                          updateField('token_budget_per_run', event.target.value)
                        }
                      />
                      <p id="distiller-token-budget-hint" className="text-xs text-muted">
                        {t('distiller.tokenBudgetHint')}
                      </p>
                      {fieldErrors.token_budget_per_run ? (
                        <p role="alert" className="text-xs text-danger">
                          {t(fieldErrors.token_budget_per_run)}
                        </p>
                      ) : null}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="distiller-max-backlog"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('distiller.maxBacklog')}
                      </label>
                      <Input
                        id="distiller-max-backlog"
                        type="number"
                        min={1}
                        max={500}
                        value={form.max_backlog}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_backlog)}
                        aria-describedby="distiller-max-backlog-hint"
                        onChange={(event) =>
                          updateField('max_backlog', event.target.value)
                        }
                      />
                      <p id="distiller-max-backlog-hint" className="text-xs text-muted">
                        {t('distiller.maxBacklogHint')}
                      </p>
                      {fieldErrors.max_backlog ? (
                        <p role="alert" className="text-xs text-danger">
                          {t(fieldErrors.max_backlog)}
                        </p>
                      ) : null}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="distiller-batch-size"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('distiller.batchSize')}
                      </label>
                      <Input
                        id="distiller-batch-size"
                        type="number"
                        min={1}
                        max={50}
                        value={form.batch_size}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.batch_size)}
                        aria-describedby="distiller-batch-size-hint"
                        onChange={(event) =>
                          updateField('batch_size', event.target.value)
                        }
                      />
                      <p id="distiller-batch-size-hint" className="text-xs text-muted">
                        {t('distiller.batchSizeHint')}
                      </p>
                      {fieldErrors.batch_size ? (
                        <p role="alert" className="text-xs text-danger">
                          {t(fieldErrors.batch_size)}
                        </p>
                      ) : null}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="distiller-max-attempts"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('distiller.maxAttempts')}
                      </label>
                      <Input
                        id="distiller-max-attempts"
                        type="number"
                        min={1}
                        max={5}
                        value={form.max_attempts}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_attempts)}
                        aria-describedby="distiller-max-attempts-hint"
                        onChange={(event) =>
                          updateField('max_attempts', event.target.value)
                        }
                      />
                      <p id="distiller-max-attempts-hint" className="text-xs text-muted">
                        {t('distiller.maxAttemptsHint')}
                      </p>
                      {fieldErrors.max_attempts ? (
                        <p role="alert" className="text-xs text-danger">
                          {t(fieldErrors.max_attempts)}
                        </p>
                      ) : null}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-3">
                    <Button
                      type="submit"
                      loading={saving}
                      disabled={loading || saving}
                    >
                      {saving ? t('distiller.saving') : t('distiller.save')}
                    </Button>
                    <p className="text-xs text-muted">
                      {t('distiller.advancedSaveHint')}
                    </p>
                  </div>
                </form>

                <section aria-labelledby="distiller-batch-heading" className="space-y-3">
                  <h3 id="distiller-batch-heading" className={harness.marker}>
                    {t('distiller.batchTitle')}
                  </h3>
                  <p className="text-xs text-muted">{t('distiller.batchHint')}</p>
                  <form onSubmit={handleBatch} className="space-y-3" noValidate>
                    <div className="space-y-1">
                      <label
                        htmlFor="distiller-batch-ids"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('distiller.batchIdsLabel')}
                      </label>
                      <Textarea
                        id="distiller-batch-ids"
                        rows={4}
                        value={batchIds}
                        placeholder={t('distiller.batchIdsPlaceholder')}
                        onChange={(event) => {
                          setBatchIds(event.target.value);
                          if (batchError) setBatchError('');
                        }}
                      />
                    </div>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label
                          htmlFor="distiller-batch-limit"
                          className={`block ${harness.microLabel}`}
                        >
                          {t('distiller.batchLimit')}
                        </label>
                        <Input
                          id="distiller-batch-limit"
                          type="number"
                          min={1}
                          max={50}
                          value={batchLimit}
                          onChange={(event) => {
                            setBatchLimit(event.target.value);
                            if (batchError) setBatchError('');
                          }}
                        />
                        <p className="text-xs text-muted">
                          {t('distiller.batchLimitHint')}
                        </p>
                      </div>
                      <div className="flex items-start gap-2 sm:pt-6">
                        <input
                          id="distiller-batch-force"
                          type="checkbox"
                          className="mt-0.5 h-4 w-4"
                          checked={batchForce}
                          onChange={(event) => setBatchForce(event.target.checked)}
                        />
                        <label
                          htmlFor="distiller-batch-force"
                          className="text-sm text-text"
                        >
                          {t('distiller.batchForce')}
                        </label>
                      </div>
                    </div>
                    {batchError ? (
                      <p role="alert" className="text-sm text-danger">
                        {batchError}
                      </p>
                    ) : null}
                    {batchNotice ? (
                      <p role="status" className={harness.notice}>
                        {batchNotice}
                      </p>
                    ) : null}
                    <Button
                      type="submit"
                      variant="secondary"
                      loading={batchPending}
                      disabled={batchPending}
                    >
                      {batchPending
                        ? t('distiller.batchCompiling')
                        : t('distiller.batchCompile')}
                    </Button>
                  </form>
                </section>

                <section aria-labelledby="distiller-pause-heading" className="space-y-2">
                  <h3 id="distiller-pause-heading" className={harness.marker}>
                    {t('distiller.pauseTitle')}
                  </h3>
                  <p className="text-xs text-muted">{t('distiller.pauseHint')}</p>
                  <div className="flex flex-wrap items-center gap-3">
                    <Button
                      type="button"
                      variant="secondary"
                      loading={pausePending}
                      disabled={pausePending}
                      onClick={() => void handlePauseToggle()}
                    >
                      {pausePending
                        ? settings.paused
                          ? t('distiller.resuming')
                          : t('distiller.pausing')
                        : settings.paused
                          ? t('distiller.resume')
                          : t('distiller.pause')}
                    </Button>
                    <Badge
                      tone={
                        settings.paused
                          ? 'warning'
                          : settings.enabled
                            ? 'success'
                            : 'neutral'
                      }
                    >
                      {settings.paused
                        ? t('distiller.statusPaused')
                        : settings.enabled
                          ? t('distiller.statusActive')
                          : t('distiller.statusDisabled')}
                    </Badge>
                  </div>
                  {pauseError ? (
                    <p role="alert" className="text-sm text-danger">
                      {pauseError}
                    </p>
                  ) : null}
                </section>
              </div>
            </details>
          </>
        )}
      </CardContent>
    </Card>
  );
}
