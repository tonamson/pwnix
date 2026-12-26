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
  batchAutoVerify,
  getAutoVerifySettings,
  getAutoVerifyStatus,
  listProviders,
  pauseAutoVerify,
  resumeAutoVerify,
  startAutoVerifyResearch,
  updateAutoVerifySettings,
} from '@/lib/api';
import {
  normalizeCveId,
  parseBoundedInteger,
  parseCveIdList,
} from '@/lib/distillerSettings.mjs';
import {formatDateTimeLocal, formatNumber} from '@/lib/format';
import {useToken} from '@/lib/token';
import type {
  AutoVerifySettings,
  AutoVerifySettingsInput,
  AutoVerifyStatus,
  AutoVerifyStatusCounts,
  ProviderProfile,
} from '@/lib/types';
import harness from './cveHarness.module.css';

type AutoVerifyDraft = {
  enabled: boolean;
  auto_promote: boolean;
  research_provider_profile_id: string;
  research_model: string;
  verifier_provider_profile_id: string;
  verifier_model: string;
  max_output_tokens: string;
  token_budget_per_run: string;
  max_backlog: string;
  batch_size: string;
  max_attempts: string;
  min_verifier_confidence: string;
  min_verifier_score: string;
  max_unsupported_claims: string;
  max_contradictions: string;
  verifier_independence_required: string;
  evidence_ttl_hours: string;
};

type FieldErrors = Partial<Record<keyof AutoVerifyDraft, string>>;

const EMPTY_DRAFT: AutoVerifyDraft = {
  enabled: false,
  auto_promote: true,
  research_provider_profile_id: '',
  research_model: '',
  verifier_provider_profile_id: '',
  verifier_model: '',
  max_output_tokens: '16384',
  token_budget_per_run: '0',
  max_backlog: '50',
  batch_size: '10',
  max_attempts: '3',
  min_verifier_confidence: '0.85',
  min_verifier_score: '0.85',
  max_unsupported_claims: '0',
  max_contradictions: '0',
  verifier_independence_required: 'any',
  evidence_ttl_hours: '168',
};

const INDEPENDENCE_OPTIONS = [
  {value: 'any', labelKey: 'autoVerify.independenceAny'},
  {value: 'distinct_model', labelKey: 'autoVerify.independenceDistinctModel'},
  {value: 'distinct_provider', labelKey: 'autoVerify.independenceDistinctProvider'},
] as const;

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

function finiteNumber(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function parseRatio(value: string, min: number, max: number): number | null {
  const trimmed = value.trim();
  if (trimmed === '' || !/^(?:\d+|\d*\.\d+)$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

function draftFromSettings(settings: AutoVerifySettings | null): AutoVerifyDraft {
  if (!settings) return {...EMPTY_DRAFT};
  return {
    enabled: Boolean(settings.enabled),
    auto_promote: Boolean(settings.auto_promote),
    research_provider_profile_id: settings.research_provider_profile_id ?? '',
    research_model: settings.research_model ?? '',
    verifier_provider_profile_id: settings.verifier_provider_profile_id ?? '',
    verifier_model: settings.verifier_model ?? '',
    max_output_tokens: String(finiteNumber(settings.max_output_tokens, 16384)),
    token_budget_per_run: String(finiteNumber(settings.token_budget_per_run, 0)),
    max_backlog: String(finiteNumber(settings.max_backlog, 50)),
    batch_size: String(finiteNumber(settings.batch_size, 10)),
    max_attempts: String(finiteNumber(settings.max_attempts, 3)),
    min_verifier_confidence: String(
      finiteNumber(settings.min_verifier_confidence, 0.85),
    ),
    min_verifier_score: String(finiteNumber(settings.min_verifier_score, 0.85)),
    max_unsupported_claims: String(finiteNumber(settings.max_unsupported_claims, 0)),
    max_contradictions: String(finiteNumber(settings.max_contradictions, 0)),
    verifier_independence_required:
      settings.verifier_independence_required || 'any',
    evidence_ttl_hours: String(finiteNumber(settings.evidence_ttl_hours, 168)),
  };
}

function validateAutoVerifyDraft(
  draft: AutoVerifyDraft,
  researchModelOptions: string[],
  verifierModelOptions: string[],
): FieldErrors {
  const errors: FieldErrors = {};
  if (!draft.research_provider_profile_id.trim()) {
    errors.research_provider_profile_id = 'autoVerify.validationProvider';
  }
  if (!draft.research_model.trim()) {
    errors.research_model = 'autoVerify.validationModel';
  } else if (
    researchModelOptions.length > 0 &&
    !researchModelOptions.includes(draft.research_model.trim())
  ) {
    errors.research_model = 'autoVerify.validationModelChoice';
  }
  if (
    draft.verifier_model.trim() &&
    verifierModelOptions.length > 0 &&
    !verifierModelOptions.includes(draft.verifier_model.trim())
  ) {
    errors.verifier_model = 'autoVerify.validationModelChoice';
  }
  if (parseBoundedInteger(draft.max_output_tokens, 1024, 32768) === null) {
    errors.max_output_tokens = 'autoVerify.validationMaxOutput';
  }
  if (
    parseBoundedInteger(
      draft.token_budget_per_run,
      0,
      Number.MAX_SAFE_INTEGER,
    ) === null
  ) {
    errors.token_budget_per_run = 'autoVerify.validationTokenBudget';
  }
  if (parseBoundedInteger(draft.max_backlog, 1, 500) === null) {
    errors.max_backlog = 'autoVerify.validationMaxBacklog';
  }
  if (parseBoundedInteger(draft.batch_size, 1, 50) === null) {
    errors.batch_size = 'autoVerify.validationBatchSize';
  }
  if (parseBoundedInteger(draft.max_attempts, 1, 5) === null) {
    errors.max_attempts = 'autoVerify.validationMaxAttempts';
  }
  if (parseRatio(draft.min_verifier_confidence, 0, 1) === null) {
    errors.min_verifier_confidence = 'autoVerify.validationMinConfidence';
  }
  if (parseRatio(draft.min_verifier_score, 0, 1) === null) {
    errors.min_verifier_score = 'autoVerify.validationMinScore';
  }
  if (parseBoundedInteger(draft.max_unsupported_claims, 0, 20) === null) {
    errors.max_unsupported_claims = 'autoVerify.validationMaxUnsupported';
  }
  if (parseBoundedInteger(draft.max_contradictions, 0, 20) === null) {
    errors.max_contradictions = 'autoVerify.validationMaxContradictions';
  }
  if (
    !INDEPENDENCE_OPTIONS.some(
      (option) => option.value === draft.verifier_independence_required,
    )
  ) {
    errors.verifier_independence_required = 'autoVerify.validationIndependence';
  }
  if (parseBoundedInteger(draft.evidence_ttl_hours, 1, 720) === null) {
    errors.evidence_ttl_hours = 'autoVerify.validationEvidenceTtl';
  }
  return errors;
}

function buildAutoVerifyPatch(
  settings: AutoVerifySettings,
  draft: AutoVerifyDraft,
): AutoVerifySettingsInput {
  const patch: AutoVerifySettingsInput = {};
  if (Boolean(draft.enabled) !== Boolean(settings.enabled)) {
    patch.enabled = Boolean(draft.enabled);
  }
  if (Boolean(draft.auto_promote) !== Boolean(settings.auto_promote)) {
    patch.auto_promote = Boolean(draft.auto_promote);
  }
  const strings: Array<{
    field:
      | 'research_provider_profile_id'
      | 'research_model'
      | 'verifier_provider_profile_id'
      | 'verifier_model'
      | 'verifier_independence_required';
    saved: string;
    next: string;
  }> = [
    {
      field: 'research_provider_profile_id',
      saved: settings.research_provider_profile_id ?? '',
      next: draft.research_provider_profile_id,
    },
    {
      field: 'research_model',
      saved: settings.research_model ?? '',
      next: draft.research_model,
    },
    {
      field: 'verifier_provider_profile_id',
      saved: settings.verifier_provider_profile_id ?? '',
      next: draft.verifier_provider_profile_id,
    },
    {
      field: 'verifier_model',
      saved: settings.verifier_model ?? '',
      next: draft.verifier_model,
    },
    {
      field: 'verifier_independence_required',
      saved: settings.verifier_independence_required || 'any',
      next: draft.verifier_independence_required,
    },
  ];
  for (const item of strings) {
    const next = item.next.trim();
    if (next !== item.saved.trim()) patch[item.field] = next;
  }
  const integers: Array<{
    field:
      | 'max_output_tokens'
      | 'token_budget_per_run'
      | 'max_backlog'
      | 'batch_size'
      | 'max_attempts'
      | 'max_unsupported_claims'
      | 'max_contradictions'
      | 'evidence_ttl_hours';
    min: number;
    max: number;
    fallback: number;
  }> = [
    {field: 'max_output_tokens', min: 1024, max: 32768, fallback: 16384},
    {
      field: 'token_budget_per_run',
      min: 0,
      max: Number.MAX_SAFE_INTEGER,
      fallback: 0,
    },
    {field: 'max_backlog', min: 1, max: 500, fallback: 50},
    {field: 'batch_size', min: 1, max: 50, fallback: 10},
    {field: 'max_attempts', min: 1, max: 5, fallback: 3},
    {field: 'max_unsupported_claims', min: 0, max: 20, fallback: 0},
    {field: 'max_contradictions', min: 0, max: 20, fallback: 0},
    {field: 'evidence_ttl_hours', min: 1, max: 720, fallback: 168},
  ];
  for (const item of integers) {
    const parsed = parseBoundedInteger(draft[item.field], item.min, item.max);
    if (parsed === null) continue;
    if (parsed !== finiteNumber(settings[item.field], item.fallback)) {
      patch[item.field] = parsed;
    }
  }
  const confidence = parseRatio(draft.min_verifier_confidence, 0, 1);
  if (
    confidence !== null &&
    Math.abs(confidence - finiteNumber(settings.min_verifier_confidence, 0.85)) >
      1e-9
  ) {
    patch.min_verifier_confidence = confidence;
  }
  const score = parseRatio(draft.min_verifier_score, 0, 1);
  if (
    score !== null &&
    Math.abs(score - finiteNumber(settings.min_verifier_score, 0.85)) > 1e-9
  ) {
    patch.min_verifier_score = score;
  }
  return patch;
}

function autoVerifyErrorText(error: unknown, t: (key: string) => string): string {
  const status =
    typeof error === 'object' && error !== null
      ? Number((error as {status?: unknown}).status) || 0
      : 0;
  const code =
    typeof error === 'object' &&
    error !== null &&
    typeof (error as {code?: unknown}).code === 'string'
      ? (error as {code: string}).code.toLowerCase()
      : '';
  if (status === 401 || code === 'unauthorized') {
    return t('autoVerify.errorUnauthorized');
  }
  if (status === 404 || code === 'cve_not_found' || code === 'not_found') {
    return t('autoVerify.errorCveNotFound');
  }
  if (code === 'invalid_cve_id') {
    return t('autoVerify.errorInvalidCve');
  }
  if (code === 'provider_invalid') {
    return t('autoVerify.errorProviderInvalid');
  }
  if (
    code === 'unavailable' ||
    code === 'auto_verify_unavailable' ||
    status === 503
  ) {
    return t('autoVerify.errorUnavailable');
  }
  if (code === 'validation_failed' || status === 400) {
    return t('autoVerify.errorValidation');
  }
  if (status === 409) {
    return t('autoVerify.errorConflict');
  }
  return t('autoVerify.errorFailed');
}

function realTimestamp(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') return '';
  return value.startsWith('0001-01-01') ? '' : value;
}

function pickCount(
  status: AutoVerifyStatus | null,
  settings: AutoVerifySettings | null,
  key: keyof AutoVerifyStatusCounts,
): number {
  if (status) {
    const direct = status[key];
    if (typeof direct === 'number') return direct;
    const nested = status.status?.[key];
    if (typeof nested === 'number') return nested;
  }
  if (settings) {
    const direct = settings[key];
    if (typeof direct === 'number') return direct;
    const nested = settings.status?.[key];
    if (typeof nested === 'number') return nested;
  }
  return 0;
}

function statusTone(key: string): BadgeTone {
  switch (key) {
    case 'verified_ai':
    case 'verified_operator':
      return 'success';
    case 'rejected':
      return 'danger';
    case 'inconclusive':
    case 'needs_review':
      return 'warning';
    default:
      return 'neutral';
  }
}

export default function CveAutoVerifySettingsCard() {
  const t = useTranslations('CveResearch');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [settings, setSettings] = useState<AutoVerifySettings | null>(null);
  const [providers, setProviders] = useState<ProviderProfile[]>([]);
  const [form, setForm] = useState<AutoVerifyDraft>(EMPTY_DRAFT);
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [loading, setLoading] = useState(true);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [providerError, setProviderError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');

  const [runCve, setRunCve] = useState('');
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState('');
  const [runNotice, setRunNotice] = useState('');

  const [status, setStatus] = useState<AutoVerifyStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState('');
  const [statusTick, setStatusTick] = useState(0);

  const [batchIds, setBatchIds] = useState('');
  const [batchLimit, setBatchLimit] = useState('10');
  const [batchForce, setBatchForce] = useState(false);
  const [batchPending, setBatchPending] = useState(false);
  const [batchError, setBatchError] = useState('');
  const [batchNotice, setBatchNotice] = useState('');

  const [pausePending, setPausePending] = useState(false);
  const [pauseError, setPauseError] = useState('');

  const researchProvider = providers.find(
    (provider) => provider.id === form.research_provider_profile_id,
  );
  const researchSavedModels =
    settings &&
    settings.research_provider_profile_id === form.research_provider_profile_id
      ? settings.research_models
      : undefined;
  const researchModelOptions = uniqueModels(
    researchProvider?.models,
    researchSavedModels,
  );
  const effectiveVerifierProfileId =
    form.verifier_provider_profile_id || form.research_provider_profile_id;
  const verifierProvider = providers.find(
    (provider) => provider.id === effectiveVerifierProfileId,
  );
  const verifierSavedModels = settings
    ? form.verifier_provider_profile_id
      ? settings.verifier_provider_profile_id ===
        form.verifier_provider_profile_id
        ? settings.verifier_models
        : undefined
      : settings.research_provider_profile_id === effectiveVerifierProfileId
        ? settings.research_models
        : undefined
    : undefined;
  const verifierModelOptions = uniqueModels(
    verifierProvider?.models,
    verifierSavedModels,
  );
  const providerIsKnown = (id: string, _fallbackName: string) => {
    if (!id) return true;
    return providers.some((provider) => provider.id === id);
  };

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setLoadError('');
    setProviderError('');

    void Promise.allSettled([
      getAutoVerifySettings({signal: controller.signal}),
      listProviders({signal: controller.signal}),
    ]).then(([settingsResult, providersResult]) => {
      if (!active || controller.signal.aborted) return;
      if (settingsResult.status === 'rejected') {
        setLoadError(autoVerifyErrorText(settingsResult.reason, t));
        setLoaded(false);
      } else {
        setSettings(settingsResult.value);
        setForm(draftFromSettings(settingsResult.value));
        setFieldErrors({});
        setLoaded(true);
      }
      if (providersResult.status === 'fulfilled') {
        setProviders(providersResult.value);
      } else {
        setProviderError(autoVerifyErrorText(providersResult.reason, t));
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

    void getAutoVerifyStatus({signal: controller.signal})
      .then((next) => {
        if (active && !controller.signal.aborted) setStatus(next);
      })
      .catch((err) => {
        if (active && !controller.signal.aborted) {
          setStatusError(autoVerifyErrorText(err, t));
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

  function updateField<K extends keyof AutoVerifyDraft>(
    field: K,
    value: AutoVerifyDraft[K],
  ) {
    setForm((current) => ({...current, [field]: value}));
    setFieldErrors((current) => {
      if (!current[field]) return current;
      const next = {...current};
      delete next[field];
      return next;
    });
  }

  function handleResearchProviderChange(id: string) {
    const provider = providers.find((item) => item.id === id);
    const models = uniqueModels(provider?.models);
    let model = form.research_model;
    if (models.length > 0 && !models.includes(model)) {
      model =
        provider?.default_model && models.includes(provider.default_model)
          ? provider.default_model
          : models[0];
    }
    setForm((current) => ({
      ...current,
      research_provider_profile_id: id,
      research_model: model,
    }));
    setFieldErrors((current) => {
      const next = {...current};
      delete next.research_provider_profile_id;
      delete next.research_model;
      return next;
    });
  }

  function handleVerifierProviderChange(id: string) {
    const provider = providers.find((item) => item.id === id);
    const models = uniqueModels(provider?.models);
    let model = form.verifier_model;
    if (id && models.length > 0 && !models.includes(model)) {
      model =
        provider?.default_model && models.includes(provider.default_model)
          ? provider.default_model
          : '';
    }
    setForm((current) => ({
      ...current,
      verifier_provider_profile_id: id,
      verifier_model: model,
    }));
    setFieldErrors((current) => {
      const next = {...current};
      delete next.verifier_provider_profile_id;
      delete next.verifier_model;
      return next;
    });
  }

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!settings || loading || saving) return;

    const errors = validateAutoVerifyDraft(
      form,
      researchModelOptions,
      verifierModelOptions,
    );
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      setSaveError('');
      return;
    }

    const patch = buildAutoVerifyPatch(settings, form);
    if (Object.keys(patch).length === 0) {
      toast({title: t('autoVerify.noChanges'), tone: 'info'});
      return;
    }

    setSaving(true);
    setSaveError('');
    try {
      const updated = await updateAutoVerifySettings(patch as AutoVerifySettingsInput);
      setSettings(updated);
      setForm(draftFromSettings(updated));
      setFieldErrors({});
      toast({title: t('autoVerify.saved'), tone: 'success'});
      setStatusTick((value) => value + 1);
    } catch (err) {
      const message = autoVerifyErrorText(err, t);
      setSaveError(message);
      toast({
        title: t('autoVerify.saveError'),
        description: message,
        tone: 'danger',
      });
    } finally {
      setSaving(false);
    }
  }

  async function handleRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running) return;
    const cveId = normalizeCveId(runCve);
    if (!cveId) {
      setRunNotice('');
      setRunError(t('autoVerify.errorInvalidCve'));
      return;
    }
    setRunning(true);
    setRunError('');
    setRunNotice('');
    try {
      const result = await startAutoVerifyResearch({cve_id: cveId});
      setRunCve(cveId);
      const summary = t('autoVerify.runQueuedDescription', {
        runId: result.run_id || 'N/A',
        cveId,
      });
      setRunNotice(summary);
      toast({
        title: t('autoVerify.runQueued'),
        description: summary,
        tone: 'success',
      });
      setStatusTick((value) => value + 1);
    } catch (err) {
      const message = autoVerifyErrorText(err, t);
      setRunError(message);
      toast({
        title: t('autoVerify.errorFailed'),
        description: message,
        tone: 'danger',
      });
    } finally {
      setRunning(false);
    }
  }

  async function handleBatch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (batchPending) return;
    const parsed = parseCveIdList(batchIds);
    const limit = parseBoundedInteger(batchLimit, 1, 50);
    if (limit === null) {
      setBatchError(t('autoVerify.batchLimitInvalid'));
      setBatchNotice('');
      return;
    }
    if (parsed.invalid.length > 0) {
      setBatchError(
        t('autoVerify.batchInvalidIds', {
          ids: parsed.invalid.slice(0, 5).join(', '),
        }),
      );
      setBatchNotice('');
      return;
    }
    const hints: string[] = [];
    if (parsed.overflow > 0) hints.push(t('autoVerify.batchCapped'));
    if (parsed.duplicates > 0) {
      hints.push(
        t('autoVerify.batchDuplicateCount', {count: parsed.duplicates}),
      );
    }
    setBatchPending(true);
    setBatchError('');
    setBatchNotice('');
    try {
      const input: {cve_ids?: string[]; limit?: number; force?: boolean} = {
        limit,
        force: batchForce,
      };
      if (parsed.ids.length > 0) input.cve_ids = parsed.ids;
      const result = await batchAutoVerify(input);
      const summary = t('autoVerify.batchQueuedDescription', {
        batchId: result.batch_id || 'N/A',
        enqueued: result.enqueued ?? 0,
        skipped: result.skipped ?? 0,
      });
      setBatchNotice([`${t('autoVerify.batchQueued')}: ${summary}`, ...hints].join(' '));
      toast({
        title: t('autoVerify.batchQueued'),
        description: summary,
        tone: 'success',
      });
      setStatusTick((value) => value + 1);
    } catch (err) {
      const message = autoVerifyErrorText(err, t);
      setBatchError(message);
      toast({
        title: t('autoVerify.batchFailed'),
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
      const result = nextPaused ? await pauseAutoVerify() : await resumeAutoVerify();
      const paused =
        typeof result.paused === 'boolean' ? result.paused : nextPaused;
      setSettings((current) => (current ? {...current, paused} : current));
      toast({
        title: paused
          ? t('autoVerify.pausedToast')
          : t('autoVerify.resumedToast'),
        tone: 'success',
      });
      setStatusTick((value) => value + 1);
    } catch (err) {
      const message = autoVerifyErrorText(err, t);
      setPauseError(message);
      toast({
        title: t('autoVerify.pauseFailed'),
        description: message,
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
          <p className={harness.marker}>{t('autoVerify.marker')}</p>
          <CardTitle as="h3">{t('autoVerify.title')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3" aria-busy="true">
          <p role="status" className="sr-only">
            {t('autoVerify.loading')}
          </p>
          <Skeleton className="h-12" />
          <Skeleton className="h-24" />
        </CardContent>
      </Card>
    );
  }

  if (!token) return <ApiUnavailable />;

  const verifiedAt = realTimestamp(settings?.updated_at);
  const counts = {
    verified_ai: pickCount(status, settings, 'verified_ai'),
    verified_operator: pickCount(status, settings, 'verified_operator'),
    derived: pickCount(status, settings, 'derived'),
    rejected: pickCount(status, settings, 'rejected'),
    inconclusive: pickCount(status, settings, 'inconclusive'),
    needs_review: pickCount(status, settings, 'needs_review'),
    pending: pickCount(status, settings, 'pending'),
    queue_active: pickCount(status, settings, 'queue_active'),
  };
  const lastRunAt = realTimestamp(
    status?.last_run_at ||
      settings?.last_run_at ||
      status?.last_verification?.completed_at ||
      status?.last_research?.completed_at,
  );
  const fieldError = (id: string, message?: string) =>
    message ? (
      <p id={id} role="alert" className="text-xs text-danger">
        {message}
      </p>
    ) : null;
  const statusLabels = {
    verified_ai: t('autoVerify.statusVerifiedAI'),
    verified_operator: t('autoVerify.statusVerifiedOperator'),
    derived: t('autoVerify.statusDerived'),
    rejected: t('autoVerify.statusRejected'),
    inconclusive: t('autoVerify.statusInconclusive'),
    needs_review: t('autoVerify.statusNeedsReview'),
    pending: t('autoVerify.statusPending'),
    queue_active: t('autoVerify.statusQueue'),
  } as const;
  const statusKeys: Array<keyof typeof statusLabels> = [
    'verified_ai',
    'verified_operator',
    'derived',
    'rejected',
    'inconclusive',
    'needs_review',
    'pending',
    'queue_active',
  ];

  return (
    <Card data-testid="auto-verify-settings-card">
      <CardHeader>
        <p className={harness.marker}>{t('autoVerify.marker')}</p>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle as="h3">{t('autoVerify.title')}</CardTitle>
          {settings ? (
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
                ? t('autoVerify.statusPaused')
                : settings.enabled
                  ? t('autoVerify.statusActive')
                  : t('autoVerify.statusDisabled')}
            </Badge>
          ) : null}
        </div>
        <p className="text-xs text-muted">{t('autoVerify.hint')}</p>
        {settings && verifiedAt ? (
          <p className="text-xs text-muted">
            {t('autoVerify.updatedMeta', {
              time: formatDateTimeLocal(verifiedAt, locale),
              actor: settings.updated_by || 'N/A',
            })}
          </p>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-5">
        {loadError ? (
          <ErrorState
            title={t('autoVerify.loadErrorTitle')}
            message={loadError}
            onRetry={() => setRetryTick((value) => value + 1)}
            retryLabel={t('autoVerify.retry')}
          />
        ) : loading || !loaded || !settings ? (
          <div className="space-y-3" aria-busy="true">
            <p role="status" className="sr-only">
              {t('autoVerify.loading')}
            </p>
            <Skeleton className="h-12" />
            <Skeleton className="h-24" />
          </div>
        ) : (
          <>
            {providers.length === 0 && !providerError ? (
              <div
                role="note"
                data-testid="auto-verify-no-provider"
                className="flex flex-col gap-3 rounded-card border border-warning/40 bg-warning/10 px-4 py-3 text-sm text-text sm:flex-row sm:items-center sm:justify-between"
              >
                <span>{t('autoVerify.providerEmpty')}</span>
                <Link
                  href="/providers"
                  className="inline-flex shrink-0 items-center whitespace-nowrap border border-border bg-surface-2 px-3 py-2 text-xs uppercase tracking-wide text-text hover:bg-surface"
                >
                  {t('autoVerify.providerSetupLink')}
                </Link>
              </div>
            ) : null}
            <form onSubmit={handleSave} className="space-y-4" noValidate>
              <p className="text-xs text-muted">{t('autoVerify.simpleHint')}</p>

              <div className="flex items-start gap-2">
                <input
                  id="auto-verify-enabled"
                  type="checkbox"
                  className="mt-0.5 h-4 w-4"
                  checked={form.enabled}
                  disabled={saving}
                  onChange={(event) =>
                    updateField('enabled', event.target.checked)
                  }
                />
                <div className="space-y-1">
                  <label
                    htmlFor="auto-verify-enabled"
                    className="text-sm font-medium text-text"
                  >
                    {t('autoVerify.enabled')}
                  </label>
                  <p className="text-xs text-muted">
                    {t('autoVerify.enabledHint')}
                  </p>
                  <p className="text-xs text-muted">
                    {t('autoVerify.defaultsHint')}
                  </p>
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1">
                  <label
                    htmlFor="auto-verify-research-provider"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('autoVerify.researchProviderLabel')}
                  </label>
                  <Select
                    id="auto-verify-research-provider"
                    value={form.research_provider_profile_id}
                    disabled={saving}
                    aria-invalid={Boolean(fieldErrors.research_provider_profile_id)}
                    aria-describedby="auto-verify-research-provider-hint"
                    onChange={(event) =>
                      handleResearchProviderChange(event.target.value)
                    }
                  >
                    <option value="">{t('autoVerify.providerPlaceholder')}</option>
                    {providers.map((provider) => (
                      <option key={provider.id} value={provider.id}>
                        {provider.name || t('autoVerify.providerUnnamed')}
                      </option>
                    ))}
                    {!providerIsKnown(
                      form.research_provider_profile_id,
                      settings.research_provider_name || '',
                    ) && form.research_provider_profile_id ? (
                      <option value={form.research_provider_profile_id}>
                        {settings.research_provider_name ||
                          t('autoVerify.providerUnnamed')}
                      </option>
                    ) : null}
                  </Select>
                  <p
                    id="auto-verify-research-provider-hint"
                    className="text-xs text-muted"
                  >
                    {t('autoVerify.providerHint')}
                  </p>
                  {providerError ? (
                    <p role="alert" className="text-xs text-danger">
                      {providerError}
                    </p>
                  ) : null}
                  {fieldError(
                    'auto-verify-research-provider-error',
                    fieldErrors.research_provider_profile_id
                      ? t(fieldErrors.research_provider_profile_id)
                      : undefined,
                  )}
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="auto-verify-research-model"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('autoVerify.researchModelLabel')}
                  </label>
                  {researchModelOptions.length > 0 ? (
                    <Select
                      id="auto-verify-research-model"
                      value={form.research_model}
                      disabled={saving}
                      aria-invalid={Boolean(fieldErrors.research_model)}
                      aria-describedby="auto-verify-research-model-hint"
                      onChange={(event) =>
                        updateField('research_model', event.target.value)
                      }
                    >
                      <option value="">{t('autoVerify.modelPlaceholder')}</option>
                      {researchModelOptions.map((model) => (
                        <option key={model} value={model}>
                          {model}
                        </option>
                      ))}
                      {form.research_model &&
                      !researchModelOptions.includes(form.research_model) ? (
                        <option value={form.research_model}>
                          {t('autoVerify.modelCurrent', {model: form.research_model})}
                        </option>
                      ) : null}
                    </Select>
                  ) : (
                    <Input
                      id="auto-verify-research-model"
                      value={form.research_model}
                      disabled={saving}
                      aria-invalid={Boolean(fieldErrors.research_model)}
                      aria-describedby="auto-verify-research-model-hint"
                      onChange={(event) =>
                        updateField('research_model', event.target.value)
                      }
                    />
                  )}
                  <p
                    id="auto-verify-research-model-hint"
                    className="text-xs text-muted"
                  >
                    {t('autoVerify.modelHint')}
                  </p>
                  {fieldError(
                    'auto-verify-research-model-error',
                    fieldErrors.research_model
                      ? t(fieldErrors.research_model)
                      : undefined,
                  )}
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="auto-verify-verifier-provider"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('autoVerify.verifierProviderLabel')}
                  </label>
                  <Select
                    id="auto-verify-verifier-provider"
                    value={form.verifier_provider_profile_id}
                    disabled={saving}
                    aria-invalid={Boolean(fieldErrors.verifier_provider_profile_id)}
                    aria-describedby="auto-verify-verifier-provider-hint"
                    onChange={(event) =>
                      handleVerifierProviderChange(event.target.value)
                    }
                  >
                    <option value="">{t('autoVerify.sameAsResearch')}</option>
                    {providers.map((provider) => (
                      <option key={provider.id} value={provider.id}>
                        {provider.name || t('autoVerify.providerUnnamed')}
                      </option>
                    ))}
                    {!providerIsKnown(
                      form.verifier_provider_profile_id,
                      settings.verifier_provider_name || '',
                    ) && form.verifier_provider_profile_id ? (
                      <option value={form.verifier_provider_profile_id}>
                        {settings.verifier_provider_name ||
                          t('autoVerify.providerUnnamed')}
                      </option>
                    ) : null}
                  </Select>
                  <p
                    id="auto-verify-verifier-provider-hint"
                    className="text-xs text-muted"
                  >
                    {t('autoVerify.providerHint')}
                  </p>
                  {fieldError(
                    'auto-verify-verifier-provider-error',
                    fieldErrors.verifier_provider_profile_id
                      ? t(fieldErrors.verifier_provider_profile_id)
                      : undefined,
                  )}
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="auto-verify-verifier-model"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('autoVerify.verifierModelLabel')}
                  </label>
                  {verifierModelOptions.length > 0 ? (
                    <Select
                      id="auto-verify-verifier-model"
                      value={form.verifier_model}
                      disabled={saving}
                      aria-invalid={Boolean(fieldErrors.verifier_model)}
                      aria-describedby="auto-verify-verifier-model-hint"
                      onChange={(event) =>
                        updateField('verifier_model', event.target.value)
                      }
                    >
                      <option value="">{t('autoVerify.sameAsResearch')}</option>
                      {verifierModelOptions.map((model) => (
                        <option key={model} value={model}>
                          {model}
                        </option>
                      ))}
                      {form.verifier_model &&
                      !verifierModelOptions.includes(form.verifier_model) ? (
                        <option value={form.verifier_model}>
                          {t('autoVerify.modelCurrent', {model: form.verifier_model})}
                        </option>
                      ) : null}
                    </Select>
                  ) : (
                    <Input
                      id="auto-verify-verifier-model"
                      value={form.verifier_model}
                      placeholder={t('autoVerify.sameAsResearch')}
                      disabled={saving}
                      aria-invalid={Boolean(fieldErrors.verifier_model)}
                      aria-describedby="auto-verify-verifier-model-hint"
                      onChange={(event) =>
                        updateField('verifier_model', event.target.value)
                      }
                    />
                  )}
                  <p
                    id="auto-verify-verifier-model-hint"
                    className="text-xs text-muted"
                  >
                    {t('autoVerify.modelHint')}
                  </p>
                  {fieldError(
                    'auto-verify-verifier-model-error',
                    fieldErrors.verifier_model
                      ? t(fieldErrors.verifier_model)
                      : undefined,
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <Button
                  type="submit"
                  loading={saving}
                  disabled={loading || saving}
                >
                  {saving ? t('autoVerify.saving') : t('autoVerify.save')}
                </Button>
                {saveError ? (
                  <p role="alert" className="text-sm text-danger">
                    {saveError}
                  </p>
                ) : null}
              </div>
            </form>

            <section aria-labelledby="auto-verify-run-heading" className="space-y-2">
              <h3 id="auto-verify-run-heading" className={harness.marker}>
                {t('autoVerify.runTitle')}
              </h3>
              <p className="text-xs text-muted">{t('autoVerify.runHint')}</p>
              <form
                onSubmit={handleRun}
                className="flex flex-col gap-2 sm:flex-row sm:items-end"
                noValidate
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <label
                    htmlFor="auto-verify-run-cve"
                    className={`block ${harness.microLabel}`}
                  >
                    {t('autoVerify.runCveLabel')}
                  </label>
                  <Input
                    id="auto-verify-run-cve"
                    value={runCve}
                    placeholder={t('autoVerify.runCvePlaceholder')}
                    aria-invalid={Boolean(runError)}
                    onChange={(event) => {
                      setRunCve(event.target.value);
                      if (runError) setRunError('');
                    }}
                  />
                </div>
                <Button type="submit" loading={running} disabled={running}>
                  {running ? t('autoVerify.running') : t('autoVerify.runNow')}
                </Button>
              </form>
              {runError ? (
                <p role="alert" className="text-sm text-danger">
                  {runError}
                </p>
              ) : null}
              {runNotice ? (
                <p role="status" className={harness.notice}>
                  {runNotice}
                </p>
              ) : null}
            </section>

            <section aria-labelledby="auto-verify-status-heading" className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 id="auto-verify-status-heading" className={harness.marker}>
                  {t('autoVerify.statusTitle')}
                </h3>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setStatusTick((value) => value + 1)}
                  disabled={statusLoading}
                >
                  {statusLoading
                    ? t('autoVerify.statusLoading')
                    : t('autoVerify.statusRefresh')}
                </Button>
              </div>
              {statusError ? (
                <div className="space-y-2">
                  <p role="alert" className="text-sm text-danger">
                    {statusError}
                  </p>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setStatusTick((value) => value + 1)}
                  >
                    {t('autoVerify.statusRetry')}
                  </Button>
                </div>
              ) : null}
              <div
                data-testid="auto-verify-status-line"
                className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted"
              >
                {statusKeys.map((key) => (
                  <span key={key} className="inline-flex items-center gap-1">
                    <Badge tone={statusTone(key)}>{statusLabels[key]}</Badge>
                    <span className={harness.data}>
                      {formatNumber(counts[key], locale)}
                    </span>
                  </span>
                ))}
              </div>
              <p className="text-xs text-muted">
                {lastRunAt
                  ? t('autoVerify.statusLastRun', {
                      time: formatDateTimeLocal(lastRunAt, locale),
                    })
                  : t('autoVerify.statusNeverRun')}
              </p>
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <Link
                  href="/settings/cve-research"
                  className="underline underline-offset-2"
                >
                  {t('autoVerify.settingsLink')}
                </Link>
                <Link href="/providers" className="underline underline-offset-2">
                  {t('autoVerify.providerSetupLink')}
                </Link>
              </div>
            </section>

            <details>
              <summary>{t('autoVerify.advancedSummary')}</summary>
              <div className="space-y-5 p-3">
                <p className="text-xs text-muted">
                  {t('autoVerify.advancedHint')}
                </p>

                <form onSubmit={handleSave} className="space-y-4" noValidate>
                  <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                    <div className="space-y-1 sm:col-span-2 lg:col-span-3">
                      <label className="flex items-start gap-2 text-sm text-text">
                        <input
                          id="auto-verify-auto-promote"
                          type="checkbox"
                          className="mt-0.5 h-4 w-4"
                          checked={form.auto_promote}
                          disabled={saving}
                          onChange={(event) =>
                            updateField('auto_promote', event.target.checked)
                          }
                        />
                        <span>
                          <span className="block font-medium">
                            {t('autoVerify.autoPromote')}
                          </span>
                          <span className="block text-xs text-muted">
                            {t('autoVerify.autoPromoteHint')}
                          </span>
                        </span>
                      </label>
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-max-output"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.maxOutputTokens')}
                      </label>
                      <Input
                        id="auto-verify-max-output"
                        type="number"
                        min={1024}
                        max={32768}
                        value={form.max_output_tokens}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_output_tokens)}
                        aria-describedby="auto-verify-max-output-hint"
                        onChange={(event) =>
                          updateField('max_output_tokens', event.target.value)
                        }
                      />
                      <p id="auto-verify-max-output-hint" className="text-xs text-muted">
                        {t('autoVerify.maxOutputTokensHint')}
                      </p>
                      {fieldError(
                        'auto-verify-max-output-error',
                        fieldErrors.max_output_tokens
                          ? t(fieldErrors.max_output_tokens)
                          : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-token-budget"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.tokenBudget')}
                      </label>
                      <Input
                        id="auto-verify-token-budget"
                        type="number"
                        min={0}
                        value={form.token_budget_per_run}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.token_budget_per_run)}
                        aria-describedby="auto-verify-token-budget-hint"
                        onChange={(event) =>
                          updateField('token_budget_per_run', event.target.value)
                        }
                      />
                      <p id="auto-verify-token-budget-hint" className="text-xs text-muted">
                        {t('autoVerify.tokenBudgetHint')}
                      </p>
                      {fieldError(
                        'auto-verify-token-budget-error',
                        fieldErrors.token_budget_per_run
                          ? t(fieldErrors.token_budget_per_run)
                          : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-max-backlog"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.maxBacklog')}
                      </label>
                      <Input
                        id="auto-verify-max-backlog"
                        type="number"
                        min={1}
                        max={500}
                        value={form.max_backlog}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_backlog)}
                        aria-describedby="auto-verify-max-backlog-hint"
                        onChange={(event) =>
                          updateField('max_backlog', event.target.value)
                        }
                      />
                      <p id="auto-verify-max-backlog-hint" className="text-xs text-muted">
                        {t('autoVerify.maxBacklogHint')}
                      </p>
                      {fieldError(
                        'auto-verify-max-backlog-error',
                        fieldErrors.max_backlog ? t(fieldErrors.max_backlog) : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-batch-size"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.batchSize')}
                      </label>
                      <Input
                        id="auto-verify-batch-size"
                        type="number"
                        min={1}
                        max={50}
                        value={form.batch_size}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.batch_size)}
                        aria-describedby="auto-verify-batch-size-hint"
                        onChange={(event) =>
                          updateField('batch_size', event.target.value)
                        }
                      />
                      <p id="auto-verify-batch-size-hint" className="text-xs text-muted">
                        {t('autoVerify.batchSizeHint')}
                      </p>
                      {fieldError(
                        'auto-verify-batch-size-error',
                        fieldErrors.batch_size ? t(fieldErrors.batch_size) : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-max-attempts"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.maxAttempts')}
                      </label>
                      <Input
                        id="auto-verify-max-attempts"
                        type="number"
                        min={1}
                        max={5}
                        value={form.max_attempts}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_attempts)}
                        aria-describedby="auto-verify-max-attempts-hint"
                        onChange={(event) =>
                          updateField('max_attempts', event.target.value)
                        }
                      />
                      <p id="auto-verify-max-attempts-hint" className="text-xs text-muted">
                        {t('autoVerify.maxAttemptsHint')}
                      </p>
                      {fieldError(
                        'auto-verify-max-attempts-error',
                        fieldErrors.max_attempts ? t(fieldErrors.max_attempts) : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-min-confidence"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.minConfidence')}
                      </label>
                      <Input
                        id="auto-verify-min-confidence"
                        type="number"
                        min={0}
                        max={1}
                        step={0.01}
                        value={form.min_verifier_confidence}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.min_verifier_confidence)}
                        aria-describedby="auto-verify-min-confidence-hint"
                        onChange={(event) =>
                          updateField('min_verifier_confidence', event.target.value)
                        }
                      />
                      <p id="auto-verify-min-confidence-hint" className="text-xs text-muted">
                        {t('autoVerify.minConfidenceHint')}
                      </p>
                      {fieldError(
                        'auto-verify-min-confidence-error',
                        fieldErrors.min_verifier_confidence
                          ? t(fieldErrors.min_verifier_confidence)
                          : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-min-score"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.minScore')}
                      </label>
                      <Input
                        id="auto-verify-min-score"
                        type="number"
                        min={0}
                        max={1}
                        step={0.01}
                        value={form.min_verifier_score}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.min_verifier_score)}
                        aria-describedby="auto-verify-min-score-hint"
                        onChange={(event) =>
                          updateField('min_verifier_score', event.target.value)
                        }
                      />
                      <p id="auto-verify-min-score-hint" className="text-xs text-muted">
                        {t('autoVerify.minScoreHint')}
                      </p>
                      {fieldError(
                        'auto-verify-min-score-error',
                        fieldErrors.min_verifier_score
                          ? t(fieldErrors.min_verifier_score)
                          : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-max-unsupported"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.maxUnsupported')}
                      </label>
                      <Input
                        id="auto-verify-max-unsupported"
                        type="number"
                        min={0}
                        max={20}
                        value={form.max_unsupported_claims}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_unsupported_claims)}
                        aria-describedby="auto-verify-max-unsupported-hint"
                        onChange={(event) =>
                          updateField('max_unsupported_claims', event.target.value)
                        }
                      />
                      <p id="auto-verify-max-unsupported-hint" className="text-xs text-muted">
                        {t('autoVerify.maxUnsupportedHint')}
                      </p>
                      {fieldError(
                        'auto-verify-max-unsupported-error',
                        fieldErrors.max_unsupported_claims
                          ? t(fieldErrors.max_unsupported_claims)
                          : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-max-contradictions"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.maxContradictions')}
                      </label>
                      <Input
                        id="auto-verify-max-contradictions"
                        type="number"
                        min={0}
                        max={20}
                        value={form.max_contradictions}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.max_contradictions)}
                        aria-describedby="auto-verify-max-contradictions-hint"
                        onChange={(event) =>
                          updateField('max_contradictions', event.target.value)
                        }
                      />
                      <p id="auto-verify-max-contradictions-hint" className="text-xs text-muted">
                        {t('autoVerify.maxContradictionsHint')}
                      </p>
                      {fieldError(
                        'auto-verify-max-contradictions-error',
                        fieldErrors.max_contradictions
                          ? t(fieldErrors.max_contradictions)
                          : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-independence"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.independence')}
                      </label>
                      <Select
                        id="auto-verify-independence"
                        value={form.verifier_independence_required}
                        disabled={saving}
                        aria-invalid={Boolean(
                          fieldErrors.verifier_independence_required,
                        )}
                        aria-describedby="auto-verify-independence-hint"
                        onChange={(event) =>
                          updateField(
                            'verifier_independence_required',
                            event.target.value,
                          )
                        }
                      >
                        {INDEPENDENCE_OPTIONS.map((option) => (
                          <option key={option.value} value={option.value}>
                            {t(option.labelKey)}
                          </option>
                        ))}
                      </Select>
                      <p id="auto-verify-independence-hint" className="text-xs text-muted">
                        {t('autoVerify.independenceHint')}
                      </p>
                      {fieldError(
                        'auto-verify-independence-error',
                        fieldErrors.verifier_independence_required
                          ? t(fieldErrors.verifier_independence_required)
                          : undefined,
                      )}
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-evidence-ttl"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.evidenceTtl')}
                      </label>
                      <Input
                        id="auto-verify-evidence-ttl"
                        type="number"
                        min={1}
                        max={720}
                        value={form.evidence_ttl_hours}
                        disabled={saving}
                        aria-invalid={Boolean(fieldErrors.evidence_ttl_hours)}
                        aria-describedby="auto-verify-evidence-ttl-hint"
                        onChange={(event) =>
                          updateField('evidence_ttl_hours', event.target.value)
                        }
                      />
                      <p id="auto-verify-evidence-ttl-hint" className="text-xs text-muted">
                        {t('autoVerify.evidenceTtlHint')}
                      </p>
                      {fieldError(
                        'auto-verify-evidence-ttl-error',
                        fieldErrors.evidence_ttl_hours
                          ? t(fieldErrors.evidence_ttl_hours)
                          : undefined,
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-3">
                    <Button
                      type="submit"
                      loading={saving}
                      disabled={loading || saving}
                    >
                      {saving ? t('autoVerify.saving') : t('autoVerify.save')}
                    </Button>
                    <p className="text-xs text-muted">
                      {t('autoVerify.advancedSaveHint')}
                    </p>
                  </div>
                </form>

                <section
                  aria-labelledby="auto-verify-batch-heading"
                  className="space-y-3"
                >
                  <h3 id="auto-verify-batch-heading" className={harness.marker}>
                    {t('autoVerify.batchTitle')}
                  </h3>
                  <p className="text-xs text-muted">{t('autoVerify.batchHint')}</p>
                  <form onSubmit={handleBatch} className="space-y-3" noValidate>
                    <div className="space-y-1">
                      <label
                        htmlFor="auto-verify-batch-ids"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('autoVerify.batchIdsLabel')}
                      </label>
                      <Textarea
                        id="auto-verify-batch-ids"
                        rows={4}
                        value={batchIds}
                        placeholder={t('autoVerify.batchIdsPlaceholder')}
                        onChange={(event) => {
                          setBatchIds(event.target.value);
                          if (batchError) setBatchError('');
                        }}
                      />
                    </div>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label
                          htmlFor="auto-verify-batch-limit"
                          className={`block ${harness.microLabel}`}
                        >
                          {t('autoVerify.batchLimit')}
                        </label>
                        <Input
                          id="auto-verify-batch-limit"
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
                          {t('autoVerify.batchLimitHint')}
                        </p>
                      </div>
                      <div className="flex items-start gap-2 sm:pt-6">
                        <input
                          id="auto-verify-batch-force"
                          type="checkbox"
                          className="mt-0.5 h-4 w-4"
                          checked={batchForce}
                          onChange={(event) => setBatchForce(event.target.checked)}
                        />
                        <label
                          htmlFor="auto-verify-batch-force"
                          className="text-sm text-text"
                        >
                          {t('autoVerify.batchForce')}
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
                        ? t('autoVerify.batchRunning')
                        : t('autoVerify.batchRun')}
                    </Button>
                  </form>
                </section>

                <section
                  aria-labelledby="auto-verify-pause-heading"
                  className="space-y-2"
                >
                  <h3 id="auto-verify-pause-heading" className={harness.marker}>
                    {t('autoVerify.pauseTitle')}
                  </h3>
                  <p className="text-xs text-muted">{t('autoVerify.pauseHint')}</p>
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
                          ? t('autoVerify.resuming')
                          : t('autoVerify.pausing')
                        : settings.paused
                          ? t('autoVerify.resume')
                          : t('autoVerify.pause')}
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
                        ? t('autoVerify.statusPaused')
                        : settings.enabled
                          ? t('autoVerify.statusActive')
                          : t('autoVerify.statusDisabled')}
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
