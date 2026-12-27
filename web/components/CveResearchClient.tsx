'use client';

import {useEffect, useId, useRef, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Input,
  Modal,
  Select,
  Skeleton,
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import SecretField from '@/components/ui/SecretField';
import CveAutoVerifySettingsCard from '@/components/CveAutoVerifySettingsCard';
import DistillerSettingsCard from '@/components/DistillerSettingsCard';
import {useUiMode} from '@/components/use-ui-mode';
import {
  createIntelProvider,
  deleteIntelProvider,
  getCuratorSettings,
  getCuratorStatus,
  getIntelSettings,
  runCurator,
  testIntelProvider,
  updateCuratorSettings,
  updateIntelProvider,
  updateIntelSettings,
} from '@/lib/api';
import {ApiError} from '@/lib/apiErrors.mjs';
import {scanAvailability, scanErrorKey} from '@/lib/cveUiSimple.mjs';
import {parseCuratorRoutingText} from '@/lib/curator.mjs';
import {serverInputValue} from '@/lib/settingsDisplay.mjs';
import {formatDateTimeLocal, formatNumber} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import harness from '@/lib/cveHarness';
import type {
  CuratorSettings,
  CuratorSettingsInput,
  CuratorStatus,
  IntelProvider,
  IntelProviderInput,
  IntelSettings,
  IntelSettingsInput,
} from '@/lib/types';

const SOURCE_OPTIONS = [
  {value: 'nvd', labelKey: 'sourceNvd'},
  {value: 'cvelistv5', labelKey: 'sourceCveList'},
  {value: 'osv', labelKey: 'sourceOsv'},
  {value: 'github_advisory', labelKey: 'sourceGithub'},
  {value: 'kev', labelKey: 'sourceKev'},
  {value: 'epss', labelKey: 'sourceEpss'},
  {value: 'exploitdb', labelKey: 'sourceExploitdb'},
] as const;

const CURATOR_SOURCE_OPTIONS = [
  {value: 'nvd', labelKey: 'curatorSourceNvd'},
  {value: 'nvd_published', labelKey: 'curatorSourceNvdPublished'},
  {value: 'nvd_modified', labelKey: 'curatorSourceNvdModified'},
  {value: 'cve_list', labelKey: 'curatorSourceCveList'},
  {value: 'osv', labelKey: 'curatorSourceOsv'},
  {value: 'ghsa', labelKey: 'curatorSourceGhsa'},
  {value: 'kev', labelKey: 'curatorSourceKev'},
] as const;

const PROVIDER_KINDS = [
  'nvd',
  'osv',
  'github',
  'kev',
  'epss',
  'exploitdb',
  'search:brave',
  'search:tavily',
  'search:serper',
  'search:searxng',
  'crtsh',
  'urlscan',
  'shodan',
  'censys',
  'securitytrails',
] as const;

const KIND_LABEL_KEYS: Record<string, string> = {
  nvd: 'kindNvd',
  osv: 'kindOsv',
  github: 'kindGithub',
  kev: 'kindKev',
  epss: 'kindEpss',
  exploitdb: 'kindExploitdb',
  'search:brave': 'kindSearchBrave',
  'search:tavily': 'kindSearchTavily',
  'search:serper': 'kindSearchSerper',
  'search:searxng': 'kindSearchSearxng',
  crtsh: 'kindCrtsh',
  urlscan: 'kindUrlscan',
  shodan: 'kindShodan',
  censys: 'kindCensys',
  securitytrails: 'kindSecuritytrails',
};

const OSINT_KINDS: readonly string[] = ['crtsh', 'urlscan', 'shodan', 'censys', 'securitytrails'];

const DEFAULT_BASE_URLS: Record<string, string> = {
  nvd: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
  osv: 'https://api.osv.dev',
  github: 'https://api.github.com',
  kev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  epss: 'https://api.first.org/data/v1/epss',
  exploitdb: 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv',
  'search:brave': 'https://api.search.brave.com',
  'search:tavily': 'https://api.tavily.com',
  'search:serper': 'https://google.serper.dev',
  crtsh: 'https://crt.sh',
  urlscan: 'https://urlscan.io',
  shodan: 'https://api.shodan.io',
  censys: 'https://search.censys.io',
  securitytrails: 'https://api.securitytrails.com',
};

const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

type SettingsForm = {
  enabled_sources: string[];
  cache_ttl_sec: string;
  fresh_since_days: string;
  watch_interval_hours: string;
  default_quota_per_minute: string;
  auto_web_research: boolean;
  allowlistText: string;
};

const EMPTY_SETTINGS_FORM: SettingsForm = {
  enabled_sources: SOURCE_OPTIONS.map((option) => option.value),
  cache_ttl_sec: '3600',
  fresh_since_days: '7',
  watch_interval_hours: '24',
  default_quota_per_minute: '30',
  auto_web_research: false,
  allowlistText: '',
};

type CuratorForm = {
  enabled: boolean;
  interval_minutes: string;
  initial_backfill_days: string;
  pending_recheck_days: string;
  max_items_per_run: string;
  token_budget_per_run: string;
  modelRoutingText: string;
  enabled_sources: string[];
};

const EMPTY_CURATOR_FORM: CuratorForm = {
  enabled: false,
  interval_minutes: '360',
  initial_backfill_days: '30',
  pending_recheck_days: '30',
  max_items_per_run: '100',
  token_budget_per_run: '200000',
  modelRoutingText: '{}',
  enabled_sources: [],
};

function curatorSettingsToForm(settings: CuratorSettings): CuratorForm {
  const sources = Array.isArray(settings.enabled_sources)
    ? settings.enabled_sources.filter((value) =>
        CURATOR_SOURCE_OPTIONS.some((option) => option.value === value),
      )
    : [];
  const routing = settings.model_routing ?? settings.model_routing_json ?? {};
  let routingText = '{}';
  try {
    routingText = JSON.stringify(
      routing && typeof routing === 'object' && !Array.isArray(routing) ? routing : {},
      null,
      2,
    );
  } catch {
    routingText = '{}';
  }
  return {
    enabled: Boolean(settings.enabled),
    interval_minutes: serverInputValue(settings.interval_minutes),
    initial_backfill_days: serverInputValue(settings.initial_backfill_days),
    pending_recheck_days: serverInputValue(settings.pending_recheck_days),
    max_items_per_run: serverInputValue(settings.max_items_per_run),
    token_budget_per_run: serverInputValue(settings.token_budget_per_run),
    modelRoutingText: routingText,
    enabled_sources: sources,
  };
}

type ProviderFormValues = {
  kind: string;
  name: string;
  base_url: string;
  api_key: string;
  enabled: boolean;
};

type ProviderFieldErrors = Partial<Record<'kind' | 'name' | 'base_url', string>>;

type ProviderTestState = {
  ok: boolean;
  text: string;
};

function settingsToForm(settings: IntelSettings): SettingsForm {
  const sources = Array.isArray(settings.enabled_sources)
    ? settings.enabled_sources.filter((value) =>
        SOURCE_OPTIONS.some((option) => option.value === value),
      )
    : [];
  return {
    enabled_sources: sources,
    cache_ttl_sec: serverInputValue(settings.cache_ttl_sec),
    fresh_since_days: serverInputValue(settings.fresh_since_days),
    watch_interval_hours: serverInputValue(settings.watch_interval_hours),
    default_quota_per_minute: serverInputValue(settings.default_quota_per_minute),
    auto_web_research: Boolean(settings.auto_web_research),
    allowlistText: Array.isArray(settings.research_allowlist)
      ? settings.research_allowlist.join('\n')
      : '',
  };
}

function parseWholeNumber(value: string): number | null {
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function parseInRange(value: string, min: number, max: number): number | null {
  const parsed = parseWholeNumber(value);
  if (parsed === null || parsed < min || parsed > max) return null;
  return parsed;
}

function parseAllowlistText(text: string): string[] | null {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of text.split(/[\n,]+/)) {
    let entry = part.trim().toLowerCase();
    if (entry === '') continue;
    if (entry.includes('://') || /[/?#@\\\s]/.test(entry)) return null;
    entry = entry.replace(/^\*\./, '').replace(/\.$/, '');
    if (entry === '' || entry === '*' || entry.length > 253) return null;
    if (entry.includes(':') || !HOSTNAME_RE.test(entry)) return null;
    if (seen.has(entry)) continue;
    seen.add(entry);
    out.push(entry);
  }
  return out;
}

function isValidHttpsUrl(value: string): boolean {
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.hostname === '') return false;
    if (url.username !== '' || url.password !== '') return false;
    if (url.search !== '' || url.hash !== '') return false;
    return true;
  } catch {
    return false;
  }
}

function kindLabel(kind: string, t: (key: string) => string): string {
  const key = KIND_LABEL_KEYS[kind];
  return key ? t(key) : kind;
}

const CURATOR_RUN_STATUS_KEYS: Record<string, string> = {
  queued: 'curatorRunStatusQueued',
  running: 'curatorRunStatusRunning',
  paused: 'curatorRunStatusPaused',
  completed: 'curatorRunStatusCompleted',
  failed: 'curatorRunStatusFailed',
  stopped: 'curatorRunStatusStopped',
};

function curatorRunStatusLabel(status: string, t: (key: string) => string): string {
  const key = CURATOR_RUN_STATUS_KEYS[status];
  return key ? t(key) : status;
}

function ProviderModal({
  open,
  mode,
  initial,
  submitting,
  serverError,
  onClose,
  onSubmit,
}: {
  open: boolean;
  mode: 'create' | 'edit';
  initial: IntelProvider | null;
  submitting: boolean;
  serverError: string;
  onClose: () => void;
  onSubmit: (input: IntelProviderInput) => void;
}) {
  const t = useTranslations('CveResearch');
  const baseId = useId();
  const formId = `${baseId}-provider-form`;
  const nameInputRef = useRef<HTMLInputElement>(null);
  const [form, setForm] = useState<ProviderFormValues>({
    kind: 'nvd',
    name: '',
    base_url: '',
    api_key: '',
    enabled: true,
  });
  const [errors, setErrors] = useState<ProviderFieldErrors>({});

  useEffect(() => {
    if (!open) {
      setForm({kind: 'nvd', name: '', base_url: '', api_key: '', enabled: true});
      setErrors({});
      return;
    }
    if (mode === 'edit' && initial) {
      setForm({
        kind: PROVIDER_KINDS.includes(initial.kind as (typeof PROVIDER_KINDS)[number])
          ? initial.kind
          : 'nvd',
        name: initial.name ?? '',
        base_url: initial.base_url ?? '',
        api_key: '',
        enabled: Boolean(initial.enabled),
      });
    } else {
      setForm({kind: 'nvd', name: '', base_url: '', api_key: '', enabled: true});
    }
    setErrors({});
  }, [open, mode, initial]);

  function updateField(field: 'kind' | 'name' | 'base_url' | 'api_key', value: string) {
    setForm((current) => ({...current, [field]: value}));
    setErrors((current) => {
      if (field === 'api_key' || !current[field]) return current;
      const next = {...current};
      delete next[field];
      return next;
    });
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextErrors: ProviderFieldErrors = {};
    const kind = form.kind.trim();
    const name = form.name.trim();
    const baseUrl = form.base_url.trim();
    if (!PROVIDER_KINDS.includes(kind as (typeof PROVIDER_KINDS)[number])) {
      nextErrors.kind = t('validationKind');
    }
    if (name.length > 120) nextErrors.name = t('validationName');
    if (baseUrl === '') {
      if (kind === 'search:searxng') nextErrors.base_url = t('validationSearxBaseUrl');
    } else if (!isValidHttpsUrl(baseUrl)) {
      nextErrors.base_url = t('validationBaseUrl');
    }
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;
    const input: IntelProviderInput = {
      kind,
      base_url: baseUrl,
      enabled: form.enabled,
    };
    if (name !== '') input.name = name;
    const apiKey = form.api_key.trim();
    if (apiKey !== '') input.api_key = apiKey;
    onSubmit(input);
  }

  const fieldError = (id: string, message?: string) =>
    message ? (
      <p id={id} className="text-xs text-danger">
        {message}
      </p>
    ) : null;

  const initialKeySet = mode === 'edit' && Boolean(initial?.api_key_set);
  const initialHeaders =
    mode === 'edit' && Array.isArray(initial?.extra_header_names) && initial.extra_header_names.length > 0
      ? initial.extra_header_names.join(', ')
      : '';

  return (
    <Modal
      open={open}
      onClose={submitting ? () => undefined : onClose}
      title={mode === 'create' ? t('createProviderTitle') : t('editProviderTitle')}
      description={t('providerFormHint')}
      closeLabel={t('close')}
      size="lg"
      initialFocusRef={nameInputRef}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={submitting}>
            {t('cancel')}
          </Button>
          <Button type="submit" form={formId} loading={submitting}>
            {mode === 'create' ? t('createProvider') : t('saveProvider')}
          </Button>
        </>
      }
    >
      <form id={formId} className="space-y-4" onSubmit={handleSubmit} noValidate>
        {serverError ? (
          <div
            role="alert"
            className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
          >
            {serverError}
          </div>
        ) : null}
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor={`${baseId}-kind`} className="block text-xs font-medium text-muted">
              {t('providerKind')}
            </label>
            <Select
              id={`${baseId}-kind`}
              value={form.kind}
              onChange={(event) => updateField('kind', event.target.value)}
              aria-invalid={errors.kind ? true : undefined}
              aria-describedby={errors.kind ? `${baseId}-kind-error` : undefined}
            >
              {PROVIDER_KINDS.map((kind) => (
                <option key={kind} value={kind}>
                  {kindLabel(kind, t)}
                </option>
              ))}
            </Select>
            {fieldError(`${baseId}-kind-error`, errors.kind)}
            {OSINT_KINDS.includes(form.kind) ? (
              <p className="text-xs text-muted">{t('providerKindOsintHint')}</p>
            ) : null}
          </div>
          <div className="space-y-1">
            <label htmlFor={`${baseId}-name`} className="block text-xs font-medium text-muted">
              {t('providerName')}
            </label>
            <Input
              ref={nameInputRef}
              id={`${baseId}-name`}
              value={form.name}
              onChange={(event) => updateField('name', event.target.value)}
              placeholder={t('providerNamePlaceholder')}
              aria-invalid={errors.name ? true : undefined}
              aria-describedby={errors.name ? `${baseId}-name-error` : undefined}
            />
            {fieldError(`${baseId}-name-error`, errors.name)}
          </div>
        </div>

        <div className="space-y-1">
          <label htmlFor={`${baseId}-base-url`} className="block text-xs font-medium text-muted">
            {t('providerBaseUrl')}
          </label>
          <Input
            id={`${baseId}-base-url`}
            value={form.base_url}
            onChange={(event) => updateField('base_url', event.target.value)}
            placeholder={DEFAULT_BASE_URLS[form.kind] ?? 'https://example.com'}
            aria-invalid={errors.base_url ? true : undefined}
            aria-describedby={
              errors.base_url ? `${baseId}-base-url-error` : `${baseId}-base-url-hint`
            }
          />
          <p id={`${baseId}-base-url-hint`} className="text-xs text-muted">
            {t('providerBaseUrlHint')}
          </p>
          {fieldError(`${baseId}-base-url-error`, errors.base_url)}
        </div>

        <div className="space-y-1">
          <label htmlFor={`${baseId}-api-key`} className="block text-xs font-medium text-muted">
            {t('providerApiKey')}{' '}
            <span className="ml-1 rounded-none border border-border px-1.5 py-0.5 text-[10px]">
              {t('providerApiKeyOptional')}
            </span>
          </label>
          <Input
            id={`${baseId}-api-key`}
            type="password"
            autoComplete="off"
            value={form.api_key}
            onChange={(event) => updateField('api_key', event.target.value)}
            placeholder={
              mode === 'edit'
                ? t('providerApiKeyPlaceholderEdit')
                : t('providerApiKeyPlaceholderCreate')
            }
            aria-describedby={`${baseId}-api-key-hint`}
          />
          <p id={`${baseId}-api-key-hint`} className="text-xs text-muted">
            {mode === 'edit' ? t('providerApiKeyHintEdit') : t('providerApiKeyHintCreate')}
          </p>
          {form.kind === 'censys' ? (
            <p className="text-xs text-muted">{t('providerApiKeyHintCensys')}</p>
          ) : null}
          {initialKeySet ? (
            <SecretField
              state="set"
              masked={initial?.api_key_masked || '****'}
              testId="cve-provider-key-secret"
            />
          ) : null}
        </div>

        {initialHeaders ? (
          <p className="break-words text-xs text-muted">
            {t('providerHeaders')}: {initialHeaders}
          </p>
        ) : null}

        <label className="flex items-center gap-2 text-sm text-text">
          <input
            id={`${baseId}-enabled`}
            type="checkbox"
            className="h-4 w-4 rounded-none border-border"
            checked={form.enabled}
            onChange={(event) =>
              setForm((current) => ({...current, enabled: event.target.checked}))
            }
          />
          {t('providerEnabled')}
        </label>
      </form>
    </Modal>
  );
}

function CveResearchSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-72" />
      <Skeleton className="h-64" />
    </div>
  );
}

export default function CveResearchClient() {
  const t = useTranslations('CveResearch');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();
  const [mode] = useUiMode();

  const [form, setForm] = useState<SettingsForm>(EMPTY_SETTINGS_FORM);
  const [providers, setProviders] = useState<IntelProvider[]>([]);
  const [updatedAt, setUpdatedAt] = useState('');
  const [settingsError, setSettingsError] = useState('');
  const [savingSettings, setSavingSettings] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const [providerModalOpen, setProviderModalOpen] = useState(false);
  const [editingProvider, setEditingProvider] = useState<IntelProvider | null>(null);
  const [savingProvider, setSavingProvider] = useState(false);
  const [providerFormError, setProviderFormError] = useState('');
  const [deletingProvider, setDeletingProvider] = useState<IntelProvider | null>(null);
  const [deletePending, setDeletePending] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ProviderTestState>>({});

  const [curatorForm, setCuratorForm] = useState<CuratorForm>(EMPTY_CURATOR_FORM);
  const [curatorUpdatedAt, setCuratorUpdatedAt] = useState('');
  const [curatorError, setCuratorError] = useState('');
  const [curatorLoading, setCuratorLoading] = useState(false);
  const [curatorLoaded, setCuratorLoaded] = useState(false);
  const [curatorSaving, setCuratorSaving] = useState(false);
  const [curatorSettingsError, setCuratorSettingsError] = useState('');
  const [curatorRetryTick, setCuratorRetryTick] = useState(0);
  const [curatorStatus, setCuratorStatus] = useState<CuratorStatus | null>(null);
  const [curatorStatusLoading, setCuratorStatusLoading] = useState(false);
  const [curatorStatusError, setCuratorStatusError] = useState('');
  const [curatorStatusTick, setCuratorStatusTick] = useState(0);
  const [scanPending, setScanPending] = useState(false);
  const [scanMessage, setScanMessage] = useState<{
    tone: 'success' | 'danger' | 'warning';
    text: string;
  } | null>(null);

  function applyCuratorSettings(settings: CuratorSettings) {
    setCuratorForm(curatorSettingsToForm(settings));
    setCuratorUpdatedAt(settings.updated_at ?? '');
  }

  function applySettings(settings: IntelSettings) {
    setForm(settingsToForm(settings));
    setProviders(Array.isArray(settings.providers) ? settings.providers : []);
    setUpdatedAt(settings.updated_at ?? '');
  }

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setProviders([]);
      setLoading(false);
      setLoaded(false);
      setLoadError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setLoading(true);
      setLoadError('');
      try {
        const settings = await getIntelSettings({signal});
        if (signal.aborted) return;
        applySettings(settings);
        setLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        if (typeof err === 'object' && err !== null && (err as {name?: unknown}).name === 'AbortError') {
          return;
        }
        setLoadError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setCuratorForm(EMPTY_CURATOR_FORM);
      setCuratorUpdatedAt('');
      setCuratorLoading(false);
      setCuratorLoaded(false);
      setCuratorError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setCuratorLoading(true);
      setCuratorError('');
      try {
        const settings = await getCuratorSettings({signal});
        if (signal.aborted) return;
        applyCuratorSettings(settings);
        setCuratorLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        if (
          typeof err === 'object' &&
          err !== null &&
          (err as {name?: unknown}).name === 'AbortError'
        ) {
          return;
        }
        setCuratorError(errorMessage(err));
        setCuratorLoaded(true);
      } finally {
        if (!signal.aborted) setCuratorLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, curatorRetryTick]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setCuratorStatus(null);
      setCuratorStatusLoading(false);
      setCuratorStatusError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setCuratorStatusLoading(true);
      setCuratorStatusError('');
      try {
        const status = await getCuratorStatus({signal});
        if (signal.aborted) return;
        setCuratorStatus(status);
      } catch (err) {
        if (signal.aborted) return;
        if (
          typeof err === 'object' &&
          err !== null &&
          (err as {name?: unknown}).name === 'AbortError'
        ) {
          return;
        }
        setCuratorStatusError(errorMessage(err));
      } finally {
        if (!signal.aborted) setCuratorStatusLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, curatorStatusTick]);

  function toggleSource(value: string) {
    setForm((current) => ({
      ...current,
      enabled_sources: current.enabled_sources.includes(value)
        ? current.enabled_sources.filter((item) => item !== value)
        : [...current.enabled_sources, value],
    }));
  }

  async function saveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cacheTtl = parseInRange(form.cache_ttl_sec, 0, 86400);
    const freshDays = parseInRange(form.fresh_since_days, 1, 30);
    const watchHours = parseInRange(form.watch_interval_hours, 1, 168);
    const quota = parseInRange(form.default_quota_per_minute, 1, 600);
    if (cacheTtl === null || freshDays === null || watchHours === null || quota === null) {
      setSettingsError(t('validationIntegerRange'));
      return;
    }
    const allowlist = parseAllowlistText(form.allowlistText);
    if (allowlist === null) {
      setSettingsError(t('validationAllowlist'));
      return;
    }
    const payload: IntelSettingsInput = {
      enabled_sources: form.enabled_sources,
      cache_ttl_sec: cacheTtl,
      fresh_since_days: freshDays,
      watch_interval_hours: watchHours,
      default_quota_per_minute: quota,
      auto_web_research: form.auto_web_research,
      research_allowlist: allowlist,
    };
    setSettingsError('');
    setSavingSettings(true);
    try {
      const saved = await updateIntelSettings(payload);
      applySettings(saved);
      toast({title: t('settingsSaved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setSettingsError(message);
      toast({title: t('settingsSaveError'), description: message, tone: 'danger'});
    } finally {
      setSavingSettings(false);
    }
  }

  function toggleCuratorSource(value: string) {
    setCuratorForm((current) => ({
      ...current,
      enabled_sources: current.enabled_sources.includes(value)
        ? current.enabled_sources.filter((item) => item !== value)
        : [...current.enabled_sources, value],
    }));
  }

  async function saveCuratorSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const interval = parseInRange(curatorForm.interval_minutes, 1, 1440);
    const backfill = parseInRange(curatorForm.initial_backfill_days, 1, 365);
    const recheck = parseInRange(curatorForm.pending_recheck_days, 1, 365);
    const maxItems = parseInRange(curatorForm.max_items_per_run, 1, 500);
    const budget = parseInRange(curatorForm.token_budget_per_run, 0, 1000000000);
    if (
      interval === null ||
      backfill === null ||
      recheck === null ||
      maxItems === null ||
      budget === null
    ) {
      setCuratorSettingsError(t('curatorValidationRanges'));
      return;
    }
    const routing = parseCuratorRoutingText(curatorForm.modelRoutingText);
    if (!routing.ok) {
      setCuratorSettingsError(t('curatorValidationRouting'));
      return;
    }
    const payload: CuratorSettingsInput = {
      enabled: curatorForm.enabled,
      interval_minutes: interval,
      initial_backfill_days: backfill,
      pending_recheck_days: recheck,
      max_items_per_run: maxItems,
      token_budget_per_run: budget,
      model_routing: routing.routing,
      enabled_sources: curatorForm.enabled_sources,
    };
    setCuratorSettingsError('');
    setCuratorSaving(true);
    try {
      const saved = await updateCuratorSettings(payload);
      applyCuratorSettings(saved);
      setCuratorStatusTick((value) => value + 1);
      toast({title: t('curatorSaved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setCuratorSettingsError(message);
      toast({title: t('curatorSaveError'), description: message, tone: 'danger'});
    } finally {
      setCuratorSaving(false);
    }
  }

  async function enableRecommendedCveResearch() {
    setCuratorSettingsError('');
    setCuratorSaving(true);
    try {
      const routing = parseCuratorRoutingText(curatorForm.modelRoutingText);
      const recheck = parseInRange(curatorForm.pending_recheck_days, 1, 365) ?? 30;
      const saved = await updateCuratorSettings({
        enabled: true,
        interval_minutes: 360,
        initial_backfill_days: 30,
        pending_recheck_days: recheck,
        max_items_per_run: 100,
        token_budget_per_run: 200000,
        model_routing: routing.ok ? routing.routing : {},
        enabled_sources: [],
      });
      setCuratorForm((current) => ({
        ...current,
        enabled: true,
        interval_minutes: '360',
        initial_backfill_days: '30',
        pending_recheck_days: String(recheck),
        max_items_per_run: '100',
        token_budget_per_run: '200000',
        enabled_sources: [],
      }));
      applyCuratorSettings(saved);
      setCuratorStatusTick((value) => value + 1);
      toast({title: t('curatorRecommendedEnabled'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setCuratorSettingsError(message);
      toast({title: t('curatorSaveError'), description: message, tone: 'danger'});
    } finally {
      setCuratorSaving(false);
    }
  }

  async function scanNow() {
    if (scanPending) return;
    setScanPending(true);
    setScanMessage(null);
    try {
      const result = await runCurator({trigger: 'manual'});
      setScanMessage({
        tone: 'success',
        text: t('curatorScanQueued', {job: result.job_id || 'N/A'}),
      });
      toast({
        title: t('curatorScanQueuedTitle'),
        description: t('curatorScanQueued', {job: result.job_id || 'N/A'}),
        tone: 'success',
      });
      setCuratorStatusTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      const errorKey = scanErrorKey(err instanceof ApiError ? err.status : 0);
      setScanMessage({
        tone: 'danger',
        text: t(errorKey, {message}),
      });
      toast({
        title: t('curatorScanFailedTitle'),
        description: message,
        tone: 'danger',
      });
    } finally {
      setScanPending(false);
    }
  }

  function openCreateProvider() {
    setEditingProvider(null);
    setProviderFormError('');
    setProviderModalOpen(true);
  }

  function openEditProvider(provider: IntelProvider) {
    setEditingProvider(provider);
    setProviderFormError('');
    setProviderModalOpen(true);
  }

  function closeProviderModal() {
    if (savingProvider) return;
    setProviderModalOpen(false);
    setEditingProvider(null);
    setProviderFormError('');
  }

  async function submitProvider(input: IntelProviderInput) {
    setSavingProvider(true);
    setProviderFormError('');
    try {
      if (editingProvider) {
        const updated = await updateIntelProvider(editingProvider.id, input);
        setProviders((current) =>
          current.map((provider) => (provider.id === updated.id ? updated : provider)),
        );
        setTestResults((current) => {
          const next = {...current};
          delete next[updated.id];
          return next;
        });
        toast({title: t('providerUpdated'), tone: 'success'});
      } else {
        const created = await createIntelProvider(input);
        setProviders((current) => [...current, created]);
        toast({title: t('providerCreated'), tone: 'success'});
      }
      setProviderModalOpen(false);
      setEditingProvider(null);
    } catch (err) {
      const message = errorMessage(err);
      setProviderFormError(message);
      toast({title: t('providerSaveError'), description: message, tone: 'danger'});
    } finally {
      setSavingProvider(false);
    }
  }

  async function toggleProviderEnabled(provider: IntelProvider) {
    setTogglingId(provider.id);
    try {
      const updated = await updateIntelProvider(provider.id, {enabled: !provider.enabled});
      setProviders((current) =>
        current.map((item) => (item.id === updated.id ? updated : item)),
      );
      toast({title: t('providerUpdated'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      toast({title: t('providerSaveError'), description: message, tone: 'danger'});
    } finally {
      setTogglingId(null);
    }
  }

  async function confirmDeleteProvider() {
    const target = deletingProvider;
    if (!target) return;
    setDeletePending(true);
    try {
      await deleteIntelProvider(target.id);
      setProviders((current) => current.filter((provider) => provider.id !== target.id));
      setTestResults((current) => {
        const next = {...current};
        delete next[target.id];
        return next;
      });
      if (editingProvider?.id === target.id) {
        setProviderModalOpen(false);
        setEditingProvider(null);
      }
      setDeletingProvider(null);
      toast({title: t('providerDeleted'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      toast({title: t('providerDeleteError'), description: message, tone: 'danger'});
    } finally {
      setDeletePending(false);
    }
  }

  async function runProviderTest(provider: IntelProvider) {
    setTestingId(provider.id);
    try {
      const result = await testIntelProvider(provider.id);
      const detail = (result.detail ?? '').trim() || t('testSuccess');
      setTestResults((current) => ({...current, [provider.id]: {ok: true, text: detail}}));
      toast({title: t('testSuccess'), description: detail, tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setTestResults((current) => ({...current, [provider.id]: {ok: false, text: message}}));
      toast({title: t('testError'), description: message, tone: 'danger'});
    } finally {
      setTestingId(null);
    }
  }

  const scanState = scanAvailability({
    enabled: curatorForm.enabled && (curatorStatus ? curatorStatus.enabled : true),
    paused: Boolean(curatorStatus?.paused),
    activeRun: Boolean(curatorStatus?.active_run),
    activeJob: Boolean(curatorStatus?.active_job),
    pausedRun: Boolean(curatorStatus?.paused_run),
  });
  const scanBlocked = scanPending || scanState.blocked;
  const scanBlockedHint = scanState.hintKey ? t(scanState.hintKey) : '';

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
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
      <div className={`space-y-6 ${harness.harness}`}>
        {header}
        <CveResearchSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className={`space-y-6 ${harness.harness}`}>
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  return (
    <div className={`space-y-6 ${harness.harness}`}>
      {header}

      {loadError ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={loadError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded || (loading && providers.length === 0 && !updatedAt) ? (
        <CveResearchSkeleton label={t('loading')} />
      ) : (
        <>
          <Card>
            <CardHeader>
              <p className={harness.marker}>{t('curatorSectionMarker')}</p>
              <CardTitle as="h3">{t('curatorTitle')}</CardTitle>
              <p className="text-sm text-muted">{t('curatorPlainIntro')}</p>
              <p className="text-xs text-muted">{t('curatorHint')}</p>
              {curatorUpdatedAt ? (
                <p className="text-xs text-muted">
                  {t('curatorUpdatedMeta', {
                    time: formatDateTimeLocal(curatorUpdatedAt, locale),
                  })}
                </p>
              ) : null}
            </CardHeader>
            <CardContent>
              {curatorError ? (
                <ErrorState
                  title={t('curatorLoadErrorTitle')}
                  message={curatorError}
                  onRetry={() => setCuratorRetryTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : !curatorLoaded || (curatorLoading && !curatorUpdatedAt) ? (
                <div className="space-y-3" aria-busy="true">
                  <p role="status" className="sr-only">
                    {t('loading')}
                  </p>
                  <Skeleton className="h-48" />
                </div>
              ) : (
                <form className="space-y-6" onSubmit={saveCuratorSettings}>
                  <div className="grid gap-4 lg:grid-cols-2">
                    <div className="space-y-1">
                      <label className={harness.microLabel} htmlFor="curator-enabled">
                        {t('curatorAutoLabel')}
                      </label>
                      <label className="flex items-center gap-2 rounded-none border border-border bg-surface-2 px-3 py-2 text-sm text-text">
                        <input
                          id="curator-enabled"
                          type="checkbox"
                          className="h-4 w-4 rounded-none border-border"
                          checked={curatorForm.enabled}
                          onChange={(event) =>
                            setCuratorForm((current) => ({
                              ...current,
                              enabled: event.target.checked,
                            }))
                          }
                          aria-describedby="curator-enabled-hint"
                        />
                        <span>{t('curatorEnabled')}</span>
                      </label>
                      <p id="curator-enabled-hint" className="text-xs text-muted">
                        {t('curatorEnabledHint')}
                      </p>
                      <p className="text-xs text-muted">{t('curatorPausedNote')}</p>
                    </div>
                    <div className="space-y-1">
                      <label
                        htmlFor="curator-interval"
                        className={`block ${harness.microLabel}`}
                      >
                        {t('curatorInterval')}
                      </label>
                      <Input
                        id="curator-interval"
                        type="number"
                        min={1}
                        max={1440}
                        step={1}
                        value={curatorForm.interval_minutes}
                        onChange={(event) =>
                          setCuratorForm((current) => ({
                            ...current,
                            interval_minutes: event.target.value,
                          }))
                        }
                        aria-describedby="curator-interval-hint"
                      />
                      <p id="curator-interval-hint" className="text-xs text-muted">
                        {t('curatorIntervalHint')}
                      </p>
                    </div>
                  </div>

                  <div
                    data-testid="curator-recommended-preset"
                    className="flex flex-wrap items-center justify-between gap-3 rounded-none border border-border bg-surface-2/40 p-3"
                  >
                    <p className="text-xs text-muted">{t('curatorRecommendedHint')}</p>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      loading={curatorSaving}
                      onClick={() => void enableRecommendedCveResearch()}
                    >
                      {t('curatorEnableRecommended')}
                    </Button>
                  </div>

                  {curatorSettingsError ? (
                    <p role="alert" className="text-sm text-danger">
                      {curatorSettingsError}
                    </p>
                  ) : null}

                  <div className={`flex flex-wrap items-center gap-3 ${harness.actions}`}>
                    <Button type="submit" size="sm" loading={curatorSaving}>
                      {curatorSaving ? t('curatorSaving') : t('curatorSave')}
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      loading={scanPending}
                      disabled={scanBlocked}
                      onClick={() => void scanNow()}
                      aria-describedby={scanBlockedHint ? 'curator-scan-blocked' : undefined}
                    >
                      {scanPending ? t('curatorScanStarting') : t('curatorScanNow')}
                    </Button>
                    {scanBlockedHint ? (
                      <p id="curator-scan-blocked" className="text-xs text-muted">
                        {scanBlockedHint}
                      </p>
                    ) : null}
                  </div>

                  {scanMessage ? (
                    <p
                      role={scanMessage.tone === 'success' ? 'status' : 'alert'}
                      className={
                        scanMessage.tone === 'success'
                          ? 'text-sm text-text'
                          : 'text-sm text-danger'
                      }
                    >
                      {scanMessage.text}
                    </p>
                  ) : null}

                  <section
                    aria-labelledby="curator-status-heading"
                    className="space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 id="curator-status-heading" className={harness.marker}>
                        {t('curatorStatusTitle')}
                      </h3>
                      <Link
                        href="/curator"
                        className="text-xs underline underline-offset-2"
                      >
                        {t('curatorOpenDashboard')}
                      </Link>
                    </div>
                    {curatorStatusLoading && !curatorStatus ? (
                      <p role="status" className="text-xs text-muted">
                        {t('loading')}
                      </p>
                    ) : curatorStatusError ? (
                      <div className="space-y-2">
                        <p role="alert" className="text-sm text-danger">
                          {t('curatorStatusError', {message: curatorStatusError})}
                        </p>
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => setCuratorStatusTick((value) => value + 1)}
                        >
                          {t('retry')}
                        </Button>
                      </div>
                    ) : curatorStatus ? (
                      <>
                        <div className="flex flex-wrap items-center gap-2 text-sm">
                          <Badge tone={curatorStatus.paused ? 'warning' : 'neutral'}>
                            {curatorStatus.paused
                              ? t('curatorStatusPaused')
                              : curatorStatus.enabled
                                ? t('curatorStatusEnabled')
                                : t('curatorStatusDisabled')}
                          </Badge>
                          <span className="text-muted">
                            {curatorStatus.last_run
                              ? t('curatorLastRun', {
                                  status: curatorRunStatusLabel(
                                    curatorStatus.last_run.status,
                                    t,
                                  ),
                                  time: formatDateTimeLocal(
                                    curatorStatus.last_run.ended_at ||
                                      curatorStatus.last_run.started_at,
                                    locale,
                                  ),
                                })
                              : t('curatorNeverRun')}
                          </span>
                        </div>
                        {curatorStatus.active_run || curatorStatus.active_job ? (
                          <p className="text-xs text-muted">{t('curatorActiveRunNote')}</p>
                        ) : null}
                        <dl className={harness.readoutGrid}>
                          <div className={harness.readoutCell}>
                            <dt className={harness.microLabel}>{t('curatorCountTotal')}</dt>
                            <dd className={`text-lg ${harness.data}`}>
                              {formatNumber(curatorStatus.counts?.total ?? 0, locale)}
                            </dd>
                          </div>
                          <div className={harness.readoutCell}>
                            <dt className={harness.microLabel}>{t('curatorCountReady')}</dt>
                            <dd className={`text-lg ${harness.data} ${harness.verified}`}>
                              {formatNumber(curatorStatus.counts?.ready ?? 0, locale)}
                            </dd>
                          </div>
                          <div className={harness.readoutCell}>
                            <dt className={harness.microLabel}>{t('curatorCountPending')}</dt>
                            <dd className={`text-lg ${harness.data}`}>
                              {formatNumber(curatorStatus.counts?.pending ?? 0, locale)}
                            </dd>
                          </div>
                          <div className={harness.readoutCell}>
                            <dt className={harness.microLabel}>{t('curatorCountNeedsReview')}</dt>
                            <dd className={`text-lg ${harness.data}`}>
                              {formatNumber(curatorStatus.counts?.needs_review ?? 0, locale)}
                            </dd>
                          </div>
                          <div className={harness.readoutCell}>
                            <dt className={harness.microLabel}>{t('curatorCountPocs')}</dt>
                            <dd className={`text-lg ${harness.data}`}>
                              {formatNumber(curatorStatus.counts?.pocs ?? 0, locale)}
                            </dd>
                          </div>
                          <div className={harness.readoutCell}>
                            <dt className={harness.microLabel}>{t('curatorCountWriteups')}</dt>
                            <dd className={`text-lg ${harness.data}`}>
                              {formatNumber(curatorStatus.counts?.writeups ?? 0, locale)}
                            </dd>
                          </div>
                          <div className={harness.readoutCell}>
                            <dt className={harness.microLabel}>{t('curatorCountPendingNoPoc')}</dt>
                            <dd className={`text-lg ${harness.data}`}>
                              {formatNumber(curatorStatus.pending_no_poc_count ?? 0, locale)}
                            </dd>
                          </div>
                        </dl>
                        {curatorStatus.last_run ? (
                          <p className="text-xs text-muted">
                            {t('curatorLastRunCounts', {
                              processed: formatNumber(
                                curatorStatus.last_run.counters?.processed ?? 0,
                                locale,
                              ),
                              ready: formatNumber(
                                curatorStatus.last_run.counters?.ready ?? 0,
                                locale,
                              ),
                              failed: formatNumber(
                                curatorStatus.last_run.counters?.failed ?? 0,
                                locale,
                              ),
                            })}
                          </p>
                        ) : null}
                      </>
                    ) : null}
                  </section>

                  <p className={harness.notice}>{t('curatorStorageNote')}</p>

                  {mode === 'advanced' ? (
                  <details>
                    <summary>{t('curatorAdvancedSummary')}</summary>
                    <div className="space-y-5 p-3 pt-0">
                      <p className="text-xs text-muted">{t('curatorAdvancedHint')}</p>
                      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                        <div className="space-y-1">
                          <label
                            htmlFor="curator-backfill"
                            className={`block ${harness.microLabel}`}
                          >
                            {t('curatorInitialBackfillDays')}
                          </label>
                          <Input
                            id="curator-backfill"
                            type="number"
                            min={1}
                            max={365}
                            step={1}
                            value={curatorForm.initial_backfill_days}
                            onChange={(event) =>
                              setCuratorForm((current) => ({
                                ...current,
                                initial_backfill_days: event.target.value,
                              }))
                            }
                            aria-describedby="curator-backfill-hint"
                          />
                          <p id="curator-backfill-hint" className="text-xs text-muted">
                            {t('curatorInitialBackfillDaysHint')}
                          </p>
                        </div>
                        <div className="space-y-1">
                          <label
                            htmlFor="curator-recheck"
                            className={`block ${harness.microLabel}`}
                          >
                            {t('curatorPendingRecheckDays')}
                          </label>
                          <Input
                            id="curator-recheck"
                            type="number"
                            min={1}
                            max={365}
                            step={1}
                            value={curatorForm.pending_recheck_days}
                            onChange={(event) =>
                              setCuratorForm((current) => ({
                                ...current,
                                pending_recheck_days: event.target.value,
                              }))
                            }
                            aria-describedby="curator-recheck-hint"
                          />
                          <p id="curator-recheck-hint" className="text-xs text-muted">
                            {t('curatorPendingRecheckDaysHint')}
                          </p>
                        </div>
                        <div className="space-y-1">
                          <label
                            htmlFor="curator-max-items"
                            className={`block ${harness.microLabel}`}
                          >
                            {t('curatorMaxItemsPerRun')}
                          </label>
                          <Input
                            id="curator-max-items"
                            type="number"
                            min={1}
                            max={500}
                            step={1}
                            value={curatorForm.max_items_per_run}
                            onChange={(event) =>
                              setCuratorForm((current) => ({
                                ...current,
                                max_items_per_run: event.target.value,
                              }))
                            }
                            aria-describedby="curator-max-items-hint"
                          />
                          <p id="curator-max-items-hint" className="text-xs text-muted">
                            {t('curatorMaxItemsPerRunHint')}
                          </p>
                        </div>
                        <div className="space-y-1">
                          <label
                            htmlFor="curator-token-budget"
                            className={`block ${harness.microLabel}`}
                          >
                            {t('curatorTokenBudgetPerRun')}
                          </label>
                          <Input
                            id="curator-token-budget"
                            type="number"
                            min={0}
                            max={1000000000}
                            step={1}
                            value={curatorForm.token_budget_per_run}
                            onChange={(event) =>
                              setCuratorForm((current) => ({
                                ...current,
                                token_budget_per_run: event.target.value,
                              }))
                            }
                            aria-describedby="curator-token-budget-hint"
                          />
                          <p id="curator-token-budget-hint" className="text-xs text-muted">
                            {t('curatorTokenBudgetPerRunHint')}
                          </p>
                        </div>
                      </div>

                      <fieldset className="space-y-2">
                        <legend className={harness.microLabel}>
                          {t('curatorSourcesLabel')}
                        </legend>
                        <p className="text-xs text-muted">{t('curatorSourcesDefaultHint')}</p>
                        <p className="text-xs text-muted">{t('curatorSourcesHint')}</p>
                        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                          {CURATOR_SOURCE_OPTIONS.map((option) => {
                            const checked = curatorForm.enabled_sources.includes(option.value);
                            const inputId = `curator-source-${option.value}`;
                            return (
                              <label
                                key={option.value}
                                htmlFor={inputId}
                                className="flex items-center gap-2 rounded-none border border-border px-3 py-2 text-sm text-text"
                              >
                                <input
                                  id={inputId}
                                  type="checkbox"
                                  className="h-4 w-4 rounded-none border-border"
                                  checked={checked}
                                  onChange={() => toggleCuratorSource(option.value)}
                                />
                                {t(option.labelKey)}
                              </label>
                            );
                          })}
                        </div>
                      </fieldset>

                      <div className="space-y-1">
                        <label
                          htmlFor="curator-model-routing"
                          className={`block ${harness.microLabel}`}
                        >
                          {t('curatorModelRouting')}
                        </label>
                        <Textarea
                          id="curator-model-routing"
                          rows={5}
                          className="font-mono text-xs"
                          value={curatorForm.modelRoutingText}
                          onChange={(event) =>
                            setCuratorForm((current) => ({
                              ...current,
                              modelRoutingText: event.target.value,
                            }))
                          }
                          placeholder={t('curatorModelRoutingPlaceholder')}
                          aria-describedby="curator-model-routing-hint"
                        />
                        <p id="curator-model-routing-hint" className="text-xs text-muted">
                          {t('curatorModelRoutingHint')}
                        </p>
                      </div>
                    </div>
                  </details>
                  ) : null}
                </form>
              )}
            </CardContent>
          </Card>

          {mode === 'advanced' ? (
          <details>
            <summary>{t('cveResearchAdvancedSummary')}</summary>
            <p className="px-3 pt-2 text-xs text-muted">{t('cveResearchAdvancedHint')}</p>
            <div className="mt-3 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('generalTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('generalHint')}</p>
              {updatedAt ? (
                <p className="text-xs text-muted">
                  {t('providerUpdatedMeta', {
                    time: formatDateTimeLocal(updatedAt, locale),
                  })}
                </p>
              ) : null}
            </CardHeader>
            <CardContent>
              <form className="space-y-5" onSubmit={saveSettings}>
                <fieldset className="space-y-2">
                  <legend className="text-xs font-medium text-muted">{t('sourcesLabel')}</legend>
                  <p className="text-xs text-muted">{t('sourcesHint')}</p>
                  <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                    {SOURCE_OPTIONS.map((option) => {
                      const checked = form.enabled_sources.includes(option.value);
                      const inputId = `cve-source-${option.value}`;
                      return (
                        <label
                          key={option.value}
                          htmlFor={inputId}
                          className="flex items-center gap-2 rounded-none border border-border px-3 py-2 text-sm text-text"
                        >
                          <input
                            id={inputId}
                            type="checkbox"
                            className="h-4 w-4 rounded-none border-border"
                            checked={checked}
                            onChange={() => toggleSource(option.value)}
                          />
                          {t(option.labelKey)}
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  <div className="space-y-1">
                    <label
                      htmlFor="cve-cache-ttl"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('cacheTtl')}
                    </label>
                    <Input
                      id="cve-cache-ttl"
                      type="number"
                      min={0}
                      max={86400}
                      step={1}
                      value={form.cache_ttl_sec}
                      onChange={(event) =>
                        setForm((current) => ({...current, cache_ttl_sec: event.target.value}))
                      }
                      aria-describedby="cve-cache-ttl-hint"
                    />
                    <p id="cve-cache-ttl-hint" className="text-xs text-muted">
                      {t('cacheTtlHint')}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="cve-fresh-days"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('freshSinceDays')}
                    </label>
                    <Input
                      id="cve-fresh-days"
                      type="number"
                      min={1}
                      max={30}
                      step={1}
                      value={form.fresh_since_days}
                      onChange={(event) =>
                        setForm((current) => ({...current, fresh_since_days: event.target.value}))
                      }
                      aria-describedby="cve-fresh-days-hint"
                    />
                    <p id="cve-fresh-days-hint" className="text-xs text-muted">
                      {t('freshSinceDaysHint')}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="cve-watch-hours"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('watchIntervalHours')}
                    </label>
                    <Input
                      id="cve-watch-hours"
                      type="number"
                      min={1}
                      max={168}
                      step={1}
                      value={form.watch_interval_hours}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          watch_interval_hours: event.target.value,
                        }))
                      }
                      aria-describedby="cve-watch-hours-hint"
                    />
                    <p id="cve-watch-hours-hint" className="text-xs text-muted">
                      {t('watchIntervalHoursHint')}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="cve-quota-per-minute"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('defaultQuotaPerMinute')}
                    </label>
                    <Input
                      id="cve-quota-per-minute"
                      type="number"
                      min={1}
                      max={600}
                      step={1}
                      value={form.default_quota_per_minute}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          default_quota_per_minute: event.target.value,
                        }))
                      }
                      aria-describedby="cve-quota-per-minute-hint"
                    />
                    <p id="cve-quota-per-minute-hint" className="text-xs text-muted">
                      {t('defaultQuotaPerMinuteHint')}
                    </p>
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="flex items-center gap-2 text-sm text-text">
                    <input
                      id="cve-auto-web-research"
                      type="checkbox"
                      className="h-4 w-4 rounded-none border-border"
                      checked={form.auto_web_research}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          auto_web_research: event.target.checked,
                        }))
                      }
                      aria-describedby="cve-auto-web-research-hint"
                    />
                    {t('autoWebResearch')}
                  </label>
                  <p id="cve-auto-web-research-hint" className="text-xs text-muted">
                    {t('autoWebResearchHint')}
                  </p>
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="cve-allowlist"
                    className="block text-xs font-medium text-muted"
                  >
                    {t('allowlist')}
                  </label>
                  <Textarea
                    id="cve-allowlist"
                    rows={4}
                    value={form.allowlistText}
                    onChange={(event) =>
                      setForm((current) => ({...current, allowlistText: event.target.value}))
                    }
                    placeholder={t('allowlistPlaceholder')}
                    aria-describedby="cve-allowlist-hint"
                  />
                  <p id="cve-allowlist-hint" className="text-xs text-muted">
                    {t('allowlistHint')}
                  </p>
                </div>

                {settingsError ? (
                  <p role="alert" className="text-sm text-danger">
                    {settingsError}
                  </p>
                ) : null}
                <div>
                  <Button type="submit" size="sm" loading={savingSettings}>
                    {savingSettings ? t('saving') : t('saveSettings')}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle as="h3">{t('providersTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('providersHint')}</p>
                  <p className="text-xs text-muted">{t('providersOptionalNote')}</p>
                </div>
                <Button size="sm" onClick={openCreateProvider}>
                  {t('addProvider')}
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {providers.length === 0 ? (
                <EmptyState
                  title={t('emptyProviders')}
                  description={t('emptyProvidersHint')}
                  action={
                    <Button size="sm" onClick={openCreateProvider}>
                      {t('addProvider')}
                    </Button>
                  }
                  className="py-8"
                />
              ) : (
                <div className="grid gap-4 lg:grid-cols-2">
                  {providers.map((provider) => {
                    const testState = testResults[provider.id];
                    const toggleId = `cve-provider-enabled-${provider.id}`;
                    const headerNames = Array.isArray(provider.extra_header_names)
                      ? provider.extra_header_names
                      : [];
                    return (
                      <div
                        key={provider.id}
                        className="min-w-0 space-y-3 rounded-none border border-border bg-surface-2/40 p-4"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0 space-y-1">
                            <p className="break-words text-sm font-semibold text-text">
                              {provider.name || provider.kind}
                            </p>
                            <p className="break-all text-xs text-muted">
                              {provider.base_url ||
                                DEFAULT_BASE_URLS[provider.kind] ||
                                t('providerBaseUrl')}
                            </p>
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            <Badge tone="info">{kindLabel(provider.kind, t)}</Badge>
                            <Badge tone="neutral">
                              {provider.enabled ? t('providerEnabled') : t('providerDisabled')}
                            </Badge>
                            <Badge tone="neutral">
                              {provider.api_key_set ? t('providerKeySet') : t('providerKeyNotSet')}
                            </Badge>
                          </div>
                        </div>

                        <dl className="grid gap-1 text-xs sm:grid-cols-2">
                          <div>
                            <dt className="font-medium text-muted">{t('providerApiKey')}</dt>
                            <dd className="break-all font-mono text-text">
                              {provider.api_key_set
                                ? provider.api_key_masked || '****'
                                : t('providerKeyNotSet')}
                            </dd>
                          </div>
                          <div>
                            <dt className="font-medium text-muted">{t('providerHeaders')}</dt>
                            <dd className="break-all text-text">
                              {headerNames.length > 0
                                ? headerNames.join(', ')
                                : t('providerHeadersNone')}
                            </dd>
                          </div>
                        </dl>

                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <label
                            htmlFor={toggleId}
                            className="flex items-center gap-2 text-xs text-text"
                          >
                            <input
                              id={toggleId}
                              type="checkbox"
                              className="h-4 w-4 rounded-none border-border"
                              checked={provider.enabled}
                              disabled={togglingId === provider.id}
                              onChange={() => void toggleProviderEnabled(provider)}
                            />
                            {t('providerEnabled')}
                          </label>
                          <span className="text-xs text-muted">
                            {t('providerUpdatedMeta', {
                              time: formatDateTimeLocal(provider.updated_at, locale),
                            })}
                          </span>
                        </div>

                        {testState ? (
                          <p
                            role="status"
                            aria-live="polite"
                            className={
                              testState.ok
                                ? 'break-words text-xs text-text'
                                : 'break-words text-xs text-danger'
                            }
                          >
                            {testState.text}
                          </p>
                        ) : null}

                        <div className="flex flex-wrap gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={testingId === provider.id}
                            disabled={testingId !== null && testingId !== provider.id}
                            onClick={() => void runProviderTest(provider)}
                          >
                            {testingId === provider.id ? t('testing') : t('test')}
                          </Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => openEditProvider(provider)}
                          >
                            {t('edit')}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-danger hover:bg-danger/10"
                            onClick={() => setDeletingProvider(provider)}
                          >
                            {t('delete')}
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
            </div>
          </details>
          ) : null}
        </>
      )}

      {/* The optimization and knowledge-summary cards fetch their own data, so
          they stay available even while the collection settings above are
          loading or errored. Distiller is Advanced-only. */}
      <CveAutoVerifySettingsCard />

      {mode === 'advanced' ? <DistillerSettingsCard /> : null}

      <ProviderModal
        open={providerModalOpen}
        mode={editingProvider ? 'edit' : 'create'}
        initial={editingProvider}
        submitting={savingProvider}
        serverError={providerFormError}
        onClose={closeProviderModal}
        onSubmit={(input) => void submitProvider(input)}
      />

      <ConfirmDialog
        open={deletingProvider !== null}
        title={t('confirmDeleteTitle')}
        description={t('confirmDeleteDescription', {name: deletingProvider?.name ?? ''})}
        confirmLabel={t('delete')}
        cancelLabel={t('cancel')}
        loading={deletePending}
        onConfirm={() => void confirmDeleteProvider()}
        onCancel={() => {
          if (!deletePending) setDeletingProvider(null);
        }}
      />
    </div>
  );
}
