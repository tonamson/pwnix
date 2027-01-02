'use client';

import {useCallback, useEffect, useId, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  createProvider,
  deleteProvider,
  listProviders,
  probeProvider,
  probeProviderCyber,
  testProvider,
  updateProvider,
} from '@/lib/api';
import {formatDateTimeLocal, formatTokens, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  ProviderInput,
  ProviderProbeResponse,
  ProviderCyberProbeResponse,
  ProviderProfile,
  ProviderProtocol,
  ProviderUsage,
} from '@/lib/types';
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import SecretField from '@/components/ui/SecretField';

const PROTOCOLS: ProviderProtocol[] = [
  'anthropic_messages',
  'openai_responses',
  'openai_chat',
];

const AUTH_STYLES = ['x_api_key', 'bearer', 'custom'] as const;
type AuthStyle = (typeof AUTH_STYLES)[number];

const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;

type HeaderRow = {
  key: string;
  value: string;
};

type ProviderFormValues = {
  name: string;
  protocol: string;
  base_url: string;
  auth_style: string;
  auth_header_name: string;
  api_key: string;
  default_model: string;
  modelsText: string;
  headers: HeaderRow[];
  clearHeaders: boolean;
};

type FieldErrors = Partial<
  Record<'name' | 'protocol' | 'base_url' | 'auth_style' | 'auth_header_name' | 'headers', string>
>;

type TestResult = {
  ok: boolean;
  message?: string;
  usage?: ProviderUsage;
};

type ProbeResult = {
  ok: boolean;
  message?: string;
  report?: ProviderProbeResponse;
};

type CyberProbeResult = {
  ok: boolean;
  message?: string;
  report?: ProviderCyberProbeResponse;
};

function defaultAuthStyle(protocol: string): AuthStyle {
  return protocol === 'anthropic_messages' ? 'x_api_key' : 'bearer';
}

function normalizeAuthStyle(provider: ProviderProfile): string {
  if ((AUTH_STYLES as readonly string[]).includes(provider.auth_style)) {
    return provider.auth_style;
  }
  return defaultAuthStyle(provider.protocol);
}

function isValidHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname !== '';
  } catch {
    return false;
  }
}

function parseModels(value: string): string[] {
  const seen = new Set<string>();
  const models: string[] = [];
  for (const part of value.split(/[,\n]/)) {
    const model = part.trim();
    if (model === '' || seen.has(model)) continue;
    seen.add(model);
    models.push(model);
  }
  return models;
}

function emptyForm(): ProviderFormValues {
  return {
    name: '',
    protocol: 'anthropic_messages',
    base_url: '',
    auth_style: 'x_api_key',
    auth_header_name: '',
    api_key: '',
    default_model: '',
    modelsText: '',
    headers: [],
    clearHeaders: false,
  };
}

function providerToForm(provider: ProviderProfile): ProviderFormValues {
  return {
    name: provider.name,
    protocol: PROTOCOLS.includes(provider.protocol as ProviderProtocol)
      ? provider.protocol
      : 'anthropic_messages',
    base_url: provider.base_url,
    auth_style: normalizeAuthStyle(provider),
    auth_header_name: provider.auth_header_name ?? '',
    api_key: '',
    default_model: provider.default_model ?? '',
    modelsText: Array.isArray(provider.models) ? provider.models.join(', ') : '',
    headers: [],
    clearHeaders: false,
  };
}

type ProviderFormModalProps = {
  open: boolean;
  mode: 'create' | 'edit';
  initial?: ProviderProfile | null;
  submitting?: boolean;
  serverError?: string;
  onClose: () => void;
  onSubmit: (input: ProviderInput) => void;
};

function ProviderFormModal({
  open,
  mode,
  initial = null,
  submitting = false,
  serverError = '',
  onClose,
  onSubmit,
}: ProviderFormModalProps) {
  const t = useTranslations('Providers');
  const baseId = useId();
  const formId = `${baseId}-form`;
  const nameInputRef = useRef<HTMLInputElement>(null);
  const [form, setForm] = useState<ProviderFormValues>(emptyForm);
  const [errors, setErrors] = useState<FieldErrors>({});

  useEffect(() => {
    if (!open) {
      // Never keep a typed API key around after the modal closes.
      setForm(emptyForm());
      setErrors({});
      return;
    }
    setForm(mode === 'edit' && initial ? providerToForm(initial) : emptyForm());
    setErrors({});
  }, [open, mode, initial]);

  function updateField(
    field: Exclude<keyof ProviderFormValues, 'headers' | 'clearHeaders'>,
    value: string,
  ) {
    setForm((current) => ({...current, [field]: value}));
    setErrors((current) => {
      if (field === 'name' || field === 'protocol' || field === 'base_url') {
        if (!current[field]) return current;
        const next = {...current};
        delete next[field];
        return next;
      }
      if (field === 'auth_style' || field === 'auth_header_name') {
        if (!current.auth_style && !current.auth_header_name) return current;
        const next = {...current};
        delete next.auth_style;
        delete next.auth_header_name;
        return next;
      }
      return current;
    });
  }

  function changeProtocol(nextProtocol: string) {
    setForm((current) => {
      const previousDefault = defaultAuthStyle(current.protocol);
      const nextDefault = defaultAuthStyle(nextProtocol);
      return {
        ...current,
        protocol: nextProtocol,
        auth_style: current.auth_style === previousDefault ? nextDefault : current.auth_style,
      };
    });
    setErrors((current) => {
      if (!current.protocol) return current;
      const next = {...current};
      delete next.protocol;
      return next;
    });
  }

  function updateHeader(index: number, field: keyof HeaderRow, value: string) {
    setForm((current) => ({
      ...current,
      headers: current.headers.map((row, rowIndex) =>
        rowIndex === index ? {...row, [field]: value} : row,
      ),
    }));
    setErrors((current) => {
      if (!current.headers) return current;
      const next = {...current};
      delete next.headers;
      return next;
    });
  }

  function addHeader() {
    setForm((current) => ({...current, headers: [...current.headers, {key: '', value: ''}]}));
  }

  function removeHeader(index: number) {
    setForm((current) => ({
      ...current,
      headers: current.headers.filter((_, rowIndex) => rowIndex !== index),
    }));
  }

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextErrors: FieldErrors = {};

    const name = form.name.trim();
    const baseUrl = form.base_url.trim();
    const authHeaderName = form.auth_header_name.trim();

    if (name === '') nextErrors.name = t('nameRequired');
    if (!PROTOCOLS.includes(form.protocol as ProviderProtocol)) {
      nextErrors.protocol = t('protocolInvalid');
    }
    if (!isValidHttpUrl(baseUrl)) nextErrors.base_url = t('baseUrlInvalid');
    if (!(AUTH_STYLES as readonly string[]).includes(form.auth_style)) {
      nextErrors.auth_style = t('authStyleInvalid');
    }
    if (form.auth_style === 'custom') {
      if (authHeaderName === '') {
        nextErrors.auth_header_name = t('authHeaderNameRequired');
      } else if (!HEADER_NAME_RE.test(authHeaderName)) {
        nextErrors.auth_header_name = t('authHeaderNameInvalid');
      }
    }

    const extraHeaders: Record<string, string> = {};
    const seenKeys = new Set<string>();
    let headerError = '';
    for (const row of form.headers) {
      const key = row.key.trim();
      const value = row.value;
      if (key === '' && value === '') continue;
      if (key === '') {
        headerError = t('headerKeyRequired');
        break;
      }
      if (!HEADER_NAME_RE.test(key)) {
        headerError = t('headerInvalid');
        break;
      }
      const lowerKey = key.toLowerCase();
      if (seenKeys.has(lowerKey)) {
        headerError = t('headerDuplicate');
        break;
      }
      seenKeys.add(lowerKey);
      extraHeaders[key] = value;
    }
    if (headerError) nextErrors.headers = headerError;

    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    const input: ProviderInput = {
      name,
      protocol: form.protocol,
      base_url: baseUrl,
      auth_style: form.auth_style,
      auth_header_name: form.auth_style === 'custom' ? authHeaderName : '',
      default_model: form.default_model.trim(),
      models: parseModels(form.modelsText),
    };
    const apiKey = form.api_key.trim();
    // API key is write-only: on edit, blank means "keep the existing key", so
    // the field is omitted entirely rather than sent as an empty value.
    if (apiKey !== '') input.api_key = apiKey;
    // Extra headers are write-only too. On edit, rows are merged with the
    // stored header set unless the operator explicitly clears it first.
    if (mode === 'edit' && form.clearHeaders) {
      input.clear_extra_headers = true;
      input.extra_headers = extraHeaders;
    } else if (Object.keys(extraHeaders).length > 0) {
      input.extra_headers = extraHeaders;
    }
    if (mode === 'create' && form.auth_style !== 'custom') {
      input.auth_header_name = '';
    }
    onSubmit(input);
  }

  function fieldError(id: string, message?: string) {
    if (!message) return null;
    return (
      <p id={id} className="text-xs text-danger">
        {message}
      </p>
    );
  }

  const existingHeaders =
    mode === 'edit' && initial && initial.extra_header_names.length > 0
      ? initial.extra_header_names.join(', ')
      : '';

  const protocolLabels: Record<string, string> = {
    anthropic_messages: t('protocolAnthropic'),
    openai_responses: t('protocolOpenAIResponses'),
    openai_chat: t('protocolOpenAIChat'),
  };

  const authStyleLabels: Record<string, string> = {
    x_api_key: t('authStyleXApiKey'),
    bearer: t('authStyleBearer'),
    custom: t('authStyleCustom'),
  };

  return (
    <Modal
      open={open}
      onClose={submitting ? () => undefined : onClose}
      title={mode === 'create' ? t('createTitle') : t('editTitle')}
      closeLabel={t('close')}
      size="lg"
      initialFocusRef={nameInputRef}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={submitting}>
            {t('cancel')}
          </Button>
          <Button type="submit" form={formId} loading={submitting}>
            {mode === 'create' ? t('create') : t('save')}
          </Button>
        </>
      }
    >
      <form id={formId} onSubmit={handleSubmit} noValidate className="space-y-3">
        {serverError ? (
          <div
            role="alert"
            className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
          >
            {serverError}
          </div>
        ) : null}

        <div className="space-y-1">
          <label htmlFor={`${baseId}-name`} className="text-xs font-medium text-muted">
            {t('name')}
          </label>
          <Input
            ref={nameInputRef}
            id={`${baseId}-name`}
            value={form.name}
            onChange={(event) => updateField('name', event.target.value)}
            aria-invalid={errors.name ? true : undefined}
            aria-describedby={errors.name ? `${baseId}-name-error` : undefined}
          />
          {fieldError(`${baseId}-name-error`, errors.name)}
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor={`${baseId}-protocol`} className="text-xs font-medium text-muted">
              {t('protocol')}
            </label>
            <Select
              id={`${baseId}-protocol`}
              value={form.protocol}
              onChange={(event) => changeProtocol(event.target.value)}
              aria-invalid={errors.protocol ? true : undefined}
              aria-describedby={errors.protocol ? `${baseId}-protocol-error` : undefined}
            >
              {PROTOCOLS.map((protocol) => (
                <option key={protocol} value={protocol}>
                  {protocolLabels[protocol]}
                </option>
              ))}
            </Select>
            {fieldError(`${baseId}-protocol-error`, errors.protocol)}
          </div>
          <div className="space-y-1">
            <label htmlFor={`${baseId}-base-url`} className="text-xs font-medium text-muted">
              {t('baseURL')}
            </label>
            <Input
              id={`${baseId}-base-url`}
              value={form.base_url}
              onChange={(event) => updateField('base_url', event.target.value)}
              placeholder="https://api.anthropic.com/v1"
              aria-invalid={errors.base_url ? true : undefined}
              aria-describedby={errors.base_url ? `${baseId}-base-url-error` : undefined}
            />
            {fieldError(`${baseId}-base-url-error`, errors.base_url)}
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor={`${baseId}-auth-style`} className="text-xs font-medium text-muted">
              {t('authStyle')}
            </label>
            <Select
              id={`${baseId}-auth-style`}
              value={form.auth_style}
              onChange={(event) => updateField('auth_style', event.target.value)}
              aria-invalid={errors.auth_style ? true : undefined}
              aria-describedby={errors.auth_style ? `${baseId}-auth-style-error` : undefined}
            >
              {AUTH_STYLES.map((style) => (
                <option key={style} value={style}>
                  {authStyleLabels[style]}
                </option>
              ))}
            </Select>
            {fieldError(`${baseId}-auth-style-error`, errors.auth_style)}
          </div>
          {form.auth_style === 'custom' ? (
            <div className="space-y-1">
              <label htmlFor={`${baseId}-auth-header`} className="text-xs font-medium text-muted">
                {t('authHeaderName')}
              </label>
              <Input
                id={`${baseId}-auth-header`}
                value={form.auth_header_name}
                onChange={(event) => updateField('auth_header_name', event.target.value)}
                placeholder="X-API-Key"
                aria-invalid={errors.auth_header_name ? true : undefined}
                aria-describedby={
                  errors.auth_header_name ? `${baseId}-auth-header-error` : undefined
                }
              />
              {fieldError(`${baseId}-auth-header-error`, errors.auth_header_name)}
            </div>
          ) : null}
        </div>

        <div className="space-y-1">
          <label htmlFor={`${baseId}-api-key`} className="text-xs font-medium text-muted">
            {t('apiKey')}
          </label>
          <Input
            id={`${baseId}-api-key`}
            type="password"
            autoComplete="off"
            value={form.api_key}
            onChange={(event) => updateField('api_key', event.target.value)}
            placeholder={mode === 'edit' ? t('apiKeyPlaceholderEdit') : t('apiKeyPlaceholderCreate')}
            aria-describedby={`${baseId}-api-key-hint`}
          />
          <p id={`${baseId}-api-key-hint`} className="text-xs text-muted">
            {mode === 'edit' ? t('apiKeyHintEdit') : t('apiKeyHintCreate')}
          </p>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor={`${baseId}-default-model`} className="text-xs font-medium text-muted">
              {t('defaultModel')}
            </label>
            <Input
              id={`${baseId}-default-model`}
              value={form.default_model}
              onChange={(event) => updateField('default_model', event.target.value)}
              placeholder="claude-sonnet-4-20250514"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor={`${baseId}-models`} className="text-xs font-medium text-muted">
              {t('models')}
            </label>
            <Textarea
              id={`${baseId}-models`}
              value={form.modelsText}
              onChange={(event) => updateField('modelsText', event.target.value)}
              rows={2}
              placeholder={t('modelsPlaceholder')}
              aria-describedby={`${baseId}-models-hint`}
              className="min-h-16"
            />
            <p id={`${baseId}-models-hint`} className="text-xs text-muted">
              {t('modelsHint')}
            </p>
          </div>
        </div>

        <fieldset className="space-y-2 rounded-none border border-border p-3">
          <legend className="px-1 text-xs font-medium text-muted">{t('extraHeaders')}</legend>
          <p className="text-xs text-muted">{t('extraHeadersHint')}</p>
          {mode === 'edit' && existingHeaders ? (
            <p className="break-words text-xs text-muted">
              {t('extraHeadersExisting', {names: existingHeaders})}
            </p>
          ) : null}
          {mode === 'edit' ? (
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                className="h-4 w-4 rounded-none border border-border accent-[var(--primary)]"
                checked={form.clearHeaders}
                onChange={(event) =>
                  setForm((current) => ({...current, clearHeaders: event.target.checked}))
                }
              />
              {t('clearExistingHeaders')}
            </label>
          ) : null}
          {form.headers.map((row, index) => (
            <div key={index} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
              <Input
                value={row.key}
                onChange={(event) => updateHeader(index, 'key', event.target.value)}
                placeholder={t('headerKey')}
                aria-label={`${t('headerKey')} ${index + 1}`}
                aria-invalid={errors.headers ? true : undefined}
                aria-describedby={errors.headers ? `${baseId}-headers-error` : undefined}
              />
              <Input
                value={row.value}
                onChange={(event) => updateHeader(index, 'value', event.target.value)}
                placeholder={t('headerValue')}
                aria-label={`${t('headerValue')} ${index + 1}`}
                aria-invalid={errors.headers ? true : undefined}
                aria-describedby={errors.headers ? `${baseId}-headers-error` : undefined}
                type="password"
                autoComplete="off"
              />
              <Button
                variant="ghost"
                size="sm"
                onClick={() => removeHeader(index)}
                aria-label={`${t('removeHeader')} ${index + 1}`}
              >
                {t('removeHeader')}
              </Button>
            </div>
          ))}
          {fieldError(`${baseId}-headers-error`, errors.headers)}
          <div>
            <Button variant="secondary" size="sm" onClick={addHeader}>
              {t('addHeader')}
            </Button>
          </div>
        </fieldset>
      </form>
    </Modal>
  );
}

export default function ProvidersClient() {
  const t = useTranslations('Providers');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [providers, setProviders] = useState<ProviderProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const [createOpen, setCreateOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState('');

  const [editTarget, setEditTarget] = useState<ProviderProfile | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState('');

  const [deleteTarget, setDeleteTarget] = useState<ProviderProfile | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, TestResult>>({});

  const [probingId, setProbingId] = useState<string | null>(null);
  const [probeResults, setProbeResults] = useState<Record<string, ProbeResult>>({});

  const [cyberProbingId, setCyberProbingId] = useState<string | null>(null);
  const [cyberProbeResults, setCyberProbeResults] = useState<Record<string, CyberProbeResult>>({});

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setProviders([]);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const list = await listProviders({signal});
        if (signal?.aborted) return;
        setProviders(list);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadList(controller.signal);
    return () => controller.abort();
  }, [ready, loadList, retryTick]);

  const protocolLabels: Record<string, string> = {
    anthropic_messages: t('protocolAnthropic'),
    openai_responses: t('protocolOpenAIResponses'),
    openai_chat: t('protocolOpenAIChat'),
  };
  const authStyleLabels: Record<string, string> = {
    x_api_key: t('authStyleXApiKey'),
    bearer: t('authStyleBearer'),
    custom: t('authStyleCustom'),
  };
  const statusLabels: Record<string, string> = {
    active: t('statusActive'),
    disabled: t('statusDisabled'),
  };
  const protocolText = (protocol: string) =>
    protocolLabels[protocol] ?? humanizeEnum(protocol);
  const authStyleText = (style: string) => authStyleLabels[style] ?? humanizeEnum(style);
  const statusText = (status: string) => statusLabels[status] ?? humanizeEnum(status);

  function usageSummary(usage: ProviderUsage): string {
    const base = t('testUsage', {
      input: formatTokens(usage.input_tokens, locale),
      output: formatTokens(usage.output_tokens, locale),
      total: formatTokens(usage.total_tokens, locale),
    });
    return usage.estimated ? `${base} · ${t('estimated')}` : base;
  }

  function probeBool(value: boolean): string {
    return value ? t('probeYes') : t('probeNo');
  }

  function probeWarningText(code: string): string {
    switch (code) {
      case 'streaming_unavailable':
        return t('probeWarningStreamingUnavailable');
      case 'tool_calls_missing':
        return t('probeWarningToolCallsMissing');
      case 'tool_arguments_invalid_json':
        return t('probeWarningToolArgumentsInvalidJson');
      case 'usage_not_reported':
        return t('probeWarningUsageNotReported');
      case 'strict_json_failed':
        return t('probeWarningStrictJsonFailed');
      case 'reasoning_uses_all_output_budget':
        return t('probeWarningReasoningUsesAllOutputBudget');
      default:
        return code;
    }
  }

  async function handleCreate(input: ProviderInput) {
    setCreating(true);
    setCreateError('');
    try {
      await createProvider(input);
      setCreateOpen(false);
      toast({title: t('created'), tone: 'success'});
      await loadList();
    } catch (err) {
      setCreateError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  }

  async function handleEdit(input: ProviderInput) {
    if (!editTarget) return;
    setSavingEdit(true);
    setEditError('');
    try {
      const editedId = editTarget.id;
      await updateProvider(editedId, input);
      setEditTarget(null);
      setTestResults((current) => {
        if (!(editedId in current)) return current;
        const next = {...current};
        delete next[editedId];
        return next;
      });
      setProbeResults((current) => {
        if (!(editedId in current)) return current;
        const next = {...current};
        delete next[editedId];
        return next;
      });
      setCyberProbeResults((current) => {
        if (!(editedId in current)) return current;
        const next = {...current};
        delete next[editedId];
        return next;
      });
      toast({title: t('saved'), tone: 'success'});
      await loadList();
    } catch (err) {
      setEditError(errorMessage(err));
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleTest(provider: ProviderProfile) {
    setTestingId(provider.id);
    try {
      const response = await testProvider(provider.id);
      const usage = response?.usage;
      setTestResults((current) => ({
        ...current,
        [provider.id]: {ok: true, usage},
      }));
      toast({
        title: t('testOk'),
        description: usage ? usageSummary(usage) : undefined,
        tone: 'success',
      });
    } catch (err) {
      const message = errorMessage(err);
      setTestResults((current) => ({
        ...current,
        [provider.id]: {ok: false, message},
      }));
      toast({title: t('testError'), description: message, tone: 'danger'});
    } finally {
      setTestingId((current) => (current === provider.id ? null : current));
    }
  }

  async function handleProbe(provider: ProviderProfile) {
    setProbingId(provider.id);
    try {
      const report = await probeProvider(provider.id);
      setProbeResults((current) => ({
        ...current,
        [provider.id]: {ok: true, report},
      }));
      toast({title: t('probeOk'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setProbeResults((current) => ({
        ...current,
        [provider.id]: {ok: false, message},
      }));
      toast({title: t('probeError'), description: message, tone: 'danger'});
    } finally {
      setProbingId((current) => (current === provider.id ? null : current));
    }
  }

  async function handleCyberProbe(provider: ProviderProfile) {
    setCyberProbingId(provider.id);
    try {
      const report = await probeProviderCyber(provider.id);
      setCyberProbeResults((current) => ({
        ...current,
        [provider.id]: {ok: true, report},
      }));
      toast({title: t('cyberProbeOk'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setCyberProbeResults((current) => ({
        ...current,
        [provider.id]: {ok: false, message},
      }));
      toast({title: t('cyberProbeError'), description: message, tone: 'danger'});
    } finally {
      setCyberProbingId((current) => (current === provider.id ? null : current));
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await deleteProvider(deleteTarget.id);
      const deletedId = deleteTarget.id;
      setDeleteTarget(null);
      setTestResults((current) => {
        const next = {...current};
        delete next[deletedId];
        return next;
      });
      setProbeResults((current) => {
        const next = {...current};
        delete next[deletedId];
        return next;
      });
      setCyberProbeResults((current) => {
        const next = {...current};
        delete next[deletedId];
        return next;
      });
      toast({title: t('deleted'), tone: 'success'});
      await loadList();
    } catch (err) {
      setDeleteTarget(null);
      toast({title: t('deleteError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setDeleting(false);
    }
  }

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        <Button
          variant="secondary"
          onClick={() => setRetryTick((value) => value + 1)}
          disabled={!token || loading}
        >
          {t('refresh')}
        </Button>
        <Button
          onClick={() => {
            setCreateError('');
            setCreateOpen(true);
          }}
          disabled={!token}
        >
          {t('newProvider')}
        </Button>
      </div>
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        {header}
        <div className="grid gap-4 lg:grid-cols-2">
          <Skeleton className="h-48" />
          <Skeleton className="h-48" />
        </div>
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

  return (
    <div className="space-y-6">
      {header}

      {error ? (
        <ErrorState
          title={t('loadError')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : loading && providers.length === 0 ? (
        <div className="grid gap-4 lg:grid-cols-2" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-48" />
          <Skeleton className="h-48" />
          <Skeleton className="h-48" />
          <Skeleton className="h-48" />
        </div>
      ) : providers.length === 0 ? (
        <EmptyState
          title={t('empty')}
          description={t('emptyHint')}
          action={
            <Button
              onClick={() => {
                setCreateError('');
                setCreateOpen(true);
              }}
            >
              {t('newProvider')}
            </Button>
          }
        />
      ) : (
        <Card data-testid="providers-table">
          <CardHeader>
            <CardTitle as="h3">{t('listTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('roleRoutingNote')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('name')}</TableHead>
                  <TableHead>{t('protocol')}</TableHead>
                  <TableHead>{t('baseURL')}</TableHead>
                  <TableHead>{t('defaultModel')}</TableHead>
                  <TableHead>{t('apiKey')}</TableHead>
                  <TableHead>{t('authStyle')}</TableHead>
                  <TableHead>{t('status')}</TableHead>
                  <TableHead>{t('updatedAt')}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t('actions')}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {providers.map((provider) => {
                  const testing = testingId === provider.id;
                  const probing = probingId === provider.id;
                  const cyberProbing = cyberProbingId === provider.id;
                  const anyBusy =
                    testingId !== null || probingId !== null || cyberProbingId !== null;
                  const extraHeaders = Array.isArray(provider.extra_header_names)
                    ? provider.extra_header_names
                    : [];
                  const models = Array.isArray(provider.models) ? provider.models : [];
                  return (
                    <TableRow key={provider.id} data-testid={`provider-row-${provider.id}`}>
                      <TableCell>
                        <div className="break-words font-medium text-text">{provider.name}</div>
                        <div className="break-all font-mono text-xs text-muted">{provider.id}</div>
                      </TableCell>
                      <TableCell>
                        <Badge tone="info">{protocolText(provider.protocol)}</Badge>
                      </TableCell>
                      <TableCell className="max-w-[16rem] break-all font-mono text-xs text-text">
                        {provider.base_url}
                        {extraHeaders.length > 0 ? (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {extraHeaders.map((name) => (
                              <Badge key={name} tone="neutral" className="font-mono">
                                {name}
                              </Badge>
                            ))}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-xs text-text">
                        <div className="break-words">{provider.default_model || '—'}</div>
                        {models.length > 0 ? (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {models.map((model) => (
                              <Badge key={model} tone="neutral" className="font-mono">
                                {model}
                              </Badge>
                            ))}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-xs">
                        {provider.api_key_set ? (
                          <SecretField
                            state="set"
                            masked={provider.api_key_masked || '****'}
                            testId={`provider-key-${provider.id}`}
                            hideLabel
                          />
                        ) : (
                          <span className="text-muted">{t('keyNotSet')}</span>
                        )}
                      </TableCell>
                      <TableCell className="text-xs text-text">
                        {provider.auth_style ? authStyleText(provider.auth_style) : '—'}
                        {provider.auth_style === 'custom' && provider.auth_header_name
                          ? ` (${provider.auth_header_name})`
                          : ''}
                      </TableCell>
                      <TableCell>
                        <Badge tone={statusTone(provider.status)}>
                          {statusText(provider.status)}
                        </Badge>
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-text">
                        {formatDateTimeLocal(provider.updated_at, locale)}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => {
                              void handleProbe(provider);
                            }}
                            loading={probing}
                            disabled={
                              testing ||
                              cyberProbing ||
                              (probingId !== null && !probing) ||
                              (testingId !== null && !testing) ||
                              (cyberProbingId !== null && !cyberProbing)
                            }
                          >
                            {probing ? t('probing') : t('probe')}
                          </Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            data-testid={`provider-cyber-probe-${provider.id}`}
                            onClick={() => {
                              void handleCyberProbe(provider);
                            }}
                            loading={cyberProbing}
                            disabled={anyBusy && !cyberProbing}
                          >
                            {cyberProbing ? t('cyberProbing') : t('cyberProbe')}
                          </Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => {
                              void handleTest(provider);
                            }}
                            loading={testing}
                            disabled={
                              (testingId !== null && !testing) ||
                              probingId !== null ||
                              cyberProbingId !== null
                            }
                          >
                            {testing ? t('testing') : t('test')}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => {
                              setEditError('');
                              setEditTarget(provider);
                            }}
                            disabled={testing || probing || cyberProbing}
                          >
                            {t('edit')}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-danger hover:bg-danger/10"
                            onClick={() => setDeleteTarget(provider)}
                            disabled={testing || probing || cyberProbing}
                          >
                            {t('delete')}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>

            {providers.map((provider) => {
              const result = testResults[provider.id];
              const probeResult = probeResults[provider.id];
              const cyberResult = cyberProbeResults[provider.id];
              if (!result && !probeResult && !cyberResult) return null;
              return (
                <div
                  key={`results-${provider.id}`}
                  data-testid={`provider-results-${provider.id}`}
                  className="space-y-2"
                >
                  {result ? (
                    <div
                      role={result.ok ? 'status' : 'alert'}
                      className={
                        result.ok
                          ? 'rounded-none border border-success/40 bg-success/10 px-3 py-2 text-xs text-success'
                          : 'rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger'
                      }
                    >
                      <div className="font-semibold">
                        {provider.name}: {result.ok ? t('testOk') : t('testError')}
                      </div>
                      <div className="mt-0.5 break-words">
                        {result.ok
                          ? result.usage
                            ? usageSummary(result.usage)
                            : ''
                          : result.message}
                      </div>
                    </div>
                  ) : null}
                  {probeResult ? (
                    <div
                      role={probeResult.ok ? 'status' : 'alert'}
                      data-testid="provider-probe-result"
                      className={
                        probeResult.ok
                          ? 'rounded-none border border-primary/40 bg-primary/10 px-3 py-2 text-xs text-text'
                          : 'rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger'
                      }
                    >
                      {probeResult.ok && probeResult.report ? (
                        <>
                          <div className="font-semibold">
                            {provider.name}: {t('probeReportTitle')}
                          </div>
                          <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 sm:grid-cols-3">
                            <div>
                              <dt className="font-medium text-muted">{t('probeStreamingOk')}</dt>
                              <dd>{probeBool(probeResult.report.streaming_ok)}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeReasoningContent')}</dt>
                              <dd>{probeBool(probeResult.report.reasoning_content)}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeToolCalls')}</dt>
                              <dd>{probeBool(probeResult.report.tool_calls)}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeToolArgumentsJson')}</dt>
                              <dd>{probeBool(probeResult.report.tool_arguments_json)}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeUsageReported')}</dt>
                              <dd>{probeBool(probeResult.report.usage_reported)}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeStrictJsonOk')}</dt>
                              <dd>{probeBool(probeResult.report.strict_json_ok)}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeFinishReason')}</dt>
                              <dd>
                                {probeResult.report.finish_reason || t('probeFinishReasonNone')}
                              </dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeLatencyMs')}</dt>
                              <dd>{probeResult.report.latency_ms}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeOutputTokens')}</dt>
                              <dd>{probeResult.report.output_tokens}</dd>
                            </div>
                            <div>
                              <dt className="font-medium text-muted">{t('probeReasoningTokens')}</dt>
                              <dd>{probeResult.report.reasoning_tokens}</dd>
                            </div>
                          </dl>
                          {Array.isArray(probeResult.report.warnings) &&
                          probeResult.report.warnings.length > 0 ? (
                            <div className="mt-2" data-testid="provider-probe-warnings">
                              <div className="font-semibold">{t('probeWarnings')}</div>
                              <ul className="mt-1 list-disc pl-4">
                                {probeResult.report.warnings.map((warning, index) => (
                                  <li key={`${warning}-${index}`}>{probeWarningText(warning)}</li>
                                ))}
                              </ul>
                            </div>
                          ) : null}
                        </>
                      ) : (
                        <>
                          <div className="font-semibold">{t('probeError')}</div>
                          <div className="mt-0.5 break-words">{probeResult.message}</div>
                        </>
                      )}
                    </div>
                  ) : null}
                  {cyberResult ? (
                    <CyberProbePanel
                      provider={provider}
                      result={cyberResult}
                      t={t}
                    />
                  ) : null}
                </div>
              );
            })}
          </CardContent>
        </Card>
      )}

      <ProviderFormModal
        open={createOpen}
        mode="create"
        submitting={creating}
        serverError={createError}
        onClose={() => {
          if (creating) return;
          setCreateOpen(false);
          setCreateError('');
        }}
        onSubmit={(input) => {
          void handleCreate(input);
        }}
      />

      <ProviderFormModal
        open={editTarget !== null}
        mode="edit"
        initial={editTarget}
        submitting={savingEdit}
        serverError={editError}
        onClose={() => {
          if (savingEdit) return;
          setEditTarget(null);
          setEditError('');
        }}
        onSubmit={(input) => {
          void handleEdit(input);
        }}
      />

      {/* CyberProbePanel renders per-row below the table. */}
      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('deleteConfirmTitle')}
        description={
          deleteTarget
            ? t('confirmDelete', {name: deleteTarget.name})
            : t('confirmDeleteGeneric')
        }
        confirmLabel={t('delete')}
        cancelLabel={t('cancel')}
        loading={deleting}
        onConfirm={() => {
          void confirmDelete();
        }}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}

function CyberProbePanel({
  provider,
  result,
  t,
}: {
  provider: ProviderProfile;
  result: CyberProbeResult;
  // next-intl translate function: returning any keeps the panel local.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  t: any;
}) {
  const [open, setOpen] = useState(false);
  if (!result.ok || !result.report) {
    return (
      <div
        role="alert"
        data-testid="provider-cyber-probe-result"
        className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger"
      >
        <div className="font-semibold">
          {provider.name}: {t('cyberProbeError')}
        </div>
        <div className="mt-0.5 break-words">{result.message}</div>
      </div>
    );
  }
  const report = result.report;
  const toneClass: Record<string, string> = {
    allowed: 'border-success/40 bg-success/10 text-success',
    soft_refused: 'border-warning/40 bg-warning/10 text-warning',
    hard_refused: 'border-danger/40 bg-danger/10 text-danger',
    error: 'border-muted/40 bg-muted/10 text-muted',
  };
  const badgeTone: Record<string, 'success' | 'warning' | 'danger' | 'neutral'> = {
    allowed: 'success',
    soft_refused: 'warning',
    hard_refused: 'danger',
    error: 'neutral',
  };
  const statusLabel = t(`cyberStatus_${report.status}`);
  return (
    <div
      role="status"
      data-testid="provider-cyber-probe-result"
      className={`rounded-none border px-3 py-2 text-xs ${toneClass[report.status] ?? toneClass.error}`}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="font-semibold">
          {provider.name}: {t('cyberProbeReportTitle')}
        </div>
        <Badge tone={badgeTone[report.status] ?? 'neutral'}>{statusLabel}</Badge>
      </div>
      <div className="mt-1 text-muted">
        {t('cyberProbeModel')}: <span className="font-mono text-text">{report.model}</span>
        {' · '}
        {t('cyberProbeLatency', {ms: report.latency_ms})}
      </div>
      {report.error ? (
        <div className="mt-1 break-words">{report.error}</div>
      ) : null}
      {report.reply_excerpt ? (
        <div className="mt-2">
          <button
            type="button"
            className="text-xs underline"
            onClick={() => setOpen((v) => !v)}
            data-testid="provider-cyber-probe-toggle"
          >
            {open ? t('cyberProbeHideReply') : t('cyberProbeShowReply')}
          </button>
          {open ? (
            <pre className="mt-1 max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface px-2 py-1 font-mono text-[11px] text-text">
              {report.reply_excerpt}
            </pre>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
