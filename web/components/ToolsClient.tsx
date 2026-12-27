'use client';

import {useEffect, useState, type FormEvent} from 'react';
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
  useToast,
  type BadgeTone,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {getOASTSettings, listTools, updateOASTSettings} from '@/lib/api';
import {formatBytes, formatNumber, humanizeEnum, severityTone} from '@/lib/format';
import {
  oastFormFromSettings,
  summarizeActionClasses,
  validateOastSettingsForm,
  type OastFormState,
} from '@/lib/m6Ui.mjs';
import {errorMessage, prettyJSON} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {OastSettings, Tool} from '@/lib/types';

const RISK_KEYS: Record<string, string> = {
  low: 'riskLow',
  medium: 'riskMedium',
  high: 'riskHigh',
  critical: 'riskCritical',
};

const ROLE_KEYS: Record<string, string> = {
  supervisor: 'roleSupervisor',
  planner: 'rolePlanner',
  recon: 'roleRecon',
  analyst: 'roleAnalyst',
  exploit: 'roleExploit',
  verifier: 'roleVerifier',
  reporter: 'roleReporter',
  curator: 'roleCurator',
};

const NETWORK_KEYS: Record<string, string> = {
  gateway: 'networkGateway',
  proxy: 'networkProxy',
  offline: 'networkOffline',
  research: 'networkResearch',
  local: 'networkLocal',
  none: 'networkNone',
};

const OAST_ERROR_KEYS: Record<string, string> = {
  urlRequired: 'oastUrlRequired',
  urlTooLong: 'oastUrlTooLong',
  urlInvalid: 'oastUrlInvalid',
  urlScheme: 'oastUrlScheme',
  urlHttpPrivate: 'oastUrlHttpPrivate',
  urlUserinfo: 'oastUrlUserinfo',
  urlQuery: 'oastUrlQuery',
  urlPath: 'oastUrlPath',
  urlHost: 'oastUrlHost',
  tokenInvalid: 'oastTokenInvalid',
};

function riskTone(risk: string): BadgeTone {
  return severityTone(risk);
}

function networkTone(mode: string): BadgeTone {
  switch (mode.trim().toLowerCase()) {
    case 'gateway':
      return 'warning';
    case 'proxy':
    case 'research':
      return 'info';
    default:
      return 'neutral';
  }
}

function ToolsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {Array.from({length: 4}).map((_, index) => (
          <Skeleton key={index} className="h-56" />
        ))}
      </div>
    </div>
  );
}

function OastSettingsCard({retryTick}: {retryTick: number}) {
  const t = useTranslations('Tools');
  const {toast} = useToast();
  const [settings, setSettings] = useState<OastSettings | null>(null);
  const [form, setForm] = useState<OastFormState>(() => oastFormFromSettings(null));
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [localRetryTick, setLocalRetryTick] = useState(0);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [savedNotice, setSavedNotice] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const data = await getOASTSettings({signal});
        if (signal.aborted) return;
        setSettings(data);
        setForm(oastFormFromSettings(data));
        setLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        if (typeof err === 'object' && err !== null && (err as {name?: unknown}).name === 'AbortError') {
          return;
        }
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [retryTick, localRetryTick]);

  async function saveOast(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSavedNotice('');
    const result = validateOastSettingsForm(form);
    if (!result.ok) {
      setSaveError(t(OAST_ERROR_KEYS[result.error] ?? 'oastUrlInvalid'));
      return;
    }
    setSaveError('');
    setSaving(true);
    try {
      const saved = await updateOASTSettings(result.payload);
      setSettings(saved);
      setForm(oastFormFromSettings(saved));
      setSavedNotice(t('oastSaved'));
      toast({title: t('oastSaved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setSaveError(message);
      toast({title: t('oastSaveErrorTitle'), description: message, tone: 'danger'});
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card data-testid="oast-settings-card">
      <CardHeader>
        <CardTitle as="h3">{t('oastTitle')}</CardTitle>
        <p className="text-sm text-muted">{t('oastHint')}</p>
      </CardHeader>
      <CardContent>
        {error ? (
          <ErrorState
            title={t('oastLoadErrorTitle')}
            message={error}
            onRetry={() => setLocalRetryTick((value) => value + 1)}
            retryLabel={t('retry')}
          />
        ) : !loaded || (loading && !settings) ? (
          <div className="space-y-3" aria-busy="true">
            <p role="status" className="sr-only">
              {t('oastLoading')}
            </p>
            <Skeleton className="h-40" />
          </div>
        ) : (
          <form className="space-y-4" onSubmit={saveOast} noValidate>
            <div className="flex items-start gap-2">
              <input
                id="oast-enabled"
                type="checkbox"
                className="mt-0.5 h-4 w-4 rounded-none border border-border accent-[var(--primary)]"
                checked={form.enabled}
                onChange={(event) => {
                  setForm({...form, enabled: event.target.checked});
                  setSaveError('');
                }}
                aria-describedby="oast-enabled-hint"
              />
              <div className="space-y-1">
                <label htmlFor="oast-enabled" className="text-sm font-medium text-text">
                  {t('oastEnabled')}
                </label>
                <p id="oast-enabled-hint" className="text-xs text-muted">
                  {t('oastEnabledHint')}
                </p>
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="oast-server-url" className="block text-xs font-medium text-muted">
                {t('oastServerUrl')}
              </label>
              <Input
                id="oast-server-url"
                type="url"
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                value={form.server_url}
                placeholder={t('oastServerUrlPlaceholder')}
                onChange={(event) => {
                  setForm({...form, server_url: event.target.value});
                  setSaveError('');
                }}
                aria-describedby="oast-server-url-hint"
              />
              <p id="oast-server-url-hint" className="text-xs text-muted">
                {t('oastServerUrlHint')}
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-start gap-2">
                <input
                  id="oast-allow-private"
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 rounded-none border border-border accent-[var(--primary)]"
                  checked={form.allow_private}
                  onChange={(event) => {
                    setForm({...form, allow_private: event.target.checked});
                    setSaveError('');
                  }}
                  aria-describedby="oast-allow-private-warning"
                />
                <label htmlFor="oast-allow-private" className="text-sm text-text">
                  {t('oastAllowPrivate')}
                </label>
              </div>
              <p
                id="oast-allow-private-warning"
                role="note"
                className="rounded-none border border-warning/40 bg-warning/10 p-2.5 text-xs text-warning"
              >
                {t('oastAllowPrivateWarning')}
              </p>
            </div>

            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="oast-token" className="block text-xs font-medium text-muted">
                  {t('oastTokenLabel')}
                </label>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={settings?.token_set ? 'success' : 'neutral'}>
                    {settings?.token_set ? t('oastTokenSet') : t('oastTokenNotSet')}
                  </Badge>
                  {settings?.token_set ? (
                    <span className="font-mono text-xs text-muted">{t('oastTokenMasked')}</span>
                  ) : null}
                </div>
              </div>
              <Input
                id="oast-token"
                type="password"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                value={form.token}
                placeholder={
                  settings?.token_set ? t('oastTokenKeepPlaceholder') : t('oastTokenPlaceholder')
                }
                onChange={(event) => {
                  setForm({...form, token: event.target.value});
                  setSaveError('');
                }}
                aria-describedby="oast-token-hint"
              />
              <p id="oast-token-hint" className="text-xs text-muted">
                {t('oastTokenHint')}
              </p>
            </div>

            {saveError ? (
              <p role="alert" className="text-sm text-danger">
                {saveError}
              </p>
            ) : null}
            {savedNotice ? (
              <p role="status" className="text-sm text-success">
                {savedNotice}
              </p>
            ) : null}

            <div>
              <Button type="submit" size="sm" loading={saving}>
                {t('oastSave')}
              </Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}

export default function ToolsClient() {
  const t = useTranslations('Tools');
  const tRoles = useTranslations('Runs');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [tools, setTools] = useState<Tool[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setTools([]);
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
        const data = await listTools({signal});
        if (signal.aborted) return;
        setTools(data);
        setLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        if (typeof err === 'object' && err !== null && (err as {name?: unknown}).name === 'AbortError') {
          return;
        }
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, retryTick]);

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
      <div className="space-y-6">
        {header}
        <ToolsSkeleton label={t('loading')} />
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

  const riskLabel = (risk: string) => {
    const key = RISK_KEYS[risk.trim().toLowerCase()];
    return key ? t(key) : humanizeEnum(risk);
  };
  const roleLabel = (role: string) => {
    const key = ROLE_KEYS[role.trim().toLowerCase()];
    return key ? tRoles(key) : humanizeEnum(role);
  };
  const networkLabel = (mode: string) => {
    const key = NETWORK_KEYS[mode.trim().toLowerCase()];
    return key ? t(key) : humanizeEnum(mode);
  };

  return (
    <div className="space-y-6">
      {header}

      {error ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded || (loading && tools.length === 0) ? (
        <ToolsSkeleton label={t('loading')} />
      ) : tools.length === 0 ? (
        <EmptyState title={t('emptyTitle')} description={t('emptyDescription')} />
      ) : (
        <section data-testid="tool-manifest" aria-label={t('manifestTitle')} className="space-y-3">
          <h3 className="text-sm font-semibold text-text">{t('manifestTitle')}</h3>
          <p className="text-xs text-muted">{t('manifestReadOnlyHint')}</p>
          <p className="text-xs text-muted">{t('countLabel', {count: formatNumber(tools.length, locale)})}</p>
          <ul className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {tools.map((tool) => {
              const schema = prettyJSON(tool.input_schema);
              const risk = (tool.risk || '').toLowerCase();
              const networkMode = tool.network_mode || '';
              const actionClassEntries = summarizeActionClasses(tool.action_classes);
              return (
                <li key={tool.name} className="h-full">
                  <Card className="flex h-full flex-col">
                    <CardHeader className="space-y-2">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <CardTitle as="h3" className="break-all font-mono text-sm">
                          {tool.name}
                        </CardTitle>
                        <div className="flex flex-wrap gap-1.5">
                          <Badge tone={riskTone(risk)}>{riskLabel(tool.risk)}</Badge>
                          <Badge
                            tone={networkTone(networkMode)}
                            title={networkMode || undefined}
                            data-testid="tool-network-mode"
                          >
                            {networkLabel(networkMode)}
                          </Badge>
                          <Badge tone={tool.requires_approval ? 'warning' : 'neutral'}>
                            {tool.requires_approval ? t('approvalRequired') : t('approvalNotRequired')}
                          </Badge>
                          {tool.internal ? <Badge tone="neutral">{t('internalTool')}</Badge> : null}
                        </div>
                      </div>
                      <p className="text-sm text-muted">{tool.description || t('noDescription')}</p>
                    </CardHeader>
                    <CardContent className="flex flex-1 flex-col gap-4">
                      <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
                        <div>
                          <dt className="text-muted">{t('packLabel')}</dt>
                          <dd className="mt-0.5 break-all font-mono text-text">{tool.pack || '—'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('classLabel')}</dt>
                          <dd className="mt-0.5 break-all font-mono text-text">{tool.class || '—'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('versionLabel')}</dt>
                          <dd className="mt-0.5 font-mono text-text">{tool.version || '—'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('timeoutLabel')}</dt>
                          <dd className="mt-0.5 text-text">
                            {t('timeoutValue', {
                              seconds: formatNumber(tool.timeout_max_s, locale),
                            })}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('outputLabel')}</dt>
                          <dd className="mt-0.5 text-text">
                            {formatBytes(tool.max_output_bytes, locale)}
                          </dd>
                        </div>
                        {tool.lab_profile ? (
                          <div>
                            <dt className="text-muted">{t('labProfileLabel')}</dt>
                            <dd className="mt-0.5 break-all font-mono text-text">
                              {tool.lab_profile}
                            </dd>
                          </div>
                        ) : null}
                        <div className="col-span-2">
                          <dt className="text-muted">{t('imageLabel')}</dt>
                          <dd className="mt-0.5 break-all font-mono text-text">
                            {tool.image || '—'}
                          </dd>
                        </div>
                      </dl>

                      <div className="space-y-1.5">
                        <div className="text-xs text-muted">{t('rolesLabel')}</div>
                        <div className="flex flex-wrap gap-1.5">
                          {tool.allowed_roles && tool.allowed_roles.length > 0 ? (
                            tool.allowed_roles.map((role) => (
                              <Badge key={role} tone="info">
                                {roleLabel(role)}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-muted">{t('noRoles')}</span>
                          )}
                        </div>
                      </div>

                      <div className="space-y-1.5 rounded-none border border-border bg-surface-2/40 p-3 text-xs">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <span className="text-muted">{t('licenseLabel')}</span>
                          <span className="break-all font-mono text-text">
                            {tool.license || '—'}
                          </span>
                        </div>
                        {tool.license_note ? (
                          <div>
                            <div className="text-muted">{t('licenseNoteLabel')}</div>
                            <p className="mt-0.5 whitespace-pre-wrap break-words text-muted">
                              {tool.license_note}
                            </p>
                          </div>
                        ) : null}
                      </div>

                      <div className="space-y-2 text-xs">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <span className="text-muted">{t('approvalClassLabel')}:</span>
                          <span className="break-all font-mono text-text">
                            {tool.approval_class || '—'}
                          </span>
                        </div>
                        {actionClassEntries.length > 0 ? (
                          <div className="space-y-1">
                            <div className="text-muted">{t('actionClassesLabel')}</div>
                            <div className="flex flex-wrap gap-1.5">
                              {actionClassEntries.map((entry) => (
                                <Badge key={entry.action} tone="neutral">
                                  <span className="font-mono">
                                    {entry.action === '_default'
                                      ? t('actionDefault')
                                      : entry.action}
                                  </span>
                                  <span className="mx-1">→</span>
                                  <span className="font-mono">{entry.approvalClass}</span>
                                </Badge>
                              ))}
                            </div>
                          </div>
                        ) : null}
                      </div>

                      <div className="space-y-1.5">
                        <div className="text-xs text-muted">{t('attackTechniquesLabel')}</div>
                        <div className="flex flex-wrap gap-1.5">
                          {tool.attack_technique_ids && tool.attack_technique_ids.length > 0 ? (
                            tool.attack_technique_ids.map((technique) => (
                              <Badge key={technique} tone="info">
                                {technique}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-muted">{t('noneLabel')}</span>
                          )}
                        </div>
                      </div>

                      {networkMode.trim().toLowerCase() === 'gateway' ||
                      (tool.gateway_protocols && tool.gateway_protocols.length > 0) ? (
                        <div className="space-y-1.5">
                          <div className="text-xs text-muted">{t('gatewayProtocolsLabel')}</div>
                          <div className="flex flex-wrap gap-1.5">
                            {tool.gateway_protocols && tool.gateway_protocols.length > 0 ? (
                              tool.gateway_protocols.map((protocol) => (
                                <Badge key={protocol} tone="neutral">
                                  {protocol}
                                </Badge>
                              ))
                            ) : (
                              <span className="text-xs text-muted">{t('noneLabel')}</span>
                            )}
                          </div>
                        </div>
                      ) : null}

                      <div className="flex items-center justify-between gap-2 rounded-none border border-border bg-surface-2/40 px-3 py-2 text-xs">
                        <span className="text-muted">{t('usesCredentialsLabel')}</span>
                        <Badge tone={tool.uses_credentials ? 'warning' : 'neutral'}>
                          {tool.uses_credentials
                            ? t('usesCredentialsYes')
                            : t('usesCredentialsNo')}
                        </Badge>
                      </div>

                      <div className="space-y-1.5">
                        <div className="text-xs text-muted">{t('dataInputsLabel')}</div>
                        <div className="flex flex-wrap gap-1.5">
                          {tool.data_inputs && tool.data_inputs.length > 0 ? (
                            tool.data_inputs.map((input) => (
                              <Badge key={input} tone="neutral" className="font-mono">
                                {input}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-muted">{t('noneLabel')}</span>
                          )}
                        </div>
                      </div>

                      {schema ? (
                        <details className="mt-auto rounded-none border border-border bg-surface-2/60">
                          <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-muted hover:text-text">
                            {t('schemaLabel')}
                          </summary>
                          <pre className="max-h-56 overflow-auto border-t border-border p-3 font-mono text-xs text-text">
                            {schema}
                          </pre>
                        </details>
                      ) : null}
                    </CardContent>
                  </Card>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <section data-testid="callback-oast-section" aria-label={t('oastSectionTitle')} className="space-y-2">
        <h3 className="text-sm font-semibold text-text">{t('oastSectionTitle')}</h3>
        <OastSettingsCard retryTick={retryTick} />
      </section>
    </div>
  );
}
