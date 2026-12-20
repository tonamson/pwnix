'use client';

import {useCallback, useEffect, useRef, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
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
import {
  createRateLimitRule,
  deleteRateLimitRule,
  getRateLimitSettings,
  listRateLimitRules,
  updateRateLimitRule,
  updateRateLimitSettings,
} from '@/lib/api';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  RateLimitRule,
  RateLimitRuleInput,
  RateLimitSettings,
  RateLimitSettingsInput,
} from '@/lib/types';

type SettingsForm = {
  default_requests_per_minute: string;
  default_burst: string;
  default_max_concurrent: string;
  default_dns_queries_per_minute: string;
  default_max_requests_per_run_per_domain: string;
  default_l3_packets_per_second: string;
  default_l3_packet_burst: string;
  default_l3_connections_per_minute: string;
  default_l3_connection_burst: string;
  default_l3_max_concurrent: string;
  default_l3_dns_queries_per_minute: string;
  default_l3_dns_burst: string;
};

type L3SettingsField =
  | 'default_l3_packets_per_second'
  | 'default_l3_packet_burst'
  | 'default_l3_connections_per_minute'
  | 'default_l3_connection_burst'
  | 'default_l3_max_concurrent'
  | 'default_l3_dns_queries_per_minute'
  | 'default_l3_dns_burst';

const L3_FIELD_CONFIG: Array<{field: L3SettingsField; labelKey: string; max: number}> = [
  {field: 'default_l3_packets_per_second', labelKey: 'l3PacketsPerSecond', max: 100000},
  {field: 'default_l3_packet_burst', labelKey: 'l3PacketBurst', max: 100000},
  {field: 'default_l3_connections_per_minute', labelKey: 'l3ConnectionsPerMinute', max: 10000},
  {field: 'default_l3_connection_burst', labelKey: 'l3ConnectionBurst', max: 10000},
  {field: 'default_l3_max_concurrent', labelKey: 'l3MaxConcurrent', max: 256},
  {field: 'default_l3_dns_queries_per_minute', labelKey: 'l3DNSQueriesPerMinute', max: 10000},
  {field: 'default_l3_dns_burst', labelKey: 'l3DNSBurst', max: 10000},
];

type RuleForm = {
  pattern: string;
  requests_per_minute: string;
  burst: string;
  max_concurrent: string;
  dns_queries_per_minute: string;
  max_requests_per_run_per_domain: string;
  enabled: boolean;
  note: string;
};

const EMPTY_SETTINGS_FORM: SettingsForm = {
  default_requests_per_minute: '5',
  default_burst: '2',
  default_max_concurrent: '1',
  default_dns_queries_per_minute: '5',
  default_max_requests_per_run_per_domain: '0',
  default_l3_packets_per_second: '100',
  default_l3_packet_burst: '200',
  default_l3_connections_per_minute: '60',
  default_l3_connection_burst: '10',
  default_l3_max_concurrent: '2',
  default_l3_dns_queries_per_minute: '60',
  default_l3_dns_burst: '10',
};

const EMPTY_RULE_FORM: RuleForm = {
  pattern: '',
  requests_per_minute: '',
  burst: '',
  max_concurrent: '',
  dns_queries_per_minute: '0',
  max_requests_per_run_per_domain: '0',
  enabled: true,
  note: '',
};

function settingsToForm(settings: RateLimitSettings): SettingsForm {
  return {
    default_requests_per_minute: String(settings.default_requests_per_minute ?? 0),
    default_burst: String(settings.default_burst ?? 0),
    default_max_concurrent: String(settings.default_max_concurrent ?? 0),
    default_dns_queries_per_minute: String(settings.default_dns_queries_per_minute ?? 0),
    default_max_requests_per_run_per_domain: String(
      settings.default_max_requests_per_run_per_domain ?? 0,
    ),
    default_l3_packets_per_second: String(settings.default_l3_packets_per_second ?? 100),
    default_l3_packet_burst: String(settings.default_l3_packet_burst ?? 200),
    default_l3_connections_per_minute: String(
      settings.default_l3_connections_per_minute ?? 60,
    ),
    default_l3_connection_burst: String(settings.default_l3_connection_burst ?? 10),
    default_l3_max_concurrent: String(settings.default_l3_max_concurrent ?? 2),
    default_l3_dns_queries_per_minute: String(
      settings.default_l3_dns_queries_per_minute ?? 60,
    ),
    default_l3_dns_burst: String(settings.default_l3_dns_burst ?? 10),
  };
}

function ruleToForm(rule: RateLimitRule): RuleForm {
  return {
    pattern: rule.pattern,
    requests_per_minute: String(rule.requests_per_minute),
    burst: String(rule.burst),
    max_concurrent: String(rule.max_concurrent),
    dns_queries_per_minute: String(rule.dns_queries_per_minute),
    max_requests_per_run_per_domain: String(rule.max_requests_per_run_per_domain),
    enabled: Boolean(rule.enabled),
    note: rule.note,
  };
}

function parseWholeNumber(value: string): number | null {
  const trimmed = value.trim();
  if (!/^-?\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function positive(value: string): number | null {
  const parsed = parseWholeNumber(value);
  return parsed !== null && parsed >= 1 ? parsed : null;
}

function nonNegative(value: string): number | null {
  const parsed = parseWholeNumber(value);
  return parsed !== null && parsed >= 0 ? parsed : null;
}

function RateLimitsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-64" />
      <Skeleton className="h-56" />
    </div>
  );
}

export default function RateLimitsClient() {
  const t = useTranslations('RateLimits');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [settingsForm, setSettingsForm] = useState<SettingsForm>(EMPTY_SETTINGS_FORM);
  const [settingsMeta, setSettingsMeta] = useState<{updated_at: string; updated_by: string} | null>(
    null,
  );
  const [settingsError, setSettingsError] = useState('');
  const [savingSettings, setSavingSettings] = useState(false);
  const [rules, setRules] = useState<RateLimitRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [ruleForm, setRuleForm] = useState<RuleForm>(EMPTY_RULE_FORM);
  const [ruleError, setRuleError] = useState('');
  const [savingRule, setSavingRule] = useState(false);
  const [deletingRule, setDeletingRule] = useState<RateLimitRule | null>(null);
  const [deletePending, setDeletePending] = useState(false);
  const patternInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setRules([]);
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
        const [settings, ruleList] = await Promise.all([
          getRateLimitSettings({signal}),
          listRateLimitRules({signal}),
        ]);
        if (signal.aborted) return;
        setSettingsForm(settingsToForm(settings));
        setSettingsMeta({updated_at: settings.updated_at, updated_by: settings.updated_by});
        setRules(ruleList);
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

  const refreshRules = useCallback(async () => {
    try {
      const ruleList = await listRateLimitRules();
      setRules(ruleList);
    } catch (err) {
      toast({
        title: t('rulesRefreshError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    }
  }, [t, toast]);

  async function saveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const l3PacketsPerSecond = positive(settingsForm.default_l3_packets_per_second);
    const l3PacketBurst = positive(settingsForm.default_l3_packet_burst);
    const l3ConnectionsPerMinute = positive(settingsForm.default_l3_connections_per_minute);
    const l3ConnectionBurst = positive(settingsForm.default_l3_connection_burst);
    const l3MaxConcurrent = positive(settingsForm.default_l3_max_concurrent);
    const l3DNSQueriesPerMinute = positive(settingsForm.default_l3_dns_queries_per_minute);
    const l3DNSBurst = positive(settingsForm.default_l3_dns_burst);
    if (
      l3PacketsPerSecond === null ||
      l3PacketBurst === null ||
      l3ConnectionsPerMinute === null ||
      l3ConnectionBurst === null ||
      l3MaxConcurrent === null ||
      l3DNSQueriesPerMinute === null ||
      l3DNSBurst === null
    ) {
      setSettingsError(t('positiveInteger'));
      return;
    }
    if (
      l3PacketsPerSecond > 100000 ||
      l3PacketBurst > 100000 ||
      l3ConnectionsPerMinute > 10000 ||
      l3ConnectionBurst > 10000 ||
      l3MaxConcurrent > 256 ||
      l3DNSQueriesPerMinute > 10000 ||
      l3DNSBurst > 10000
    ) {
      setSettingsError(t('l3RangeInvalid'));
      return;
    }
    const payload: RateLimitSettingsInput = {
      default_requests_per_minute: positive(settingsForm.default_requests_per_minute) ?? -1,
      default_burst: positive(settingsForm.default_burst) ?? -1,
      default_max_concurrent: positive(settingsForm.default_max_concurrent) ?? -1,
      default_dns_queries_per_minute:
        nonNegative(settingsForm.default_dns_queries_per_minute) ?? -1,
      default_max_requests_per_run_per_domain:
        nonNegative(settingsForm.default_max_requests_per_run_per_domain) ?? -1,
      default_l3_packets_per_second: l3PacketsPerSecond,
      default_l3_packet_burst: l3PacketBurst,
      default_l3_connections_per_minute: l3ConnectionsPerMinute,
      default_l3_connection_burst: l3ConnectionBurst,
      default_l3_max_concurrent: l3MaxConcurrent,
      default_l3_dns_queries_per_minute: l3DNSQueriesPerMinute,
      default_l3_dns_burst: l3DNSBurst,
    };
    if (
      payload.default_requests_per_minute < 1 ||
      payload.default_burst < 1 ||
      payload.default_max_concurrent < 1
    ) {
      setSettingsError(t('positiveInteger'));
      return;
    }
    if (
      payload.default_dns_queries_per_minute < 0 ||
      payload.default_max_requests_per_run_per_domain < 0
    ) {
      setSettingsError(t('nonNegativeInteger'));
      return;
    }
    setSettingsError('');
    setSavingSettings(true);
    try {
      const saved = await updateRateLimitSettings(payload);
      setSettingsForm(settingsToForm(saved));
      setSettingsMeta({updated_at: saved.updated_at, updated_by: saved.updated_by});
      toast({title: t('saved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setSettingsError(message);
      toast({title: t('saveError'), description: message, tone: 'danger'});
    } finally {
      setSavingSettings(false);
    }
  }

  function openAddRule() {
    setEditingRuleId(null);
    setRuleForm(EMPTY_RULE_FORM);
    setRuleError('');
    setRuleModalOpen(true);
  }

  function openEditRule(rule: RateLimitRule) {
    setEditingRuleId(rule.id);
    setRuleForm(ruleToForm(rule));
    setRuleError('');
    setRuleModalOpen(true);
  }

  function closeRuleModal() {
    if (savingRule) return;
    setRuleModalOpen(false);
    setEditingRuleId(null);
    setRuleForm(EMPTY_RULE_FORM);
    setRuleError('');
  }

  async function submitRule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const pattern = ruleForm.pattern.trim();
    if (pattern === '') {
      setRuleError(t('patternRequired'));
      return;
    }
    if (/\s/.test(pattern)) {
      setRuleError(t('patternWhitespace'));
      return;
    }
    const rpm = positive(ruleForm.requests_per_minute);
    const burst = positive(ruleForm.burst);
    const maxConcurrent = positive(ruleForm.max_concurrent);
    const dnsPerMinute = nonNegative(ruleForm.dns_queries_per_minute);
    const maxPerDomain = nonNegative(ruleForm.max_requests_per_run_per_domain);
    if (rpm === null || burst === null || maxConcurrent === null) {
      setRuleError(t('positiveInteger'));
      return;
    }
    if (dnsPerMinute === null || maxPerDomain === null) {
      setRuleError(t('nonNegativeInteger'));
      return;
    }
    const payload: RateLimitRuleInput = {
      pattern,
      requests_per_minute: rpm,
      burst,
      max_concurrent: maxConcurrent,
      dns_queries_per_minute: dnsPerMinute,
      max_requests_per_run_per_domain: maxPerDomain,
      enabled: ruleForm.enabled,
      note: ruleForm.note,
    };
    setRuleError('');
    setSavingRule(true);
    try {
      if (editingRuleId) {
        await updateRateLimitRule(editingRuleId, payload);
        toast({title: t('updated'), tone: 'success'});
      } else {
        await createRateLimitRule(payload);
        toast({title: t('created'), tone: 'success'});
      }
      setRuleModalOpen(false);
      setEditingRuleId(null);
      setRuleForm(EMPTY_RULE_FORM);
      await refreshRules();
    } catch (err) {
      const message = errorMessage(err);
      setRuleError(message);
      toast({title: t('ruleSaveError'), description: message, tone: 'danger'});
    } finally {
      setSavingRule(false);
    }
  }

  async function confirmDeleteRule() {
    const target = deletingRule;
    if (!target) return;
    setDeletePending(true);
    try {
      await deleteRateLimitRule(target.id);
      if (editingRuleId === target.id) {
        setRuleModalOpen(false);
        setEditingRuleId(null);
        setRuleForm(EMPTY_RULE_FORM);
      }
      setDeletingRule(null);
      toast({title: t('deleted'), tone: 'success'});
      await refreshRules();
    } catch (err) {
      const message = errorMessage(err);
      toast({title: t('ruleDeleteError'), description: message, tone: 'danger'});
    } finally {
      setDeletePending(false);
    }
  }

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
        <RateLimitsSkeleton label={t('loading')} />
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

      {loadError ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={loadError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded || (loading && rules.length === 0 && !settingsMeta) ? (
        <RateLimitsSkeleton label={t('loading')} />
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('defaultsTitle')}</CardTitle>
              <p className="text-sm text-muted">{t('defaultsIntro')}</p>
              <p className="text-xs text-muted">{t('defaultsHint')}</p>
              {settingsMeta ? (
                <p className="text-xs text-muted">
                  {t('updatedMeta', {
                    time: formatDateTimeLocal(settingsMeta.updated_at, locale),
                    by: settingsMeta.updated_by || '—',
                  })}
                </p>
              ) : null}
            </CardHeader>
            <CardContent>
              <form className="space-y-4" onSubmit={saveSettings}>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                  <div className="space-y-1">
                    <label
                      htmlFor="rate-default-rpm"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('defaultRequestsPerMinute')}
                    </label>
                    <Input
                      id="rate-default-rpm"
                      type="number"
                      min={1}
                      step={1}
                      required
                      value={settingsForm.default_requests_per_minute}
                      onChange={(event) =>
                        setSettingsForm({
                          ...settingsForm,
                          default_requests_per_minute: event.target.value,
                        })
                      }
                    />
                    <p className="text-xs text-muted">{t('defaultRequestsPerMinuteHelp')}</p>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="rate-default-burst"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('defaultBurst')}
                    </label>
                    <Input
                      id="rate-default-burst"
                      type="number"
                      min={1}
                      step={1}
                      required
                      value={settingsForm.default_burst}
                      onChange={(event) =>
                        setSettingsForm({...settingsForm, default_burst: event.target.value})
                      }
                    />
                    <p className="text-xs text-muted">{t('defaultBurstHelp')}</p>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="rate-default-concurrent"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('defaultMaxConcurrent')}
                    </label>
                    <Input
                      id="rate-default-concurrent"
                      type="number"
                      min={1}
                      step={1}
                      required
                      value={settingsForm.default_max_concurrent}
                      onChange={(event) =>
                        setSettingsForm({
                          ...settingsForm,
                          default_max_concurrent: event.target.value,
                        })
                      }
                    />
                    <p className="text-xs text-muted">{t('defaultMaxConcurrentHelp')}</p>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="rate-default-dns"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('defaultDNSQueriesPerMinute')}
                    </label>
                    <Input
                      id="rate-default-dns"
                      type="number"
                      min={0}
                      step={1}
                      required
                      value={settingsForm.default_dns_queries_per_minute}
                      onChange={(event) =>
                        setSettingsForm({
                          ...settingsForm,
                          default_dns_queries_per_minute: event.target.value,
                        })
                      }
                    />
                    <p className="text-xs text-muted">{t('defaultDNSQueriesPerMinuteHelp')}</p>
                  </div>
                  <div className="space-y-1 sm:col-span-2">
                    <label
                      htmlFor="rate-default-run-domain"
                      className="block text-xs font-medium text-muted"
                    >
                      {t('defaultMaxRequestsPerRunPerDomain')}
                    </label>
                    <Input
                      id="rate-default-run-domain"
                      type="number"
                      min={0}
                      step={1}
                      required
                      value={settingsForm.default_max_requests_per_run_per_domain}
                      onChange={(event) =>
                        setSettingsForm({
                          ...settingsForm,
                          default_max_requests_per_run_per_domain: event.target.value,
                        })
                      }
                    />
                    <p className="text-xs text-muted">{t('defaultMaxRequestsPerRunPerDomainHelp')}</p>
                    <p className="text-xs text-muted">{t('unlimitedHint')}</p>
                  </div>
                </div>
                {settingsError ? (
                  <p role="alert" className="text-sm text-danger">
                    {settingsError}
                  </p>
                ) : null}
                <div>
                  <Button type="submit" size="sm" loading={savingSettings}>
                    {t('saveDefaults')}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          <Card>
            <details className="group">
            <summary className="flex cursor-pointer items-center gap-2 text-sm font-medium text-text">
              <span>{t('advancedSummary')}</span>
            </summary>
            <p className="mt-1 px-0 text-xs text-muted">{t('advancedHint')}</p>
            <CardHeader>
              <CardTitle as="h3">{t('l3Title')}</CardTitle>
              <p className="text-xs text-muted">{t('l3Hint')}</p>
            </CardHeader>
            <CardContent>
              <form className="space-y-4" onSubmit={saveSettings}>
                <p
                  role="note"
                  className="rounded-card border border-border bg-surface-2/40 p-3 text-xs text-muted"
                >
                  {t('l3Warning')}
                </p>
                <p className="text-xs text-muted">{t('l3EffectiveRule')}</p>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                  {L3_FIELD_CONFIG.map(({field, labelKey, max}) => (
                    <div key={field} className="space-y-1">
                      <label
                        htmlFor={`rate-${field}`}
                        className="block text-xs font-medium text-muted"
                      >
                        {t(labelKey)}
                      </label>
                      <Input
                        id={`rate-${field}`}
                        type="number"
                        min={1}
                        max={max}
                        step={1}
                        required
                        value={settingsForm[field]}
                        aria-describedby="rate-l3-limits-hint"
                        onChange={(event) =>
                          setSettingsForm({
                            ...settingsForm,
                            [field]: event.target.value,
                          })
                        }
                      />
                    </div>
                  ))}
                </div>
                <p id="rate-l3-limits-hint" className="text-xs text-muted">
                  {t('l3LimitsHint')}
                </p>
                {settingsError ? (
                  <p role="alert" className="text-sm text-danger">
                    {settingsError}
                  </p>
                ) : null}
                <div>
                  <Button type="submit" size="sm" loading={savingSettings}>
                    {t('saveL3Defaults')}
                  </Button>
                </div>
              </form>
            </CardContent>
            </details>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle as="h3">{t('rulesTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('rulesHint')}</p>
                </div>
                <Button size="sm" onClick={openAddRule}>
                  {t('addRule')}
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {rules.length === 0 ? (
                <EmptyState
                  title={t('empty')}
                  description={t('emptyHint')}
                  action={
                    <Button size="sm" onClick={openAddRule}>
                      {t('addRule')}
                    </Button>
                  }
                  className="py-8"
                />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('pattern')}</TableHead>
                      <TableHead className="text-right">{t('requestsPerMinute')}</TableHead>
                      <TableHead className="text-right">{t('burst')}</TableHead>
                      <TableHead className="text-right">{t('maxConcurrent')}</TableHead>
                      <TableHead className="text-right">{t('dnsQueriesPerMinute')}</TableHead>
                      <TableHead className="text-right">{t('maxRequestsPerRunPerDomain')}</TableHead>
                      <TableHead>{t('status')}</TableHead>
                      <TableHead>{t('note')}</TableHead>
                      <TableHead>{t('actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => (
                      <TableRow key={rule.id}>
                        <TableCell className="break-all font-mono text-xs">{rule.pattern}</TableCell>
                        <TableCell className="text-right tabular-nums">
                          {rule.requests_per_minute}
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{rule.burst}</TableCell>
                        <TableCell className="text-right tabular-nums">
                          {rule.max_concurrent}
                        </TableCell>
                        <TableCell className="text-right tabular-nums">
                          {rule.dns_queries_per_minute}
                        </TableCell>
                        <TableCell className="text-right tabular-nums">
                          {rule.max_requests_per_run_per_domain}
                        </TableCell>
                        <TableCell>
                          <Badge tone={rule.enabled ? 'success' : 'neutral'}>
                            {rule.enabled ? t('enabled') : t('disabled')}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-xs break-words text-xs text-muted">
                          {rule.note || '—'}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1.5">
                            <Button variant="secondary" size="sm" onClick={() => openEditRule(rule)}>
                              {t('edit')}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="text-danger hover:bg-danger/10"
                              onClick={() => setDeletingRule(rule)}
                            >
                              {t('delete')}
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </>
      )}

      <Modal
        open={ruleModalOpen}
        onClose={closeRuleModal}
        title={editingRuleId ? t('editRuleTitle') : t('addRuleTitle')}
        description={t('ruleFormHint')}
        size="lg"
        closeLabel={t('close')}
        initialFocusRef={patternInputRef}
        footer={
          <>
            <Button variant="secondary" onClick={closeRuleModal} disabled={savingRule}>
              {t('cancel')}
            </Button>
            <Button type="submit" form="rate-limit-rule-form" loading={savingRule}>
              {editingRuleId ? t('updateRule') : t('addRule')}
            </Button>
          </>
        }
      >
        <form id="rate-limit-rule-form" className="space-y-4" onSubmit={submitRule}>
          <div className="space-y-1">
            <label htmlFor="rule-pattern" className="block text-xs font-medium text-muted">
              {t('pattern')}
            </label>
            <Input
              ref={patternInputRef}
              id="rule-pattern"
              value={ruleForm.pattern}
              onChange={(event) => setRuleForm({...ruleForm, pattern: event.target.value})}
              placeholder={t('patternPlaceholder')}
              required
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="rule-rpm" className="block text-xs font-medium text-muted">
                {t('requestsPerMinute')}
              </label>
              <Input
                id="rule-rpm"
                type="number"
                min={1}
                step={1}
                required
                value={ruleForm.requests_per_minute}
                onChange={(event) =>
                  setRuleForm({...ruleForm, requests_per_minute: event.target.value})
                }
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="rule-burst" className="block text-xs font-medium text-muted">
                {t('burst')}
              </label>
              <Input
                id="rule-burst"
                type="number"
                min={1}
                step={1}
                required
                value={ruleForm.burst}
                onChange={(event) => setRuleForm({...ruleForm, burst: event.target.value})}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="rule-concurrent" className="block text-xs font-medium text-muted">
                {t('maxConcurrent')}
              </label>
              <Input
                id="rule-concurrent"
                type="number"
                min={1}
                step={1}
                required
                value={ruleForm.max_concurrent}
                onChange={(event) => setRuleForm({...ruleForm, max_concurrent: event.target.value})}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="rule-dns" className="block text-xs font-medium text-muted">
                {t('dnsQueriesPerMinute')}
              </label>
              <Input
                id="rule-dns"
                type="number"
                min={0}
                step={1}
                required
                value={ruleForm.dns_queries_per_minute}
                onChange={(event) =>
                  setRuleForm({...ruleForm, dns_queries_per_minute: event.target.value})
                }
              />
            </div>
            <div className="space-y-1 sm:col-span-2">
              <label htmlFor="rule-run-domain" className="block text-xs font-medium text-muted">
                {t('maxRequestsPerRunPerDomain')}
              </label>
              <Input
                id="rule-run-domain"
                type="number"
                min={0}
                step={1}
                required
                value={ruleForm.max_requests_per_run_per_domain}
                onChange={(event) =>
                  setRuleForm({...ruleForm, max_requests_per_run_per_domain: event.target.value})
                }
              />
              <p className="text-xs text-muted">{t('unlimitedHint')}</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <input
              id="rule-enabled"
              type="checkbox"
              className="h-4 w-4 rounded border-border"
              checked={ruleForm.enabled}
              onChange={(event) => setRuleForm({...ruleForm, enabled: event.target.checked})}
            />
            <label htmlFor="rule-enabled" className="text-sm text-text">
              {t('enabled')}
            </label>
          </div>
          <div className="space-y-1">
            <label htmlFor="rule-note" className="block text-xs font-medium text-muted">
              {t('note')}
            </label>
            <Textarea
              id="rule-note"
              value={ruleForm.note}
              onChange={(event) => setRuleForm({...ruleForm, note: event.target.value})}
              placeholder={t('notePlaceholder')}
            />
          </div>
          {ruleError ? (
            <p role="alert" className="text-sm text-danger">
              {ruleError}
            </p>
          ) : null}
        </form>
      </Modal>

      <ConfirmDialog
        open={deletingRule !== null}
        title={t('confirmDeleteTitle')}
        description={
          deletingRule
            ? t('confirmDeleteDescription', {pattern: deletingRule.pattern})
            : undefined
        }
        confirmLabel={t('delete')}
        cancelLabel={t('cancel')}
        loading={deletePending}
        onConfirm={() => void confirmDeleteRule()}
        onCancel={() => {
          if (!deletePending) setDeletingRule(null);
        }}
      />
    </div>
  );
}
