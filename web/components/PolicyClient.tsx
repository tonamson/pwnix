'use client';

import {useEffect, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import ApprovalsClient from '@/components/ApprovalsClient';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {Link} from '@/i18n/navigation';
import {
  ApiError,
  getCampaignPolicy,
  listEngagements,
  updateCampaignPolicy,
} from '@/lib/api';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {classifyV2Error} from '@/lib/v2Errors.mjs';
import type {CampaignPolicy, Engagement} from '@/lib/types';

const CAPABILITIES = ['NET_RAW', 'NET_ADMIN'];
const DEFAULT_STEP_UP_CLASSES = [
  'c2_listener',
  'credential_dump',
  'persistence',
  'destructive',
  'cloud_write',
  'l2_poisoning',
  'pivot_tunnel',
];

type PolicyForm = {
  campaignRules: string;
  caps: string;
  stepUpClasses: string;
  allowedCapabilities: string[];
};

const EMPTY_FORM: PolicyForm = {
  campaignRules: '[]',
  caps: '{}',
  stepUpClasses: JSON.stringify(DEFAULT_STEP_UP_CLASSES, null, 2),
  allowedCapabilities: [],
};

type TabValue = 'policy' | 'approvals';

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQuery(updates: Record<string, string | null>) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  for (const [key, value] of Object.entries(updates)) {
    if (value === null || value === '') params.delete(key);
    else params.set(key, value);
  }
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

function formatJson(value: unknown, fallback: string): string {
  if (value === undefined || value === null) return fallback;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return fallback;
  }
}

function formFromPolicy(policy: CampaignPolicy): PolicyForm {
  return {
    campaignRules: formatJson(policy.campaign_rules, '[]'),
    caps: formatJson(policy.caps, '{}'),
    stepUpClasses: formatJson(policy.step_up_classes, JSON.stringify(DEFAULT_STEP_UP_CLASSES, null, 2)),
    allowedCapabilities: stringList(policy.allowed_capabilities),
  };
}

function parseJson(raw: string): {ok: true; value: unknown} | {ok: false} {
  const trimmed = raw.trim();
  if (trimmed === '') return {ok: true, value: undefined};
  try {
    return {ok: true, value: JSON.parse(trimmed)};
  } catch {
    return {ok: false};
  }
}

function PolicySkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-24" />
      <Skeleton className="h-64" />
    </div>
  );
}

export default function PolicyClient() {
  const t = useTranslations('Policy');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [activeTab, setActiveTab] = useState<TabValue>('policy');

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [policy, setPolicy] = useState<CampaignPolicy | null>(null);
  const [form, setForm] = useState<PolicyForm>(EMPTY_FORM);
  const [loadingPolicy, setLoadingPolicy] = useState(false);
  const [policyLoaded, setPolicyLoaded] = useState(false);
  const [policyError, setPolicyError] = useState('');
  const [formError, setFormError] = useState('');
  const [saving, setSaving] = useState(false);

  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    const sync = () => {
      const tab = queryParam('tab');
      setActiveTab(tab === 'approvals' ? 'approvals' : 'policy');
    };
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoaded(false);
      setEngagementsError('');
      setSelectedEngagementId('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEngagementsError('');
    void listEngagements({signal})
      .then((list) => {
        if (signal.aborted) return;
        setEngagements(list);
        setEngagementsLoaded(true);
        const fromQuery = queryParam('engagement_id');
        const next = list.some((item) => item.id === fromQuery) ? fromQuery : (list[0]?.id ?? '');
        setSelectedEngagementId(next);
        if (next) updateQuery({engagement_id: next});
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setEngagementsError(errorMessage(err));
        setEngagementsLoaded(true);
      });
    return () => controller.abort();
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setPolicy(null);
      setPolicyLoaded(false);
      setLoadingPolicy(false);
      setPolicyError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoadingPolicy(true);
    setPolicyError('');
    void getCampaignPolicy(selectedEngagementId, {signal})
      .then((data) => {
        if (signal.aborted) return;
        setPolicy(data);
        setForm(formFromPolicy(data));
        setPolicyLoaded(true);
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setPolicyError(errorMessage(err));
        setPolicyLoaded(false);
      })
      .finally(() => {
        if (!signal.aborted) setLoadingPolicy(false);
      });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick]);

  function selectEngagement(nextId: string) {
    if (nextId === selectedEngagementId) return;
    setSelectedEngagementId(nextId);
    setPolicy(null);
    setPolicyLoaded(false);
    setPolicyError('');
    setFormError('');
    updateQuery({engagement_id: nextId || null, id: null});
  }

  function changeTab(next: string) {
    const tab: TabValue = next === 'approvals' ? 'approvals' : 'policy';
    setActiveTab(tab);
    updateQuery({tab: tab === 'approvals' ? 'approvals' : null});
  }

  function toggleCapability(capability: string, checked: boolean) {
    setForm((current) => {
      const set = new Set(current.allowedCapabilities);
      if (checked) set.add(capability);
      else set.delete(capability);
      const ordered = CAPABILITIES.filter((item) => set.has(item));
      for (const item of set) {
        if (!ordered.includes(item)) ordered.push(item);
      }
      return {...current, allowedCapabilities: ordered};
    });
  }

  function policyErrorMessage(err: unknown): string {
    if (err instanceof ApiError) {
      const {kind, field} = classifyV2Error(err);
      const fieldLabels: Record<string, string> = {
        campaign_rules: t('campaignRules'),
        caps: t('caps'),
        step_up_classes: t('stepUpClasses'),
        allowed_capabilities: t('allowedCapabilities'),
      };
      const label = fieldLabels[field] ?? t('validationField');
      switch (kind) {
        case 'validationJson':
          return t('validationJson', {field: label});
        case 'validationJsonArray':
          return t('validationArray', {field: label});
        case 'validationJsonObject':
          return t('validationObject', {field: label});
        case 'validationTooLarge':
          return t('validationTooLarge', {field: label});
        case 'validationStepUpClasses':
          return t('validationStepUpClasses');
        case 'validationCapabilities':
          return t('validationCapabilities');
        case 'validationCampaignRules':
          return t('validationCampaignRules');
        case 'validationCaps':
          return t('validationCaps');
        default:
          return err.code ? t('requestError') : errorMessage(err);
      }
    }
    return errorMessage(err);
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId) return;
    const rulesParsed = parseJson(form.campaignRules);
    if (!rulesParsed.ok) {
      setFormError(t('validationJson', {field: t('campaignRules')}));
      return;
    }
    const rulesValue = rulesParsed.value === undefined ? [] : rulesParsed.value;
    if (!Array.isArray(rulesValue)) {
      setFormError(t('validationArray', {field: t('campaignRules')}));
      return;
    }
    const capsParsed = parseJson(form.caps);
    if (!capsParsed.ok) {
      setFormError(t('validationJson', {field: t('caps')}));
      return;
    }
    const capsValue = capsParsed.value === undefined ? {} : capsParsed.value;
    if (capsValue === null || typeof capsValue !== 'object' || Array.isArray(capsValue)) {
      setFormError(t('validationObject', {field: t('caps')}));
      return;
    }
    const stepUpParsed = parseJson(form.stepUpClasses);
    if (!stepUpParsed.ok) {
      setFormError(t('validationJson', {field: t('stepUpClasses')}));
      return;
    }
    const stepUpValue =
      stepUpParsed.value === undefined ? [...DEFAULT_STEP_UP_CLASSES] : stepUpParsed.value;
    const validStepUp =
      Array.isArray(stepUpValue) &&
      stepUpValue.every((item) => typeof item === 'string' && item.trim() !== '') &&
      new Set(stepUpValue.map((item) => (item as string).trim())).size === stepUpValue.length;
    if (!validStepUp) {
      setFormError(t('validationStepUpClasses'));
      return;
    }
    setSaving(true);
    setFormError('');
    try {
      const saved = await updateCampaignPolicy(selectedEngagementId, {
        campaign_rules: rulesValue,
        caps: capsValue,
        step_up_classes: (stepUpValue as string[]).map((item) => item.trim()),
        allowed_capabilities: form.allowedCapabilities,
      });
      setPolicy(saved);
      setForm(formFromPolicy(saved));
      toast({title: t('saved'), tone: 'success'});
    } catch (err) {
      setFormError(`${t('saveError')}: ${policyErrorMessage(err)}`);
    } finally {
      setSaving(false);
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
          loading={loadingPolicy}
          onClick={() => setReloadTick((value) => value + 1)}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" data-testid="policy-page">
        {header}
        <PolicySkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6" data-testid="policy-page">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (engagementsError) {
    return (
      <div className="space-y-6" data-testid="policy-page">
        {header}
        <ErrorState
          title={t('loadError')}
          message={engagementsError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  if (!engagementsLoaded) {
    return (
      <div className="space-y-6" data-testid="policy-page">
        {header}
        <PolicySkeleton label={t('loading')} />
      </div>
    );
  }

  if (engagements.length === 0) {
    return (
      <div className="space-y-6" data-testid="policy-page">
        {header}
        <EmptyState
          title={t('noEngagements')}
          description={t('noEngagementsHint')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center justify-center rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-6" data-testid="policy-page">
      {header}

      <Card>
        <CardContent className="pt-4">
          <label htmlFor="policy-engagement" className="mb-1 block text-xs font-medium text-muted">
            {t('engagement')}
          </label>
          <Select
            id="policy-engagement"
            data-testid="policy-engagement-select"
            value={selectedEngagementId}
            onChange={(event) => selectEngagement(event.target.value)}
          >
            {engagements.map((engagement) => (
              <option key={engagement.id} value={engagement.id}>
                {engagement.name} ({engagement.status})
              </option>
            ))}
          </Select>
        </CardContent>
      </Card>

      <Tabs value={activeTab} onValueChange={changeTab}>
        <TabsList aria-label={t('title')} data-testid="policy-tabs">
          <TabsTrigger value="policy">{t('tabPolicy')}</TabsTrigger>
          <TabsTrigger value="approvals">{t('tabApprovals')}</TabsTrigger>
        </TabsList>

        <TabsContent value="policy" className="space-y-4">
          {policyError ? (
            <ErrorState
              title={t('loadError')}
              message={policyError}
              onRetry={() => setReloadTick((value) => value + 1)}
              retryLabel={t('retry')}
            />
          ) : !policyLoaded ? (
            <PolicySkeleton label={t('loading')} />
          ) : (
            <Card data-testid="policy-card">
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <CardTitle>{t('policyTitle')}</CardTitle>
                  {policy?.updated_at ? (
                    <Badge tone="neutral" data-testid="policy-updated-at">
                      {t('updatedAt')}: {formatDateTimeLocal(policy.updated_at, locale)}
                    </Badge>
                  ) : null}
                </div>
                <p className="text-xs text-muted">{t('policyHint')}</p>
              </CardHeader>
              <CardContent>
                <form onSubmit={savePolicy} data-testid="policy-form" className="space-y-4">
                  {formError ? (
                    <p
                      role="alert"
                      data-testid="policy-error"
                      className="rounded-card border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
                    >
                      {formError}
                    </p>
                  ) : null}

                  <div className="space-y-1">
                    <label
                      htmlFor="policy-campaign-rules"
                      className="block text-sm font-medium text-text"
                    >
                      {t('campaignRules')}
                    </label>
                    <p className="text-xs text-muted">{t('campaignRulesHint')}</p>
                    <Textarea
                      id="policy-campaign-rules"
                      data-testid="policy-campaign-rules"
                      value={form.campaignRules}
                      onChange={(event) =>
                        setForm({...form, campaignRules: event.target.value})
                      }
                      className="min-h-36 font-mono text-xs"
                      spellCheck={false}
                    />
                  </div>

                  <div className="space-y-1">
                    <label htmlFor="policy-caps" className="block text-sm font-medium text-text">
                      {t('caps')}
                    </label>
                    <p className="text-xs text-muted">{t('capsHint')}</p>
                    <Textarea
                      id="policy-caps"
                      data-testid="policy-caps"
                      value={form.caps}
                      onChange={(event) => setForm({...form, caps: event.target.value})}
                      className="min-h-28 font-mono text-xs"
                      spellCheck={false}
                    />
                  </div>

                  <div className="space-y-1">
                    <label
                      htmlFor="policy-step-up-classes"
                      className="block text-sm font-medium text-text"
                    >
                      {t('stepUpClasses')}
                    </label>
                    <p className="text-xs text-muted">{t('stepUpClassesHint')}</p>
                    <Textarea
                      id="policy-step-up-classes"
                      data-testid="policy-step-up-classes"
                      value={form.stepUpClasses}
                      onChange={(event) =>
                        setForm({...form, stepUpClasses: event.target.value})
                      }
                      className="min-h-28 font-mono text-xs"
                      spellCheck={false}
                    />
                  </div>

                  <fieldset className="space-y-2">
                    <legend className="text-sm font-medium text-text">
                      {t('allowedCapabilities')}
                    </legend>
                    <div className="flex flex-wrap gap-4">
                      {CAPABILITIES.map((capability) => {
                        const checked = form.allowedCapabilities.includes(capability);
                        const label =
                          capability === 'NET_RAW'
                            ? t('capabilityNetRaw')
                            : t('capabilityNetAdmin');
                        return (
                          <label
                            key={capability}
                            className="flex items-center gap-2 text-sm text-text"
                          >
                            <input
                              type="checkbox"
                              data-testid={`policy-capability-${capability}`}
                              checked={checked}
                              onChange={(event) =>
                                toggleCapability(capability, event.target.checked)
                              }
                            />
                            <span>{label}</span>
                          </label>
                        );
                      })}
                    </div>
                  </fieldset>

                  <Button type="submit" data-testid="policy-save" loading={saving}>
                    {t('save')}
                  </Button>
                </form>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        <TabsContent value="approvals" className="space-y-4">
          <p className="text-sm text-muted">{t('approvalsHelp')}</p>
          <ApprovalsClient
            key={selectedEngagementId}
            embedded
            engagementId={selectedEngagementId}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
