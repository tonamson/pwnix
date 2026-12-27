'use client';

import {useCallback, useEffect, useMemo, useState, type FormEvent} from 'react';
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
  Modal,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  getLabServiceActions,
  getLabSettings,
  getPolicy,
  listEngagements,
  listLabServices,
  stopLabService,
  updateLabSettings,
  updatePolicy,
} from '@/lib/api';
import {
  LAB_PROFILES,
  isUnsetLabTimestamp,
  labEnableRequiresConfirm,
  labServiceCanStop,
  labSettingsFormFromResponse,
  labSettingsUpdatePayload,
  policyUpdatePayloadFrom,
  toggleLabListValue,
} from '@/lib/labUi.mjs';
import type {LabSettingsFormState} from '@/lib/labUi.mjs';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  Engagement,
  LabService,
  LabServiceActions,
  LabSettings,
  Policy,
  PolicyInput,
} from '@/lib/types';

type PolicyLabForm = {
  cloud_enabled: boolean;
  phase3_enabled: boolean;
  lab_profiles: string[];
};

function policyFormFrom(policy: Policy | null): PolicyLabForm {
  return {
    cloud_enabled: Boolean(policy?.cloud_enabled),
    phase3_enabled: Boolean(policy?.phase3_enabled),
    lab_profiles: Array.isArray(policy?.lab_profiles) ? [...policy.lab_profiles] : [],
  };
}

function isZeroTimestamp(value: string | undefined | null): boolean {
  return isUnsetLabTimestamp(value);
}

function timestampText(value: string | undefined | null, locale: string): string {
  if (isZeroTimestamp(value)) return '—';
  return formatDateTimeLocal(value as string, locale);
}

function riskTone(risk: string): 'success' | 'warning' | 'danger' | 'neutral' {
  switch (risk) {
    case 'critical':
    case 'high':
      return 'danger';
    case 'medium':
      return 'warning';
    default:
      return 'neutral';
  }
}

function serviceStatusTone(status: string): 'success' | 'warning' | 'danger' | 'info' | 'neutral' {
  switch (status) {
    case 'running':
      return 'success';
    case 'creating':
      return 'info';
    case 'stopping':
      return 'warning';
    case 'failed':
      return 'danger';
    default:
      return 'neutral';
  }
}

function healthTone(health: string): 'success' | 'warning' | 'danger' | 'neutral' {
  switch (health) {
    case 'healthy':
      return 'success';
    case 'unhealthy':
      return 'danger';
    default:
      return 'neutral';
  }
}

function cleanupTone(state: string): 'success' | 'warning' | 'danger' | 'neutral' {
  switch (state) {
    case 'done':
      return 'success';
    case 'requested':
      return 'warning';
    case 'failed':
      return 'danger';
    default:
      return 'neutral';
  }
}

function actionParamNames(schema: Record<string, unknown> | null | undefined): string[] {
  if (!schema || typeof schema !== 'object') return [];
  const properties = (schema as {properties?: unknown}).properties;
  if (!properties || typeof properties !== 'object' || Array.isArray(properties)) return [];
  return Object.keys(properties as Record<string, unknown>);
}

function LabSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-56" />
      <Skeleton className="h-44" />
    </div>
  );
}

export default function LabClient() {
  const t = useTranslations('Lab');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [settings, setSettings] = useState<LabSettings | null>(null);
  const [settingsForm, setSettingsForm] = useState<LabSettingsFormState>({
    allowed_lab_profiles: [],
    enabled_services: [],
  });
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [settingsError, setSettingsError] = useState('');
  const [settingsFormError, setSettingsFormError] = useState('');
  const [savingSettings, setSavingSettings] = useState(false);
  const [confirmingSettings, setConfirmingSettings] = useState(false);

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [policy, setPolicy] = useState<Policy | null>(null);
  const [policyForm, setPolicyForm] = useState<PolicyLabForm>(policyFormFrom(null));
  const [policyLoading, setPolicyLoading] = useState(false);
  const [policyLoaded, setPolicyLoaded] = useState(false);
  const [policyError, setPolicyError] = useState('');
  const [policySaveError, setPolicySaveError] = useState('');
  const [savingPolicy, setSavingPolicy] = useState(false);

  const [services, setServices] = useState<LabService[]>([]);
  const [servicesLoading, setServicesLoading] = useState(false);
  const [servicesLoaded, setServicesLoaded] = useState(false);
  const [servicesError, setServicesError] = useState('');
  const [servicesReloadTick, setServicesReloadTick] = useState(0);

  const [stoppingService, setStoppingService] = useState<LabService | null>(null);
  const [stopPending, setStopPending] = useState(false);

  const [actionsService, setActionsService] = useState<LabService | null>(null);
  const [actionsData, setActionsData] = useState<LabServiceActions | null>(null);
  const [actionsLoading, setActionsLoading] = useState(false);
  const [actionsError, setActionsError] = useState('');

  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);

  const resetEngagementData = useCallback(() => {
    setPolicy(null);
    setPolicyForm(policyFormFrom(null));
    setPolicyLoaded(false);
    setPolicyError('');
    setPolicySaveError('');
    setServices([]);
    setServicesLoaded(false);
    setServicesError('');
    setActionsService(null);
    setActionsData(null);
    setActionsError('');
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setSettings(null);
      setSettingsForm(labSettingsFormFromResponse(null));
      setSettingsLoaded(false);
      setSettingsError('');
      setEngagements([]);
      setEngagementsError('');
      setSelectedEngagementId('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setSettingsLoading(true);
      setEngagementsLoading(true);
      setSettingsError('');
      setEngagementsError('');
      const [settingsResult, engagementsResult] = await Promise.allSettled([
        getLabSettings({signal}),
        listEngagements({signal}),
      ]);
      if (signal.aborted) return;
      if (settingsResult.status === 'fulfilled') {
        setSettings(settingsResult.value);
        setSettingsForm(labSettingsFormFromResponse(settingsResult.value));
      } else {
        setSettingsError(errorMessage(settingsResult.reason));
      }
      setSettingsLoaded(true);
      if (engagementsResult.status === 'fulfilled') {
        const list = engagementsResult.value;
        setEngagements(list);
        setSelectedEngagementId((current) =>
          current && list.some((engagement) => engagement.id === current)
            ? current
            : (list[0]?.id ?? ''),
        );
      } else {
        setEngagementsError(errorMessage(engagementsResult.reason));
      }
      setSettingsLoading(false);
      setEngagementsLoading(false);
    }
    void load();
    return () => controller.abort();
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setPolicy(null);
      setPolicyForm(policyFormFrom(null));
      setPolicyLoaded(false);
      setPolicyError('');
      setPolicySaveError('');
      setPolicyLoading(false);
      return;
    }
    const engagementId = selectedEngagementId;
    const controller = new AbortController();
    const {signal} = controller;
    async function loadPolicy() {
      setPolicyLoading(true);
      setPolicyError('');
      setPolicySaveError('');
      try {
        const result = await getPolicy(engagementId, {signal});
        if (signal.aborted) return;
        setPolicy(result);
        setPolicyForm(policyFormFrom(result));
      } catch (err) {
        if (signal.aborted) return;
        setPolicy(null);
        setPolicyForm(policyFormFrom(null));
        setPolicyError(errorMessage(err));
      } finally {
        if (!signal.aborted) {
          setPolicyLoaded(true);
          setPolicyLoading(false);
        }
      }
    }
    void loadPolicy();
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setServices([]);
      setServicesLoaded(false);
      setServicesError('');
      setServicesLoading(false);
      return;
    }
    const engagementId = selectedEngagementId;
    const controller = new AbortController();
    const {signal} = controller;
    async function loadServices() {
      setServicesLoading(true);
      setServicesError('');
      try {
        const result = await listLabServices(engagementId, {signal});
        if (signal.aborted) return;
        setServices(result);
      } catch (err) {
        if (signal.aborted) return;
        setServices([]);
        setServicesError(errorMessage(err));
      } finally {
        if (!signal.aborted) {
          setServicesLoaded(true);
          setServicesLoading(false);
        }
      }
    }
    void loadServices();
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick, servicesReloadTick]);

  function selectEngagement(engagementId: string) {
    if (engagementId === selectedEngagementId) return;
    resetEngagementData();
    setPolicyLoading(true);
    setServicesLoading(true);
    setSelectedEngagementId(engagementId);
  }

  const selectedEngagement = useMemo(
    () => engagements.find((engagement) => engagement.id === selectedEngagementId) ?? null,
    [engagements, selectedEngagementId],
  );

  const labGloballyDisabled =
    settingsForm.allowed_lab_profiles.length === 0 && settingsForm.enabled_services.length === 0;

  async function persistSettings(confirmed: boolean) {
    setSettingsFormError('');
    setSavingSettings(true);
    try {
      const payload = confirmed
        ? {...labSettingsUpdatePayload(settingsForm, true), confirm: true}
        : labSettingsUpdatePayload(settingsForm, false);
      const saved = await updateLabSettings(payload);
      setSettings(saved);
      setSettingsForm(labSettingsFormFromResponse(saved));
      setConfirmingSettings(false);
      toast({title: t('saved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setSettingsFormError(message);
      toast({title: t('saveError'), description: message, tone: 'danger'});
    } finally {
      setSavingSettings(false);
    }
  }

  function submitSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSettingsFormError('');
    if (labEnableRequiresConfirm(settingsForm)) {
      setConfirmingSettings(true);
      return;
    }
    void persistSettings(false);
  }

  function toggleProfile(profile: string, checked: boolean) {
    setSettingsForm((form) => ({
      ...form,
      allowed_lab_profiles: toggleLabListValue(form.allowed_lab_profiles, profile, checked),
    }));
  }

  function toggleService(serviceName: string, checked: boolean) {
    setSettingsForm((form) => ({
      ...form,
      enabled_services: toggleLabListValue(form.enabled_services, serviceName, checked),
    }));
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId || !policy) return;
    setSavingPolicy(true);
    setPolicySaveError('');
    try {
      // The policy PUT replaces every field, so the complete payload is built
      // from the loaded policy with only the M7 opt-in fields overridden.
      const payload: PolicyInput = policyUpdatePayloadFrom(policy, {
        cloud_enabled: policyForm.cloud_enabled,
        phase3_enabled: policyForm.phase3_enabled,
        lab_profiles: policyForm.lab_profiles,
      });
      const saved = await updatePolicy(selectedEngagementId, payload);
      setPolicy(saved);
      setPolicyForm(policyFormFrom(saved));
      setPolicySaveError('');
      toast({title: t('policySaved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      // Keep the loaded policy form visible with its edited toggles; only the
      // save error message changes.
      setPolicySaveError(message);
      toast({title: t('policySaveError'), description: message, tone: 'danger'});
    } finally {
      setSavingPolicy(false);
    }
  }

  async function confirmStopService() {
    const target = stoppingService;
    if (!target || !selectedEngagementId) return;
    setStopPending(true);
    try {
      const result = await stopLabService(selectedEngagementId, target.id);
      setStoppingService(null);
      setServices((current) =>
        current.map((service) =>
          service.id === target.id
            ? {
                ...service,
                status: result.status || 'stopping',
                cleanup_state: 'requested',
              }
            : service,
        ),
      );
      toast({
        title: t('stopRequested'),
        description: t('stopRequestedDescription', {jobId: result.job_id}),
        tone: 'success',
      });
    } catch (err) {
      toast({title: t('stopError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setStopPending(false);
    }
  }

  async function openServiceActions(service: LabService) {
    if (!selectedEngagementId) return;
    setActionsService(service);
    setActionsData(null);
    setActionsError('');
    setActionsLoading(true);
    try {
      const result = await getLabServiceActions(selectedEngagementId, service.id);
      setActionsData(result);
    } catch (err) {
      setActionsError(errorMessage(err));
    } finally {
      setActionsLoading(false);
    }
  }

  function profileLabel(profile: string): string {
    if (profile === 'lab-isolated') return t('profileIsolated');
    if (profile === 'lab-windows') return t('profileWindows');
    if (profile === 'lab-cloud') return t('profileCloud');
    return profile;
  }

  function profileHint(profile: string): string {
    if (profile === 'lab-isolated') return t('profileIsolatedHint');
    if (profile === 'lab-windows') return t('profileWindowsHint');
    if (profile === 'lab-cloud') return t('profileCloudHint');
    return '';
  }

  function runnerLabel(name: string): string {
    if (name === 'wine') return t('runnerWine');
    if (name === 'qemu') return t('runnerQemu');
    return name;
  }

  function serviceStatusLabel(status: string): string {
    switch (status) {
      case 'creating':
        return t('statusCreating');
      case 'running':
        return t('statusRunning');
      case 'stopping':
        return t('statusStopping');
      case 'stopped':
        return t('statusStopped');
      case 'failed':
        return t('statusFailed');
      case 'cleaned':
        return t('statusCleaned');
      default:
        return status;
    }
  }

  function healthLabel(health: string): string {
    switch (health) {
      case 'healthy':
        return t('healthHealthy');
      case 'unhealthy':
        return t('healthUnhealthy');
      default:
        return t('healthUnknown');
    }
  }

  function cleanupLabel(state: string): string {
    switch (state) {
      case 'requested':
        return t('cleanupRequested');
      case 'done':
        return t('cleanupDone');
      case 'failed':
        return t('cleanupFailed');
      default:
        return t('cleanupNone');
    }
  }

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <div className="flex flex-wrap items-center gap-2">
          <Link
            href={{
              pathname: '/sessions',
              query: selectedEngagementId ? {engagement_id: selectedEngagementId} : undefined,
            }}
            className="inline-flex items-center text-sm font-medium text-primary hover:underline"
          >
            {t('openSessionsC2')}
          </Link>
          <Button
            variant="secondary"
            size="sm"
            loading={settingsLoading || servicesLoading}
            onClick={() => {
              setRetryTick((value) => value + 1);
              setReloadTick((value) => value + 1);
            }}
          >
            {t('refresh')}
          </Button>
        </div>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6">
        {header}
        <LabSkeleton label={t('loading')} />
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

      {settingsError ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={settingsError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !settingsLoaded || !settings ? (
        <LabSkeleton label={t('loading')} />
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('settingsTitle')}</CardTitle>
              <p className="text-sm text-muted">{t('settingsPlainIntro')}</p>
              <p className="text-xs text-muted">{t('settingsHint')}</p>
              {settings.updated_at ? (
                <p className="text-xs text-muted">
                  {t('settingsUpdatedAt')}: {timestampText(settings.updated_at, locale)}
                </p>
              ) : null}
            </CardHeader>
            <CardContent className="space-y-4">
              <div
                role="note"
                className="rounded-none border border-warning/40 bg-warning/10 p-3 text-xs text-warning"
              >
                <p className="font-semibold">{t('securityWarningTitle')}</p>
                <p>{t('securityWarning')}</p>
              </div>
              {labGloballyDisabled ? (
                <div
                  role="note"
                  className="rounded-none border border-border bg-surface-2/40 p-3 text-xs text-muted"
                >
                  <p className="font-semibold text-text">{t('disabledByDefaultTitle')}</p>
                  <p>{t('disabledByDefault')}</p>
                </div>
              ) : null}

              <form className="space-y-5" onSubmit={submitSettings}>
                <fieldset className="space-y-3">
                  <legend className="text-sm font-semibold text-text">
                    {t('labProfilesTitle')}
                  </legend>
                  <p className="text-xs text-muted">{t('labProfilesHint')}</p>
                  <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                    {LAB_PROFILES.map((profile) => {
                      const checked = settingsForm.allowed_lab_profiles.includes(profile);
                      const inputId = `lab-profile-${profile}`;
                      return (
                        <div
                          key={profile}
                          className="space-y-1 rounded-none border border-border p-3"
                        >
                          <div className="flex items-center gap-2">
                            <input
                              id={inputId}
                              type="checkbox"
                              className="h-4 w-4 rounded-none border-border"
                              checked={checked}
                              onChange={(event) => toggleProfile(profile, event.target.checked)}
                            />
                            <label htmlFor={inputId} className="text-sm font-medium text-text">
                              {profileLabel(profile)}
                            </label>
                            <Badge tone={checked ? 'warning' : 'neutral'}>
                              {checked ? t('policyEnabled') : t('policyDisabled')}
                            </Badge>
                          </div>
                          <p className="text-xs text-muted">{profileHint(profile)}</p>
                        </div>
                      );
                    })}
                  </div>
                </fieldset>

                <fieldset className="space-y-3">
                  <legend className="text-sm font-semibold text-text">
                    {t('servicesTitle')}
                  </legend>
                  <p className="text-xs text-muted">{t('servicesHint')}</p>
                  <ul className="space-y-3">
                    {settings.descriptors.map((descriptor) => {
                      const checked = settingsForm.enabled_services.includes(descriptor.name);
                      const inputId = `lab-service-${descriptor.name}`;
                      return (
                        <li
                          key={descriptor.name}
                          className="space-y-2 rounded-none border border-border p-3"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <input
                              id={inputId}
                              type="checkbox"
                              className="h-4 w-4 rounded-none border-border"
                              checked={checked}
                              onChange={(event) => toggleService(descriptor.name, event.target.checked)}
                            />
                            <label htmlFor={inputId} className="text-sm font-medium text-text">
                              {descriptor.title}
                            </label>
                            <span className="font-mono text-xs text-muted">{descriptor.name}</span>
                            <Badge tone={descriptor.availability ? 'success' : 'danger'}>
                              {descriptor.availability ? t('available') : t('unavailable')}
                            </Badge>
                            <Badge tone={riskTone(descriptor.risk)}>{descriptor.risk}</Badge>
                            <Badge tone="info">{descriptor.approval_class}</Badge>
                            {descriptor.optional ? (
                              <Badge tone="neutral">{t('optional')}</Badge>
                            ) : null}
                          </div>
                          <p className="text-xs text-muted">
                            {t('license')}: {descriptor.license}
                            {descriptor.license_note ? ` — ${descriptor.license_note}` : ''}
                          </p>
                          <p className="text-xs text-muted">
                            {t('labProfile')}: {profileLabel(descriptor.lab_profile)}
                            {` · ${t('image')}: `}
                            <span className="font-mono">{descriptor.image}</span>
                          </p>
                          {!descriptor.availability ? (
                            <p
                              role="note"
                              className="rounded-none border border-danger/30 bg-danger/10 p-2 text-xs text-danger"
                            >
                              {t('unavailableReason')}: {descriptor.availability_reason}
                            </p>
                          ) : null}
                        </li>
                      );
                    })}
                  </ul>
                </fieldset>

                {settingsFormError ? (
                  <p role="alert" className="text-sm text-danger">
                    {settingsFormError}
                  </p>
                ) : null}
                <div>
                  <Button type="submit" size="sm" loading={savingSettings}>
                    {t('saveSettings')}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          <Card>
            <details>
            <summary className="cursor-pointer text-sm font-medium text-text">
              {t('advancedAvailabilitySummary')}
            </summary>
            <CardHeader>
              <CardTitle as="h3">{t('availabilityTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('advancedAvailabilityHint')}</p>
              <p className="text-xs text-muted">{t('availabilityHint')}</p>
            </CardHeader>
            <CardContent className="space-y-5">
              <section aria-labelledby="lab-runners-title" className="space-y-2">
                <h3 id="lab-runners-title" className="text-sm font-semibold text-text">
                  {t('runnersTitle')}
                </h3>
                <p className="text-xs text-muted">{t('runnersHint')}</p>
                <div className="grid gap-3 sm:grid-cols-2">
                  {settings.runner_availability.map((runner) => (
                    <div
                      key={runner.name}
                      className="space-y-1 rounded-none border border-border p-3"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-text">
                          {runnerLabel(runner.name)}
                        </span>
                        <span className="font-mono text-xs text-muted">{runner.name}</span>
                        <Badge tone={runner.available ? 'success' : 'danger'}>
                          {runner.available ? t('available') : t('unavailable')}
                        </Badge>
                      </div>
                      {!runner.available && runner.reason ? (
                        <p className="break-words text-xs text-danger">{runner.reason}</p>
                      ) : null}
                    </div>
                  ))}
                </div>
              </section>

              <section aria-labelledby="lab-images-title" className="space-y-2">
                <h3 id="lab-images-title" className="text-sm font-semibold text-text">
                  {t('imagesTitle')}
                </h3>
                <p className="text-xs text-muted">{t('imagesHint')}</p>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('image')}</TableHead>
                      <TableHead>{t('status')}</TableHead>
                      <TableHead>{t('reason')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {settings.image_build_status.map((image) => (
                      <TableRow key={image.name}>
                        <TableCell className="break-all font-mono text-xs">{image.name}</TableCell>
                        <TableCell>
                          <Badge tone={image.available ? 'success' : 'danger'}>
                            {image.available ? t('imageAvailable') : t('imageUnavailable')}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-xl break-words text-xs text-muted">
                          {image.available ? '—' : image.reason}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </section>

              {settings.skipped_tools.length > 0 ? (
                <section aria-labelledby="lab-skipped-title" className="space-y-2">
                  <h3 id="lab-skipped-title" className="text-sm font-semibold text-text">
                    {t('skippedTitle')}
                  </h3>
                  <p className="text-xs text-muted">{t('skippedHint')}</p>
                  <ul className="space-y-3">
                    {settings.skipped_tools.map((tool) => (
                      <li
                        key={tool.name}
                        className="space-y-1 rounded-none border border-border p-3"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm text-text">{tool.name}</span>
                          <span className="font-mono text-xs text-muted">{tool.image_ref}</span>
                          <Badge tone="danger">{t('unavailable')}</Badge>
                          {tool.license ? <Badge tone="neutral">{tool.license}</Badge> : null}
                        </div>
                        {tool.license_note ? (
                          <p className="text-xs text-muted">{tool.license_note}</p>
                        ) : null}
                        <p className="break-words text-xs text-danger">{tool.reason}</p>
                      </li>
                    ))}
                  </ul>
                </section>
              ) : null}
            </CardContent>
            </details>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('engagementTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('engagementHint')}</p>
            </CardHeader>
            <CardContent className="space-y-4">
              {engagementsError ? (
                <ErrorState
                  title={t('engagementsLoadError')}
                  message={engagementsError}
                  onRetry={() => setRetryTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : engagementsLoading && engagements.length === 0 ? (
                <Skeleton className="h-10" />
              ) : engagements.length === 0 ? (
                <EmptyState title={t('noEngagements')} description={t('noEngagementsHint')} />
              ) : (
                <>
                  <div className="max-w-md space-y-1">
                    <label htmlFor="lab-engagement" className="block text-xs font-medium text-muted">
                      {t('selectEngagement')}
                    </label>
                    <Select
                      id="lab-engagement"
                      value={selectedEngagementId}
                      onChange={(event) => selectEngagement(event.target.value)}
                    >
                      {engagements.map((engagement) => (
                        <option key={engagement.id} value={engagement.id}>
                          {engagement.name}
                        </option>
                      ))}
                    </Select>
                  </div>

                  <section aria-labelledby="lab-policy-title" className="space-y-3">
                    <div className="space-y-1">
                      <h3 id="lab-policy-title" className="text-sm font-semibold text-text">
                        {t('policyTitle')}
                      </h3>
                      <p className="text-xs text-muted">{t('policyHint')}</p>
                    </div>
                    {policyError ? (
                      <div className="space-y-2">
                        <ErrorState
                          title={t('policyLoadError')}
                          message={policyError}
                          onRetry={() => setReloadTick((value) => value + 1)}
                          retryLabel={t('retry')}
                        />
                      </div>
                    ) : policyLoading || !policyLoaded ? (
                      <Skeleton className="h-24" />
                    ) : policy ? (
                      <form className="space-y-3" onSubmit={savePolicy}>
                        <div className="flex flex-wrap gap-4">
                          <label className="flex items-center gap-2 text-sm text-text">
                            <input
                              id="lab-policy-cloud-enabled"
                              type="checkbox"
                              className="h-4 w-4 rounded-none border-border"
                              checked={policyForm.cloud_enabled}
                              onChange={(event) =>
                                setPolicyForm({...policyForm, cloud_enabled: event.target.checked})
                              }
                            />
                            {t('policyCloudEnabled')}
                          </label>
                          <label className="flex items-center gap-2 text-sm text-text">
                            <input
                              id="lab-policy-phase3-enabled"
                              type="checkbox"
                              className="h-4 w-4 rounded-none border-border"
                              checked={policyForm.phase3_enabled}
                              onChange={(event) =>
                                setPolicyForm({...policyForm, phase3_enabled: event.target.checked})
                              }
                            />
                            {t('policyPhase3Enabled')}
                          </label>
                        </div>
                        <fieldset className="space-y-2">
                          <legend className="text-xs font-medium text-muted">
                            {t('policyLabProfiles')}
                          </legend>
                          <div className="flex flex-wrap gap-4">
                            {LAB_PROFILES.map((profile) => (
                              <label
                                key={profile}
                                className="flex items-center gap-2 text-sm text-text"
                              >
                                <input
                                  id={`lab-policy-profile-${profile}`}
                                  type="checkbox"
                                  className="h-4 w-4 rounded-none border-border"
                                  checked={policyForm.lab_profiles.includes(profile)}
                                  onChange={(event) =>
                                    setPolicyForm({
                                      ...policyForm,
                                      lab_profiles: toggleLabListValue(
                                        policyForm.lab_profiles,
                                        profile,
                                        event.target.checked,
                                      ),
                                    })
                                  }
                                />
                                {profileLabel(profile)}
                              </label>
                            ))}
                          </div>
                          {policyForm.lab_profiles.length === 0 ? (
                            <p className="text-xs text-muted">{t('policyNoLabProfiles')}</p>
                          ) : null}
                        </fieldset>
                        {policySaveError ? (
                          <p role="alert" className="text-sm text-danger">
                            {policySaveError}
                          </p>
                        ) : null}
                        <div className="flex flex-wrap items-center gap-3">
                          <Button type="submit" size="sm" loading={savingPolicy}>
                            {t('savePolicy')}
                          </Button>
                          <Link
                            href={{pathname: '/engagements', query: {id: selectedEngagementId}}}
                            className="inline-flex text-sm font-medium text-primary hover:underline"
                          >
                            {t('managePolicy')}
                          </Link>
                        </div>
                      </form>
                    ) : (
                      <p className="text-sm text-muted">{t('policyErrorEmpty')}</p>
                    )}
                  </section>
                </>
              )}
            </CardContent>
          </Card>

          {selectedEngagement ? (
            <Card>
              <CardHeader>
                <CardTitle as="h3">{t('servicesTableTitle')}</CardTitle>
                <p className="text-xs text-muted">{t('servicesTableHint')}</p>
              </CardHeader>
              <CardContent className="space-y-4">
                {servicesError ? (
                  <ErrorState
                    title={t('servicesLoadError')}
                    message={servicesError}
                    onRetry={() => setServicesReloadTick((value) => value + 1)}
                    retryLabel={t('retry')}
                  />
                ) : servicesLoading || !servicesLoaded ? (
                  <Skeleton className="h-24" />
                ) : services.length === 0 ? (
                  <EmptyState title={t('noServices')} description={t('noServicesHint')} />
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('service')}</TableHead>
                        <TableHead>{t('status')}</TableHead>
                        <TableHead>{t('health')}</TableHead>
                        <TableHead>{t('cleanupState')}</TableHead>
                        <TableHead>{t('created')}</TableHead>
                        <TableHead>{t('expires')}</TableHead>
                        <TableHead>{t('actions')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {services.map((service) => (
                        <TableRow key={service.id}>
                          <TableCell>
                            <div className="font-medium text-text">{service.service_name}</div>
                            <div className="break-all font-mono text-xs text-muted">
                              {service.id}
                            </div>
                            <div className="mt-1 flex flex-wrap gap-1">
                              {service.lab_only ? (
                                <Badge tone="danger">{t('badgeLabOnly')}</Badge>
                              ) : null}
                              {service.requires_lab_default ? (
                                <Badge tone="warning">{t('badgeLabDefault')}</Badge>
                              ) : null}
                              {(service.capabilities ?? []).map((cap) => (
                                <Badge key={cap} tone="warning">
                                  {cap}
                                </Badge>
                              ))}
                            </div>
                            {service.credential_ref ? (
                              <div className="mt-1 break-all font-mono text-[11px] text-muted">
                                {t('credentialRef')}: {service.credential_ref}
                              </div>
                            ) : null}
                            {service.last_error ? (
                              <div className="mt-1 max-w-xs break-words text-xs text-danger">
                                {service.last_error}
                              </div>
                            ) : null}
                          </TableCell>
                          <TableCell>
                            <Badge tone={serviceStatusTone(service.status)}>
                              {serviceStatusLabel(service.status)}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge tone={healthTone(service.health)}>
                              {healthLabel(service.health)}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge tone={cleanupTone(service.cleanup_state)}>
                              {cleanupLabel(service.cleanup_state)}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {timestampText(service.created_at, locale)}
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {timestampText(service.expires_at, locale)}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap items-center gap-2">
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => void openServiceActions(service)}
                              >
                                {t('viewActions')}
                              </Button>
                              {labServiceCanStop(service.status) ||
                              service.status === 'stopping' ? (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="text-danger hover:bg-danger/10"
                                  onClick={() => setStoppingService(service)}
                                >
                                  {service.status === 'stopping'
                                    ? t('retryStop')
                                    : t('stopService')}
                                </Button>
                              ) : null}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          ) : null}
        </>
      )}

      <ConfirmDialog
        open={confirmingSettings}
        tone="danger"
        title={t('confirmEnableTitle')}
        description={t('confirmEnableDescription')}
        confirmLabel={t('confirmEnable')}
        cancelLabel={t('cancel')}
        loading={savingSettings}
        onConfirm={() => void persistSettings(true)}
        onCancel={() => {
          if (!savingSettings) setConfirmingSettings(false);
        }}
      />

      <ConfirmDialog
        open={stoppingService !== null}
        tone="danger"
        title={t('stopConfirmTitle')}
        description={
          stoppingService
            ? t('stopConfirmDescription', {service: stoppingService.service_name})
            : undefined
        }
        confirmLabel={t('stopConfirmLabel')}
        cancelLabel={t('cancel')}
        loading={stopPending}
        onConfirm={() => void confirmStopService()}
        onCancel={() => {
          if (!stopPending) setStoppingService(null);
        }}
      />

      <Modal
        open={actionsService !== null}
        onClose={() => {
          if (!actionsLoading) setActionsService(null);
        }}
        title={t('serviceActionsTitle')}
        description={
          actionsService ? `${actionsService.service_name} · ${actionsService.id}` : undefined
        }
        size="lg"
        footer={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              if (!actionsLoading) setActionsService(null);
            }}
          >
            {t('close')}
          </Button>
        }
      >
        <div className="space-y-4">
          <p className="text-xs text-muted">{t('serviceActionsHint')}</p>
          {actionsLoading ? (
            <Skeleton className="h-24" />
          ) : actionsError ? (
            <p role="alert" className="text-sm text-danger">
              {actionsError}
            </p>
          ) : actionsData ? (
            <>
              <section aria-labelledby="lab-service-actions-allowed" className="space-y-2">
                <h3 id="lab-service-actions-allowed" className="text-sm font-semibold text-text">
                  {t('allowedActionsTitle')}
                </h3>
                {actionsData.actions.length === 0 ? (
                  <p className="text-sm text-muted">{t('serviceActionsEmpty')}</p>
                ) : (
                  <ul className="space-y-2">
                    {actionsData.actions.map((action) => {
                      const params = actionParamNames(action.input_schema);
                      return (
                        <li
                          key={action.name}
                          className="space-y-1 rounded-none border border-border p-2.5"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs text-text">{action.name}</span>
                            <Badge tone={riskTone(action.risk)}>{action.risk}</Badge>
                            {action.requires_approval ? (
                              <Badge tone="warning">{t('requiresApproval')}</Badge>
                            ) : null}
                            {action.mutating ? (
                              <Badge tone="info">{t('mutating')}</Badge>
                            ) : null}
                          </div>
                          <p className="text-xs text-muted">
                            {t('actionParams')}: {params.length > 0 ? params.join(', ') : '—'}
                          </p>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>
              <section aria-labelledby="lab-service-actions-recorded" className="space-y-2">
                <h3 id="lab-service-actions-recorded" className="text-sm font-semibold text-text">
                  {t('recordedActionsTitle')}
                </h3>
                {actionsData.recorded_actions.length === 0 ? (
                  <p className="text-sm text-muted">{t('noRecordedActions')}</p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('action')}</TableHead>
                        <TableHead>{t('status')}</TableHead>
                        <TableHead>{t('approval')}</TableHead>
                        <TableHead>{t('created')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {actionsData.recorded_actions.map((record) => (
                        <TableRow key={record.id}>
                          <TableCell className="font-mono text-xs">{record.action}</TableCell>
                          <TableCell>
                            <Badge tone="neutral">{record.status}</Badge>
                          </TableCell>
                          <TableCell className="break-all font-mono text-xs text-muted">
                            {record.approval_id || '—'}
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {timestampText(record.created_at, locale)}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </section>
            </>
          ) : (
            <p className="text-sm text-muted">{t('serviceActionsEmpty')}</p>
          )}
        </div>
      </Modal>
    </div>
  );
}
