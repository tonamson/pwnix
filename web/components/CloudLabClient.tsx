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
  Input,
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
import SecretFieldDisplay from '@/components/ui/SecretField';
import {
  createCloudAccount,
  createCloudCredential,
  deleteCloudAccount,
  getCloudSettings,
  getPolicy,
  listCloudAccounts,
  listCloudCredentials,
  listEngagements,
  revokeCloudCredential,
  updateCloudSettings,
} from '@/lib/api';
import {
  allowlistFormFromSettings,
  allowlistFromForm,
  splitList,
} from '@/lib/cloudAllowlist.mjs';
import type {CloudAllowlistPresent} from '@/lib/cloudAllowlist.mjs';
import {serverInputValue} from '@/lib/settingsDisplay.mjs';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  CloudAccount,
  CloudCredential,
  CloudProvider,
  CloudSettings,
  CloudSettingsInput,
  Engagement,
  Policy,
} from '@/lib/types';

const PROVIDERS: CloudProvider[] = ['aws', 'azure', 'gcp'];

type SecretFieldKind = 'text' | 'password' | 'textarea';

type SecretField = {
  name: string;
  labelKey: string;
  required: boolean;
  kind: SecretFieldKind;
};

type CredentialTypeConfig = {
  value: string;
  labelKey: string;
  fields: SecretField[];
};

const CREDENTIAL_TYPES: Record<CloudProvider, CredentialTypeConfig[]> = {
  aws: [
    {
      value: 'access_key',
      labelKey: 'credentialTypeAccessKey',
      fields: [
        {name: 'access_key_id', labelKey: 'fieldAccessKeyId', required: true, kind: 'text'},
        {name: 'secret_access_key', labelKey: 'fieldSecretAccessKey', required: true, kind: 'password'},
        {name: 'session_token', labelKey: 'fieldSessionToken', required: false, kind: 'password'},
      ],
    },
    {
      value: 'session_token',
      labelKey: 'credentialTypeSessionToken',
      fields: [
        {name: 'access_key_id', labelKey: 'fieldAccessKeyId', required: true, kind: 'text'},
        {name: 'secret_access_key', labelKey: 'fieldSecretAccessKey', required: true, kind: 'password'},
        {name: 'session_token', labelKey: 'fieldSessionToken', required: true, kind: 'password'},
      ],
    },
    {
      value: 'role_arn',
      labelKey: 'credentialTypeRoleARN',
      fields: [
        {name: 'role_arn', labelKey: 'fieldRoleARN', required: true, kind: 'text'},
        {name: 'external_id', labelKey: 'fieldExternalId', required: false, kind: 'password'},
      ],
    },
  ],
  azure: [
    {
      value: 'client_secret',
      labelKey: 'credentialTypeAzureClientSecret',
      fields: [
        {name: 'tenant_id', labelKey: 'fieldTenantId', required: true, kind: 'text'},
        {name: 'client_id', labelKey: 'fieldClientId', required: true, kind: 'text'},
        {name: 'client_secret', labelKey: 'fieldClientSecret', required: true, kind: 'password'},
      ],
    },
    {
      value: 'federated_token',
      labelKey: 'credentialTypeAzureFederatedToken',
      fields: [
        {name: 'tenant_id', labelKey: 'fieldTenantId', required: true, kind: 'text'},
        {name: 'client_id', labelKey: 'fieldClientId', required: true, kind: 'text'},
        {name: 'token', labelKey: 'fieldToken', required: true, kind: 'textarea'},
      ],
    },
  ],
  gcp: [
    {
      value: 'service_account',
      labelKey: 'credentialTypeGCPServiceAccount',
      fields: [
        {
          name: '__service_account_json',
          labelKey: 'fieldServiceAccountJSON',
          required: true,
          kind: 'textarea',
        },
      ],
    },
  ],
};

function credentialTypesFor(provider: CloudProvider | string): CredentialTypeConfig[] {
  return CREDENTIAL_TYPES[provider as CloudProvider] ?? [];
}

function parseWhole(value: string): number | null {
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

type SettingsForm = {
  awsHosts: string;
  azureHosts: string;
  gcpHosts: string;
  lab_cloud_enabled: boolean;
  allow_insecure_lab_endpoints: boolean;
  credential_ttl_seconds: string;
  requests_per_minute: string;
  burst: string;
  max_concurrent: string;
};

const EMPTY_SETTINGS_FORM: SettingsForm = {
  awsHosts: '',
  azureHosts: '',
  gcpHosts: '',
  lab_cloud_enabled: false,
  allow_insecure_lab_endpoints: false,
  credential_ttl_seconds: '300',
  requests_per_minute: '60',
  burst: '10',
  max_concurrent: '2',
};

const EMPTY_ALLOWLIST_PRESENT: CloudAllowlistPresent = {
  aws: false,
  azure: false,
  gcp: false,
};

function settingsToForm(settings: CloudSettings): SettingsForm {
  const {hosts} = allowlistFormFromSettings(settings.endpoint_allowlist);
  return {
    awsHosts: hosts.aws,
    azureHosts: hosts.azure,
    gcpHosts: hosts.gcp,
    lab_cloud_enabled: Boolean(settings.lab_cloud_enabled),
    allow_insecure_lab_endpoints: Boolean(settings.allow_insecure_lab_endpoints),
    credential_ttl_seconds: serverInputValue(settings.credential_ttl_seconds),
    requests_per_minute: serverInputValue(settings.rate_limit?.requests_per_minute),
    burst: serverInputValue(settings.rate_limit?.burst),
    max_concurrent: serverInputValue(settings.rate_limit?.max_concurrent),
  };
}

function allowlistPresentFromSettings(settings: CloudSettings): CloudAllowlistPresent {
  return allowlistFormFromSettings(settings.endpoint_allowlist).present;
}

type AccountForm = {
  provider: CloudProvider;
  account_id: string;
  display_name: string;
  regions: string;
  enabled: boolean;
};

const EMPTY_ACCOUNT_FORM: AccountForm = {
  provider: 'aws',
  account_id: '',
  display_name: '',
  regions: '',
  enabled: true,
};

type CredentialForm = {
  cloud_account_id: string;
  label: string;
  credential_type: string;
  secret: Record<string, string>;
  serviceAccountJSON: string;
};

const EMPTY_CREDENTIAL_FORM: CredentialForm = {
  cloud_account_id: '',
  label: '',
  credential_type: '',
  secret: {},
  serviceAccountJSON: '',
};

function CloudSkeleton({label}: {label: string}) {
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

export default function CloudLabClient() {
  const t = useTranslations('CloudLab');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [settingsForm, setSettingsForm] = useState<SettingsForm>(EMPTY_SETTINGS_FORM);
  const [allowlistPresent, setAllowlistPresent] =
    useState<CloudAllowlistPresent>(EMPTY_ALLOWLIST_PRESENT);
  const [settingsMeta, setSettingsMeta] = useState<CloudSettings | null>(null);
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [settingsError, setSettingsError] = useState('');
  const [settingsFormError, setSettingsFormError] = useState('');
  const [savingSettings, setSavingSettings] = useState(false);

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [policy, setPolicy] = useState<Policy | null>(null);
  const [policyError, setPolicyError] = useState('');

  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [accountsLoading, setAccountsLoading] = useState(false);
  const [accountsLoaded, setAccountsLoaded] = useState(false);
  const [accountsError, setAccountsError] = useState('');

  const [credentials, setCredentials] = useState<CloudCredential[]>([]);
  const [credentialsLoading, setCredentialsLoading] = useState(false);
  const [credentialsLoaded, setCredentialsLoaded] = useState(false);
  const [credentialsError, setCredentialsError] = useState('');

  const [accountForm, setAccountForm] = useState<AccountForm>(EMPTY_ACCOUNT_FORM);
  const [accountFormError, setAccountFormError] = useState('');
  const [savingAccount, setSavingAccount] = useState(false);
  const [deletingAccount, setDeletingAccount] = useState<CloudAccount | null>(null);
  const [deleteAccountPending, setDeleteAccountPending] = useState(false);

  const [credentialForm, setCredentialForm] = useState<CredentialForm>(EMPTY_CREDENTIAL_FORM);
  const [credentialFormError, setCredentialFormError] = useState('');
  const [savingCredential, setSavingCredential] = useState(false);
  const [revokingCredential, setRevokingCredential] = useState<CloudCredential | null>(null);
  const [revokeCredentialPending, setRevokeCredentialPending] = useState(false);

  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);

  const resetEngagementData = useCallback(() => {
    setPolicy(null);
    setPolicyError('');
    setAccounts([]);
    setAccountsLoaded(false);
    setAccountsError('');
    setCredentials([]);
    setCredentialsLoaded(false);
    setCredentialsError('');
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setSettingsMeta(null);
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
        getCloudSettings({signal}),
        listEngagements({signal}),
      ]);
      if (signal.aborted) return;
      if (settingsResult.status === 'fulfilled') {
        setSettingsForm(settingsToForm(settingsResult.value));
        setAllowlistPresent(allowlistPresentFromSettings(settingsResult.value));
        setSettingsMeta(settingsResult.value);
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
      resetEngagementData();
      setAccountsLoading(false);
      setCredentialsLoading(false);
      return;
    }
    const engagementId = selectedEngagementId;
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      resetEngagementData();
      setAccountsLoading(true);
      setCredentialsLoading(true);
      const [policyResult, accountsResult, credentialsResult] = await Promise.allSettled([
        getPolicy(engagementId, {signal}),
        listCloudAccounts(engagementId, {signal}),
        listCloudCredentials(engagementId, {signal}),
      ]);
      if (signal.aborted) return;
      if (policyResult.status === 'fulfilled') {
        setPolicy(policyResult.value);
      } else {
        setPolicy(null);
        setPolicyError(errorMessage(policyResult.reason));
      }
      if (accountsResult.status === 'fulfilled') {
        const list = accountsResult.value;
        setAccounts(list);
        setCredentialForm((form) => {
          const current = list.find((account) => account.id === form.cloud_account_id);
          if (current) {
            const types = credentialTypesFor(current.provider);
            const typeValid = types.some((type) => type.value === form.credential_type);
            return typeValid ? form : {...form, credential_type: types[0]?.value ?? '', secret: {}, serviceAccountJSON: ''};
          }
          const first = list[0];
          const types = first ? credentialTypesFor(first.provider) : [];
          return {
            ...form,
            cloud_account_id: first?.id ?? '',
            credential_type: types[0]?.value ?? '',
            secret: {},
            serviceAccountJSON: '',
          };
        });
      } else {
        setAccountsError(errorMessage(accountsResult.reason));
      }
      setAccountsLoaded(true);
      if (credentialsResult.status === 'fulfilled') {
        setCredentials(credentialsResult.value);
      } else {
        setCredentialsError(errorMessage(credentialsResult.reason));
      }
      setCredentialsLoaded(true);
      setAccountsLoading(false);
      setCredentialsLoading(false);
    }
    void load();
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick, resetEngagementData]);

  function selectEngagement(engagementId: string) {
    if (engagementId === selectedEngagementId) return;
    resetEngagementData();
    setAccountsLoading(true);
    setCredentialsLoading(true);
    setSelectedEngagementId(engagementId);
  }

  const selectedEngagement = useMemo(
    () => engagements.find((engagement) => engagement.id === selectedEngagementId) ?? null,
    [engagements, selectedEngagementId],
  );

  const credentialAccount = useMemo(
    () => accounts.find((account) => account.id === credentialForm.cloud_account_id) ?? null,
    [accounts, credentialForm.cloud_account_id],
  );

  const credentialTypes = useMemo(
    () => (credentialAccount ? credentialTypesFor(credentialAccount.provider) : []),
    [credentialAccount],
  );

  const activeCredentialType = useMemo(
    () => credentialTypes.find((type) => type.value === credentialForm.credential_type) ?? null,
    [credentialTypes, credentialForm.credential_type],
  );

  const accountLabel = useCallback(
    (accountId: string) => {
      const account = accounts.find((item) => item.id === accountId);
      if (!account) return accountId || '—';
      const name = account.display_name ? ` (${account.display_name})` : '';
      return `${account.provider} ${account.account_id}${name}`;
    },
    [accounts],
  );

  async function saveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const ttl = parseWhole(settingsForm.credential_ttl_seconds);
    const rpm = parseWhole(settingsForm.requests_per_minute);
    const burst = parseWhole(settingsForm.burst);
    const concurrent = parseWhole(settingsForm.max_concurrent);
    if (ttl === null || ttl < 30 || ttl > 3600) {
      setSettingsFormError(t('ttlRangeInvalid'));
      return;
    }
    if (
      rpm === null ||
      rpm < 1 ||
      rpm > 600 ||
      burst === null ||
      burst < 1 ||
      burst > 100 ||
      concurrent === null ||
      concurrent < 1 ||
      concurrent > 16
    ) {
      setSettingsFormError(t('rateRangeInvalid'));
      return;
    }
    const payload: CloudSettingsInput = {
      endpoint_allowlist: allowlistFromForm(
        {
          aws: settingsForm.awsHosts,
          azure: settingsForm.azureHosts,
          gcp: settingsForm.gcpHosts,
        },
        allowlistPresent,
      ),
      lab_cloud_enabled: settingsForm.lab_cloud_enabled,
      allow_insecure_lab_endpoints: settingsForm.allow_insecure_lab_endpoints,
      credential_ttl_seconds: ttl,
      rate_limit: {
        requests_per_minute: rpm,
        burst,
        max_concurrent: concurrent,
      },
    };
    setSettingsFormError('');
    setSavingSettings(true);
    try {
      const saved = await updateCloudSettings(payload);
      setSettingsForm(settingsToForm(saved));
      setAllowlistPresent(allowlistPresentFromSettings(saved));
      setSettingsMeta(saved);
      toast({title: t('saved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setSettingsFormError(message);
      toast({title: t('saveError'), description: message, tone: 'danger'});
    } finally {
      setSavingSettings(false);
    }
  }

  async function submitAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId) return;
    if (accountForm.account_id.trim() === '') {
      setAccountFormError(t('accountID'));
      return;
    }
    setAccountFormError('');
    setSavingAccount(true);
    try {
      await createCloudAccount(selectedEngagementId, {
        provider: accountForm.provider,
        account_id: accountForm.account_id.trim(),
        display_name: accountForm.display_name.trim(),
        regions: splitList(accountForm.regions),
        enabled: accountForm.enabled,
      });
      setAccountForm((form) => ({...EMPTY_ACCOUNT_FORM, provider: form.provider}));
      toast({title: t('accountCreated'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      setAccountFormError(message);
      toast({title: t('accountCreateError'), description: message, tone: 'danger'});
    } finally {
      setSavingAccount(false);
    }
  }

  async function confirmDeleteAccount() {
    const target = deletingAccount;
    if (!target || !selectedEngagementId) return;
    setDeleteAccountPending(true);
    try {
      await deleteCloudAccount(selectedEngagementId, target.id);
      setDeletingAccount(null);
      toast({title: t('accountDeleted'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      toast({title: t('accountDeleteError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setDeleteAccountPending(false);
    }
  }

  function changeCredentialAccount(accountId: string) {
    const account = accounts.find((item) => item.id === accountId) ?? null;
    const types = account ? credentialTypesFor(account.provider) : [];
    setCredentialForm({
      ...credentialForm,
      cloud_account_id: accountId,
      credential_type: types[0]?.value ?? '',
      secret: {},
      serviceAccountJSON: '',
    });
  }

  async function submitCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId) return;
    if (!credentialAccount) {
      setCredentialFormError(t('credentialNoAccounts'));
      return;
    }
    const config = activeCredentialType;
    if (!config) {
      setCredentialFormError(t('credentialTypeUnsupported'));
      return;
    }
    let secret: Record<string, unknown> = {};
    for (const field of config.fields) {
      const raw =
        field.name === '__service_account_json'
          ? credentialForm.serviceAccountJSON
          : (credentialForm.secret[field.name] ?? '');
      const value = raw.trim();
      if (value === '') {
        if (field.required) {
          setCredentialFormError(t('credentialFieldsRequired'));
          return;
        }
        continue;
      }
      if (field.name === '__service_account_json') {
        try {
          const parsed = JSON.parse(value) as unknown;
          if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new Error('not an object');
          }
          secret = parsed as Record<string, unknown>;
        } catch {
          setCredentialFormError(t('credentialJSONInvalid'));
          return;
        }
      } else {
        secret[field.name] = value;
      }
    }
    setCredentialFormError('');
    setSavingCredential(true);
    try {
      await createCloudCredential(selectedEngagementId, {
        cloud_account_id: credentialForm.cloud_account_id,
        label: credentialForm.label.trim(),
        credential_type: config.value,
        secret,
      });
      setCredentialForm((form) => ({...form, label: '', secret: {}, serviceAccountJSON: ''}));
      toast({title: t('credentialCreated'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      setCredentialFormError(message);
      toast({title: t('credentialCreateError'), description: message, tone: 'danger'});
    } finally {
      setSavingCredential(false);
    }
  }

  async function confirmRevokeCredential() {
    const target = revokingCredential;
    if (!target || !selectedEngagementId) return;
    setRevokeCredentialPending(true);
    try {
      await revokeCloudCredential(selectedEngagementId, target.id);
      setRevokingCredential(null);
      toast({title: t('credentialRevoked'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      toast({title: t('credentialRevokeError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setRevokeCredentialPending(false);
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
              pathname: '/cloud',
              query: selectedEngagementId ? {engagement_id: selectedEngagementId} : undefined,
            }}
            className="inline-flex items-center text-sm font-medium text-primary hover:underline"
          >
            {t('openCloudPage')}
          </Link>
          <Button
            variant="secondary"
            size="sm"
            loading={settingsLoading}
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
        <CloudSkeleton label={t('loading')} />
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
      ) : !settingsLoaded ? (
        <CloudSkeleton label={t('loading')} />
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('settingsTitle')}</CardTitle>
              <p className="text-sm text-muted">{t('settingsPlainIntro')}</p>
              <p className="text-xs text-muted">{t('settingsHint')}</p>
              {settingsMeta ? (
                <p className="text-xs text-muted">
                  {formatDateTimeLocal(settingsMeta.updated_at, locale)}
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
              <form className="space-y-4" onSubmit={saveSettings}>
                <fieldset className="space-y-3">
                  <legend className="text-sm font-semibold text-text">
                    {t('endpointAllowlistTitle')}
                  </legend>
                  <p className="text-xs text-muted">{t('endpointAllowlistHint')}</p>
                  <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                    <div className="space-y-1">
                      <label htmlFor="cloud-allow-aws" className="block text-xs font-medium text-muted">
                        {t('endpointAWS')}
                      </label>
                      <Input
                        id="cloud-allow-aws"
                        value={settingsForm.awsHosts}
                        placeholder={t('endpointHostsPlaceholder')}
                        onChange={(event) =>
                          setSettingsForm({...settingsForm, awsHosts: event.target.value})
                        }
                      />
                      {settingsForm.awsHosts.trim() === '' ? (
                        <p className="text-xs text-muted">
                          {allowlistPresent.aws ? t('endpointDenyAllHint') : t('endpointDefaultsHint')}
                        </p>
                      ) : null}
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="cloud-allow-azure" className="block text-xs font-medium text-muted">
                        {t('endpointAzure')}
                      </label>
                      <Input
                        id="cloud-allow-azure"
                        value={settingsForm.azureHosts}
                        placeholder={t('endpointHostsPlaceholder')}
                        onChange={(event) =>
                          setSettingsForm({...settingsForm, azureHosts: event.target.value})
                        }
                      />
                      {settingsForm.azureHosts.trim() === '' ? (
                        <p className="text-xs text-muted">
                          {allowlistPresent.azure
                            ? t('endpointDenyAllHint')
                            : t('endpointDefaultsHint')}
                        </p>
                      ) : null}
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="cloud-allow-gcp" className="block text-xs font-medium text-muted">
                        {t('endpointGCP')}
                      </label>
                      <Input
                        id="cloud-allow-gcp"
                        value={settingsForm.gcpHosts}
                        placeholder={t('endpointHostsPlaceholder')}
                        onChange={(event) =>
                          setSettingsForm({...settingsForm, gcpHosts: event.target.value})
                        }
                      />
                      {settingsForm.gcpHosts.trim() === '' ? (
                        <p className="text-xs text-muted">
                          {allowlistPresent.gcp ? t('endpointDenyAllHint') : t('endpointDefaultsHint')}
                        </p>
                      ) : null}
                    </div>
                  </div>
                </fieldset>

                <details className="rounded-none border border-border bg-surface-2/40">
                  <summary className="cursor-pointer px-3 py-2 text-sm font-medium text-text">
                    {t('advancedSummary')}
                  </summary>
                  <div className="space-y-4 px-3 pb-3 pt-1">
                <p className="text-xs text-muted">{t('advancedHint')}</p>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                  <div className="flex items-center gap-2">
                    <input
                      id="cloud-lab-enabled"
                      type="checkbox"
                      className="h-4 w-4 rounded-none border-border"
                      checked={settingsForm.lab_cloud_enabled}
                      onChange={(event) =>
                        setSettingsForm({
                          ...settingsForm,
                          lab_cloud_enabled: event.target.checked,
                          allow_insecure_lab_endpoints: event.target.checked
                            ? settingsForm.allow_insecure_lab_endpoints
                            : false,
                        })
                      }
                    />
                    <label htmlFor="cloud-lab-enabled" className="text-sm text-text">
                      {t('labCloudEnabled')}
                    </label>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      id="cloud-insecure-enabled"
                      type="checkbox"
                      className="h-4 w-4 rounded-none border-border"
                      checked={settingsForm.allow_insecure_lab_endpoints}
                      disabled={!settingsForm.lab_cloud_enabled}
                      onChange={(event) =>
                        setSettingsForm({
                          ...settingsForm,
                          allow_insecure_lab_endpoints: event.target.checked,
                        })
                      }
                    />
                    <label htmlFor="cloud-insecure-enabled" className="text-sm text-text">
                      {t('allowInsecure')}
                    </label>
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="cloud-ttl" className="block text-xs font-medium text-muted">
                      {t('credentialTTL')}
                    </label>
                    <Input
                      id="cloud-ttl"
                      type="number"
                      min={30}
                      max={3600}
                      step={1}
                      value={settingsForm.credential_ttl_seconds}
                      onChange={(event) =>
                        setSettingsForm({
                          ...settingsForm,
                          credential_ttl_seconds: event.target.value,
                        })
                      }
                    />
                  </div>
                </div>
                <p className="text-xs text-muted">
                  {t('labCloudHint')} {t('allowInsecureHint')} {t('credentialTTLHint')}
                </p>

                <fieldset className="space-y-3">
                  <legend className="text-sm font-semibold text-text">{t('rateLimitTitle')}</legend>
                  <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                    <div className="space-y-1">
                      <label htmlFor="cloud-rpm" className="block text-xs font-medium text-muted">
                        {t('requestsPerMinute')}
                      </label>
                      <Input
                        id="cloud-rpm"
                        type="number"
                        min={1}
                        max={600}
                        step={1}
                        value={settingsForm.requests_per_minute}
                        onChange={(event) =>
                          setSettingsForm({...settingsForm, requests_per_minute: event.target.value})
                        }
                      />
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="cloud-burst" className="block text-xs font-medium text-muted">
                        {t('burst')}
                      </label>
                      <Input
                        id="cloud-burst"
                        type="number"
                        min={1}
                        max={100}
                        step={1}
                        value={settingsForm.burst}
                        onChange={(event) =>
                          setSettingsForm({...settingsForm, burst: event.target.value})
                        }
                      />
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="cloud-concurrent" className="block text-xs font-medium text-muted">
                        {t('maxConcurrent')}
                      </label>
                      <Input
                        id="cloud-concurrent"
                        type="number"
                        min={1}
                        max={16}
                        step={1}
                        value={settingsForm.max_concurrent}
                        onChange={(event) =>
                          setSettingsForm({...settingsForm, max_concurrent: event.target.value})
                        }
                      />
                    </div>
                  </div>
                  <p className="text-xs text-muted">{t('rateLimitHint')}</p>
                </fieldset>
                  </div>
                </details>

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
                    <label htmlFor="cloud-engagement" className="block text-xs font-medium text-muted">
                      {t('selectEngagement')}
                    </label>
                    <Select
                      id="cloud-engagement"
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

                  <section aria-labelledby="cloud-policy-title" className="space-y-2">
                    <h3 id="cloud-policy-title" className="text-sm font-semibold text-text">
                      {t('policyTitle')}
                    </h3>
                    <p className="text-xs text-muted">{t('policyHint')}</p>
                    {policyError ? (
                      <p role="alert" className="text-sm text-danger">
                        {t('policyLoadError')}: {policyError}
                      </p>
                    ) : policy ? (
                      <dl className="grid gap-3 sm:grid-cols-3">
                        <div className="space-y-1">
                          <dt className="text-xs font-medium text-muted">
                            {t('policyCloudEnabled')}
                          </dt>
                          <dd>
                            <Badge tone={policy.cloud_enabled ? 'success' : 'neutral'}>
                              {policy.cloud_enabled ? t('policyEnabled') : t('policyDisabled')}
                            </Badge>
                          </dd>
                        </div>
                        <div className="space-y-1">
                          <dt className="text-xs font-medium text-muted">
                            {t('policyPhase3Enabled')}
                          </dt>
                          <dd>
                            <Badge tone={policy.phase3_enabled ? 'success' : 'neutral'}>
                              {policy.phase3_enabled ? t('policyEnabled') : t('policyDisabled')}
                            </Badge>
                          </dd>
                        </div>
                        <div className="space-y-1">
                          <dt className="text-xs font-medium text-muted">
                            {t('policyLabProfiles')}
                          </dt>
                          <dd className="text-sm text-text">
                            {policy.lab_profiles && policy.lab_profiles.length > 0 ? (
                              <span className="flex flex-wrap gap-1">
                                {policy.lab_profiles.map((profile) => (
                                  <Badge key={profile} tone="info">
                                    {profile}
                                  </Badge>
                                ))}
                              </span>
                            ) : (
                              t('policyNoLabProfiles')
                            )}
                          </dd>
                        </div>
                      </dl>
                    ) : (
                      <Skeleton className="h-16" />
                    )}
                    <Link
                      href={{pathname: '/engagements', query: {id: selectedEngagementId}}}
                      className="inline-flex text-sm font-medium text-primary hover:underline"
                    >
                      {t('managePolicy')}
                    </Link>
                  </section>
                </>
              )}
            </CardContent>
          </Card>

          {selectedEngagement ? (
            <>
              <Card>
                <CardHeader>
                  <CardTitle as="h3">{t('accountsTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('accountsHint')}</p>
                </CardHeader>
                <CardContent className="space-y-5">
                  <form className="space-y-4" onSubmit={submitAccount}>
                    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                      <div className="space-y-1">
                        <label htmlFor="cloud-account-provider" className="block text-xs font-medium text-muted">
                          {t('accountProvider')}
                        </label>
                        <Select
                          id="cloud-account-provider"
                          value={accountForm.provider}
                          onChange={(event) =>
                            setAccountForm({
                              ...accountForm,
                              provider: event.target.value as CloudProvider,
                            })
                          }
                        >
                          {PROVIDERS.map((provider) => (
                            <option key={provider} value={provider}>
                              {provider}
                            </option>
                          ))}
                        </Select>
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="cloud-account-id" className="block text-xs font-medium text-muted">
                          {t('accountID')}
                        </label>
                        <Input
                          id="cloud-account-id"
                          value={accountForm.account_id}
                          placeholder={t('accountIDPlaceholder')}
                          onChange={(event) =>
                            setAccountForm({...accountForm, account_id: event.target.value})
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="cloud-account-name" className="block text-xs font-medium text-muted">
                          {t('accountDisplayName')}
                        </label>
                        <Input
                          id="cloud-account-name"
                          value={accountForm.display_name}
                          onChange={(event) =>
                            setAccountForm({...accountForm, display_name: event.target.value})
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="cloud-account-regions" className="block text-xs font-medium text-muted">
                          {t('accountRegions')}
                        </label>
                        <Input
                          id="cloud-account-regions"
                          value={accountForm.regions}
                          onChange={(event) =>
                            setAccountForm({...accountForm, regions: event.target.value})
                          }
                        />
                      </div>
                    </div>
                    <p className="text-xs text-muted">{t('accountRegionsHint')}</p>
                    <div className="flex flex-wrap items-center gap-3">
                      <div className="flex items-center gap-2">
                        <input
                          id="cloud-account-enabled"
                          type="checkbox"
                          className="h-4 w-4 rounded-none border-border"
                          checked={accountForm.enabled}
                          onChange={(event) =>
                            setAccountForm({...accountForm, enabled: event.target.checked})
                          }
                        />
                        <label htmlFor="cloud-account-enabled" className="text-sm text-text">
                          {t('accountEnabled')}
                        </label>
                      </div>
                      <Button type="submit" size="sm" loading={savingAccount}>
                        {t('addAccount')}
                      </Button>
                    </div>
                    {accountFormError ? (
                      <p role="alert" className="text-sm text-danger">
                        {accountFormError}
                      </p>
                    ) : null}
                  </form>

                  {accountsError ? (
                    <ErrorState
                      title={t('accountsLoadError')}
                      message={accountsError}
                      onRetry={() => setReloadTick((value) => value + 1)}
                      retryLabel={t('retry')}
                    />
                  ) : accountsLoading || !accountsLoaded ? (
                    <Skeleton className="h-24" />
                  ) : accounts.length === 0 ? (
                    <EmptyState title={t('accountsEmpty')} description={t('accountsEmptyHint')} />
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('provider')}</TableHead>
                          <TableHead>{t('account')}</TableHead>
                          <TableHead>{t('regions')}</TableHead>
                          <TableHead>{t('status')}</TableHead>
                          <TableHead>{t('actions')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {accounts.map((account) => (
                          <TableRow key={account.id}>
                            <TableCell>
                              <Badge tone="info">{account.provider}</Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              <div className="break-all">{account.account_id}</div>
                              {account.display_name ? (
                                <div className="text-muted">{account.display_name}</div>
                              ) : null}
                            </TableCell>
                            <TableCell className="text-xs text-muted">
                              {account.regions && account.regions.length > 0
                                ? account.regions.join(', ')
                                : '—'}
                            </TableCell>
                            <TableCell>
                              <Badge tone={account.enabled ? 'success' : 'neutral'}>
                                {account.enabled ? t('enabled') : t('disabled')}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-danger hover:bg-danger/10"
                                onClick={() => setDeletingAccount(account)}
                              >
                                {t('accountDelete')}
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle as="h3">{t('credentialsTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('credentialsHint')}</p>
                  <p className="text-xs text-muted">{t('vaultHint')}</p>
                </CardHeader>
                <CardContent className="space-y-5">
                  {accountsLoading || !accountsLoaded ? (
                    <Skeleton className="h-24" />
                  ) : accounts.length === 0 ? (
                    <EmptyState
                      title={t('credentialsEmpty')}
                      description={t('credentialNoAccounts')}
                    />
                  ) : (
                    <form className="space-y-4" onSubmit={submitCredential}>
                      <div
                        role="note"
                        className="rounded-none border border-border bg-surface-2/40 p-3 text-xs text-muted"
                      >
                        {t('credentialWriteOnly')}
                      </div>
                      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                        <div className="space-y-1">
                          <label htmlFor="cloud-cred-account" className="block text-xs font-medium text-muted">
                            {t('credentialAccount')}
                          </label>
                          <Select
                            id="cloud-cred-account"
                            value={credentialForm.cloud_account_id}
                            onChange={(event) => changeCredentialAccount(event.target.value)}
                          >
                            {accounts.map((account) => (
                              <option key={account.id} value={account.id}>
                                {account.provider} · {account.account_id}
                                {account.display_name ? ` (${account.display_name})` : ''}
                              </option>
                            ))}
                          </Select>
                        </div>
                        <div className="space-y-1">
                          <label htmlFor="cloud-cred-label" className="block text-xs font-medium text-muted">
                            {t('credentialLabel')}
                          </label>
                          <Input
                            id="cloud-cred-label"
                            value={credentialForm.label}
                            onChange={(event) =>
                              setCredentialForm({...credentialForm, label: event.target.value})
                            }
                          />
                        </div>
                        <div className="space-y-1">
                          <label htmlFor="cloud-cred-type" className="block text-xs font-medium text-muted">
                            {t('credentialType')}
                          </label>
                          <Select
                            id="cloud-cred-type"
                            value={credentialForm.credential_type}
                            onChange={(event) =>
                              setCredentialForm({
                                ...credentialForm,
                                credential_type: event.target.value,
                                secret: {},
                                serviceAccountJSON: '',
                              })
                            }
                          >
                            {credentialTypes.map((type) => (
                              <option key={type.value} value={type.value}>
                                {t(type.labelKey)}
                              </option>
                            ))}
                          </Select>
                        </div>
                      </div>

                      {activeCredentialType ? (
                        <div className="space-y-3">
                          <p className="text-sm font-semibold text-text">{t('credentialSecret')}</p>
                          <div className="grid gap-4 sm:grid-cols-2">
                            {activeCredentialType.fields.map((field) => {
                              const id = `cloud-secret-${field.name}`;
                              const isJSON = field.kind === 'textarea';
                              return (
                                <div
                                  key={field.name}
                                  className={isJSON ? 'space-y-1 sm:col-span-2' : 'space-y-1'}
                                >
                                  <label htmlFor={id} className="block text-xs font-medium text-muted">
                                    {t(field.labelKey)}
                                    {field.required ? ' *' : ''}
                                  </label>
                                  {isJSON ? (
                                    <Textarea
                                      id={id}
                                      spellCheck={false}
                                      autoComplete="off"
                                      value={credentialForm.serviceAccountJSON}
                                      onChange={(event) =>
                                        setCredentialForm({
                                          ...credentialForm,
                                          serviceAccountJSON: event.target.value,
                                        })
                                      }
                                    />
                                  ) : (
                                    <Input
                                      id={id}
                                      type={field.kind === 'password' ? 'password' : 'text'}
                                      autoComplete="off"
                                      spellCheck={false}
                                      value={credentialForm.secret[field.name] ?? ''}
                                      onChange={(event) =>
                                        setCredentialForm({
                                          ...credentialForm,
                                          secret: {
                                            ...credentialForm.secret,
                                            [field.name]: event.target.value,
                                          },
                                        })
                                      }
                                    />
                                  )}
                                </div>
                              );
                            })}
                          </div>
                          <p className="text-xs text-muted">
                            {t('credentialSecretHint')}
                            {credentialForm.credential_type === 'service_account'
                              ? ` ${t('serviceAccountJSONHint')}`
                              : ''}
                          </p>
                        </div>
                      ) : null}

                      {credentialFormError ? (
                        <p role="alert" className="text-sm text-danger">
                          {credentialFormError}
                        </p>
                      ) : null}
                      <div>
                        <Button type="submit" size="sm" loading={savingCredential}>
                          {t('credentialSave')}
                        </Button>
                      </div>
                    </form>
                  )}

                  {credentialsError ? (
                    <ErrorState
                      title={t('credentialsLoadError')}
                      message={credentialsError}
                      onRetry={() => setReloadTick((value) => value + 1)}
                      retryLabel={t('retry')}
                    />
                  ) : credentialsLoading || !credentialsLoaded ? (
                    <Skeleton className="h-24" />
                  ) : credentials.length === 0 ? (
                    <EmptyState
                      title={t('credentialsEmpty')}
                      description={t('credentialsEmptyHint')}
                    />
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('credentialRef')}</TableHead>
                          <TableHead>{t('label')}</TableHead>
                          <TableHead>{t('type')}</TableHead>
                          <TableHead>{t('account')}</TableHead>
                          <TableHead>{t('status')}</TableHead>
                          <TableHead>{t('secretMasked')}</TableHead>
                          <TableHead>{t('createdAt')}</TableHead>
                          <TableHead>{t('actions')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {credentials.map((credential) => (
                          <TableRow key={credential.id}>
                            <TableCell className="break-all font-mono text-[11px]">
                              {credential.credential_ref || credential.id}
                            </TableCell>
                            <TableCell className="text-xs">{credential.label || '—'}</TableCell>
                            <TableCell className="font-mono text-xs">
                              {credential.credential_type}
                            </TableCell>
                            <TableCell className="text-xs">
                              {accountLabel(credential.cloud_account_id)}
                            </TableCell>
                            <TableCell>
                              <Badge
                                tone={credential.status === 'active' ? 'success' : 'neutral'}
                              >
                                {credential.status === 'active'
                                  ? t('statusActive')
                                  : t('statusRevoked')}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <SecretFieldDisplay
                                state={credential.status === 'active' ? 'set' : 'clear'}
                                masked={credential.secret_masked || '****'}
                                testId={`cloud-credential-secret-${credential.id}`}
                                hideLabel
                              />
                            </TableCell>
                            <TableCell className="text-xs text-muted">
                              {formatDateTimeLocal(credential.created_at, locale)}
                            </TableCell>
                            <TableCell>
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-danger hover:bg-danger/10"
                                disabled={credential.status !== 'active'}
                                onClick={() => setRevokingCredential(credential)}
                              >
                                {t('credentialRevoke')}
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </>
          ) : null}
        </>
      )}

      <ConfirmDialog
        open={deletingAccount !== null}
        title={t('accountDeleteConfirmTitle')}
        description={t('accountDeleteConfirmDescription')}
        confirmLabel={t('accountDelete')}
        cancelLabel={t('cancel')}
        loading={deleteAccountPending}
        onConfirm={() => void confirmDeleteAccount()}
        onCancel={() => {
          if (!deleteAccountPending) setDeletingAccount(null);
        }}
      />

      <ConfirmDialog
        open={revokingCredential !== null}
        title={t('credentialRevokeConfirmTitle')}
        description={t('credentialRevokeConfirmDescription')}
        confirmLabel={t('credentialRevoke')}
        cancelLabel={t('cancel')}
        loading={revokeCredentialPending}
        onConfirm={() => void confirmRevokeCredential()}
        onCancel={() => {
          if (!revokeCredentialPending) setRevokingCredential(null);
        }}
      />
    </div>
  );
}
