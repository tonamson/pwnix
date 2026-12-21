'use client';

import {useCallback, useEffect, useMemo, useState} from 'react';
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
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  createCryptoDestination,
  deleteCryptoDestination,
  getCryptoConfig,
  getCryptoSettings,
  listCryptoDestinations,
  listEngagements,
  updateCryptoConfig,
  updateCryptoSettings,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {
  CRYPTO_CAP_FIELDS,
  CRYPTO_CHAIN_LABEL_KEYS,
  CRYPTO_CHAINS,
  CRYPTO_MAINNET_CONFIRMATION_PHRASE,
  CRYPTO_NETWORKS,
  CRYPTO_NETWORK_LABEL_KEYS,
  CRYPTO_RPC_KINDS,
  CRYPTO_RPC_KIND_LABEL_KEYS,
  buildCryptoSettingsPayload,
  buildDestinationPayload,
  labelKeyFor,
  mergeCapsDraft,
  parseTokenAllowlistInput,
  validateDestinationDraft,
  validateMainnetConfirmation,
} from '@/lib/cryptoUi.mjs';
import type {
  CryptoDestination,
  CryptoEngagementConfig,
  CryptoRPCEndpoint,
  CryptoSettings,
  Engagement,
} from '@/lib/types';

type RpcDraftRow = {
  chain: string;
  network: string;
  kind: string;
  url_ref: string;
  expected_chain_id: string;
  enabled: boolean;
};

function capsDraftFrom(settings: {caps?: Record<string, unknown>} | null | undefined) {
  const draft: Record<string, string> = {};
  for (const field of CRYPTO_CAP_FIELDS) {
    const value = settings?.caps?.[field.key];
    draft[field.key] = value === undefined || value === null ? '' : String(value);
  }
  return draft;
}

function emptyRpcRow(): RpcDraftRow {
  return {
    chain: 'evm',
    network: 'lab_local',
    kind: 'execution',
    url_ref: '',
    expected_chain_id: '',
    enabled: true,
  };
}

function isValidVaultRef(value: string): boolean {
  const ref = value.trim();
  if (!ref || ref.length > 256) return false;
  const lower = ref.toLowerCase();
  if (
    lower.startsWith('http://') ||
    lower.startsWith('https://') ||
    lower.startsWith('ws://') ||
    lower.startsWith('wss://')
  ) {
    return false;
  }
  return true;
}

export default function CryptoSettingsClient() {
  const t = useTranslations('Crypto');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [settings, setSettings] = useState<CryptoSettings | null>(null);
  const [settingsLoading, setSettingsLoading] = useState(true);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [settingsError, setSettingsError] = useState('');
  const [settingsTick, setSettingsTick] = useState(0);

  const [defaultNetwork, setDefaultNetwork] = useState('lab_local');
  const [mainnetEnabled, setMainnetEnabled] = useState(false);
  const [confirmMainnet, setConfirmMainnet] = useState('');
  const [capsDraft, setCapsDraft] = useState<Record<string, string>>({});
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsFormError, setSettingsFormError] = useState('');

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsError, setEngagementsError] = useState('');
  const [engagementId, setEngagementId] = useState('');
  const [queryLoaded, setQueryLoaded] = useState(false);

  const [config, setConfig] = useState<CryptoEngagementConfig | null>(null);
  const [destinations, setDestinations] = useState<CryptoDestination[]>([]);
  const [configLoading, setConfigLoading] = useState(false);
  const [configLoaded, setConfigLoaded] = useState(false);
  const [configError, setConfigError] = useState('');
  const [configTick, setConfigTick] = useState(0);
  const [configDefaultNetwork, setConfigDefaultNetwork] = useState('lab_local');
  const [tokenAllowlistText, setTokenAllowlistText] = useState('');
  const [configCapsDraft, setConfigCapsDraft] = useState<Record<string, string>>({});
  const [savingConfig, setSavingConfig] = useState(false);
  const [configFormError, setConfigFormError] = useState('');

  const [rpcRows, setRpcRows] = useState<RpcDraftRow[]>([]);
  const [rpcSaving, setRpcSaving] = useState(false);
  const [rpcError, setRpcError] = useState('');

  const [destinationChain, setDestinationChain] = useState('evm');
  const [destinationAddress, setDestinationAddress] = useState('');
  const [destinationLabel, setDestinationLabel] = useState('');
  const [destinationBusy, setDestinationBusy] = useState('');
  const [destinationError, setDestinationError] = useState('');
  const [destinationFieldErrors, setDestinationFieldErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const requested = (params.get('engagement') ?? '').trim();
    if (requested) setEngagementId(requested);
    setQueryLoaded(true);
  }, []);

  const loadSettings = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setSettings(null);
        setSettingsLoaded(false);
        setSettingsLoading(false);
        setSettingsError('');
        return;
      }
      setSettingsLoading(true);
      try {
        const data = await getCryptoSettings({signal});
        if (signal?.aborted) return;
        setSettings(data);
        setDefaultNetwork(data.default_network || 'lab_local');
        setMainnetEnabled(data.mainnet_enabled === true);
        setConfirmMainnet('');
        setCapsDraft(capsDraftFrom(data));
        setSettingsFormError('');
        setSettingsLoaded(true);
        setSettingsError('');
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setSettingsError(errorMessage(err));
        setSettingsLoaded(true);
      } finally {
        if (!signal?.aborted) setSettingsLoading(false);
      }
    },
    [token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadSettings(controller.signal);
    return () => controller.abort();
  }, [ready, loadSettings, settingsTick]);

  useEffect(() => {
    if (!ready || !token) return;
    let active = true;
    listEngagements()
      .then((list) => {
        if (!active) return;
        setEngagements(Array.isArray(list) ? list : []);
        setEngagementsError('');
      })
      .catch((err) => {
        if (!active) return;
        setEngagementsError(errorMessage(err));
      });
    return () => {
      active = false;
    };
  }, [ready, token]);

  useEffect(() => {
    if (!queryLoaded || engagementId || engagements.length === 0) return;
    setEngagementId(engagements[0].id);
  }, [queryLoaded, engagementId, engagements]);

  useEffect(() => {
    setConfig(null);
    setDestinations([]);
    setConfigLoading(false);
    setConfigLoaded(false);
    setConfigError('');
    setConfigDefaultNetwork('lab_local');
    setTokenAllowlistText('');
    setConfigCapsDraft({});
    setConfigFormError('');
    setRpcRows([]);
    setRpcError('');
    setDestinationChain('evm');
    setDestinationAddress('');
    setDestinationLabel('');
    setDestinationBusy('');
    setDestinationError('');
    setDestinationFieldErrors({});
  }, [engagementId]);

  const loadConfig = useCallback(
    async (signal?: AbortSignal) => {
      if (!token || !engagementId) {
        setConfig(null);
        setDestinations([]);
        setConfigLoaded(false);
        setConfigLoading(false);
        setConfigError('');
        return;
      }
      setConfig(null);
      setDestinations([]);
      setConfigError('');
      setConfigLoaded(false);
      setConfigLoading(true);
      try {
        const [cfg, destRows] = await Promise.all([
          getCryptoConfig(engagementId, {signal}),
          listCryptoDestinations(engagementId, {signal}),
        ]);
        if (signal?.aborted) return;
        setConfig(cfg);
        setDestinations(Array.isArray(destRows) ? destRows : []);
        setConfigDefaultNetwork(cfg.default_network || 'lab_local');
        setTokenAllowlistText(
          Array.isArray(cfg.token_allowlist) ? cfg.token_allowlist.join('\n') : '',
        );
        setConfigCapsDraft(capsDraftFrom(cfg));
        setConfigError('');
        setConfigLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setConfig(null);
        setDestinations([]);
        setConfigError(errorMessage(err));
        setConfigLoaded(true);
      } finally {
        if (!signal?.aborted) setConfigLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadConfig(controller.signal);
    return () => controller.abort();
  }, [ready, loadConfig, configTick]);

  const chainText = useCallback(
    (value: string) => {
      const key = labelKeyFor(CRYPTO_CHAIN_LABEL_KEYS, value);
      return key ? t(key) : humanizeEnum(value);
    },
    [t],
  );

  const networkText = useCallback(
    (value: string) => {
      const key = labelKeyFor(CRYPTO_NETWORK_LABEL_KEYS, value);
      return key ? t(key) : humanizeEnum(value);
    },
    [t],
  );

  const rpcKindText = useCallback(
    (value: string) => {
      const key = labelKeyFor(CRYPTO_RPC_KIND_LABEL_KEYS, value);
      return key ? t(key) : humanizeEnum(value);
    },
    [t],
  );

  function formatDisplay(ts?: string): string {
    return ts ? formatDateTimeLocal(ts, locale) : 'N/A';
  }

  const mainnetPhraseValid = validateMainnetConfirmation(mainnetEnabled, confirmMainnet);
  const currentMainnetEnabled =
    settings?.mainnet_enabled === true || config?.mainnet_enabled === true;

  async function saveSettings() {
    const mergedCaps = mergeCapsDraft(settings?.caps, capsDraft);
    if (!mergedCaps.ok) {
      setSettingsFormError(t('capsInvalid'));
      return;
    }
    const built = buildCryptoSettingsPayload({
      mainnet_enabled: mainnetEnabled,
      confirm_mainnet: confirmMainnet,
      default_network: defaultNetwork,
      caps: mergedCaps.caps ?? undefined,
    });
    if (!built.ok || !built.payload) {
      setSettingsFormError(t(built.errorKey || 'mainnetConfirmationRequired'));
      return;
    }
    setSavingSettings(true);
    setSettingsFormError('');
    try {
      const updated = await updateCryptoSettings(built.payload);
      setSettings(updated);
      setDefaultNetwork(updated.default_network || defaultNetwork);
      setMainnetEnabled(updated.mainnet_enabled === true);
      if (updated.mainnet_enabled !== true) setConfirmMainnet('');
      setCapsDraft(capsDraftFrom(updated));
      toast({title: t('settingsSaved'), tone: 'success'});
      setSettingsTick((value) => value + 1);
      setConfigTick((value) => value + 1);
    } catch (err) {
      setSettingsFormError(`${t('settingsSaveError')}: ${errorMessage(err)}`);
    } finally {
      setSavingSettings(false);
    }
  }

  async function saveConfig() {
    if (!engagementId) return;
    const mergedCaps = mergeCapsDraft(config?.caps, configCapsDraft);
    if (!mergedCaps.ok) {
      setConfigFormError(t('capsInvalid'));
      return;
    }
    setSavingConfig(true);
    setConfigFormError('');
    try {
      const updated = await updateCryptoConfig(engagementId, {
        default_network: configDefaultNetwork,
        token_allowlist: parseTokenAllowlistInput(tokenAllowlistText),
        caps: mergedCaps.caps ?? undefined,
      });
      setConfig(updated);
      setConfigDefaultNetwork(updated.default_network || configDefaultNetwork);
      setTokenAllowlistText(
        Array.isArray(updated.token_allowlist) ? updated.token_allowlist.join('\n') : '',
      );
      setConfigCapsDraft(capsDraftFrom(updated));
      toast({title: t('configSaved'), tone: 'success'});
    } catch (err) {
      setConfigFormError(`${t('configSaveError')}: ${errorMessage(err)}`);
    } finally {
      setSavingConfig(false);
    }
  }

  async function saveRpcRefs() {
    if (!engagementId) return;
    if (rpcRows.length === 0) {
      setRpcError(t('rpcRefRequired'));
      return;
    }
    for (const row of rpcRows) {
      if (!row.url_ref.trim()) {
        setRpcError(t('rpcRefRequired'));
        return;
      }
      if (!isValidVaultRef(row.url_ref)) {
        setRpcError(t('rpcRefInvalid'));
        return;
      }
    }
    setRpcSaving(true);
    setRpcError('');
    try {
      const updated = await updateCryptoConfig(engagementId, {
        rpc_endpoints: rpcRows.map((row) => {
          const item: {
            chain: string;
            network: string;
            kind: string;
            url_ref: string;
            expected_chain_id?: string;
            enabled: boolean;
          } = {
            chain: row.chain,
            network: row.network,
            kind: row.kind,
            url_ref: row.url_ref.trim(),
            enabled: row.enabled,
          };
          if (row.expected_chain_id.trim()) item.expected_chain_id = row.expected_chain_id.trim();
          return item;
        }),
      });
      setConfig(updated);
      setRpcRows([]);
      toast({title: t('rpcSaved'), tone: 'success'});
    } catch (err) {
      setRpcError(`${t('rpcError')}: ${errorMessage(err)}`);
    } finally {
      setRpcSaving(false);
    }
  }

  async function addDestination() {
    if (!engagementId) return;
    const draft = {
      chain: destinationChain,
      address: destinationAddress,
      label: destinationLabel,
    };
    const errors = validateDestinationDraft(draft);
    setDestinationFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;
    setDestinationBusy('add');
    setDestinationError('');
    try {
      const created = await createCryptoDestination(
        engagementId,
        buildDestinationPayload(draft),
      );
      setDestinations((current) => [...current, created]);
      setDestinationAddress('');
      setDestinationLabel('');
      toast({title: t('destinationAdded'), tone: 'success'});
    } catch (err) {
      setDestinationError(`${t('destinationError')}: ${errorMessage(err)}`);
    } finally {
      setDestinationBusy('');
    }
  }

  async function revokeDestination(destination: CryptoDestination) {
    if (!engagementId) return;
    setDestinationBusy(destination.id);
    setDestinationError('');
    try {
      await deleteCryptoDestination(engagementId, destination.id);
      setDestinations((current) => current.filter((row) => row.id !== destination.id));
      toast({title: t('destinationRevoked'), tone: 'success'});
    } catch (err) {
      setDestinationError(`${t('destinationError')}: ${errorMessage(err)}`);
    } finally {
      setDestinationBusy('');
    }
  }

  const amountCapRows = useMemo(() => {
    const amountCaps = settings?.caps?.amount_caps ?? {};
    const rows: Array<{network: string; chain: string; value: string}> = [];
    for (const network of CRYPTO_NETWORKS) {
      for (const chain of CRYPTO_CHAINS) {
        const value = amountCaps?.[network]?.[chain];
        if (value !== undefined) rows.push({network, chain, value: String(value)});
      }
    }
    return rows;
  }, [settings]);

  const feeCapRows = useMemo(() => {
    const feeCaps = settings?.caps?.fee_caps ?? {};
    const rows: Array<{
      chain: string;
      network: string;
      maxFee: string;
      maxPriority: string;
      maxTotal: string;
      percent: string;
      satVbyte: string;
    }> = [];
    for (const chain of CRYPTO_CHAINS) {
      for (const network of CRYPTO_NETWORKS) {
        const entry = feeCaps?.[chain]?.[network];
        if (!entry) continue;
        rows.push({
          chain,
          network,
          maxFee: entry.max_fee_atomic ?? '',
          maxPriority: entry.max_priority_fee_atomic ?? '',
          maxTotal: entry.max_total_fee_atomic ?? '',
          percent: entry.max_fee_percent === undefined ? '' : String(entry.max_fee_percent),
          satVbyte:
            entry.max_sat_per_vbyte === undefined ? '' : String(entry.max_sat_per_vbyte),
        });
      }
    }
    return rows;
  }, [settings]);

  function displayRpcRef(endpoint: CryptoRPCEndpoint): string {
    return endpoint.url_ref_masked || '[MASKED]';
  }

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-44" />
        <Skeleton className="h-56" />
      </div>
    );
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  return (
    <section
      className="space-y-6"
      aria-labelledby="crypto-settings-heading"
      data-testid="crypto-settings"
    >
      <header className="space-y-1">
        <h2 id="crypto-settings-heading" className="text-xl font-semibold tracking-tight text-text">
          {t('settingsHeading')}
        </h2>
        <p className="text-sm text-muted">{t('settingsSubtitle')}</p>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={currentMainnetEnabled ? 'warning' : 'neutral'}>
            {currentMainnetEnabled ? t('mainnetEnabled') : t('mainnetDisabled')}
          </Badge>
          <span className="text-xs text-muted">
            {currentMainnetEnabled ? t('mainnetEnabledConfirmHint') : t('mainnetDisabledDefaultHint')}
          </span>
        </div>
      </header>

      {settingsError && !settings ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={settingsError}
          onRetry={() => setSettingsTick((value) => value + 1)}
        />
      ) : settingsLoading && !settingsLoaded ? (
        <div className="space-y-2" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-44" />
        </div>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('globalTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('globalHint')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            {settingsError ? (
              <ErrorState
                title={t('loadErrorTitle')}
                message={settingsError}
                onRetry={() => setSettingsTick((value) => value + 1)}
              />
            ) : null}
            {settingsFormError ? (
              <p role="alert" className="break-words text-sm text-danger">
                {settingsFormError}
              </p>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-2">
              <label className="space-y-1 text-xs text-muted" htmlFor="crypto-default-network">
                <span className="block">{t('defaultNetworkLabel')}</span>
                <Select
                  id="crypto-default-network"
                  value={defaultNetwork}
                  onChange={(event) => setDefaultNetwork(event.target.value)}
                >
                  <option value="lab_local">{t('networkLabLocal')}</option>
                  <option value="testnet">{t('networkTestnet')}</option>
                </Select>
                <span className="block text-[11px] text-muted">{t('defaultNetworkHint')}</span>
              </label>

              <div className="space-y-2 rounded-card border border-border bg-surface-2/30 p-3">
                <label className="flex items-start gap-2 text-sm text-text" htmlFor="crypto-mainnet-enabled">
                  <input
                    id="crypto-mainnet-enabled"
                    type="checkbox"
                    className="mt-0.5 h-4 w-4"
                    checked={mainnetEnabled}
                    onChange={(event) => {
                      const checked = event.target.checked;
                      setMainnetEnabled(checked);
                      if (!checked) setConfirmMainnet('');
                      setSettingsFormError('');
                    }}
                  />
                  <span>
                    <span className="block font-medium">{t('mainnetEnableLabel')}</span>
                    <span className="block text-xs text-muted">{t('mainnetEnableHint')}</span>
                  </span>
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-mainnet-confirm">
                  <span className="block">{t('mainnetConfirmationLabel')}</span>
                  <Input
                    id="crypto-mainnet-confirm"
                    value={confirmMainnet}
                    placeholder={t('mainnetConfirmationPlaceholder')}
                    onChange={(event) => {
                      setConfirmMainnet(event.target.value);
                      setSettingsFormError('');
                    }}
                    aria-invalid={mainnetEnabled && !mainnetPhraseValid ? 'true' : undefined}
                    aria-describedby="crypto-mainnet-confirm-hint"
                  />
                  <span id="crypto-mainnet-confirm-hint" className="block text-[11px] text-muted">
                    {t('mainnetConfirmationHint')}
                  </span>
                  <span className="block break-all font-mono text-[11px] text-text">
                    {CRYPTO_MAINNET_CONFIRMATION_PHRASE}
                  </span>
                  {mainnetEnabled && !mainnetPhraseValid ? (
                    <span role="alert" className="block text-[11px] text-danger">
                      {t('mainnetConfirmationRequired')}
                    </span>
                  ) : null}
                </label>
              </div>
            </div>

            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-text">{t('capsTitle')}</h3>
              <p className="text-xs text-muted">{t('capsHint')}</p>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {CRYPTO_CAP_FIELDS.map((field) => (
                  <label
                    key={field.key}
                    className="space-y-1 text-xs text-muted"
                    htmlFor={`crypto-cap-${field.key}`}
                  >
                    <span className="block">{t(field.labelKey)}</span>
                    <Input
                      id={`crypto-cap-${field.key}`}
                      type="number"
                      min={1}
                      step={1}
                      value={capsDraft[field.key] ?? ''}
                      onChange={(event) =>
                        setCapsDraft((current) => ({
                          ...current,
                          [field.key]: event.target.value,
                        }))
                      }
                    />
                  </label>
                ))}
              </div>
            </div>

            {amountCapRows.length > 0 ? (
              <div className="space-y-2">
                <h3 className="text-sm font-semibold text-text">{t('amountCapsTitle')}</h3>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('networkLabel')}</TableHead>
                      <TableHead>{t('chainLabel')}</TableHead>
                      <TableHead>{t('assetAmountAtomic')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {amountCapRows.map((row) => (
                      <TableRow key={`${row.network}:${row.chain}`}>
                        <TableCell>{networkText(row.network)}</TableCell>
                        <TableCell>{chainText(row.chain)}</TableCell>
                        <TableCell className="break-all font-mono">{row.value}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            ) : null}

            {feeCapRows.length > 0 ? (
              <div className="space-y-2">
                <h3 className="text-sm font-semibold text-text">{t('feeCapsTitle')}</h3>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('chainLabel')}</TableHead>
                      <TableHead>{t('networkLabel')}</TableHead>
                      <TableHead>{t('feeCapMaxFeeAtomic')}</TableHead>
                      <TableHead>{t('feeCapPriorityFeeAtomic')}</TableHead>
                      <TableHead>{t('feeCapTotalFeeAtomic')}</TableHead>
                      <TableHead>{t('feeCapPercent')}</TableHead>
                      <TableHead>{t('feeCapSatVbyte')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {feeCapRows.map((row) => (
                      <TableRow key={`${row.chain}:${row.network}`}>
                        <TableCell>{chainText(row.chain)}</TableCell>
                        <TableCell>{networkText(row.network)}</TableCell>
                        <TableCell className="break-all font-mono">{row.maxFee || 'N/A'}</TableCell>
                        <TableCell className="break-all font-mono">{row.maxPriority || 'N/A'}</TableCell>
                        <TableCell className="break-all font-mono">{row.maxTotal || 'N/A'}</TableCell>
                        <TableCell className="font-mono">{row.percent || 'N/A'}</TableCell>
                        <TableCell className="font-mono">{row.satVbyte || 'N/A'}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            ) : null}

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                loading={savingSettings}
                disabled={savingSettings || (mainnetEnabled && !mainnetPhraseValid)}
                onClick={() => void saveSettings()}
              >
                {savingSettings ? t('savingSettings') : t('saveSettings')}
              </Button>
              {typeof settings?.updated_at === 'string' ? (
                <span className="text-xs text-muted">
                  {t('updated')}: {formatDisplay(settings.updated_at)}
                </span>
              ) : null}
            </div>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('engagementConfigTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('engagementConfigHint')}</p>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="space-y-1 text-xs text-muted" htmlFor="crypto-settings-engagement">
              <span className="block">{t('selectEngagement')}</span>
              <Select
                id="crypto-settings-engagement"
                value={engagementId}
                onChange={(event) => setEngagementId(event.target.value)}
              >
                <option value="">{t('selectEngagement')}</option>
                {engagements.map((engagement) => (
                  <option key={engagement.id} value={engagement.id}>
                    {engagement.name || engagement.id}
                  </option>
                ))}
              </Select>
              {engagementsError ? (
                <span role="alert" className="block text-[11px] text-danger">
                  {t('engagementsLoadError')} {engagementsError}
                </span>
              ) : null}
            </label>
          </div>

          {!engagementId ? (
            <EmptyState title={t('configNotLoaded')} description={t('noEngagementHint')} />
          ) : configLoading && !configLoaded ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-40" />
            </div>
          ) : configError && !config ? (
            <ErrorState
              title={t('configLoadErrorTitle')}
              message={configError}
              onRetry={() => setConfigTick((value) => value + 1)}
            />
          ) : (
            <>
              {configError ? (
                <ErrorState
                  title={t('configLoadErrorTitle')}
                  message={configError}
                  onRetry={() => setConfigTick((value) => value + 1)}
                />
              ) : null}
              {configFormError ? (
                <p role="alert" className="break-words text-sm text-danger">
                  {configFormError}
                </p>
              ) : null}

              <div className="grid gap-4 sm:grid-cols-2">
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-config-network">
                  <span className="block">{t('defaultNetworkLabel')}</span>
                  <Select
                    id="crypto-config-network"
                    value={configDefaultNetwork}
                    onChange={(event) => setConfigDefaultNetwork(event.target.value)}
                  >
                    <option value="lab_local">{t('networkLabLocal')}</option>
                    <option value="testnet">{t('networkTestnet')}</option>
                  </Select>
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-token-allowlist">
                  <span className="block">{t('tokenAllowlistLabel')}</span>
                  <Textarea
                    id="crypto-token-allowlist"
                    value={tokenAllowlistText}
                    placeholder={t('tokenAllowlistPlaceholder')}
                    onChange={(event) => setTokenAllowlistText(event.target.value)}
                  />
                  <span className="block text-[11px] text-muted">{t('tokenAllowlistHint')}</span>
                </label>
              </div>

              <div className="space-y-2">
                <h3 className="text-sm font-semibold text-text">{t('capsTitle')}</h3>
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  {CRYPTO_CAP_FIELDS.map((field) => (
                    <label
                      key={field.key}
                      className="space-y-1 text-xs text-muted"
                      htmlFor={`crypto-config-cap-${field.key}`}
                    >
                      <span className="block">{t(field.labelKey)}</span>
                      <Input
                        id={`crypto-config-cap-${field.key}`}
                        type="number"
                        min={1}
                        step={1}
                        value={configCapsDraft[field.key] ?? ''}
                        onChange={(event) =>
                          setConfigCapsDraft((current) => ({
                            ...current,
                            [field.key]: event.target.value,
                          }))
                        }
                      />
                    </label>
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  loading={savingConfig}
                  disabled={savingConfig}
                  onClick={() => void saveConfig()}
                >
                  {savingConfig ? t('configSaving') : t('configSave')}
                </Button>
              </div>

              <div className="space-y-2 border-t border-border pt-4">
                <h3 className="text-sm font-semibold text-text">{t('rpcRefsTitle')}</h3>
                <p className="text-xs text-muted">{t('rpcRefsHint')}</p>
                <p className="text-xs text-muted">{t('rpcMaskedNotice')}</p>
                {config?.rpc_endpoints && config.rpc_endpoints.length > 0 ? (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('rpcChainLabel')}</TableHead>
                        <TableHead>{t('rpcNetworkLabel')}</TableHead>
                        <TableHead>{t('rpcKindLabel')}</TableHead>
                        <TableHead>{t('rpcUrlRef')}</TableHead>
                        <TableHead>{t('rpcExpectedChainId')}</TableHead>
                        <TableHead>{t('rpcEnabled')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {config.rpc_endpoints.map((endpoint) => (
                        <TableRow key={endpoint.id}>
                          <TableCell>{chainText(endpoint.chain)}</TableCell>
                          <TableCell>{networkText(endpoint.network)}</TableCell>
                          <TableCell>{rpcKindText(endpoint.kind)}</TableCell>
                          <TableCell className="break-all font-mono">
                            {displayRpcRef(endpoint)}
                          </TableCell>
                          <TableCell className="break-all font-mono">
                            {endpoint.expected_chain_id || 'N/A'}
                          </TableCell>
                          <TableCell>
                            <Badge tone={endpoint.enabled === false ? 'neutral' : 'success'}>
                              {endpoint.enabled === false ? t('disabledLabel') : t('enabledLabel')}
                            </Badge>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                ) : (
                  <EmptyState title={t('rpcEmpty')} />
                )}

                <div className="space-y-3 rounded-card border border-border bg-surface-2/30 p-3">
                  <h5 className="text-xs font-semibold text-text">{t('rpcRowsTitle')}</h5>
                  {config?.rpc_endpoints && config.rpc_endpoints.length > 0 ? (
                    <p className="text-[11px] text-warning">{t('rpcReplaceWarning')}</p>
                  ) : null}
                  {rpcRows.map((row, index) => (
                    <div key={index} className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
                      <label className="space-y-1 text-[11px] text-muted" htmlFor={`crypto-rpc-chain-${index}`}>
                        <span className="block">{t('rpcChainLabel')}</span>
                        <Select
                          id={`crypto-rpc-chain-${index}`}
                          value={row.chain}
                          onChange={(event) =>
                            setRpcRows((current) =>
                              current.map((item, i) =>
                                i === index ? {...item, chain: event.target.value} : item,
                              ),
                            )
                          }
                        >
                          {CRYPTO_CHAINS.map((chain) => (
                            <option key={chain} value={chain}>
                              {chainText(chain)}
                            </option>
                          ))}
                        </Select>
                      </label>
                      <label className="space-y-1 text-[11px] text-muted" htmlFor={`crypto-rpc-network-${index}`}>
                        <span className="block">{t('rpcNetworkLabel')}</span>
                        <Select
                          id={`crypto-rpc-network-${index}`}
                          value={row.network}
                          onChange={(event) =>
                            setRpcRows((current) =>
                              current.map((item, i) =>
                                i === index ? {...item, network: event.target.value} : item,
                              ),
                            )
                          }
                        >
                          {CRYPTO_NETWORKS.filter((network) =>
                            currentMainnetEnabled ? true : network !== 'mainnet',
                          ).map((network) => (
                            <option key={network} value={network}>
                              {networkText(network)}
                            </option>
                          ))}
                        </Select>
                      </label>
                      <label className="space-y-1 text-[11px] text-muted" htmlFor={`crypto-rpc-kind-${index}`}>
                        <span className="block">{t('rpcKindLabel')}</span>
                        <Select
                          id={`crypto-rpc-kind-${index}`}
                          value={row.kind}
                          onChange={(event) =>
                            setRpcRows((current) =>
                              current.map((item, i) =>
                                i === index ? {...item, kind: event.target.value} : item,
                              ),
                            )
                          }
                        >
                          {CRYPTO_RPC_KINDS.map((kind) => (
                            <option key={kind} value={kind}>
                              {rpcKindText(kind)}
                            </option>
                          ))}
                        </Select>
                      </label>
                      <label className="space-y-1 text-[11px] text-muted" htmlFor={`crypto-rpc-url-${index}`}>
                        <span className="block">{t('rpcUrlRef')}</span>
                        <Input
                          id={`crypto-rpc-url-${index}`}
                          value={row.url_ref}
                          placeholder={t('rpcUrlRefPlaceholder')}
                          onChange={(event) =>
                            setRpcRows((current) =>
                              current.map((item, i) =>
                                i === index ? {...item, url_ref: event.target.value} : item,
                              ),
                            )
                          }
                        />
                      </label>
                      <label className="space-y-1 text-[11px] text-muted" htmlFor={`crypto-rpc-chainid-${index}`}>
                        <span className="block">{t('rpcExpectedChainId')}</span>
                        <Input
                          id={`crypto-rpc-chainid-${index}`}
                          value={row.expected_chain_id}
                          onChange={(event) =>
                            setRpcRows((current) =>
                              current.map((item, i) =>
                                i === index ? {...item, expected_chain_id: event.target.value} : item,
                              ),
                            )
                          }
                        />
                      </label>
                      <div className="flex items-end">
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          onClick={() =>
                            setRpcRows((current) => current.filter((_, i) => i !== index))
                          }
                        >
                          {t('rpcRemoveRow')}
                        </Button>
                      </div>
                    </div>
                  ))}
                  {rpcError ? (
                    <p role="alert" className="break-words text-xs text-danger">
                      {rpcError}
                    </p>
                  ) : null}
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => setRpcRows((current) => [...current, emptyRpcRow()])}
                    >
                      {t('rpcAddRow')}
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      loading={rpcSaving}
                      disabled={rpcSaving || rpcRows.length === 0}
                      onClick={() => void saveRpcRefs()}
                    >
                      {rpcSaving ? t('rpcSaving') : t('rpcSave')}
                    </Button>
                  </div>
                </div>
              </div>

              <div className="space-y-2 border-t border-border pt-4">
                <h3 className="text-sm font-semibold text-text">{t('destinationsTitle')}</h3>
                <p className="text-xs text-muted">{t('destinationsHint')}</p>
                {destinations.length === 0 ? (
                  <EmptyState title={t('destinationsEmpty')} />
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('destinationChain')}</TableHead>
                        <TableHead>{t('destinationAddress')}</TableHead>
                        <TableHead>{t('destinationLabelField')}</TableHead>
                        <TableHead>{t('destinationRegisteredBy')}</TableHead>
                        <TableHead>{t('destinationCreatedAt')}</TableHead>
                        <TableHead>{tPlatforms('columnActions')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {destinations.map((destination) => (
                        <TableRow key={destination.id}>
                          <TableCell>{chainText(destination.chain)}</TableCell>
                          <TableCell className="break-all font-mono">
                            {destination.address}
                          </TableCell>
                          <TableCell>{destination.label || 'N/A'}</TableCell>
                          <TableCell>{destination.registered_by || 'N/A'}</TableCell>
                          <TableCell>{formatDisplay(destination.created_at)}</TableCell>
                          <TableCell>
                            <Button
                              type="button"
                              variant="secondary"
                              size="sm"
                              loading={destinationBusy === destination.id}
                              disabled={destinationBusy !== ''}
                              onClick={() => void revokeDestination(destination)}
                            >
                              {destinationBusy === destination.id
                                ? t('destinationRevoking')
                                : t('destinationRevoke')}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}

                <div className="grid gap-3 sm:grid-cols-3">
                  <label className="space-y-1 text-xs text-muted" htmlFor="crypto-destination-chain">
                    <span className="block">{t('destinationChain')}</span>
                    <Select
                      id="crypto-destination-chain"
                      value={destinationChain}
                      onChange={(event) => setDestinationChain(event.target.value)}
                      aria-invalid={destinationFieldErrors.chain ? 'true' : undefined}
                    >
                      {CRYPTO_CHAINS.map((chain) => (
                        <option key={chain} value={chain}>
                          {chainText(chain)}
                        </option>
                      ))}
                    </Select>
                    {destinationFieldErrors.chain ? (
                      <span className="block text-[11px] text-danger">
                        {t(destinationFieldErrors.chain)}
                      </span>
                    ) : null}
                  </label>
                  <label className="space-y-1 text-xs text-muted" htmlFor="crypto-destination-address">
                    <span className="block">{t('destinationAddress')}</span>
                    <Input
                      id="crypto-destination-address"
                      value={destinationAddress}
                      placeholder={t('destinationAddressPlaceholder')}
                      onChange={(event) => setDestinationAddress(event.target.value)}
                      aria-invalid={destinationFieldErrors.address ? 'true' : undefined}
                    />
                    {destinationFieldErrors.address ? (
                      <span className="block text-[11px] text-danger">
                        {t(destinationFieldErrors.address)}
                      </span>
                    ) : null}
                  </label>
                  <label className="space-y-1 text-xs text-muted" htmlFor="crypto-destination-label">
                    <span className="block">{t('destinationLabelOptional')}</span>
                    <Input
                      id="crypto-destination-label"
                      value={destinationLabel}
                      onChange={(event) => setDestinationLabel(event.target.value)}
                      aria-invalid={destinationFieldErrors.label ? 'true' : undefined}
                    />
                    {destinationFieldErrors.label ? (
                      <span className="block text-[11px] text-danger">
                        {t(destinationFieldErrors.label)}
                      </span>
                    ) : null}
                  </label>
                </div>
                {destinationError ? (
                  <p role="alert" className="break-words text-xs text-danger">
                    {destinationError}
                  </p>
                ) : null}
                <div>
                  <Button
                    type="button"
                    loading={destinationBusy === 'add'}
                    disabled={destinationBusy !== ''}
                    onClick={() => void addDestination()}
                  >
                    {destinationBusy === 'add' ? t('destinationAdding') : t('destinationAdd')}
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
