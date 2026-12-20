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
  getCapabilities,
  getREASettings,
  listToolProfiles,
  probeCapability,
  probeREAProvider,
  updateREASettings,
  verifyToolProfile,
} from '@/lib/api';
import {formatBytes, formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {
  TARGET_KIND_LABEL_KEYS,
  capabilityStatusKey,
  capabilityStatusTone,
  statusLabelKey,
} from '@/lib/v4Platform.mjs';
import type {
  CapabilityRow,
  REAProviderProfile,
  REASettingsResponse,
  ToolProfile,
} from '@/lib/types';

function isAbortError(err: unknown): boolean {
  return Boolean(err && typeof err === 'object' && (err as {name?: unknown}).name === 'AbortError');
}

function SettingsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-40" />
      <Skeleton className="h-56" />
      <Skeleton className="h-44" />
    </div>
  );
}

export default function PlatformSettingsClient() {
  const t = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [rea, setRea] = useState<REASettingsResponse | null>(null);
  const [capabilities, setCapabilities] = useState<CapabilityRow[]>([]);
  const [toolProfiles, setToolProfiles] = useState<ToolProfile[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [busyKey, setBusyKey] = useState('');

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setRea(null);
        setCapabilities([]);
        setToolProfiles([]);
        setLoaded(false);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const [reaResponse, capabilityRows, profileRows] = await Promise.all([
          getREASettings({signal}),
          getCapabilities({signal}),
          listToolProfiles({signal}),
        ]);
        if (signal?.aborted) return;
        setRea(reaResponse);
        setCapabilities(Array.isArray(capabilityRows) ? capabilityRows : []);
        setToolProfiles(Array.isArray(profileRows) ? profileRows : []);
        setError('');
        setLoaded(true);
      } catch (err) {
        if (signal?.aborted || isAbortError(err)) return;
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
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, load, retryTick]);

  const commercialRows = useMemo(() => {
    const providers = rea?.providers ?? [];
    const licensed = rea?.license_gated ?? [];
    return licensed.filter(
      (row) => !providers.some((provider) => provider.id === row.id || provider.name === row.name),
    );
  }, [rea]);

  function capabilityText(status: string): string {
    const key = capabilityStatusKey(status) || statusLabelKey(status);
    return key ? t(key) : humanizeEnum(status);
  }

  function providerStatusText(status: string): string {
    const key = statusLabelKey(status);
    return key ? t(key) : humanizeEnum(status);
  }

  function targetKindText(value: string): string {
    const key = TARGET_KIND_LABEL_KEYS[value];
    return key ? t(key) : humanizeEnum(value);
  }

  async function probeProvider(provider: REAProviderProfile) {
    const key = `provider:${provider.id}`;
    setBusyKey(key);
    try {
      await probeREAProvider(provider.id);
      toast({title: t('providerProbed'), tone: 'success'});
      await load();
    } catch (err) {
      toast({title: t('providerProbeError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusyKey('');
    }
  }

  async function toggleProvider(provider: REAProviderProfile) {
    const key = `provider-toggle:${provider.id}`;
    setBusyKey(key);
    try {
      const next = await updateREASettings({
        providers: [{id: provider.id, enabled: provider.status === 'disabled'}],
      });
      setRea(next);
      toast({title: t('providerUpdated'), tone: 'success'});
      await load();
    } catch (err) {
      toast({title: t('providerUpdateError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusyKey('');
    }
  }

  async function acknowledgeProvider(provider: REAProviderProfile, canonical = false) {
    const key = `provider-ack:${provider.id}`;
    setBusyKey(key);
    try {
      const next = canonical
        ? await updateREASettings({
            provider_id: provider.id,
            acknowledge_license: !provider.license_acknowledged,
          })
        : await updateREASettings({
            providers: [
              {id: provider.id, acknowledge_license: !provider.license_acknowledged},
            ],
          });
      setRea(next);
      toast({title: t('providerUpdated'), tone: 'success'});
      await load();
    } catch (err) {
      toast({title: t('providerUpdateError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusyKey('');
    }
  }

  async function probeOneCapability(row: CapabilityRow) {
    const key = `capability:${row.name}`;
    setBusyKey(key);
    try {
      await probeCapability(row.name);
      toast({title: t('capabilityProbed'), tone: 'success'});
      await load();
    } catch (err) {
      toast({title: t('capabilityProbeError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusyKey('');
    }
  }

  async function verifyProfile(profile: ToolProfile) {
    const key = `profile:${profile.name}`;
    setBusyKey(key);
    try {
      await verifyToolProfile(profile.name);
      toast({title: t('toolProfileVerified'), tone: 'success'});
      await load();
    } catch (err) {
      toast({title: t('toolProfileVerifyError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusyKey('');
    }
  }

  if (!ready) {
    return <SettingsSkeleton label={t('loading')} />;
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </div>
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          onClick={() => setRetryTick((value) => value + 1)}
        >
          {t('refresh')}
        </Button>
      </header>

      {!loaded && loading ? (
        <SettingsSkeleton label={t('loading')} />
      ) : error && !loaded ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
        />
      ) : (
        <>
          {error ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={error}
              onRetry={() => setRetryTick((value) => value + 1)}
            />
          ) : null}

          {rea ? (
            <Card>
              <CardHeader>
                <CardTitle as="h3">{t('reaTitle')}</CardTitle>
                <p className="text-xs text-muted">{t('reaHint')}</p>
              </CardHeader>
              <CardContent className="space-y-5">
                <div className="rounded-card border border-border bg-surface-2/40 p-3">
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">
                    {t('pinsTitle')}
                  </div>
                  <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-2 xl:grid-cols-3">
                    {[
                      [t('pinReaVersion'), rea.pins.rea_version],
                      [t('pinNodeVersion'), rea.pins.node_version],
                      [t('pinImageRef'), rea.pins.image_ref],
                      [t('pinImageDigest'), rea.pins.image_digest],
                      [t('pinNpmIntegrity'), rea.pins.npm_integrity],
                    ].map(([label, value]) => (
                      <div key={label} className="min-w-0">
                        <dt className="text-xs text-muted">{label}</dt>
                        <dd className="break-all font-mono text-xs text-text">{value || '—'}</dd>
                      </div>
                    ))}
                  </dl>
                </div>

                <section aria-labelledby="platform-providers-title" className="space-y-2">
                  <h3 id="platform-providers-title" className="text-sm font-semibold text-text">
                    {t('providersTitle')}
                  </h3>
                  {rea.providers.length === 0 ? (
                    <EmptyState title={t('providersEmpty')} />
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('providerName')}</TableHead>
                          <TableHead>{t('providerVersion')}</TableHead>
                          <TableHead>{t('providerNode')}</TableHead>
                          <TableHead>{t('providerImageDigest')}</TableHead>
                          <TableHead>{t('providerStatus')}</TableHead>
                          <TableHead>{t('providerReason')}</TableHead>
                          <TableHead>{t('capabilityVerifiedAt')}</TableHead>
                          <TableHead>
                            <span className="sr-only">{t('columnActions')}</span>
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {rea.providers.map((provider) => {
                          const providerBusy = busyKey === `provider:${provider.id}`;
                          const toggleBusy = busyKey === `provider-toggle:${provider.id}`;
                          const ackBusy = busyKey === `provider-ack:${provider.id}`;
                          return (
                            <TableRow key={provider.id}>
                              <TableCell>
                                <div className="font-medium text-text">{provider.name}</div>
                                <div className="break-all font-mono text-xs text-muted">
                                  {provider.id}
                                </div>
                                <div className="text-xs text-muted">{provider.kind}</div>
                              </TableCell>
                              <TableCell className="font-mono text-xs">{provider.version || '—'}</TableCell>
                              <TableCell className="font-mono text-xs">{provider.node_version || '—'}</TableCell>
                              <TableCell className="max-w-[16rem] break-all font-mono text-xs">
                                {provider.image_digest || '—'}
                              </TableCell>
                              <TableCell>
                                <Badge tone={capabilityStatusTone(provider.status)}>
                                  {providerStatusText(provider.status)}
                                </Badge>
                              </TableCell>
                              <TableCell className="max-w-[18rem] break-words text-xs text-muted">
                                {provider.reason || '—'}
                              </TableCell>
                              <TableCell className="text-xs text-muted">
                                {provider.verified_at
                                  ? formatDateTimeLocal(provider.verified_at, locale)
                                  : '—'}
                              </TableCell>
                              <TableCell>
                                <div className="flex flex-wrap gap-1.5">
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    loading={providerBusy}
                                    disabled={busyKey !== ''}
                                    onClick={() => void probeProvider(provider)}
                                  >
                                    {providerBusy ? t('probingProvider') : t('probeProvider')}
                                  </Button>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    loading={toggleBusy}
                                    disabled={busyKey !== ''}
                                    onClick={() => void toggleProvider(provider)}
                                  >
                                    {provider.status === 'disabled'
                                      ? t('enableProvider')
                                      : t('disableProvider')}
                                  </Button>
                                  {provider.commercial || provider.status === 'license_gated' ? (
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      loading={ackBusy}
                                      disabled={busyKey !== ''}
                                      onClick={() => void acknowledgeProvider(provider)}
                                    >
                                      {provider.license_acknowledged
                                        ? t('revokeLicense')
                                        : t('acknowledgeLicense')}
                                    </Button>
                                  ) : null}
                                </div>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  )}
                </section>

                <section aria-labelledby="platform-commercial-title" className="space-y-2">
                  <h3 id="platform-commercial-title" className="text-sm font-semibold text-text">
                    {t('commercialTitle')}
                  </h3>
                  <p className="text-xs text-muted">{t('commercialHint')}</p>
                  {commercialRows.length === 0 ? (
                    <p className="text-xs text-muted">{t('commercialEmpty')}</p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('providerName')}</TableHead>
                          <TableHead>{t('providerKind')}</TableHead>
                          <TableHead>{t('providerStatus')}</TableHead>
                          <TableHead>{t('providerReason')}</TableHead>
                          <TableHead>{t('licenseAcknowledged')}</TableHead>
                          <TableHead>
                            <span className="sr-only">{t('columnActions')}</span>
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {commercialRows.map((provider) => {
                          const ackBusy = busyKey === `provider-ack:${provider.id}`;
                          return (
                            <TableRow key={`commercial-${provider.id}`}>
                              <TableCell>
                                <div className="font-medium text-text">{provider.name}</div>
                                <div className="break-all font-mono text-xs text-muted">{provider.id}</div>
                              </TableCell>
                              <TableCell className="text-xs text-muted">{provider.kind || '—'}</TableCell>
                              <TableCell>
                                <Badge tone={capabilityStatusTone(provider.status)}>
                                  {providerStatusText(provider.status)}
                                </Badge>
                              </TableCell>
                              <TableCell className="max-w-[20rem] break-words text-xs text-muted">
                                {provider.reason || '—'}
                              </TableCell>
                              <TableCell className="text-xs text-muted">
                                {provider.license_acknowledged ? t('yesLabel') : t('noLabel')}
                              </TableCell>
                              <TableCell>
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  loading={ackBusy}
                                  disabled={busyKey !== ''}
                                  onClick={() => void acknowledgeProvider(provider, true)}
                                >
                                  {provider.license_acknowledged
                                    ? t('revokeLicense')
                                    : t('acknowledgeLicense')}
                                </Button>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  )}
                </section>

                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="rounded-card border border-border bg-surface-2/40 p-3">
                    <div className="mb-2 text-sm font-semibold text-text">{t('labLimitsTitle')}</div>
                    <p className="mb-3 text-xs text-muted">{t('labLimitsHint')}</p>
                    <dl className="grid gap-2 text-xs sm:grid-cols-2">
                      <div>
                        <dt className="text-muted">{t('labLimitConcurrent')}</dt>
                        <dd className="font-mono text-text">{rea.lab_limits.max_concurrent_labs}</dd>
                      </div>
                      <div>
                        <dt className="text-muted">{t('labLimitSeconds')}</dt>
                        <dd className="font-mono text-text">{rea.lab_limits.max_lab_seconds}</dd>
                      </div>
                      <div>
                        <dt className="text-muted">{t('labLimitEvidenceItem')}</dt>
                        <dd className="font-mono text-text">
                          {formatBytes(rea.lab_limits.max_evidence_item_bytes, locale)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-muted">{t('labLimitEvidenceCampaign')}</dt>
                        <dd className="font-mono text-text">
                          {formatBytes(rea.lab_limits.max_evidence_campaign_bytes, locale)}
                        </dd>
                      </div>
                    </dl>
                  </div>
                  <div className="rounded-card border border-border bg-surface-2/40 p-3">
                    <div className="mb-2 text-sm font-semibold text-text">{t('evidencePolicyTitle')}</div>
                    <p className="text-xs leading-relaxed text-muted">{t('evidencePolicyHint')}</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('capabilitiesTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('capabilitiesHint')}</p>
            </CardHeader>
            <CardContent>
              {capabilities.length === 0 ? (
                <EmptyState title={t('capabilitiesEmpty')} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('capabilityName')}</TableHead>
                      <TableHead>{t('capabilityStatus')}</TableHead>
                      <TableHead>{t('capabilityReason')}</TableHead>
                      <TableHead>{t('capabilityVerifiedAt')}</TableHead>
                      <TableHead>
                        <span className="sr-only">{t('columnActions')}</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {capabilities.map((row) => {
                      const busy = busyKey === `capability:${row.name}`;
                      const labelKey = capabilityStatusKey(row.status) || statusLabelKey(row.status);
                      const label = labelKey ? t(labelKey) : humanizeEnum(row.status);
                      return (
                        <TableRow key={row.name} data-testid={`capability-row-${row.name}`}>
                          <TableCell className="break-all font-mono text-xs">{row.name}</TableCell>
                          <TableCell>
                            <Badge tone={capabilityStatusTone(row.status)}>{label}</Badge>
                          </TableCell>
                          <TableCell className="max-w-[28rem] break-words text-xs text-muted">
                            {row.reason ? row.reason : '—'}
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {row.verified_at
                              ? formatDateTimeLocal(row.verified_at, locale)
                              : '—'}
                          </TableCell>
                          <TableCell>
                            <Button
                              variant="secondary"
                              size="sm"
                              loading={busy}
                              disabled={busyKey !== ''}
                              onClick={() => void probeOneCapability(row)}
                            >
                              {busy ? t('probingCapability') : t('probeCapability')}
                            </Button>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('toolProfilesTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('toolProfilesHint')}</p>
            </CardHeader>
            <CardContent>
              {toolProfiles.length === 0 ? (
                <EmptyState title={t('toolProfilesEmpty')} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('toolProfileName')}</TableHead>
                      <TableHead>{t('toolProfileTargetKind')}</TableHead>
                      <TableHead>{t('toolProfileKind')}</TableHead>
                      <TableHead>{t('toolProfileImage')}</TableHead>
                      <TableHead>{t('toolProfileImageDigest')}</TableHead>
                      <TableHead>{t('toolProfileStatus')}</TableHead>
                      <TableHead>{t('toolProfileVerifiedAt')}</TableHead>
                      <TableHead>
                        <span className="sr-only">{t('columnActions')}</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {toolProfiles.map((profile) => {
                      const busy = busyKey === `profile:${profile.name}`;
                      const labelKey = statusLabelKey(profile.status);
                      const label = labelKey ? t(labelKey) : humanizeEnum(profile.status);
                      return (
                        <TableRow key={profile.name} data-testid={`tool-profile-row-${profile.name}`}>
                          <TableCell className="break-all font-mono text-xs">{profile.name}</TableCell>
                          <TableCell className="text-xs">{targetKindText(profile.target_kind)}</TableCell>
                          <TableCell className="text-xs text-muted">{profile.kind || '—'}</TableCell>
                          <TableCell className="max-w-[16rem] break-all font-mono text-xs">
                            {profile.image_ref || '—'}
                          </TableCell>
                          <TableCell className="max-w-[14rem] break-all font-mono text-xs">
                            {profile.image_digest || '—'}
                          </TableCell>
                          <TableCell>
                            <Badge tone={statusTone(profile.status)}>{label}</Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {profile.verified_at
                              ? formatDateTimeLocal(profile.verified_at, locale)
                              : '—'}
                          </TableCell>
                          <TableCell>
                            <Button
                              variant="secondary"
                              size="sm"
                              loading={busy}
                              disabled={busyKey !== '' || !profile.image_ref}
                              onClick={() => void verifyProfile(profile)}
                            >
                              {busy ? t('verifyingToolProfile') : t('verifyToolProfile')}
                            </Button>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
