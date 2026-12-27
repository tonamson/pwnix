'use client';

import {useEffect, useState, type FormEvent} from 'react';
import {useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Input,
  Select,
} from '@/components/ui';
import SecretField from '@/components/ui/SecretField';
import {
  getAnonymitySettings,
  rotatePartnerAnonymity,
  testAnonymityTor,
  updateAnonymitySettings,
} from '@/lib/api';
import type {AnonymitySettings, TorHealthStatus} from '@/lib/types';

export default function AnonymityClient() {
  const t = useTranslations('Anonymity');
  const [settings, setSettings] = useState<AnonymitySettings | null>(null);
  const [bridges, setBridges] = useState('');
  const [health, setHealth] = useState<TorHealthStatus | null>(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [rotateEngagementId, setRotateEngagementId] = useState('');
  const [rotating, setRotating] = useState(false);
  const [rotateNotice, setRotateNotice] = useState('');
  const [rotateError, setRotateError] = useState('');

  const load = () => {
    getAnonymitySettings()
      .then((res) => {
        setSettings(res);
      })
      .catch(() => setError(t('error')));
  };

  useEffect(() => {
    load();
  }, []);

  const update = <K extends keyof AnonymitySettings>(field: K, value: AnonymitySettings[K]) => {
    setSettings((current) => (current ? {...current, [field]: value} : current));
  };

  const save = async (event?: FormEvent<HTMLFormElement>) => {
    event?.preventDefault();
    if (!settings) return;
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const updated = await updateAnonymitySettings({
        enabled: settings.enabled,
        socks_port: settings.socks_port,
        dns_port: settings.dns_port,
        control_port: settings.control_port,
        control_enabled: settings.control_enabled,
        bridge_transport: settings.bridge_transport,
        bridges: bridges.trim() || undefined,
        bootstrap_timeout_seconds: settings.bootstrap_timeout_seconds,
        max_retry_attempts: settings.max_retry_attempts,
        retry_base_ms: settings.retry_base_ms,
        retry_max_ms: settings.retry_max_ms,
        rotation_strategy: settings.rotation_strategy,
        request_timeout_seconds: settings.request_timeout_seconds,
        oast_mode: settings.oast_mode,
        updated_by: settings.updated_by,
      });
      setSettings(updated);
      setBridges('');
      setNotice(t('saved'));
    } catch {
      setError(t('error'));
    } finally {
      setSaving(false);
    }
  };

  const testTor = async () => {
    setError('');
    setTesting(true);
    try {
      setHealth(await testAnonymityTor());
    } catch {
      setHealth(null);
      setError(t('torUnavailable'));
    } finally {
      setTesting(false);
    }
  };

  const rotateCircuit = async () => {
    const engagementId = rotateEngagementId.trim();
    if (!engagementId) {
      setRotateError(t('rotateNeeded'));
      return;
    }
    setRotating(true);
    setRotateError('');
    setRotateNotice('');
    try {
      const result = await rotatePartnerAnonymity(engagementId);
      setRotateNotice(t('rotateSuccess', {generation: String(result.circuit_generation)}));
    } catch {
      setRotateError(t('rotateError'));
    } finally {
      setRotating(false);
    }
  };

  return (
    <div className="space-y-6" data-testid="anonymity-settings">
      <header className="space-y-1">
        <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </header>
      {error ? (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      ) : null}
      {notice ? (
        <p role="status" className="text-sm text-success">
          {notice}
        </p>
      ) : null}

      <div
        role="note"
        data-testid="anonymity-honest-limits"
        className="rounded-card border border-warning/40 bg-warning/5 p-3 text-xs"
      >
        <div className="font-semibold text-text">{t('honestLimitsTitle')}</div>
        <p className="mt-1 text-muted">{t('honestLimits')}</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('torStatus')}</CardTitle>
          <p className="text-xs text-muted">{t('torStatusHint')}</p>
        </CardHeader>
        <CardContent className="space-y-4">
          {settings ? (
            <>
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <Badge tone={settings.enabled ? 'success' : 'warning'}>
                  {settings.enabled ? t('enabled') : t('disabled')}
                </Badge>
                <span className="text-xs text-muted">
                  {t('oastMode')}: {settings.oast_mode}
                </span>
                <SecretField
                  state={settings.has_control_password ? 'set' : 'unset'}
                  masked={settings.has_control_password ? '****' : '—'}
                  testId="anonymity-control-secret"
                  lastUpdated={`${t('hasControlPassword')}: ${
                    settings.has_control_password ? t('yes') : t('no')
                  }`}
                />
                <SecretField
                  state={settings.has_bridges ? 'set' : 'unset'}
                  masked={settings.has_bridges ? '****' : '—'}
                  testId="anonymity-bridges-secret"
                  lastUpdated={`${t('hasBridges')}: ${settings.has_bridges ? t('yes') : t('no')}`}
                />
              </div>

              <form className="space-y-4" onSubmit={save} data-testid="anonymity-form">
                <div className="grid gap-4 sm:grid-cols-2">
                  <label className="flex items-center gap-2 rounded-card border border-border bg-surface-2/40 px-3 py-2 text-sm text-text">
                    <input
                      type="checkbox"
                      checked={settings.enabled}
                      onChange={(event) => update('enabled', event.target.checked)}
                    />
                    {t('torEnabledLabel')}
                  </label>
                  <div className="space-y-1">
                    <label htmlFor="anonymity-bridge-transport" className="block text-xs font-medium text-muted">
                      {t('bridgeTransportLabel')}
                    </label>
                    <Select
                      id="anonymity-bridge-transport"
                      value={settings.bridge_transport}
                      onChange={(event) => update('bridge_transport', event.target.value)}
                    >
                      <option value="">{t('bridgeTransportNone')}</option>
                      <option value="obfs4">{t('bridgeTransportObfs4')}</option>
                    </Select>
                  </div>
                  <div className="space-y-1 sm:col-span-2">
                    <label htmlFor="anonymity-bridges" className="block text-xs font-medium text-muted">
                      {t('bridges')}
                    </label>
                    <Input
                      id="anonymity-bridges"
                      type="password"
                      aria-label={t('bridges')}
                      placeholder={t('bridgesPlaceholder')}
                      value={bridges}
                      onChange={(event) => setBridges(event.target.value)}
                      autoComplete="off"
                    />
                    <p className="text-xs text-muted">{t('bridgesWriteOnlyHint')}</p>
                  </div>
                  <label className="flex items-center gap-2 rounded-card border border-border bg-surface-2/40 px-3 py-2 text-sm text-text">
                    <input
                      type="checkbox"
                      checked={settings.control_enabled}
                      onChange={(event) => update('control_enabled', event.target.checked)}
                    />
                    {t('controlEnabled')}
                  </label>
                  <p className="self-center text-xs text-muted">{t('controlSecretNote')}</p>
                  <div className="space-y-1">
                    <label htmlFor="anonymity-rotation" className="block text-xs font-medium text-muted">
                      {t('rotationStrategyLabel')}
                    </label>
                    <Select
                      id="anonymity-rotation"
                      value={settings.rotation_strategy}
                      onChange={(event) => update('rotation_strategy', event.target.value)}
                    >
                      <option value="socks_credentials">{t('rotationSocksCredentials')}</option>
                      <option value="control_newnym">{t('rotationControlNewnym')}</option>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="anonymity-oast-mode" className="block text-xs font-medium text-muted">
                      {t('oastMode')}
                    </label>
                    <Select
                      id="anonymity-oast-mode"
                      value={settings.oast_mode}
                      onChange={(event) => update('oast_mode', event.target.value)}
                    >
                      <option value="disabled">{t('oastModeDisabled')}</option>
                      <option value="onion_only">{t('oastModeOnionOnly')}</option>
                    </Select>
                  </div>
                </div>

                <details className="rounded-card border border-border bg-surface-2/40">
                  <summary className="cursor-pointer px-3 py-2 text-sm font-medium text-text">
                    {t('advancedLabel')}
                  </summary>
                  <div className="space-y-3 border-t border-border p-3">
                    <p className="text-xs text-muted">{t('advancedHint')}</p>
                    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                      {[
                        ['socks_port', 'socksPortLabel'],
                        ['dns_port', 'dnsPortLabel'],
                        ['control_port', 'controlPortLabel'],
                        ['bootstrap_timeout_seconds', 'bootstrapTimeoutLabel'],
                        ['max_retry_attempts', 'maxRetryLabel'],
                        ['retry_base_ms', 'retryBaseLabel'],
                        ['retry_max_ms', 'retryMaxLabel'],
                        ['request_timeout_seconds', 'requestTimeoutLabel'],
                      ].map(([field, labelKey]) => (
                        <div key={field} className="space-y-1">
                          <label
                            htmlFor={`anonymity-${field}`}
                            className="block text-xs font-medium text-muted"
                          >
                            {t(labelKey)}
                          </label>
                          <Input
                            id={`anonymity-${field}`}
                            type="number"
                            value={String(
                              settings[field as keyof AnonymitySettings] ?? '',
                            )}
                            onChange={(event) =>
                              update(
                                field as keyof AnonymitySettings,
                                Number(event.target.value) as never,
                              )
                            }
                          />
                        </div>
                      ))}
                    </div>
                  </div>
                </details>

                <div className="flex flex-wrap items-center gap-2">
                  <Button type="submit" size="sm" loading={saving}>
                    {t('save')}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    loading={testing}
                    onClick={() => void testTor()}
                  >
                    {t('testTor')}
                  </Button>
                  {health ? (
                    <Badge tone={health.ready ? 'success' : 'warning'}>
                      {health.ready ? t('torReady') : t('torUnavailable')} ({health.bootstrap_percent}%)
                    </Badge>
                  ) : null}
                </div>
              </form>
            </>
          ) : (
            <p className="text-sm text-muted">{t('loading')}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('rotateTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('rotateHint')}</p>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 flex-1 space-y-1">
              <label htmlFor="anonymity-rotate-engagement" className="block text-xs font-medium text-muted">
                {t('engagementIdLabel')}
              </label>
              <Input
                id="anonymity-rotate-engagement"
                value={rotateEngagementId}
                onChange={(event) => setRotateEngagementId(event.target.value)}
                placeholder={t('engagementIdPlaceholder')}
              />
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              loading={rotating}
              onClick={() => void rotateCircuit()}
            >
              {rotating ? t('rotating') : t('rotateButton')}
            </Button>
          </div>
          {rotateNotice ? (
            <p role="status" className="text-xs text-success">
              {rotateNotice}
            </p>
          ) : null}
          {rotateError ? (
            <p role="alert" className="text-xs text-danger">
              {rotateError}
            </p>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
