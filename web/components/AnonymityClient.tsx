'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Badge, Card, CardContent, CardHeader, CardTitle, Input} from '@/components/ui';
import {
  getAnonymitySettings,
  testAnonymityTor,
  updateAnonymitySettings,
} from '@/lib/api';
import type {AnonymitySettings, TorHealthStatus} from '@/lib/types';

export default function AnonymityClient() {
  const t = useTranslations('Anonymity');
  const [settings, setSettings] = useState<AnonymitySettings | null>(null);
  const [controlEnabled, setControlEnabled] = useState(false);
  const [bridges, setBridges] = useState('');
  const [health, setHealth] = useState<TorHealthStatus | null>(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  const load = () => {
    getAnonymitySettings()
      .then((res) => {
        setSettings(res);
        setControlEnabled(res.control_enabled);
      })
      .catch(() => setError(t('error')));
  };

  useEffect(() => {
    load();
  }, []);

  const save = async () => {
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
        control_enabled: controlEnabled,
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
    try {
      setHealth(await testAnonymityTor());
    } catch {
      setHealth(null);
      setError(t('torUnavailable'));
    }
  };

  return (
    <main className="space-y-6 p-4" data-testid="anonymity-settings">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold">{t('title')}</h1>
        <p className="text-sm opacity-80">{t('subtitle')}</p>
      </header>
      {error ? <p className="text-sm text-danger">{error}</p> : null}
      {notice ? <p className="text-sm text-success">{notice}</p> : null}
      <Card>
        <CardHeader><CardTitle>{t('torStatus')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {settings ? (
            <>
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <Badge tone={settings.enabled ? 'success' : 'warning'}>
                  {settings.enabled ? t('enabled') : t('disabled')}
                </Badge>
                <span>{t('oastMode')}: {settings.oast_mode}</span>
                <span>{t('hasControlPassword')}: {settings.has_control_password ? t('yes') : t('no')}</span>
                <span>{t('hasBridges')}: {settings.has_bridges ? t('yes') : t('no')}</span>
              </div>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={controlEnabled}
                  onChange={(e) => setControlEnabled(e.target.checked)}
                />
                {t('controlEnabled')}
              </label>
              <Input
                aria-label={t('bridges')}
                placeholder={t('bridgesPlaceholder')}
                value={bridges}
                onChange={(e) => setBridges(e.target.value)}
                autoComplete="off"
              />
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className="rounded border px-3 py-1 text-sm"
                  onClick={save}
                  disabled={saving}
                >
                  {t('save')}
                </button>
                <button type="button" className="rounded border px-3 py-1 text-sm" onClick={testTor}>
                  {t('testTor')}
                </button>
                {health ? (
                  <Badge tone={health.ready ? 'success' : 'warning'}>
                    {health.ready ? t('torReady') : t('torUnavailable')} ({health.bootstrap_percent}%)
                  </Badge>
                ) : null}
              </div>
            </>
          ) : (
            <p className="text-sm opacity-80">{t('loading')}</p>
          )}
        </CardContent>
      </Card>
    </main>
  );
}
