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
  EmptyState,
  ErrorState,
  Input,
  Select,
  Skeleton,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {apiFetch, listEngagements} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';
import {humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {statusLabelKey} from '@/lib/v4Platform.mjs';
import {useToken} from '@/lib/token';
import type {Engagement} from '@/lib/types';

type TargetRow = {
  id: string;
  platform: string;
  provider_kind?: string;
  tenant_id?: string;
  endpoint: string;
  status: string;
  credential_ref?: string;
};
type DeviceRow = {id: string; platform: string; endpoint: string; status: string};
type AppRow = {id: string; platform: string; package_id?: string; bundle_id?: string; sha256: string; status: string};

function hostFromEndpoint(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return new URL(trimmed).hostname;
  } catch {
    return '';
  }
  const hostPort = trimmed.split('/')[0] ?? '';
  const lastColon = hostPort.lastIndexOf(':');
  return lastColon > 0 ? hostPort.slice(0, lastColon) : hostPort;
}

export default function M10AssignedTargetsPanel() {
  const t = useTranslations('M10Platforms');
  const tPlatforms = useTranslations('Platforms');
  const {token, ready} = useToken();

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(true);
  const [engagementsError, setEngagementsError] = useState('');
  const [engagementId, setEngagementId] = useState('');

  const [targets, setTargets] = useState<TargetRow[]>([]);
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [apps, setApps] = useState<AppRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [reloadTick, setReloadTick] = useState(0);

  const [platform, setPlatform] = useState('identity');
  const [provider, setProvider] = useState('entra');
  const [tenant, setTenant] = useState('');
  const [endpoint, setEndpoint] = useState('');
  const [credential, setCredential] = useState('');
  const [assignedBy, setAssignedBy] = useState('');
  const [authNote, setAuthNote] = useState('');
  const [clusterFingerprint, setClusterFingerprint] = useState('');
  const [namespaceAllowlist, setNamespaceAllowlist] = useState('rt-assigned');
  const [hostKeyFingerprint, setHostKeyFingerprint] = useState('');
  const [createError, setCreateError] = useState('');
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoading(false);
      setEngagementsError('');
      setEngagementId('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEngagementsLoading(true);
    setEngagementsError('');
    listEngagements({signal})
      .then((list) => {
        if (signal.aborted) return;
        const items = Array.isArray(list) ? list : [];
        setEngagements(items);
        setEngagementId((current) => {
          if (current && items.some((item) => item.id === current)) return current;
          const fromQuery = new URLSearchParams(window.location.search).get('engagement_id') ?? '';
          if (fromQuery && items.some((item) => item.id === fromQuery)) return fromQuery;
          return items[0]?.id ?? '';
        });
      })
      .catch((err) => {
        if (signal.aborted) return;
        setEngagements([]);
        setEngagementsError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setEngagementsLoading(false);
      });
    return () => controller.abort();
  }, [ready, token]);

  useEffect(() => {
    if (!ready || !token || !engagementId.trim()) {
      setTargets([]);
      setDevices([]);
      setApps([]);
      setLoading(false);
      setLoadError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    const id = engagementId.trim();
    setLoading(true);
    setLoadError('');
    Promise.all([
      apiFetch<{data?: TargetRow[]}>(apiPaths.platformTargets(id), {signal}),
      apiFetch<{data?: DeviceRow[]}>(apiPaths.mobileDevices(id), {signal}),
      apiFetch<{data?: AppRow[]}>(apiPaths.mobileApps(id), {signal}),
    ])
      .then(([targetRes, deviceRes, appRes]) => {
        if (signal.aborted) return;
        setTargets(targetRes?.data ?? []);
        setDevices(deviceRes?.data ?? []);
        setApps(appRes?.data ?? []);
      })
      .catch((err) => {
        if (signal.aborted) return;
        setTargets([]);
        setDevices([]);
        setApps([]);
        setLoadError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, engagementId, reloadTick]);

  async function createTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const id = engagementId.trim();
    if (!id) return;
    setCreating(true);
    setCreateError('');
    setNotice('');
    const host = hostFromEndpoint(endpoint);
    const body = {
      platform,
      provider_kind: platform === 'identity' ? provider : '',
      tenant_id: platform === 'identity' ? tenant.trim() : '',
      endpoint: endpoint.trim(),
      allowed_hosts: host ? [host] : [],
      cluster_fingerprint: platform === 'kubernetes' ? clusterFingerprint.trim() : '',
      host_key_fingerprint: platform === 'endpoint' ? hostKeyFingerprint.trim() : '',
      namespace_allowlist:
        platform === 'kubernetes'
          ? namespaceAllowlist
              .split(',')
              .map((item) => item.trim())
              .filter(Boolean)
          : [],
      label_allowlist: {},
      assigned_by: assignedBy.trim(),
      authorization_note: authNote.trim(),
      credential_id: credential.trim(),
    };
    try {
      await apiFetch(apiPaths.platformTargets(id), {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setTenant('');
      setEndpoint('');
      setCredential('');
      setAssignedBy('');
      setAuthNote('');
      setClusterFingerprint('');
      setHostKeyFingerprint('');
      setReloadTick((value) => value + 1);
    } catch (err) {
      setCreateError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  }

  async function revokeTarget(targetID: string) {
    setActionError('');
    setNotice('');
    try {
      await apiFetch(apiPaths.platformTargetStatus(engagementId.trim(), targetID), {
        method: 'POST',
        body: JSON.stringify({status: 'revoked'}),
      });
      setReloadTick((value) => value + 1);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function revokeDevice(deviceID: string) {
    setActionError('');
    try {
      await apiFetch(apiPaths.mobileDeviceRevoke(engagementId.trim(), deviceID), {
        method: 'POST',
        body: '{}',
      });
      setReloadTick((value) => value + 1);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function revokeApp(appID: string) {
    setActionError('');
    try {
      await apiFetch(apiPaths.mobileAppRevoke(engagementId.trim(), appID), {
        method: 'POST',
        body: '{}',
      });
      setReloadTick((value) => value + 1);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  function targetSection(name: string, label: string) {
    const rows = targets.filter((row) => row.platform === name);
    return (
      <section aria-label={label} className="space-y-2">
        <h3 className="text-sm font-semibold">{label}</h3>
        {rows.length === 0 ? (
          <p className="text-xs opacity-70">{t('empty')}</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {rows.map((row) => (
              <li key={row.id} className="flex flex-wrap items-center gap-2">
                <span>{row.endpoint}</span>
                <Badge tone={statusTone(row.status)}>{statusText(row.status)}</Badge>
                {row.credential_ref ? (
                  <span className="text-xs opacity-70">credential_ref: {row.credential_ref}</span>
                ) : null}
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => void revokeTarget(row.id)}
                >
                  {t('revoke')}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </section>
    );
  }

  if (!ready) {
    return (
      <Card>
        <CardHeader><CardTitle>{t('title')}</CardTitle></CardHeader>
        <CardContent aria-busy="true">
          <p role="status" className="sr-only">{t('load')}</p>
          <Skeleton className="h-40" />
        </CardContent>
      </Card>
    );
  }

  if (!token) {
    return (
      <Card>
        <CardHeader><CardTitle>{t('title')}</CardTitle></CardHeader>
        <CardContent><ApiUnavailable /></CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('title')}</CardTitle>
        <p className="text-sm opacity-80">{t('subtitle')}</p>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-xs font-medium">{t('mode')}</p>
        <div className="max-w-xs" data-testid="platform-target-mode">
          <Select aria-label={t('targetModeLabel')} value="assigned_sandbox" disabled>
            <option value="assigned_sandbox">assigned_sandbox</option>
          </Select>
        </div>
        <p className="text-xs">{t('noSecrets')}</p>
        <p className="rounded-none border border-border bg-surface-2/40 p-2 text-xs text-muted">
          {t('kubeconfigMissing')}
        </p>

        <div className="space-y-2">
          <label htmlFor="m10-engagement" className="block text-xs font-medium text-muted">
            {t('engagement')}
          </label>
          {engagementsError ? (
            <ErrorState title={t('loadError')} message={engagementsError} />
          ) : engagementsLoading ? (
            <Skeleton className="h-10 max-w-md" />
          ) : engagements.length === 0 ? (
            <EmptyState title={t('noEngagements')} />
          ) : (
            <Select
              id="m10-engagement"
              value={engagementId}
              onChange={(event) => setEngagementId(event.target.value)}
              className="max-w-md"
            >
              <option value="">{t('selectEngagement')}</option>
              {engagements.map((eng) => (
                <option key={eng.id} value={eng.id}>
                  {eng.name || eng.id}
                </option>
              ))}
            </Select>
          )}
        </div>

        {loadError ? (
          <ErrorState
            title={t('loadError')}
            message={loadError}
            onRetry={() => setReloadTick((value) => value + 1)}
          />
        ) : null}
        {actionError ? (
          <p role="alert" className="text-xs text-danger">{actionError}</p>
        ) : null}
        {notice ? (
          <p role="status" className="text-xs text-success">{notice}</p>
        ) : null}

        {loading ? (
          <Skeleton className="h-32" />
        ) : (
          <>
            {targetSection('identity', t('identity'))}
            {targetSection('kubernetes', t('kubernetes'))}
            {targetSection('endpoint', t('endpoint'))}
          </>
        )}

        <form onSubmit={createTarget} className="space-y-3 rounded-none border border-border bg-surface-2/30 p-3">
          <div className="grid gap-2 md:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor="m10-platform" className="block text-xs font-medium text-muted">
                {t('platform')}
              </label>
              <Select
                id="m10-platform"
                value={platform}
                onChange={(event) => setPlatform(event.target.value)}
              >
                <option value="identity">{t('identity')}</option>
                <option value="kubernetes">{t('kubernetes')}</option>
                <option value="endpoint">{t('endpoint')}</option>
              </Select>
            </div>
            {platform === 'identity' ? (
              <>
                <div className="space-y-1">
                  <label htmlFor="m10-provider" className="block text-xs font-medium text-muted">
                    {t('provider')}
                  </label>
                  <Select
                    id="m10-provider"
                    value={provider}
                    onChange={(event) => setProvider(event.target.value)}
                  >
                    <option value="entra">entra</option>
                    <option value="okta">okta</option>
                    <option value="google">google</option>
                  </Select>
                </div>
                <div className="space-y-1">
                  <label htmlFor="m10-tenant" className="block text-xs font-medium text-muted">
                    {t('tenant')}
                  </label>
                  <Input
                    id="m10-tenant"
                    value={tenant}
                    onChange={(event) => setTenant(event.target.value)}
                  />
                </div>
              </>
            ) : null}
            <div className="space-y-1">
              <label htmlFor="m10-endpoint" className="block text-xs font-medium text-muted">
                {platform === 'endpoint' ? t('endpoint') : t('endpointUrl')}
              </label>
              <Input
                id="m10-endpoint"
                value={endpoint}
                placeholder={platform === 'endpoint' ? 'host:22' : 'https://host'}
                onChange={(event) => setEndpoint(event.target.value)}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="m10-credential" className="block text-xs font-medium text-muted">
                {t('credential')}
              </label>
              <Input
                id="m10-credential"
                value={credential}
                onChange={(event) => setCredential(event.target.value)}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="m10-assigned-by" className="block text-xs font-medium text-muted">
                {t('assignedBy')}
              </label>
              <Input
                id="m10-assigned-by"
                value={assignedBy}
                onChange={(event) => setAssignedBy(event.target.value)}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="m10-auth-note" className="block text-xs font-medium text-muted">
                {t('authNote')}
              </label>
              <Input
                id="m10-auth-note"
                value={authNote}
                onChange={(event) => setAuthNote(event.target.value)}
              />
            </div>
            {platform === 'kubernetes' ? (
              <>
                <div className="space-y-1">
                  <label htmlFor="m10-cluster-fingerprint" className="block text-xs font-medium text-muted">
                    {t('clusterFingerprint')}
                  </label>
                  <Input
                    id="m10-cluster-fingerprint"
                    value={clusterFingerprint}
                    placeholder="sha256:..."
                    onChange={(event) => setClusterFingerprint(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="m10-namespaces" className="block text-xs font-medium text-muted">
                    {t('namespaceAllowlist')}
                  </label>
                  <Input
                    id="m10-namespaces"
                    value={namespaceAllowlist}
                    onChange={(event) => setNamespaceAllowlist(event.target.value)}
                  />
                </div>
              </>
            ) : null}
            {platform === 'endpoint' ? (
              <div className="space-y-1">
                <label htmlFor="m10-host-fingerprint" className="block text-xs font-medium text-muted">
                  {t('hostKeyFingerprint')}
                </label>
                <Input
                  id="m10-host-fingerprint"
                  value={hostKeyFingerprint}
                  placeholder="SHA256:..."
                  onChange={(event) => setHostKeyFingerprint(event.target.value)}
                />
              </div>
            ) : null}
          </div>
          {createError ? (
            <p role="alert" className="text-xs text-danger">{createError}</p>
          ) : null}
          <Button type="submit" size="sm" loading={creating} disabled={!engagementId.trim()}>
            {t('create')}
          </Button>
        </form>

        <section aria-label={t('mobile')} className="space-y-2">
          <h3 className="text-sm font-semibold">{t('mobile')}</h3>
          {!loading && devices.length === 0 && apps.length === 0 ? (
            <p className="text-xs opacity-70">{t('empty')}</p>
          ) : null}
          <ul className="space-y-1 text-sm">
            {devices.map((device) => (
              <li key={device.id} className="flex flex-wrap items-center gap-2">
                <span>{device.platform} {device.endpoint}</span>
                <Badge tone={statusTone(device.status)}>{statusText(device.status)}</Badge>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => void revokeDevice(device.id)}
                >
                  {t('revoke')}
                </Button>
              </li>
            ))}
            {apps.map((app) => (
              <li key={app.id} className="flex flex-wrap items-center gap-2">
                <span>{app.platform} {app.package_id ?? app.bundle_id ?? ''}</span>
                <Badge tone={statusTone(app.status)}>{statusText(app.status)}</Badge>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => void revokeApp(app.id)}
                >
                  {t('revoke')}
                </Button>
              </li>
            ))}
          </ul>
        </section>
      </CardContent>
    </Card>
  );
}
