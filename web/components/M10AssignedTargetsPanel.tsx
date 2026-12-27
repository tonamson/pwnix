'use client';

import {useState} from 'react';
import {useTranslations} from 'next-intl';
import {Badge, Card, CardContent, CardHeader, CardTitle, Input, Select} from '@/components/ui';
import {apiFetch} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';

type TargetRow = {id: string; platform: string; provider_kind?: string; tenant_id?: string; endpoint: string; status: string; credential_ref?: string};
type DeviceRow = {id: string; platform: string; endpoint: string; status: string};
type AppRow = {id: string; platform: string; package_id?: string; bundle_id?: string; sha256: string; status: string};

export default function M10AssignedTargetsPanel() {
  const t = useTranslations('M10Platforms');
  const [engagementId, setEngagementId] = useState('');
  const [targets, setTargets] = useState<TargetRow[]>([]);
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [apps, setApps] = useState<AppRow[]>([]);
  const [notice, setNotice] = useState('');
  const [platform, setPlatform] = useState('identity');
  const [provider, setProvider] = useState('entra');
  const [tenant, setTenant] = useState('');
  const [endpoint, setEndpoint] = useState('');
  const [credential, setCredential] = useState('');
  const [assignedBy, setAssignedBy] = useState('');
  const [authNote, setAuthNote] = useState('');

  const load = async () => {
    const id = engagementId.trim();
    if (!id) return;
    setNotice('');
    try {
      const [tRes, dRes, aRes] = await Promise.all([
        apiFetch<{data?: TargetRow[]}>(apiPaths.platformTargets(id)),
        apiFetch<{data?: DeviceRow[]}>(apiPaths.mobileDevices(id)),
        apiFetch<{data?: AppRow[]}>(apiPaths.mobileApps(id)),
      ]);
      setTargets(tRes?.data ?? []);
      setDevices(dRes?.data ?? []);
      setApps(aRes?.data ?? []);
    } catch {
      setNotice(t('empty'));
    }
  };

  const createTarget = async () => {
    const id = engagementId.trim();
    if (!id) return;
    try {
      await apiFetch(apiPaths.platformTargets(id), {
        method: 'POST',
        body: JSON.stringify({
          target_mode: 'assigned_sandbox',
          platform, provider_kind: provider, tenant_id: tenant, endpoint,
          allowed_hosts: [endpoint.replace(/^https?:\/\//, '').split(/[:/]/)[0]].filter(Boolean),
          cluster_fingerprint: platform === 'kubernetes' ? 'sha256:' : '',
          host_key_fingerprint: platform === 'endpoint' ? 'SHA256:' : '',
          namespace_allowlist: platform === 'kubernetes' ? ['rt-assigned'] : [],
          label_allowlist: {},
          assigned_by: assignedBy, authorization_note: authNote, credential_id: credential.trim(),
        }),
      });
      await load();
    } catch {
      setNotice(t('empty'));
    }
  };

  const revokeTarget = async (targetID: string) => {
    await apiFetch(apiPaths.platformTargetStatus(engagementId.trim(), targetID), {
      method: 'POST', body: JSON.stringify({status: 'revoked'}),
    }).then(load).catch(() => setNotice(t('empty')));
  };

  const revokeDevice = async (deviceID: string) => {
    await apiFetch(apiPaths.mobileDeviceRevoke(engagementId.trim(), deviceID), {method: 'POST', body: '{}'})
      .then(load).catch(() => setNotice(t('empty')));
  };

  const revokeApp = async (appID: string) => {
    await apiFetch(apiPaths.mobileAppRevoke(engagementId.trim(), appID), {method: 'POST', body: '{}'})
      .then(load).catch(() => setNotice(t('empty')));
  };

  const bootstrapK8s = async (targetID: string) => {
    try {
      await apiFetch(apiPaths.k8sBootstrap(engagementId.trim()), {method: 'POST', body: JSON.stringify({target_id: targetID})});
      await load();
    } catch {
      setNotice(t('kubeconfigMissing'));
    }
  };

  const targetSection = (name: string, label: string) => (
    <section aria-label={label} className="space-y-2">
      <h3 className="text-sm font-semibold">{label}</h3>
      {targets.filter((row) => row.platform === name).length === 0 ? <p className="text-xs opacity-70">{t('empty')}</p> : (
        <ul className="space-y-1 text-sm">
          {targets.filter((row) => row.platform === name).map((row) => (
            <li key={row.id} className="flex flex-wrap items-center gap-2">
              <span>{row.endpoint}</span>
              <Badge>{row.status}</Badge>
              {row.credential_ref ? <span className="text-xs opacity-70">credential_ref: {row.credential_ref}</span> : null}
              <button type="button" className="rounded-none border px-2 py-0.5 text-xs" onClick={() => revokeTarget(row.id)}>{t('revoke')}</button>
              {name === 'kubernetes' ? (
                <button type="button" className="rounded-none border px-2 py-0.5 text-xs" onClick={() => bootstrapK8s(row.id)}>{t('bootstrap')}</button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </section>
  );

  return (
    <Card>
      <CardHeader><CardTitle>{t('title')}</CardTitle></CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm opacity-80">{t('subtitle')}</p>
        <p className="text-xs font-medium">{t('mode')}</p>
        <div className="max-w-xs" data-testid="platform-target-mode">
          <Select aria-label={t('targetModeLabel')} value="assigned_sandbox" disabled>
            <option value="assigned_sandbox">assigned_sandbox</option>
          </Select>
        </div>
        <p className="text-xs">{t('noSecrets')}</p>
        <div className="flex flex-wrap gap-2">
          <Input aria-label={t('engagement')} placeholder={t('engagement')} value={engagementId} onChange={(e) => setEngagementId(e.target.value)} />
          <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={load}>{t('load')}</button>
        </div>
        {notice ? <p className="text-xs text-danger">{notice}</p> : null}
        <div className="grid gap-2 md:grid-cols-3">
          <Select aria-label={t('platform')} value={platform} onChange={(e) => setPlatform(e.target.value)}>
            <option value="identity">{t('identity')}</option>
            <option value="kubernetes">{t('kubernetes')}</option>
            <option value="endpoint">{t('endpoint')}</option>
          </Select>
          <Select aria-label={t('provider')} value={provider} onChange={(e) => setProvider(e.target.value)}>
            <option value="entra">entra</option>
            <option value="okta">okta</option>
            <option value="google">google</option>
          </Select>
          <Input aria-label={t('tenant')} placeholder={t('tenant')} value={tenant} onChange={(e) => setTenant(e.target.value)} />
          <Input aria-label={t('endpointUrl')} placeholder={t('endpointUrl')} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
          <Input aria-label={t('credential')} placeholder={t('credential')} value={credential} onChange={(e) => setCredential(e.target.value)} />
          <Input aria-label={t('assignedBy')} placeholder={t('assignedBy')} value={assignedBy} onChange={(e) => setAssignedBy(e.target.value)} />
          <Input aria-label={t('authNote')} placeholder={t('authNote')} value={authNote} onChange={(e) => setAuthNote(e.target.value)} />
        </div>
        <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={createTarget}>{t('create')}</button>
        {targetSection('identity', t('identity'))}
        {targetSection('kubernetes', t('kubernetes'))}
        {targetSection('endpoint', t('endpoint'))}
        <section aria-label={t('mobile')} className="space-y-2">
          <h3 className="text-sm font-semibold">{t('mobile')}</h3>
          {devices.length === 0 && apps.length === 0 ? <p className="text-xs opacity-70">{t('empty')}</p> : null}
          <ul className="space-y-1 text-sm">
            {devices.map((d) => (
              <li key={d.id} className="flex flex-wrap items-center gap-2">
                <span>{d.platform} {d.endpoint}</span><Badge>{d.status}</Badge>
                <button type="button" className="rounded-none border px-2 py-0.5 text-xs" onClick={() => revokeDevice(d.id)}>{t('revoke')}</button>
              </li>
            ))}
            {apps.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-2">
                <span>{a.platform} {a.package_id ?? a.bundle_id ?? ''}</span><Badge>{a.status}</Badge>
                <button type="button" className="rounded-none border px-2 py-0.5 text-xs" onClick={() => revokeApp(a.id)}>{t('revoke')}</button>
              </li>
            ))}
          </ul>
        </section>
      </CardContent>
    </Card>
  );
}
