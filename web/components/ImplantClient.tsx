'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Badge, Card, CardContent, CardHeader, CardTitle, EmptyState, Input, Skeleton} from '@/components/ui';
import {apiFetch} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';

type Implant = {id: string; target_id: string; platform: string; architecture: string; status: string; last_seen_at?: string};
type ImplantSession = {id: string; implant_id: string; status: string; sequence_high: number; last_seen_at?: string};
type Persistence = {id: string; target_id: string; technique: string; status: string; installed_at?: string};
type ExfilJob = {id: string; target_id: string; destination_id: string; status: string; total_bytes: number; chunk_count: number};
type StealthAction = {id: string; class: string; action: string; status: string; created_at?: string};

function tone(status: string): 'success' | 'danger' | 'warning' | 'neutral' {
  if (status === 'active' || status === 'open' || status === 'completed' || status === 'reverted') return 'success';
  if (status === 'failed' || status === 'revoked') return 'danger';
  if (status === 'pending' || status === 'paused') return 'warning';
  return 'neutral';
}

export default function ImplantClient() {
  const t = useTranslations('Implants');
  const [engagementId, setEngagementId] = useState('');
  const [implants, setImplants] = useState<Implant[]>([]);
  const [sessions, setSessions] = useState<ImplantSession[]>([]);
  const [persistence, setPersistence] = useState<Persistence[]>([]);
  const [exfilJobs, setExfilJobs] = useState<ExfilJob[]>([]);
  const [stealth, setStealth] = useState<StealthAction[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('engagement_id') ?? '';
    setEngagementId(q);
  }, []);

  const load = (id: string) => {
    const engagement = id.trim();
    if (!engagement) return;
    setLoading(true);
    setError('');
    Promise.all([
      apiFetch<{data?: Implant[]}>(apiPaths.m12Implants(engagement)),
      apiFetch<{data?: ImplantSession[]}>(apiPaths.m12ImplantSessions(engagement)),
      apiFetch<{data?: Persistence[]}>(apiPaths.m12Persistence(engagement)),
      apiFetch<{data?: ExfilJob[]}>(apiPaths.m12ExfilJobs(engagement)),
      apiFetch<{data?: StealthAction[]}>(apiPaths.m12StealthActions(engagement)),
    ])
      .then(([imp, ses, per, exf, ste]) => {
        setImplants(imp?.data ?? []);
        setSessions(ses?.data ?? []);
        setPersistence(per?.data ?? []);
        setExfilJobs(exf?.data ?? []);
        setStealth(ste?.data ?? []);
      })
      .catch(() => setError(t('loadError')))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    if (engagementId.trim()) load(engagementId);
  }, [engagementId]);

  return (
    <main className="space-y-6 p-4">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold">{t('title')}</h1>
        <p className="text-sm opacity-80">{t('subtitle')}</p>
      </header>
      {error ? <p className="text-sm text-danger">{error}</p> : null}
      <Card>
        <CardHeader><CardTitle>{t('engagement')}</CardTitle></CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          <Input aria-label={t('engagement')} placeholder={t('engagementPlaceholder')} value={engagementId} onChange={(e) => setEngagementId(e.target.value)} />
          <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={() => load(engagementId)}>{t('refresh')}</button>
        </CardContent>
      </Card>
      {loading ? <Skeleton className="h-32 w-full" /> : (
        <>
          <Card>
            <CardHeader><CardTitle>{t('implantsTitle')}</CardTitle></CardHeader>
            <CardContent>
              {implants.length === 0 ? <EmptyState title={t('implantsTitle')} description={t('emptyImplants')} /> : (
                <table className="w-full text-sm">
                  <thead><tr><th align="left">{t('id')}</th><th align="left">{t('target')}</th><th align="left">{t('platform')}</th><th align="left">{t('status')}</th></tr></thead>
                  <tbody>
                    {implants.map((i) => (
                      <tr key={i.id}><td>{i.id}</td><td>{i.target_id}</td><td>{i.platform}/{i.architecture}</td><td><Badge tone={tone(i.status)}>{i.status}</Badge></td></tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>{t('sessionsTitle')}</CardTitle></CardHeader>
            <CardContent>
              {sessions.length === 0 ? <EmptyState title={t('sessionsTitle')} description={t('emptySessions')} /> : (
                <table className="w-full text-sm">
                  <thead><tr><th align="left">{t('id')}</th><th align="left">{t('implant')}</th><th align="left">{t('status')}</th><th align="right">{t('sequence')}</th></tr></thead>
                  <tbody>
                    {sessions.map((s) => (
                      <tr key={s.id}><td>{s.id}</td><td>{s.implant_id}</td><td><Badge tone={tone(s.status)}>{s.status}</Badge></td><td align="right">{s.sequence_high}</td></tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>{t('persistenceTitle')}</CardTitle></CardHeader>
            <CardContent>
              {persistence.length === 0 ? <EmptyState title={t('persistenceTitle')} description={t('emptyPersistence')} /> : (
                <table className="w-full text-sm">
                  <thead><tr><th align="left">{t('id')}</th><th align="left">{t('target')}</th><th align="left">{t('technique')}</th><th align="left">{t('status')}</th></tr></thead>
                  <tbody>
                    {persistence.map((p) => (
                      <tr key={p.id}><td>{p.id}</td><td>{p.target_id}</td><td>{p.technique}</td><td><Badge tone={tone(p.status)}>{p.status}</Badge></td></tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>{t('exfilTitle')}</CardTitle></CardHeader>
            <CardContent>
              {exfilJobs.length === 0 ? <EmptyState title={t('exfilTitle')} description={t('emptyExfil')} /> : (
                <table className="w-full text-sm">
                  <thead><tr><th align="left">{t('id')}</th><th align="left">{t('destination')}</th><th align="left">{t('status')}</th><th align="right">{t('bytes')}</th><th align="right">{t('chunks')}</th></tr></thead>
                  <tbody>
                    {exfilJobs.map((j) => (
                      <tr key={j.id}><td>{j.id}</td><td>{j.destination_id}</td><td><Badge tone={tone(j.status)}>{j.status}</Badge></td><td align="right">{j.total_bytes}</td><td align="right">{j.chunk_count}</td></tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>{t('stealthTitle')}</CardTitle></CardHeader>
            <CardContent>
              {stealth.length === 0 ? <EmptyState title={t('stealthTitle')} description={t('emptyStealth')} /> : (
                <table className="w-full text-sm">
                  <thead><tr><th align="left">{t('id')}</th><th align="left">{t('class')}</th><th align="left">{t('action')}</th><th align="left">{t('status')}</th></tr></thead>
                  <tbody>
                    {stealth.map((a) => (
                      <tr key={a.id}><td>{a.id}</td><td>{a.class}</td><td>{a.action}</td><td><Badge tone={tone(a.status)}>{a.status}</Badge></td></tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </main>
  );
}
