'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Badge, Card, CardContent, CardHeader, CardTitle, EmptyState, Input, Skeleton} from '@/components/ui';
import {apiFetch} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';

type Campaign = {id: string; engagement_id?: string; goal: string; status: string; started_at?: string; stopped_at?: string};
type Step = {id: string; step_index: number; kind: string; status: string; output_hash?: string};
type CampaignStatus = {campaign: Campaign; steps: Step[]};
type VulnRun = {id: string; target_id: string; status: string; findings_artifact_id?: string};

function tone(status: string): 'success' | 'danger' | 'warning' | 'neutral' {
  if (status === 'completed' || status === 'reverted') return 'success';
  if (status === 'failed' || status === 'stopped') return 'danger';
  if (status === 'running' || status === 'paused' || status === 'planned') return 'warning';
  return 'neutral';
}

export default function AutonomousAPTClient() {
  const t = useTranslations('AutonomousAPT');
  const [engagementId, setEngagementId] = useState('');
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [selected, setSelected] = useState<CampaignStatus | null>(null);
  const [vulnRuns, setVulnRuns] = useState<VulnRun[]>([]);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setEngagementId(params.get('engagement_id') ?? '');
  }, []);

  const load = (id: string) => {
    const engagement = id.trim();
    if (!engagement) return;
    setLoading(true);
    setError('');
    Promise.all([
      apiFetch<{data?: Campaign[]}>(apiPaths.m12Campaigns(engagement)),
      apiFetch<{data?: VulnRun[]}>(apiPaths.m12VulnRuns(engagement)),
    ])
      .then(([c, v]) => {
        const rows = c?.data ?? [];
        setCampaigns(rows);
        setVulnRuns(v?.data ?? []);
        if (rows.length > 0) loadCampaign(rows[0].id);
      })
      .catch(() => setError(t('loadError')))
      .finally(() => setLoading(false));
  };

  const loadCampaign = (id: string) => {
    apiFetch<CampaignStatus>(apiPaths.m12Campaign(id))
      .then((res) => setSelected(res))
      .catch(() => setSelected(null));
  };

  const control = async (action: 'pause' | 'resume' | 'stop' | 'kill') => {
    if (!selected?.campaign.id) return;
    setNotice('');
    setError('');
    try {
      if (action === 'kill') {
        await apiFetch(apiPaths.m12CampaignKill(selected.campaign.id), {method: 'POST'});
      } else {
        await apiFetch(apiPaths.m12CampaignAction(selected.campaign.id, action), {method: 'POST'});
      }
      setNotice(t('queued'));
      loadCampaign(selected.campaign.id);
    } catch {
      setError(t('actionError'));
    }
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
      {notice ? <p className="text-sm opacity-80">{notice}</p> : null}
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
            <CardHeader><CardTitle>{t('campaignsTitle')}</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              {campaigns.length === 0 ? <EmptyState title={t('campaignsTitle')} description={t('emptyCampaigns')} /> : (
                <table className="w-full text-sm">
                  <thead><tr><th align="left">{t('id')}</th><th align="left">{t('goal')}</th><th align="left">{t('status')}</th><th align="left">{t('actions')}</th></tr></thead>
                  <tbody>
                    {campaigns.map((c) => (
                      <tr key={c.id}>
                        <td>{c.id}</td><td>{c.goal}</td><td><Badge tone={tone(c.status)}>{c.status}</Badge></td>
                        <td><button type="button" className="rounded-none border px-2 py-0.5 text-xs" onClick={() => loadCampaign(c.id)}>{t('view')}</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
          {selected ? (
            <Card>
              <CardHeader><CardTitle>{t('timelineTitle')} {selected.campaign.id}</CardTitle></CardHeader>
              <CardContent className="space-y-3">
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={() => control('pause')}>{t('pause')}</button>
                  <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={() => control('resume')}>{t('resume')}</button>
                  <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={() => control('stop')}>{t('stop')}</button>
                  <button type="button" className="rounded-none border px-3 py-1 text-sm text-danger" onClick={() => control('kill')}>{t('killSwitch')}</button>
                </div>
                {selected.steps?.length ? (
                  <table className="w-full text-sm">
                    <thead><tr><th align="right">{t('step')}</th><th align="left">{t('kind')}</th><th align="left">{t('status')}</th><th align="left">{t('outputHash')}</th></tr></thead>
                    <tbody>
                      {selected.steps.map((s) => (
                        <tr key={s.id}><td align="right">{s.step_index}</td><td>{s.kind}</td><td><Badge tone={tone(s.status)}>{s.status}</Badge></td><td>{s.output_hash ?? ''}</td></tr>
                      ))}
                    </tbody>
                  </table>
                ) : <EmptyState title={t('timelineTitle')} description={t('emptySteps')} />}
                <a className="text-sm underline" href={apiPaths.engagementReport(selected.campaign.engagement_id ?? engagementId)}>{t('reportLink')}</a>
              </CardContent>
            </Card>
          ) : null}
          <Card>
            <CardHeader><CardTitle>{t('vulnTitle')}</CardTitle></CardHeader>
            <CardContent>
              {vulnRuns.length === 0 ? <EmptyState title={t('vulnTitle')} description={t('emptyVuln')} /> : (
                <table className="w-full text-sm">
                  <thead><tr><th align="left">{t('id')}</th><th align="left">{t('target')}</th><th align="left">{t('status')}</th><th align="left">{t('findingsArtifact')}</th></tr></thead>
                  <tbody>
                    {vulnRuns.map((v) => (
                      <tr key={v.id}><td>{v.id}</td><td>{v.target_id}</td><td><Badge tone={tone(v.status)}>{v.status}</Badge></td><td>{v.findings_artifact_id ?? ''}</td></tr>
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
