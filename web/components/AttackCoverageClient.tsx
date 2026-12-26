'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Badge, Card, CardContent, CardHeader, CardTitle, EmptyState, Input, Select, Skeleton} from '@/components/ui';
import {apiFetch} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';

type Technique = {id: string; tactic: string; name: string; status: string; mechanism?: string};
type Report = {id: string; run_id: string; size: number; sha256: string; created_at: string};

function statusTone(status: string): 'success' | 'danger' | 'warning' | 'neutral' {
  if (status === 'detected' || status === 'implemented') return 'success';
  if (status === 'missed') return 'danger';
  if (status === 'no_rule' || status === 'deferred') return 'warning';
  return 'neutral';
}

export default function AttackCoverageClient() {
  const t = useTranslations('AttackCoverage');
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [reports, setReports] = useState<Report[]>([]);
  const [runId, setRunId] = useState('');
  const [tactic, setTactic] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('run') ?? '';
    setRunId(q);
    apiFetch<{data?: Technique[]}>(apiPaths.attackCoverageTechniques())
      .then((res) => setTechniques(res?.data ?? []))
      .catch(() => setError(t('unknown')))
      .finally(() => setLoading(false));
  }, [t]);

  const loadReports = () => {
    const id = runId.trim();
    if (!id) return;
    apiFetch<{data?: Report[]}>(apiPaths.attackCoverageReports({run_id: id}))
      .then((res) => setReports(res?.data ?? []))
      .catch(() => setReports([]));
  };

  const tactics = Array.from(new Set(techniques.map((x) => x.tactic).filter(Boolean))).sort();
  const visible = tactic ? techniques.filter((x) => x.tactic === tactic) : techniques;

  return (
    <main className="space-y-6 p-4">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold">{t('title')}</h1>
        <p className="text-sm opacity-80">{t('subtitle')}</p>
      </header>
      {error ? <p className="text-sm text-danger">{error}</p> : null}
      <Card>
        <CardHeader><CardTitle>{t('techniques')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          <Select aria-label={t('tactic')} value={tactic} onChange={(e) => setTactic(e.target.value)}>
            <option value="">{t('tactic')}</option>
            {tactics.map((x) => <option key={x} value={x}>{x}</option>)}
          </Select>
          {loading ? <Skeleton className="h-24 w-full" /> : visible.length === 0 ? (
            <EmptyState title={t('unknown')} description={t('validateHint')} />
          ) : (
            <table className="w-full text-sm">
              <thead><tr><th align="left">{t('techniques')}</th><th align="left">{t('tactic')}</th><th align="left">{t('status')}</th></tr></thead>
              <tbody>
                {visible.map((tech) => (
                  <tr key={tech.id}>
                    <td>{tech.id} {tech.name}</td>
                    <td>{tech.tactic}</td>
                    <td><Badge tone={statusTone(tech.status)}>{tech.status}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle>{t('reports')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          <div className="flex gap-2">
            <Input aria-label={t('runId')} placeholder={t('runId')} value={runId} onChange={(e) => setRunId(e.target.value)} />
            <button type="button" className="rounded border px-3 py-1 text-sm" onClick={loadReports}>{t('load')}</button>
          </div>
          {reports.length === 0 ? <EmptyState title={t('reports')} description={t('emptyReports')} /> : (
            <ul className="space-y-2">
              {reports.map((rep) => (
                <li key={rep.id} className="flex items-center justify-between gap-2 text-sm">
                  <span>{rep.id}</span>
                  <a className="underline" href={`${apiPaths.attackCoverageNavigator(rep.id)}`}>{t('downloadNavigator')}</a>
                </li>
              ))}
            </ul>
          )}
          <p className="text-xs opacity-70">{t('validateHint')}</p>
        </CardContent>
      </Card>
    </main>
  );
}
