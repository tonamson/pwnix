'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Badge, Card, CardContent, CardHeader, CardTitle, EmptyState, Input, Select, Skeleton} from '@/components/ui';
import {apiFetch} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';

type Technique = {id: string; tactic: string; name: string; status: string; mechanism?: string};
type Report = {id: string; run_id: string; size: number; sha256: string; created_at: string};
type TacticRow = {
  tactic_id: string; tactic_name: string; total_techniques: number;
  executable: number; mapped: number; skipped: number; excluded: number; unmapped: number;
  executable_pct: number; mapped_pct: number; skipped_pct: number;
};
type PlatformReport = {
  matrix: string; attack_version: string;
  tactics?: TacticRow[]; sources?: string[];
};
type Matrix = 'enterprise' | 'mobile';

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
  const [matrix, setMatrix] = useState<Matrix>('enterprise');
  const [platform, setPlatform] = useState<PlatformReport | null>(null);
  const [sourceFilter, setSourceFilter] = useState('');
  const [platformNotice, setPlatformNotice] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('run') ?? '';
    setRunId(q);
    apiFetch<{data?: Technique[]}>(apiPaths.attackCoverageTechniques())
      .then((res) => setTechniques(res?.data ?? []))
      .catch(() => setError(t('unknown')))
      .finally(() => setLoading(false));
  }, [t]);

  useEffect(() => {
    setPlatformNotice('');
    apiFetch<PlatformReport>(apiPaths.attackCoveragePlatform({matrix}))
      .then((res) => setPlatform(res))
      .catch(() => {
        setPlatform(null);
        setPlatformNotice(t('snapshotMissing'));
      });
  }, [matrix, t]);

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
        <CardHeader><CardTitle>{t('platformCoverage')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Select aria-label={t('matrix')} value={matrix} onChange={(e) => setMatrix(e.target.value as Matrix)}>
              <option value="enterprise">{t('enterprise')}</option>
              <option value="mobile">{t('mobile')}</option>
            </Select>
            <Select aria-label={t('sourceFilter')} value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
              <option value="">{t('allSources')}</option>
              {(platform?.sources ?? []).filter((s) => !sourceFilter || s === sourceFilter).map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </Select>
            <a className="rounded border px-3 py-1 text-sm underline" href={apiPaths.attackCoveragePlatformNavigator({matrix})}>
              {t('downloadNavigator')}
            </a>
          </div>
          {platformNotice ? <p className="text-xs opacity-70">{platformNotice}</p> : null}
          {platform?.tactics?.length ? (
            <table className="w-full text-sm">
              <thead>
                <tr>
                  <th align="left">{t('tactic')}</th><th align="right">{t('total')}</th>
                  <th align="right">{t('executable')}</th><th align="right">{t('mapped')}</th>
                  <th align="right">{t('skipped')}</th><th align="right">{t('excluded')}</th>
                  <th align="right">{t('unmapped')}</th><th align="right">{t('execPct')}</th>
                  <th align="right">{t('mappedPct')}</th><th align="right">{t('skippedPct')}</th>
                </tr>
              </thead>
              <tbody>
                {platform.tactics.filter((row) => !sourceFilter || (platform.sources ?? []).includes(sourceFilter)).map((row) => (
                  <tr key={row.tactic_id}>
                    <td>{row.tactic_id} {row.tactic_name}</td>
                    <td align="right">{row.total_techniques}</td>
                    <td align="right">{row.executable}</td>
                    <td align="right">{row.mapped}</td>
                    <td align="right">{row.skipped}</td>
                    <td align="right">{row.excluded}</td>
                    <td align="right">{row.unmapped}</td>
                    <td align="right">{row.executable_pct.toFixed(2)}</td>
                    <td align="right">{row.mapped_pct.toFixed(2)}</td>
                    <td align="right">{row.skipped_pct.toFixed(2)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : !platformNotice ? <EmptyState title={t('platformCoverage')} description={t('emptyPlatform')} /> : null}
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
