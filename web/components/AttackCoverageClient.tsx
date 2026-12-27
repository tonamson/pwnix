'use client';

import {useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  Input,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  type BadgeTone,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  apiFetch,
  downloadAttackCoveragePlatformNavigator,
  downloadAttackCoverageReportNavigator,
} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';
import {triggerBlobDownload} from '@/lib/download.mjs';
import {formatDateTimeLocal, formatNumber} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';

type Technique = {
  id: string;
  name: string;
  tactic: string;
  status: string;
  mechanism: string;
  note: string;
};
type Report = {id: string; run_id: string; size: number; sha256?: string; created_at?: string};
type TacticRow = {
  tactic_id: string; tactic_name: string; total_techniques: number;
  executable: number; mapped: number; skipped: number; excluded: number; unmapped: number;
  executable_pct: number; mapped_pct: number; skipped_pct: number;
};
type CoverageRef = {technique_id: string; source_kind: string; source_name: string; executable: boolean; verified: boolean};
type PlatformTechnique = {
  technique_id: string; name: string; tactic_id: string; tactic_name: string;
  status: string; refs?: CoverageRef[];
};
type PlatformSkip = {name: string; kind: string; reason: string; plan_origin: string; technique_id?: string; platform?: string};
type PlatformReport = {
  matrix: string; attack_version: string;
  tactics?: TacticRow[]; techniques?: PlatformTechnique[]; sources?: string[]; skips?: PlatformSkip[];
};
type Matrix = 'enterprise' | 'mobile';

function pick(raw: Record<string, unknown>, ...keys: string[]): string {
  for (const key of keys) {
    const value = raw[key];
    if (typeof value === 'string' && value.trim() !== '') return value;
    if (typeof value === 'number') return String(value);
  }
  return '';
}

function normalizeTechnique(raw: unknown): Technique {
  const record = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : {};
  return {
    id: pick(record, 'id', 'ID', 'technique_id'),
    name: pick(record, 'name', 'Name'),
    tactic: pick(record, 'tactic', 'Tactic', 'tactic_id', 'TacticID'),
    status: pick(record, 'status', 'Status'),
    mechanism: pick(record, 'mechanism', 'Mechanism'),
    note: pick(record, 'note', 'Note', 'reason', 'skip_reason'),
  };
}

function statusTone(status: string): BadgeTone {
  switch (status) {
    case 'executable':
    case 'implemented':
      return 'success';
    case 'mapped':
      return 'info';
    case 'skipped':
    case 'deferred':
      return 'warning';
    case 'excluded':
      return 'danger';
    case 'missed':
      return 'danger';
    case 'detected':
      return 'success';
    default:
      return 'neutral';
  }
}

export default function AttackCoverageClient() {
  const t = useTranslations('AttackCoverage');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [reports, setReports] = useState<Report[]>([]);
  const [runId, setRunId] = useState('');
  const [tactic, setTactic] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [reportsLoading, setReportsLoading] = useState(false);
  const [reportsError, setReportsError] = useState('');
  const [matrix, setMatrix] = useState<Matrix>('enterprise');
  const [platform, setPlatform] = useState<PlatformReport | null>(null);
  const [sourceFilter, setSourceFilter] = useState('');
  const [platformNotice, setPlatformNotice] = useState('');
  const [exporting, setExporting] = useState('');
  const [exportError, setExportError] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('run') ?? '';
    setRunId(q);
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setTechniques([]);
      setLoading(false);
      setError('');
      setPlatform(null);
      setPlatformNotice('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoading(true);
    apiFetch<{data?: unknown[]}>(apiPaths.attackCoverageTechniques(), {signal})
      .then((res) => {
        if (signal.aborted) return;
        const rows = Array.isArray(res?.data) ? res.data : [];
        setTechniques(rows.map(normalizeTechnique));
        setError('');
      })
      .catch((err) => {
        if (signal.aborted) return;
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setPlatform(null);
      setPlatformNotice('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setPlatformNotice('');
    apiFetch<PlatformReport>(apiPaths.attackCoveragePlatform({matrix}), {signal})
      .then((res) => {
        if (signal.aborted) return;
        setPlatform(res);
      })
      .catch(() => {
        if (signal.aborted) return;
        setPlatform(null);
        setPlatformNotice(t('snapshotMissing'));
      });
    return () => controller.abort();
  }, [ready, token, matrix, t]);

  const statusText = (status: string) => {
    switch (status) {
      case 'executable':
      case 'implemented':
        return t('statusExecutable');
      case 'mapped':
        return t('statusMapped');
      case 'skipped':
      case 'deferred':
        return t('statusSkipped');
      case 'excluded':
        return t('statusExcluded');
      case 'unmapped':
        return t('statusUnmapped');
      default:
        return status || t('unknown');
    }
  };

  const loadReports = async () => {
    const id = runId.trim();
    if (!id) return;
    setReportsLoading(true);
    setReportsError('');
    try {
      const res = await apiFetch<{data?: Report[]}>(apiPaths.attackCoverageReports({run_id: id}));
      setReports(Array.isArray(res?.data) ? res.data : []);
    } catch (err) {
      setReports([]);
      setReportsError(errorMessage(err));
    } finally {
      setReportsLoading(false);
    }
  };

  async function exportPlatformNavigator() {
    setExporting('platform');
    setExportError('');
    try {
      const file = await downloadAttackCoveragePlatformNavigator(matrix);
      triggerBlobDownload(file.blob, file.filename);
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExporting('');
    }
  }

  async function exportReportNavigator(reportId: string) {
    setExporting(`report:${reportId}`);
    setExportError('');
    try {
      const file = await downloadAttackCoverageReportNavigator(reportId);
      triggerBlobDownload(file.blob, file.filename);
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExporting('');
    }
  }

  const tactics = useMemo(
    () => Array.from(new Set(techniques.map((item) => item.tactic).filter(Boolean))).sort(),
    [techniques],
  );
  const visible = tactic ? techniques.filter((item) => item.tactic === tactic) : techniques;
  const platformSkips = platform?.skips ?? [];
  const platformTechniques = useMemo(() => {
    const rows = Array.isArray(platform?.techniques) ? platform!.techniques : [];
    if (!sourceFilter) return rows;
    return rows.filter((row) =>
      (row.refs ?? []).some((ref) => ref.source_name === sourceFilter) ||
      (platformSkips.some(
        (skip) =>
          skip.name === sourceFilter ||
          skip.kind === sourceFilter ||
          skip.technique_id === row.technique_id,
      ) && row.status === 'skipped'),
    );
  }, [platform, sourceFilter, platformSkips]);
  const skipReasonFor = (row: PlatformTechnique): string => {
    const match = platformSkips.find(
      (skip) => skip.technique_id === row.technique_id || skip.name === row.name,
    );
    return match ? `${match.kind}: ${match.reason}` : '';
  };

  const header = (
    <header className="space-y-1">
      <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
      <p className="text-sm text-muted">{t('subtitle')}</p>
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" aria-busy="true">
        {header}
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {header}
      {error ? (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('legendTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('legendMappedNote')}</p>
        </CardHeader>
        <CardContent>
          <ul data-testid="coverage-status-legend" className="grid gap-2 text-xs sm:grid-cols-2 xl:grid-cols-5">
            {[
              ['executable', 'legendExecutable'],
              ['mapped', 'legendMapped'],
              ['skipped', 'legendSkipped'],
              ['excluded', 'legendExcluded'],
              ['unmapped', 'legendUnmapped'],
            ].map(([status, key]) => (
              <li key={status} className="space-y-1 rounded-none border border-border bg-surface-2/40 p-2">
                <Badge tone={statusTone(status)}>{statusText(status)}</Badge>
                <p className="text-muted">{t(key)}</p>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('techniques')}</CardTitle>
          <p className="text-xs text-muted">{t('clientFilterNote')}</p>
        </CardHeader>
        <CardContent className="space-y-3">
          <Select aria-label={t('tactic')} value={tactic} onChange={(event) => setTactic(event.target.value)}>
            <option value="">{t('tactic')}</option>
            {tactics.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </Select>
          {loading ? (
            <Skeleton className="h-24 w-full" />
          ) : visible.length === 0 ? (
            <EmptyState title={t('unknown')} description={t('validateHint')} />
          ) : (
            <div className="overflow-x-auto" data-testid="coverage-techniques-table">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('techniqueId')}</TableHead>
                    <TableHead>{t('techniqueName')}</TableHead>
                    <TableHead>{t('tactic')}</TableHead>
                    <TableHead>{t('status')}</TableHead>
                    <TableHead>{t('mechanism')}</TableHead>
                    <TableHead>{t('reason')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {visible.map((technique) => (
                    <TableRow key={`${technique.id}-${technique.tactic}-${technique.status}`}>
                      <TableCell className="font-mono text-xs">{technique.id}</TableCell>
                      <TableCell className="text-xs">{technique.name}</TableCell>
                      <TableCell className="font-mono text-xs">{technique.tactic}</TableCell>
                      <TableCell>
                        <Badge tone={statusTone(technique.status)}>{statusText(technique.status)}</Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted">{technique.mechanism || '-'}</TableCell>
                      <TableCell className="text-xs text-muted">{technique.note || '-'}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('platformCoverage')}</CardTitle>
          <p className="text-xs text-muted">{t('legendMappedNote')}</p>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1">
              <label htmlFor="coverage-matrix" className="block text-xs font-medium text-muted">
                {t('matrix')}
              </label>
              <Select
                id="coverage-matrix"
                aria-label={t('matrix')}
                value={matrix}
                onChange={(event) => setMatrix(event.target.value as Matrix)}
              >
                <option value="enterprise">{t('enterprise')}</option>
                <option value="mobile">{t('mobile')}</option>
              </Select>
            </div>
            <div className="space-y-1">
              <label htmlFor="coverage-source" className="block text-xs font-medium text-muted">
                {t('sourceFilter')}
              </label>
              <Select
                id="coverage-source"
                aria-label={t('sourceFilter')}
                value={sourceFilter}
                onChange={(event) => setSourceFilter(event.target.value)}
              >
                <option value="">{t('allSources')}</option>
                {(platform?.sources ?? []).map((source) => (
                  <option key={source} value={source}>
                    {source}
                  </option>
                ))}
              </Select>
            </div>
            {platform ? (
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="platform-navigator-export"
                loading={exporting === 'platform'}
                onClick={() => void exportPlatformNavigator()}
              >
                {exporting === 'platform' ? t('exporting') : t('downloadNavigator')}
              </Button>
            ) : null}
          </div>
          <p className="text-xs text-muted">{t('clientFilterNote')}</p>
          {platformNotice ? <p className="text-xs text-muted">{platformNotice}</p> : null}
          {exportError ? (
            <p role="alert" className="text-xs text-danger">
              {exportError}
            </p>
          ) : null}
          {platform?.tactics?.length ? (
            <div className="overflow-x-auto" data-testid="platform-coverage-table">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('tactic')}</TableHead>
                    <TableHead className="text-right">{t('total')}</TableHead>
                    <TableHead className="text-right">{t('executable')}</TableHead>
                    <TableHead className="text-right">{t('mapped')}</TableHead>
                    <TableHead className="text-right">{t('skipped')}</TableHead>
                    <TableHead className="text-right">{t('excluded')}</TableHead>
                    <TableHead className="text-right">{t('unmapped')}</TableHead>
                    <TableHead className="text-right">{t('execPct')}</TableHead>
                    <TableHead className="text-right">{t('mappedPct')}</TableHead>
                    <TableHead className="text-right">{t('skippedPct')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {platform.tactics.map((row) => (
                    <TableRow key={row.tactic_id}>
                      <TableCell className="text-xs">
                        {row.tactic_id} {row.tactic_name}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{row.total_techniques}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.executable}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.mapped}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.skipped}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.excluded}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.unmapped}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.executable_pct.toFixed(2)}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.mapped_pct.toFixed(2)}</TableCell>
                      <TableCell className="text-right tabular-nums">{row.skipped_pct.toFixed(2)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : !platformNotice ? (
            <EmptyState title={t('platformCoverage')} description={t('emptyPlatform')} />
          ) : null}

          {platformTechniques.length > 0 ? (
            <div className="space-y-2" data-testid="platform-techniques-table">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('platformTechniques')}
              </h3>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('techniqueId')}</TableHead>
                      <TableHead>{t('techniqueName')}</TableHead>
                      <TableHead>{t('tactic')}</TableHead>
                      <TableHead>{t('status')}</TableHead>
                      <TableHead>{t('reason')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {platformTechniques.map((row) => {
                      const reason = skipReasonFor(row);
                      const refs = (row.refs ?? []).map((ref) => ref.source_name).filter(Boolean);
                      return (
                        <TableRow key={`${row.technique_id}-${row.tactic_id}`}>
                          <TableCell className="font-mono text-xs">{row.technique_id}</TableCell>
                          <TableCell className="text-xs">{row.name}</TableCell>
                          <TableCell className="text-xs">{row.tactic_id}</TableCell>
                          <TableCell>
                            <Badge tone={statusTone(row.status)}>{statusText(row.status)}</Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {reason || (refs.length > 0 ? refs.join(', ') : '-')}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            </div>
          ) : null}

          <section className="space-y-2" data-testid="coverage-skip-reasons">
            <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
              {t('skipReasonsTitle')}
            </h3>
            {platformSkips.length === 0 ? (
              <p className="text-xs text-muted">{t('skipReasonsEmpty')}</p>
            ) : (
              <ul className="space-y-1 text-xs">
                {platformSkips
                  .filter(
                    (skip) =>
                      !sourceFilter ||
                      skip.name === sourceFilter ||
                      skip.kind === sourceFilter,
                  )
                  .map((skip) => (
                    <li key={`${skip.name}-${skip.kind}-${skip.technique_id ?? ''}`} className="rounded-none border border-border bg-surface-2/30 p-2">
                      <span className="font-medium text-text">{skip.name}</span>
                      <span className="text-muted"> ({skip.kind}) </span>
                      <span className="text-muted">{skip.reason}</span>
                    </li>
                  ))}
              </ul>
            )}
          </section>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('reports')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 flex-1 space-y-1">
              <label htmlFor="coverage-run-id" className="block text-xs font-medium text-muted">
                {t('runId')}
              </label>
              <Input
                id="coverage-run-id"
                aria-label={t('runId')}
                placeholder={t('runId')}
                value={runId}
                onChange={(event) => setRunId(event.target.value)}
              />
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              loading={reportsLoading}
              onClick={() => void loadReports()}
            >
              {t('load')}
            </Button>
          </div>
          {reportsError ? (
            <p role="alert" className="text-xs text-danger">
              {reportsError}
            </p>
          ) : null}
          {reports.length === 0 ? (
            <EmptyState title={t('reports')} description={t('emptyReports')} />
          ) : (
            <div className="overflow-x-auto" data-testid="coverage-reports-table">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('reportId')}</TableHead>
                    <TableHead>{t('runId')}</TableHead>
                    <TableHead className="text-right">{t('size')}</TableHead>
                    <TableHead>{t('createdAt')}</TableHead>
                    <TableHead>
                      <span className="sr-only">{t('downloadNavigator')}</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {reports.map((report) => (
                    <TableRow key={report.id}>
                      <TableCell className="break-all font-mono text-xs">{report.id}</TableCell>
                      <TableCell className="break-all font-mono text-xs">{report.run_id}</TableCell>
                      <TableCell className="text-right tabular-nums text-xs">
                        {formatNumber(report.size, locale)}
                      </TableCell>
                      <TableCell className="text-xs text-muted">
                        {report.created_at ? formatDateTimeLocal(report.created_at, locale) : '-'}
                      </TableCell>
                      <TableCell>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          loading={exporting === `report:${report.id}`}
                          onClick={() => void exportReportNavigator(report.id)}
                        >
                          {t('downloadNavigator')}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          <p className="text-xs text-muted">{t('validateHint')}</p>
        </CardContent>
      </Card>
    </div>
  );
}
