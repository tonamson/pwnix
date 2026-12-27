'use client';

import {useCallback, useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {listCampaignCoverage} from '@/lib/api';
import {humanizeEnum, statusTone} from '@/lib/format';
import {
  coverageCounts,
  createAbortableTask,
  filterCoverageItems,
  isAbortError,
} from '@/lib/campaign.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {CampaignCoverageItem, CampaignCoverageResponse} from '@/lib/types';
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
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';

type CoveragePanelProps = {
  engagementId: string;
  onEvidenceSelect?: (evidenceId: string) => void;
};

const KINDS = [
  'asset',
  'endpoint',
  'input',
  'param',
  'auth_state',
  'hypothesis',
  'recon_lead',
  'chain_candidate',
  'impact_goal',
];

const STATUSES = ['untested', 'in_progress', 'verified', 'not_vulnerable', 'blocked', 'skipped'];

const IMPACT_LADDER = [
  'info_exposure',
  'auth_or_session_abuse',
  'account_takeover_user',
  'account_takeover_admin',
  'privilege_escalation',
  'rce_code_execution',
  'data_exfil_db_source_env',
  'secret_private_key_flag_exfil',
  'crypto_wallet_compromise_sweep',
  'persistence_control',
];

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '';
  }
}

export default function CoveragePanel({engagementId, onEvidenceSelect}: CoveragePanelProps) {
  const t = useTranslations('campaign');
  const {token, ready} = useToken();

  const [data, setData] = useState<CampaignCoverageResponse>({data: []});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);

  const [kind, setKind] = useState('');
  const [status, setStatus] = useState('');
  const [runId, setRunId] = useState('');
  const [applied, setApplied] = useState({kind: '', status: '', runId: ''});

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setData({data: []});
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const response = await listCampaignCoverage(
          engagementId,
          {
            kind: applied.kind || undefined,
            status: applied.status || undefined,
            run_id: applied.runId.trim() || undefined,
          },
          {signal},
        );
        if (signal?.aborted) return;
        setData({
          data: Array.isArray(response?.data) ? response.data : [],
          summary: response?.summary,
          filters: response?.filters,
        });
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        if (isAbortError(err, signal)) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [applied, engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const task = createAbortableTask((signal) => load(signal));
    return () => task.abort();
  }, [ready, load, tick]);

  const rows: CampaignCoverageItem[] = filterCoverageItems(data.data, applied);

  function applyFilters(event: React.FormEvent) {
    event.preventDefault();
    setApplied({kind, status, runId});
    setTick((value) => value + 1);
  }

  const summary = data.summary;
  const counts = coverageCounts(rows);
  const openGaps = rows.filter((row) => ['untested', 'in_progress', 'blocked'].includes(row.status));

  return (
    <Card>
      <CardHeader>
        <CardTitle as="h3">{t('coverageTitle')}</CardTitle>
        <p className="text-xs text-muted">{t('coverageHint')}</p>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="grid gap-3 sm:grid-cols-4" onSubmit={applyFilters}>
          <label className="space-y-1 text-xs text-muted">
            <span>{t('filterKind')}</span>
            <select
              className="w-full rounded-none border border-border bg-surface px-2 py-1.5 text-sm text-text"
              value={kind}
              onChange={(event) => setKind(event.target.value)}
            >
              <option value="">{t('all')}</option>
              {KINDS.map((item) => (
                <option key={item} value={item}>
                  {humanizeEnum(item)}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1 text-xs text-muted">
            <span>{t('filterStatus')}</span>
            <select
              className="w-full rounded-none border border-border bg-surface px-2 py-1.5 text-sm text-text"
              value={status}
              onChange={(event) => setStatus(event.target.value)}
            >
              <option value="">{t('all')}</option>
              {STATUSES.map((item) => (
                <option key={item} value={item}>
                  {humanizeEnum(item)}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1 text-xs text-muted">
            <span>{t('filterRun')}</span>
            <Input
              value={runId}
              placeholder={t('filterRunPlaceholder')}
              onChange={(event) => setRunId(event.target.value)}
            />
          </label>
          <div className="flex items-end gap-2">
            <Button type="submit" size="sm" disabled={!token}>
              {t('applyFilters')}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => setTick((value) => value + 1)}
              disabled={!token}
            >
              {t('refresh')}
            </Button>
          </div>
        </form>

        <div className="grid gap-2 sm:grid-cols-4">
          <div className="rounded-none border border-border bg-surface-2/40 p-2 text-xs">
            <div className="text-muted">{t('coverageGaps')}</div>
            <div className="text-lg font-semibold text-text">{openGaps.length}</div>
          </div>
          <div className="rounded-none border border-border bg-surface-2/40 p-2 text-xs">
            <div className="text-muted">{t('coverageChains')}</div>
            <div className="text-lg font-semibold text-text">
              {counts.chains}
            </div>
          </div>
          <div className="rounded-none border border-border bg-surface-2/40 p-2 text-xs">
            <div className="text-muted">{t('coverageGoals')}</div>
            <div className="text-lg font-semibold text-text">
              {counts.goals}
            </div>
          </div>
          <div className="rounded-none border border-border bg-surface-2/40 p-2 text-xs">
            <div className="text-muted">{t('coverageLeads')}</div>
            <div className="text-lg font-semibold text-text">
              {counts.leads}
            </div>
          </div>
        </div>

        <details className="rounded-none border border-border bg-surface-2/30 p-3 text-xs">
          <summary className="cursor-pointer font-medium text-muted hover:text-text">
            {t('impactLadder')}
          </summary>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-text">
            {IMPACT_LADDER.map((goal) => (
              <li key={goal}>{humanizeEnum(goal)}</li>
            ))}
          </ol>
        </details>

        {summary ? (
          <p className="text-xs text-muted">
            {t('coverageItem')}: {summary.total}
          </p>
        ) : null}

        {error && rows.length === 0 ? (
          <ErrorState
            title={t('coverageLoadError')}
            message={error}
            onRetry={() => setTick((value) => value + 1)}
          />
        ) : loading && rows.length === 0 ? (
          <div aria-busy="true" className="space-y-2">
            <p role="status" className="sr-only">
              {t('loading')}
            </p>
            <Skeleton className="h-24" />
          </div>
        ) : rows.length === 0 ? (
          <EmptyState title={t('coverageEmpty')} description={t('coverageHint')} />
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('coverageItem')}</TableHead>
                  <TableHead>{t('coverageKind')}</TableHead>
                  <TableHead>{t('coverageStatus')}</TableHead>
                  <TableHead>{t('coverageSource')}</TableHead>
                  <TableHead>{t('coverageEvidence')}</TableHead>
                  <TableHead>{t('coverageReason')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((row) => (
                  <TableRow key={row.id}>
                    <TableCell>
                      <div className="font-medium text-text">{row.title}</div>
                      <div className="break-all font-mono text-[11px] text-muted">{row.dedupe_key}</div>
                      {row.run_id ? (
                        <div className="break-all font-mono text-[11px] text-muted">{row.run_id}</div>
                      ) : null}
                    </TableCell>
                    <TableCell>{humanizeEnum(row.kind)}</TableCell>
                    <TableCell>
                      <Badge tone={statusTone(row.status)}>{humanizeEnum(row.status)}</Badge>
                    </TableCell>
                    <TableCell>{humanizeEnum(row.source)}</TableCell>
                    <TableCell>
                      <div className="space-y-1 font-mono text-[11px]">
                        {(row.evidence_refs ?? []).map((ref) => (
                          <a
                            key={ref}
                            href="#evidence-viewer"
                            className="block break-all rounded-none text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            onClick={() => onEvidenceSelect?.(ref)}
                          >
                            {ref}
                          </a>
                        ))}
                        {(row.finding_ids ?? []).map((id) => (
                          <div key={id} className="break-all text-muted">
                            {id}
                          </div>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="max-w-xs space-y-1">
                        <div className="break-words text-xs">{row.reason || '—'}</div>
                        {row.metadata && typeof row.metadata === 'object' && Object.keys(row.metadata as Record<string, unknown>).length > 0 ? (
                          <details>
                            <summary className="cursor-pointer text-[11px] text-muted">metadata</summary>
                            <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px]">
                              {pretty(row.metadata)}
                            </pre>
                          </details>
                        ) : null}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
