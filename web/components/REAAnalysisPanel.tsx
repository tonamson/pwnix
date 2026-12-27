'use client';

import {useCallback, useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';
import {getREAAnalysis, listREAAnalysesForEngagement} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {
  TARGET_KIND_LABEL_KEYS,
  capabilityStatusTone,
  statusLabelKey,
} from '@/lib/v4Platform.mjs';
import type {REAAnalysis} from '@/lib/types';

type REAAnalysisPanelProps = {
  engagementId: string;
};

export default function REAAnalysisPanel({engagementId}: REAAnalysisPanelProps) {
  const t = useTranslations('PlatformREA');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [analyses, setAnalyses] = useState<REAAnalysis[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);

  const [detailId, setDetailId] = useState('');
  const [detail, setDetail] = useState<REAAnalysis | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  function targetKindText(value: string): string {
    if (!value) return '—';
    const key = TARGET_KIND_LABEL_KEYS[value];
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setAnalyses([]);
        setLoaded(false);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const rows = await listREAAnalysesForEngagement(engagementId, {signal});
        if (signal?.aborted) return;
        setAnalyses(Array.isArray(rows) ? rows : []);
        setError('');
        setLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, load, tick]);

  async function loadDetail(id: string) {
    const normalized = id.trim();
    if (!normalized) return;
    setDetailId(normalized);
    setDetailLoading(true);
    setDetailError('');
    try {
      const result = await getREAAnalysis(normalized);
      setDetail(result);
    } catch (err) {
      setDetail(null);
      setDetailError(errorMessage(err));
    } finally {
      setDetailLoading(false);
    }
  }

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-44" />
      </div>
    );
  }

  return (
    <section className="space-y-4" aria-labelledby="platform-rea-heading">
      <header className="space-y-1">
        <h2 id="platform-rea-heading" className="text-lg font-semibold text-text">
          {t('title')}
        </h2>
        <p className="text-sm text-muted">{t('hint')}</p>
      </header>

      <p className="rounded-none border border-border bg-surface-2/40 p-3 text-xs text-muted">
        {t('enqueueUnavailable')}
      </p>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle as="h3">{t('listTitle')}</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              loading={loading}
              onClick={() => setTick((value) => value + 1)}
            >
              {t('refresh')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {error && !loaded ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={error}
              onRetry={() => setTick((value) => value + 1)}
            />
          ) : !loaded && loading ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-24" />
            </div>
          ) : analyses.length === 0 ? (
            <EmptyState title={t('listEmpty')} />
          ) : (
            <>
              {error ? (
                <ErrorState
                  title={t('loadErrorTitle')}
                  message={error}
                  onRetry={() => setTick((value) => value + 1)}
                />
              ) : null}
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('columnId')}</TableHead>
                    <TableHead>{t('columnTargetKind')}</TableHead>
                    <TableHead>{t('columnProvider')}</TableHead>
                    <TableHead>{t('columnStatus')}</TableHead>
                    <TableHead>{t('columnEvidence')}</TableHead>
                    <TableHead>{t('columnLimitations')}</TableHead>
                    <TableHead>{t('columnCreated')}</TableHead>
                    <TableHead>
                      <span className="sr-only">{tPlatforms('columnActions')}</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {analyses.map((analysis) => {
                    const detailBusy = detailId === analysis.id && detailLoading;
                    const evidenceText = analysis.evidence_ids?.length
                      ? analysis.evidence_ids.join(', ')
                      : '—';
                    const limitationsText = analysis.limitations?.length
                      ? analysis.limitations.join('; ')
                      : '—';
                    return (
                      <TableRow key={analysis.id} data-testid={`rea-analysis-row-${analysis.id}`}>
                        <TableCell className="break-all font-mono text-xs">{analysis.id}</TableCell>
                        <TableCell className="text-xs">
                          {targetKindText(analysis.target_kind)}
                        </TableCell>
                        <TableCell className="break-all text-xs">
                          {analysis.provider_id || '—'}
                        </TableCell>
                        <TableCell>
                          <Badge tone={capabilityStatusTone(analysis.status)}>
                            {statusText(analysis.status)}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-[14rem] break-all font-mono text-xs">
                          {evidenceText}
                        </TableCell>
                        <TableCell className="max-w-[18rem] break-words text-xs text-muted">
                          {limitationsText}
                        </TableCell>
                        <TableCell className="text-xs text-muted">
                          {analysis.created_at
                            ? formatDateTimeLocal(analysis.created_at, locale)
                            : '—'}
                        </TableCell>
                        <TableCell>
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={detailBusy}
                            disabled={detailLoading}
                            onClick={() => void loadDetail(analysis.id)}
                          >
                            {detailBusy ? t('loadingDetail') : t('viewDetail')}
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </>
          )}
        </CardContent>
      </Card>

      {detailId ? (
        <Card data-testid="rea-analysis-detail">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle as="h3">{t('detailTitle')}</CardTitle>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setDetailId('');
                  setDetail(null);
                  setDetailError('');
                }}
              >
                {t('detailClose')}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {detailLoading && !detail ? (
              <div className="space-y-2" aria-busy="true">
                <p role="status" className="sr-only">
                  {t('detailLoading')}
                </p>
                <Skeleton className="h-20" />
              </div>
            ) : detailError ? (
              <ErrorState
                title={t('detailLoadError')}
                message={detailError}
                onRetry={() => void loadDetail(detailId)}
              />
            ) : detail ? (
              <dl className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
                <div>
                  <dt className="text-muted">{t('detailStatus')}</dt>
                  <dd>
                    <Badge tone={capabilityStatusTone(detail.status)}>
                      {statusText(detail.status)}
                    </Badge>
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">{t('detailArtifact')}</dt>
                  <dd className="break-all font-mono text-text">{detail.artifact_id}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('detailProvider')}</dt>
                  <dd className="break-all text-text">{detail.provider_id || '—'}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('detailTargetKind')}</dt>
                  <dd className="text-text">{targetKindText(detail.target_kind)}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-muted">{t('detailEvidenceIds')}</dt>
                  <dd className="break-all font-mono text-text">
                    {detail.evidence_ids?.length
                      ? detail.evidence_ids.join(', ')
                      : t('noEvidence')}
                  </dd>
                </div>
                <div className="sm:col-span-2 lg:col-span-3">
                  <dt className="text-muted">{t('detailLimitations')}</dt>
                  <dd className="text-text">
                    {detail.limitations?.length ? (
                      <ul className="list-disc space-y-1 pl-5">
                        {detail.limitations.map((item, index) => (
                          <li key={`${detail.id}-limit-${index}`} className="break-words">
                            {item}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      t('noLimitations')
                    )}
                  </dd>
                </div>
                {detail.error_code ? (
                  <div>
                    <dt className="text-muted">{t('detailErrorCode')}</dt>
                    <dd className="break-all font-mono text-danger">{detail.error_code}</dd>
                  </div>
                ) : null}
                {detail.error_detail ? (
                  <div className="sm:col-span-2">
                    <dt className="text-muted">{t('detailErrorDetail')}</dt>
                    <dd className="break-words text-danger">{detail.error_detail}</dd>
                  </div>
                ) : null}
                {detail.started_at ? (
                  <div>
                    <dt className="text-muted">{t('detailStartedAt')}</dt>
                    <dd className="text-text">{formatDateTimeLocal(detail.started_at, locale)}</dd>
                  </div>
                ) : null}
                {detail.completed_at ? (
                  <div>
                    <dt className="text-muted">{t('detailCompletedAt')}</dt>
                    <dd className="text-text">{formatDateTimeLocal(detail.completed_at, locale)}</dd>
                  </div>
                ) : null}
              </dl>
            ) : null}
          </CardContent>
        </Card>
      ) : null}
    </section>
  );
}
