'use client';

import {useCallback, useEffect, useState, type FormEvent} from 'react';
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
  Input,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import {
  createREAAnalysis,
  getREAAnalysis,
  listREAAnalysesForEngagement,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {
  ARTIFACT_TARGET_KINDS,
  TARGET_KIND_LABEL_KEYS,
  allowedCommandsForTargetKind,
  capabilityStatusTone,
  reaAnalysisCreatePayload,
  reaAnalysisValidation,
  statusLabelKey,
} from '@/lib/v4Platform.mjs';
import type {
  REAAnalysis,
  REAAnalysisCreateResponse,
} from '@/lib/types';

type REAAnalysisPanelProps = {
  engagementId: string;
};

export default function REAAnalysisPanel({engagementId}: REAAnalysisPanelProps) {
  const t = useTranslations('PlatformREA');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [analyses, setAnalyses] = useState<REAAnalysis[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);

  const [artifactId, setArtifactId] = useState('');
  const [targetKind, setTargetKind] = useState('');
  const [providerId, setProviderId] = useState('');
  const [command, setCommand] = useState('');
  const [approvalId, setApprovalId] = useState('');
  const [scopeRef, setScopeRef] = useState('');
  const [findingId, setFindingId] = useState('');
  const [runId, setRunId] = useState('');
  const [nodeId, setNodeId] = useState('');
  const [maxBytes, setMaxBytes] = useState('');
  const [timeoutSeconds, setTimeoutSeconds] = useState('');
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [enqueuing, setEnqueuing] = useState(false);
  const [enqueueError, setEnqueueError] = useState('');
  const [queuedResult, setQueuedResult] = useState<REAAnalysisCreateResponse | null>(null);

  const [detailId, setDetailId] = useState('');
  const [detail, setDetail] = useState<REAAnalysis | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');

  const allowedCommands = allowedCommandsForTargetKind(targetKind);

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

  async function handleEnqueue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const draft = {
      artifact_id: artifactId,
      target_kind: targetKind,
      provider_id: providerId,
      command,
      approval_id: approvalId,
      scope_ref: scopeRef,
      finding_id: findingId,
      run_id: runId,
      node_id: nodeId,
      max_bytes: maxBytes,
      timeout_seconds: timeoutSeconds,
    };
    const errors = reaAnalysisValidation(draft);
    setFormErrors(errors);
    if (Object.keys(errors).length > 0) return;
    setEnqueuing(true);
    setEnqueueError('');
    try {
      const payload = reaAnalysisCreatePayload(draft);
      const created = await createREAAnalysis(engagementId, payload);
      setQueuedResult(created);
      setArtifactId('');
      setProviderId('');
      setCommand('');
      setApprovalId('');
      setScopeRef('');
      setFindingId('');
      setRunId('');
      setNodeId('');
      setMaxBytes('');
      setTimeoutSeconds('');
      toast({title: t('enqueued'), tone: 'success'});
      await load();
      if (created?.analysis_id) {
        void loadDetail(created.analysis_id);
      }
    } catch (err) {
      setEnqueueError(errorMessage(err));
      toast({title: t('enqueueError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setEnqueuing(false);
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

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('createTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleEnqueue} noValidate className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <label htmlFor="rea-artifact-id" className="text-xs font-medium text-muted">
                  {t('artifactId')}
                </label>
                <Input
                  id="rea-artifact-id"
                  value={artifactId}
                  onChange={(event) => {
                    setArtifactId(event.target.value);
                    if (formErrors.artifact_id) {
                      setFormErrors((current) => ({...current, artifact_id: ''}));
                    }
                  }}
                  aria-invalid={formErrors.artifact_id ? true : undefined}
                />
                {formErrors.artifact_id ? (
                  <p role="alert" className="text-xs text-danger">
                    {t(formErrors.artifact_id)}
                  </p>
                ) : null}
              </div>
              <div className="space-y-1">
                <label htmlFor="rea-target-kind" className="text-xs font-medium text-muted">
                  {t('targetKind')}
                </label>
                <Select
                  id="rea-target-kind"
                  value={targetKind}
                  onChange={(event) => {
                    const nextKind = event.target.value;
                    setTargetKind(nextKind);
                    if (
                      command &&
                      !allowedCommandsForTargetKind(nextKind).includes(command)
                    ) {
                      setCommand('');
                    }
                    if (formErrors.target_kind) {
                      setFormErrors((current) => ({...current, target_kind: ''}));
                    }
                  }}
                  aria-invalid={formErrors.target_kind ? true : undefined}
                >
                  <option value="">{t('targetKindDefault')}</option>
                  {ARTIFACT_TARGET_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {targetKindText(kind)}
                    </option>
                  ))}
                </Select>
                {formErrors.target_kind ? (
                  <p role="alert" className="text-xs text-danger">
                    {t(formErrors.target_kind)}
                  </p>
                ) : null}
              </div>
              <div className="space-y-1">
                <label htmlFor="rea-provider-id" className="text-xs font-medium text-muted">
                  {t('providerId')}
                </label>
                <Input
                  id="rea-provider-id"
                  value={providerId}
                  onChange={(event) => setProviderId(event.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="rea-command" className="text-xs font-medium text-muted">
                  {t('command')}
                </label>
                <Select
                  id="rea-command"
                  value={command}
                  onChange={(event) => {
                    setCommand(event.target.value);
                    if (formErrors.command) {
                      setFormErrors((current) => ({...current, command: ''}));
                    }
                  }}
                  disabled={allowedCommands.length === 0}
                  aria-invalid={formErrors.command ? true : undefined}
                >
                  <option value="">{t('commandDefault')}</option>
                  {allowedCommands.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </Select>
                <p className="text-xs text-muted">{t('commandHint')}</p>
                {formErrors.command ? (
                  <p role="alert" className="text-xs text-danger">
                    {t(formErrors.command)}
                  </p>
                ) : null}
              </div>
            </div>

            <details className="rounded-none border border-border bg-surface-2/40 p-3">
              <summary className="cursor-pointer text-sm font-medium text-text">
                {t('advancedSummary')}
              </summary>
              <p className="mt-1 text-xs text-muted">{t('advancedHint')}</p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="space-y-1">
                  <label htmlFor="rea-approval-id" className="text-xs font-medium text-muted">
                    {t('approvalId')}
                  </label>
                  <Input id="rea-approval-id" value={approvalId} onChange={(event) => setApprovalId(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="rea-scope-ref" className="text-xs font-medium text-muted">
                    {t('scopeRef')}
                  </label>
                  <Input id="rea-scope-ref" value={scopeRef} onChange={(event) => setScopeRef(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="rea-finding-id" className="text-xs font-medium text-muted">
                    {t('findingId')}
                  </label>
                  <Input id="rea-finding-id" value={findingId} onChange={(event) => setFindingId(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="rea-run-id" className="text-xs font-medium text-muted">
                    {t('runId')}
                  </label>
                  <Input id="rea-run-id" value={runId} onChange={(event) => setRunId(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="rea-node-id" className="text-xs font-medium text-muted">
                    {t('nodeId')}
                  </label>
                  <Input id="rea-node-id" value={nodeId} onChange={(event) => setNodeId(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="rea-max-bytes" className="text-xs font-medium text-muted">
                    {t('maxBytes')}
                  </label>
                  <Input
                    id="rea-max-bytes"
                    type="number"
                    min={1}
                    value={maxBytes}
                    onChange={(event) => setMaxBytes(event.target.value)}
                    aria-invalid={formErrors.max_bytes ? true : undefined}
                  />
                  {formErrors.max_bytes ? (
                    <p role="alert" className="text-xs text-danger">
                      {t(formErrors.max_bytes)}
                    </p>
                  ) : null}
                </div>
                <div className="space-y-1">
                  <label htmlFor="rea-timeout-seconds" className="text-xs font-medium text-muted">
                    {t('timeoutSeconds')}
                  </label>
                  <Input
                    id="rea-timeout-seconds"
                    type="number"
                    min={1}
                    value={timeoutSeconds}
                    onChange={(event) => setTimeoutSeconds(event.target.value)}
                    aria-invalid={formErrors.timeout_seconds ? true : undefined}
                  />
                  {formErrors.timeout_seconds ? (
                    <p role="alert" className="text-xs text-danger">
                      {t(formErrors.timeout_seconds)}
                    </p>
                  ) : null}
                </div>
              </div>
            </details>

            {enqueueError ? (
              <p role="alert" className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
                {enqueueError}
              </p>
            ) : null}
            {queuedResult ? (
              <div
                data-testid="rea-queued-result"
                className="rounded-none border border-border bg-surface-2/40 p-3 text-xs"
              >
                <span className="font-mono">{queuedResult.analysis_id}</span>
                {queuedResult.job_id ? (
                  <span className="ml-3 text-muted">
                    {t('queuedJob')}: <span className="font-mono text-text">{queuedResult.job_id}</span>
                  </span>
                ) : null}
                {queuedResult.status ? (
                  <span className="ml-3 text-muted">{statusText(queuedResult.status)}</span>
                ) : null}
              </div>
            ) : null}
            <Button type="submit" loading={enqueuing}>
              {enqueuing ? t('enqueueing') : t('enqueue')}
            </Button>
          </form>
        </CardContent>
      </Card>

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
