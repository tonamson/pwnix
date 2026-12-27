'use client';

import {useCallback, useEffect, useState, type FormEvent} from 'react';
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  CapNotice,
  JobNotice,
  LoadingBlock,
  StepUpNotice,
  StatusBadge,
  ToolUnavailableNotice,
  useResearchStepUp,
  type ResearchApprovalCredentials,
} from '@/components/ResearchShared';
import {
  ApiError,
  createResearchExperiment,
  createResearchReplica,
  listResearchExperiments,
  listSources,
  stopResearchReplica,
} from '@/lib/api';
import {buildResearchCompareSpec} from '@/lib/researchUi.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  ResearchExperiment,
  SourceAsset,
} from '@/lib/types';

function errCode(err: unknown): string {
  return err instanceof ApiError ? err.code : '';
}

export default function ExperimentPanel({
  engagementId,
  runId,
}: {
  engagementId: string;
  runId: string;
}) {
  const t = useTranslations('Research');
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [experiments, setExperiments] = useState<ResearchExperiment[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const step = useResearchStepUp();
  const [pendingStepAction, setPendingStepAction] = useState<'experiment' | 'replica' | ''>('');
  const [capError, setCapError] = useState<unknown>(null);
  const [toolError, setToolError] = useState('');
  const [job, setJob] = useState<{label: string; id: string} | null>(null);
  const [busy, setBusy] = useState('');

  const [hypothesisId, setHypothesisId] = useState('');
  const [environment, setEnvironment] = useState('lab');
  const [baselineMethod, setBaselineMethod] = useState('GET');
  const [baselineUrl, setBaselineUrl] = useState('');
  const [testMethod, setTestMethod] = useState('GET');
  const [testUrl, setTestUrl] = useState('');
  const [compareStatus, setCompareStatus] = useState(true);
  const [compareHash, setCompareHash] = useState(true);
  const [compareBodyNormalize, setCompareBodyNormalize] = useState('hash');
  const [nonDestructive, setNonDestructive] = useState(true);
  const [formError, setFormError] = useState('');
  const [notice, setNotice] = useState('');

  const [sources, setSources] = useState<SourceAsset[]>([]);
  const [replicaSourceId, setReplicaSourceId] = useState('');
  const [replicaVersion, setReplicaVersion] = useState('v1');
  const [replicaTtl, setReplicaTtl] = useState('15');
  const [replicaError, setReplicaError] = useState('');
  const [replicaNotice, setReplicaNotice] = useState('');
  const [replicaId, setReplicaId] = useState('');
  const [replicaStatus, setReplicaStatus] = useState('');

  const loadExperiments = useCallback(
    async (signal?: AbortSignal) => {
      if (!token || !engagementId) return;
      setLoading(true);
      try {
        const params = runId
          ? {run_id: runId, engagement_id: engagementId}
          : {engagement_id: engagementId};
        const list = await listResearchExperiments(params, {signal});
        if (signal?.aborted) return;
        setExperiments(Array.isArray(list) ? list : []);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, runId, token],
  );

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    void loadExperiments(controller.signal);
    return () => controller.abort();
  }, [ready, token, loadExperiments]);

  useEffect(() => {
    if (!ready || !token || !engagementId) return;
    const controller = new AbortController();
    void listSources({engagement_id: engagementId}, {signal: controller.signal})
      .then((list) => {
        if (controller.signal.aborted) return;
        setSources(Array.isArray(list) ? list : []);
      })
      .catch(() => {
        if (!controller.signal.aborted) setSources([]);
      });
    return () => controller.abort();
  }, [engagementId, ready, token]);

  function clearStepUp() {
    step.clear();
    setPendingStepAction('');
  }

  function handleActionError(
    err: unknown,
    fallback: string,
    action?: 'experiment' | 'replica',
  ): string {
    setCapError(null);
    setToolError('');
    if (step.capture(err)) {
      if (action) setPendingStepAction(action);
      return '';
    }
    setPendingStepAction('');
    if (errCode(err) === 'cap_reached') {
      setCapError(err);
      return '';
    }
    if (errCode(err) === 'tool_unavailable') {
      setToolError(errorMessage(err));
      return '';
    }
    if (errCode(err) === 'scope_denied') return t('experimentScopeError');
    if (errCode(err) === 'policy_denied') return t('experimentPolicyError');
    return errorMessage(err) || fallback;
  }

  async function submitExperiment(
    event?: FormEvent<HTMLFormElement>,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    event?.preventDefault();
    setFormError('');
    setNotice('');
    step.clearError();
    setCapError(null);
    if (!engagementId || !runId || !hypothesisId.trim() || !baselineUrl.trim() || !testUrl.trim()) {
      setFormError(t('experimentRequired'));
      return;
    }
    setBusy('experiment');
    try {
      const res = await createResearchExperiment({
        engagement_id: engagementId,
        run_id: runId,
        hypothesis_id: hypothesisId.trim(),
        environment,
        non_destructive: nonDestructive,
        baseline: {method: baselineMethod, url: baselineUrl.trim()},
        test: {method: testMethod, url: testUrl.trim()},
        compare: {
          ...buildResearchCompareSpec({
            status: compareStatus,
            hash: compareHash,
            body_normalize: compareBodyNormalize,
          }),
        },
        ...credentials,
      });
      clearStepUp();
      setNotice(`${t('experimentQueued')} (${res.experiment_id})`);
      toast({title: t('experimentQueued'), tone: 'success'});
      await loadExperiments();
    } catch (err) {
      const message = handleActionError(err, t('requestFailed'), 'experiment');
      if (message) setFormError(message);
    } finally {
      setBusy('');
    }
  }

  async function submitReplica(
    event?: FormEvent<HTMLFormElement>,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    event?.preventDefault();
    setReplicaError('');
    setReplicaNotice('');
    step.clearError();
    setCapError(null);
    if (!engagementId || !runId || !replicaSourceId) {
      setReplicaError(t('replicaRequired'));
      return;
    }
    const ttl = Number(replicaTtl);
    setBusy('replica');
    try {
      const res = await createResearchReplica({
        engagement_id: engagementId,
        run_id: runId,
        source_asset_id: replicaSourceId,
        version: replicaVersion.trim() || undefined,
        ttl_minutes: Number.isFinite(ttl) ? Math.min(1440, Math.max(0, Math.trunc(ttl))) : 15,
        ...credentials,
      });
      clearStepUp();
      setReplicaId(res.replica_id);
      setReplicaStatus(res.status || 'creating');
      setReplicaNotice(`${t('replicaQueued')} (${res.replica_id})`);
    } catch (err) {
      const message = handleActionError(err, t('requestFailed'), 'replica');
      if (message) setReplicaError(message);
    } finally {
      setBusy('');
    }
  }

  async function retryStepUp() {
    const credentials = step.credentials;
    if (!pendingStepAction || !credentials.approval_id || !credentials.approval_hash) return;
    step.setRetrying(true);
    try {
      if (pendingStepAction === 'experiment') {
        await submitExperiment(undefined, credentials);
      } else if (pendingStepAction === 'replica') {
        await submitReplica(undefined, credentials);
      }
    } finally {
      step.setRetrying(false);
    }
  }

  async function stopReplica() {
    if (!replicaId) return;
    setReplicaError('');
    step.clearError();
    setCapError(null);
    setBusy('replica-stop');
    try {
      await stopResearchReplica(replicaId);
      setReplicaNotice(`${t('replicaStopped')} (${replicaId})`);
      setReplicaStatus('stopping');
    } catch (err) {
      const message = handleActionError(err, t('requestFailed'));
      if (message) setReplicaError(message);
    } finally {
      setBusy('');
    }
  }

  if (!ready) return <LoadingBlock label={t('loading')} />;
  if (!token) {
    return (
      <div className="space-y-3">
        <ErrorState title={t('authRequiredTitle')} message={t('authRequiredDescription')} />
        <ApiUnavailable />
      </div>
    );
  }
  if (!engagementId) return <EmptyState title={t('noEngagement')} />;

  return (
    <div className="space-y-5">
      <StepUpNotice
        error={step.error}
        engagementId={engagementId}
        approvalId={step.approvalId}
        approvalHash={step.approvalHash}
        onApprovalIdChange={step.setApprovalId}
        onApprovalHashChange={step.setApprovalHash}
        onRetry={() => void retryStepUp()}
        onClear={clearStepUp}
        retrying={step.retrying}
        idPrefix="research-experiment-step-up"
      />
      <CapNotice error={capError} />
      {toolError ? <ToolUnavailableNotice message={toolError} /> : null}
      {job ? <JobNotice jobId={job.id} label={job.label} /> : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('experimentFormTitle')}</CardTitle>
            {!runId ? <p className="text-xs text-warning">{t('noRun')}</p> : null}
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={submitExperiment}>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="research-hypothesis-id" className="text-xs text-muted">
                    {t('hypothesisIdLabel')} <span>({t('required')})</span>
                  </label>
                  <Input
                    id="research-hypothesis-id"
                    value={hypothesisId}
                    placeholder={t('hypothesisIdPlaceholder')}
                    onChange={(event) => setHypothesisId(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-experiment-env" className="text-xs text-muted">
                    {t('environmentLabel')}
                  </label>
                  <Select
                    id="research-experiment-env"
                    value={environment}
                    onChange={(event) => setEnvironment(event.target.value)}
                  >
                    <option value="lab">{t('environmentLab')}</option>
                    <option value="production">{t('environmentProduction')}</option>
                  </Select>
                </div>
              </div>
              <fieldset className="space-y-2 rounded-none border border-border p-3">
                <legend className="px-1 text-xs font-semibold text-text">{t('baselineTitle')}</legend>
                <div className="grid gap-2 sm:grid-cols-[7rem_1fr]">
                  <Select
                    aria-label={`${t('baselineTitle')} ${t('methodLabel')}`}
                    value={baselineMethod}
                    onChange={(event) => setBaselineMethod(event.target.value)}
                  >
                    {['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </Select>
                  <Input
                    aria-label={`${t('baselineTitle')} ${t('urlLabel')}`}
                    value={baselineUrl}
                    placeholder="https://lab.example/baseline"
                    onChange={(event) => setBaselineUrl(event.target.value)}
                  />
                </div>
              </fieldset>
              <fieldset className="space-y-2 rounded-none border border-border p-3">
                <legend className="px-1 text-xs font-semibold text-text">{t('testTitle')}</legend>
                <div className="grid gap-2 sm:grid-cols-[7rem_1fr]">
                  <Select
                    aria-label={`${t('testTitle')} ${t('methodLabel')}`}
                    value={testMethod}
                    onChange={(event) => setTestMethod(event.target.value)}
                  >
                    {['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </Select>
                  <Input
                    aria-label={`${t('testTitle')} ${t('urlLabel')}`}
                    value={testUrl}
                    placeholder="https://lab.example/test"
                    onChange={(event) => setTestUrl(event.target.value)}
                  />
                </div>
              </fieldset>
              <fieldset className="space-y-2 rounded-none border border-border p-3">
                <legend className="px-1 text-xs font-semibold text-text">{t('compareTitle')}</legend>
                <div className="flex flex-wrap items-end gap-4 text-xs text-text">
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={compareStatus}
                      onChange={(event) => setCompareStatus(event.target.checked)}
                    />
                    {t('compareStatus')}
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={compareHash}
                      onChange={(event) => setCompareHash(event.target.checked)}
                    />
                    {t('compareHash')}
                  </label>
                  <div className="min-w-44 space-y-1">
                    <label htmlFor="research-compare-body-normalize" className="text-muted">
                      {t('compareBodyNormalize')}
                    </label>
                    <Select
                      id="research-compare-body-normalize"
                      value={compareBodyNormalize}
                      onChange={(event) => setCompareBodyNormalize(event.target.value)}
                    >
                      <option value="hash">{t('compareBodyHash')}</option>
                      <option value="json">{t('compareBodyJson')}</option>
                      <option value="text">{t('compareBodyText')}</option>
                    </Select>
                  </div>
                </div>
              </fieldset>
              <label className="flex items-center gap-2 text-xs text-text">
                <input
                  type="checkbox"
                  checked={nonDestructive}
                  onChange={(event) => setNonDestructive(event.target.checked)}
                />
                {t('nonDestructiveLabel')}
              </label>
              {formError ? (
                <p role="alert" className="text-xs text-danger">
                  {formError}
                </p>
              ) : null}
              {notice ? (
                <p role="status" className="text-xs text-success">
                  {notice}
                </p>
              ) : null}
              <Button type="submit" loading={busy === 'experiment'}>
                {t('experimentSubmit')}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('replicaTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('replicaDescription')}</p>
          </CardHeader>
          <CardContent className="space-y-3">
            <form className="space-y-3" onSubmit={submitReplica}>
              <div className="space-y-1">
                <label htmlFor="research-replica-source" className="text-xs text-muted">
                  {t('replicaSourceLabel')}
                </label>
                <Select
                  id="research-replica-source"
                  value={replicaSourceId}
                  onChange={(event) => setReplicaSourceId(event.target.value)}
                >
                  <option value="">{t('selectSource')}</option>
                  {sources.map((asset) => (
                    <option key={asset.id} value={asset.id}>
                      {asset.uri} ({asset.status})
                    </option>
                  ))}
                </Select>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="research-replica-version" className="text-xs text-muted">
                    {t('replicaVersionLabel')}
                  </label>
                  <Input
                    id="research-replica-version"
                    value={replicaVersion}
                    onChange={(event) => setReplicaVersion(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-replica-ttl" className="text-xs text-muted">
                    {t('replicaTtlLabel')}
                  </label>
                  <Input
                    id="research-replica-ttl"
                    type="number"
                    min={0}
                    max={1440}
                    value={replicaTtl}
                    onChange={(event) => setReplicaTtl(event.target.value)}
                  />
                </div>
              </div>
              {replicaError ? (
                <p role="alert" className="text-xs text-danger">
                  {replicaError}
                </p>
              ) : null}
              {replicaNotice ? (
                <p role="status" className="text-xs text-success">
                  {replicaNotice}
                </p>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                <Button type="submit" variant="secondary" loading={busy === 'replica'}>
                  {t('replicaCreate')}
                </Button>
                {replicaId ? (
                  <Button
                    type="button"
                    variant="ghost"
                    loading={busy === 'replica-stop'}
                    onClick={stopReplica}
                  >
                    {t('replicaStop')}
                  </Button>
                ) : null}
              </div>
            </form>
            {replicaId ? (
              <div className="rounded-none border border-border bg-surface-2 p-3 text-xs">
                <p className="font-mono text-text">{replicaId}</p>
                <div className="mt-1 flex items-center gap-2">
                  <StatusBadge status={replicaStatus} />
                  <Badge tone="neutral">{t('replicaTitle')}</Badge>
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2">
          <CardTitle as="h3">{t('experimentsTitle')}</CardTitle>
          <Button size="sm" variant="ghost" onClick={() => void loadExperiments()}>
            {t('refresh')}
          </Button>
        </CardHeader>
        <CardContent>
          {error ? (
            <ErrorState title={t('requestFailed')} message={error} onRetry={() => void loadExperiments()} retryLabel={t('retry')} />
          ) : loading ? (
            <LoadingBlock label={t('loading')} />
          ) : experiments.length === 0 ? (
            <EmptyState title={t('experimentsEmpty')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('hypothesisIdLabel')}</TableHead>
                  <TableHead>{t('experimentsStatus')}</TableHead>
                  <TableHead>{t('environmentLabel')}</TableHead>
                  <TableHead>{t('findingsSummary')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {experiments.map((exp) => (
                  <TableRow key={exp.id}>
                    <TableCell className="break-all font-mono text-xs">
                      {exp.id}
                      <div className="text-muted">{exp.hypothesis_id}</div>
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={exp.status} />
                    </TableCell>
                    <TableCell className="text-xs">{exp.setup_json ? exp.setup_json.slice(0, 160) : t('na')}</TableCell>
                    <TableCell className="break-words text-xs">{exp.result_json || t('na')}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
