'use client';

import {useCallback, useEffect, useMemo, useState, type FormEvent} from 'react';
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
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  CapNotice,
  JobNotice,
  LoadingBlock,
  ResearchPre,
  StepUpNotice,
  StatusBadge,
  ToolUnavailableNotice,
  useResearchStepUp,
  type ResearchApprovalCredentials,
} from '@/components/ResearchShared';
import {
  ApiError,
  convertFuzzCrash,
  generateFuzzHarness,
  listFuzzCampaigns,
  listFuzzCrashes,
  listSources,
  minimizeFuzzCrash,
  startFuzzCampaign,
  stopFuzzCampaign,
} from '@/lib/api';
import {clampResearchBudget} from '@/lib/researchUi.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  FuzzCampaign,
  FuzzCrash,
  FuzzHarnessDraft,
  SourceAsset,
} from '@/lib/types';

const ENGINES = ['go_fuzz', 'libfuzzer', 'aflpp', 'jazzer', 'atheris'];
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

function errCode(err: unknown): string {
  return err instanceof ApiError ? err.code : '';
}

export default function FuzzPanel({
  engagementId,
  runId,
}: {
  engagementId: string;
  runId: string;
}) {
  const t = useTranslations('Research');
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [sources, setSources] = useState<SourceAsset[]>([]);
  const [campaigns, setCampaigns] = useState<FuzzCampaign[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const step = useResearchStepUp();
  const [pendingStepAction, setPendingStepAction] = useState<'campaign' | ''>('');
  const [capError, setCapError] = useState<unknown>(null);
  const [toolError, setToolError] = useState('');
  const [job, setJob] = useState<{label: string; id: string} | null>(null);
  const [busy, setBusy] = useState('');

  const [sourceId, setSourceId] = useState('');
  const [entrypoint, setEntrypoint] = useState('');
  const [engine, setEngine] = useState('go_fuzz');
  const [harness, setHarness] = useState<FuzzHarnessDraft | null>(null);
  const [harnessError, setHarnessError] = useState('');

  const [targetSourceId, setTargetSourceId] = useState('');
  const [harnessArtifactId, setHarnessArtifactId] = useState('');
  const [campaignEngine, setCampaignEngine] = useState('go_fuzz');
  const [budgetTime, setBudgetTime] = useState('600');
  const [budgetCpus, setBudgetCpus] = useState('1');
  const [budgetMemory, setBudgetMemory] = useState(String(512 * 1024 * 1024));
  const [budgetCrashes, setBudgetCrashes] = useState('100');
  const [budgetInput, setBudgetInput] = useState(String(1024 * 1024));
  const [campaignError, setCampaignError] = useState('');
  const [campaignNotice, setCampaignNotice] = useState('');

  const [selectedCampaignId, setSelectedCampaignId] = useState('');
  const [crashes, setCrashes] = useState<FuzzCrash[]>([]);
  const [crashError, setCrashError] = useState('');
  const [crashLoading, setCrashLoading] = useState(false);
  const [convertCrashId, setConvertCrashId] = useState('');
  const [convertTitle, setConvertTitle] = useState('');
  const [convertSeverity, setConvertSeverity] = useState('high');
  const [convertConfidence, setConvertConfidence] = useState('0.8');
  const [convertError, setConvertError] = useState('');
  const [convertNotice, setConvertNotice] = useState('');

  const clampedBudget = useMemo(
    () =>
      clampResearchBudget({
        fuzz_time_seconds: budgetTime,
        cpus: budgetCpus,
        memory_bytes: budgetMemory,
        max_crashes: budgetCrashes,
        max_input_bytes: budgetInput,
      }),
    [budgetTime, budgetCpus, budgetMemory, budgetCrashes, budgetInput],
  );

  const handleErr = useCallback(
    (err: unknown, fallback: string, action?: 'campaign'): string => {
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
      return errorMessage(err) || fallback;
    },
    [step.capture],
  );

  function clearStepUp() {
    step.clear();
    setPendingStepAction('');
  }

  const loadCampaigns = useCallback(
    async (signal?: AbortSignal) => {
      if (!token || !engagementId) return;
      setLoading(true);
      try {
        const list = await listFuzzCampaigns({engagement_id: engagementId}, {signal});
        if (signal?.aborted) return;
        setCampaigns(Array.isArray(list) ? list : []);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    void loadCampaigns(controller.signal);
    return () => controller.abort();
  }, [ready, token, loadCampaigns]);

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

  const loadCrashes = useCallback(
    async (campaignId: string, signal?: AbortSignal) => {
      if (!campaignId) {
        setCrashes([]);
        return;
      }
      setCrashLoading(true);
      try {
        const list = await listFuzzCrashes({campaign_id: campaignId}, {signal});
        if (signal?.aborted) return;
        setCrashes(Array.isArray(list) ? list : []);
        setCrashError('');
      } catch (err) {
        if (signal?.aborted) return;
        setCrashError(errorMessage(err));
        setCrashes([]);
      } finally {
        if (!signal?.aborted) setCrashLoading(false);
      }
    },
    [],
  );

  async function submitHarness(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setHarnessError('');
    setHarness(null);
    step.clearError();
    setCapError(null);
    setToolError('');
    if (!engagementId || !sourceId || !entrypoint.trim() || !engine) {
      setHarnessError(t('fuzzHarnessRequired'));
      return;
    }
    setBusy('harness');
    try {
      const draft = await generateFuzzHarness({
        engagement_id: engagementId,
        source_asset_id: sourceId,
        entrypoint: entrypoint.trim(),
        engine,
      });
      setHarness(draft);
      setHarnessArtifactId(draft.artifact_id);
      setTargetSourceId(sourceId);
      setCampaignEngine(draft.engine || engine);
      toast({title: t('fuzzHarnessQueued'), tone: 'success'});
    } catch (err) {
      const message = handleErr(err, t('requestFailed'));
      if (message) setHarnessError(message);
    } finally {
      setBusy('');
    }
  }

  async function submitCampaign(
    event?: FormEvent<HTMLFormElement>,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    event?.preventDefault();
    setCampaignError('');
    setCampaignNotice('');
    step.clearError();
    setCapError(null);
    if (!engagementId || !runId || !targetSourceId || !harnessArtifactId.trim() || !campaignEngine) {
      setCampaignError(t('fuzzCampaignRequired'));
      return;
    }
    setBusy('campaign');
    try {
      const budget = clampResearchBudget({
        fuzz_time_seconds: budgetTime,
        cpus: budgetCpus,
        memory_bytes: budgetMemory,
        max_crashes: budgetCrashes,
        max_input_bytes: budgetInput,
      });
      const res = await startFuzzCampaign({
        engagement_id: engagementId,
        run_id: runId,
        target_source_id: targetSourceId,
        harness_artifact_id: harnessArtifactId.trim(),
        engine: campaignEngine,
        budget,
        ...credentials,
      });
      clearStepUp();
      setCampaignNotice(`${t('fuzzCampaignQueued')} (${res.campaign_id})`);
      setSelectedCampaignId(res.campaign_id);
      setJob({label: t('fuzzCampaignQueued'), id: res.job_id});
      window.setTimeout(() => void loadCampaigns(), 1500);
    } catch (err) {
      if (step.capture(err)) {
        setPendingStepAction('campaign');
        setCampaignNotice(t('fuzzCampaignApprovalNote'));
      } else {
        setPendingStepAction('');
        const message = handleErr(err, t('requestFailed'));
        if (message) setCampaignError(message);
      }
    } finally {
      setBusy('');
    }
  }

  async function retryStepUp() {
    const credentials = step.credentials;
    if (pendingStepAction !== 'campaign' || !credentials.approval_id || !credentials.approval_hash) return;
    step.setRetrying(true);
    try {
      await submitCampaign(undefined, credentials);
    } finally {
      step.setRetrying(false);
    }
  }

  async function stopCampaign(id: string) {
    step.clearError();
    setCapError(null);
    setBusy(`stop-${id}`);
    try {
      await stopFuzzCampaign(id);
      toast({title: t('fuzzCampaignStopped'), tone: 'success'});
      await loadCampaigns();
    } catch (err) {
      const message = handleErr(err, t('requestFailed'));
      if (message) setError(message);
    } finally {
      setBusy('');
    }
  }

  async function minimize(crashId: string) {
    setCrashError('');
    step.clearError();
    setCapError(null);
    setBusy(`minimize-${crashId}`);
    try {
      const res = await minimizeFuzzCrash(crashId);
      setJob({label: t('fuzzCrashMinimizeQueued'), id: res.job_id});
      window.setTimeout(() => {
        if (selectedCampaignId) void loadCrashes(selectedCampaignId);
      }, 1500);
    } catch (err) {
      const message = handleErr(err, t('requestFailed'));
      if (message) setCrashError(message);
    } finally {
      setBusy('');
    }
  }

  async function convert(crash: FuzzCrash) {
    setConvertError('');
    setConvertNotice('');
    step.clearError();
    setCapError(null);
    if (!convertTitle.trim()) {
      setConvertError(t('fuzzCrashConvertTitle'));
      return;
    }
    const confidence = Number(convertConfidence);
    setBusy(`convert-${crash.id}`);
    try {
      const finding = await convertFuzzCrash(crash.id, {
        title: convertTitle.trim(),
        severity: convertSeverity,
        confidence: Number.isFinite(confidence) ? Math.min(1, Math.max(0, confidence)) : 0.8,
        run_id: runId || undefined,
      });
      const status = typeof finding.status === 'string' ? finding.status : 'candidate';
      setConvertNotice(`${t('fuzzCrashConvertQueued')} (${finding.id || ''} — ${status})`);
      setConvertCrashId('');
      setConvertTitle('');
      await loadCrashes(crash.campaign_id);
    } catch (err) {
      const message = handleErr(err, t('requestFailed'));
      if (message) setConvertError(message);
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
        idPrefix="research-fuzz-step-up"
      />
      <CapNotice error={capError} />
      {toolError ? <ToolUnavailableNotice message={toolError} /> : null}
      {job ? <JobNotice jobId={job.id} label={job.label} /> : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('fuzzHarnessTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('fuzzHarnessDescription')}</p>
          </CardHeader>
          <CardContent className="space-y-3">
            <form className="space-y-3" onSubmit={submitHarness}>
              <div className="space-y-1">
                <label htmlFor="research-fuzz-source" className="text-xs text-muted">
                  {t('fuzzSourceLabel')}
                </label>
                <Select
                  id="research-fuzz-source"
                  value={sourceId}
                  onChange={(event) => setSourceId(event.target.value)}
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
                  <label htmlFor="research-fuzz-entrypoint" className="text-xs text-muted">
                    {t('fuzzEntrypointLabel')}
                  </label>
                  <Input
                    id="research-fuzz-entrypoint"
                    value={entrypoint}
                    placeholder={t('fuzzEntrypointPlaceholder')}
                    onChange={(event) => setEntrypoint(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-fuzz-engine" className="text-xs text-muted">
                    {t('fuzzEngineLabel')}
                  </label>
                  <Select
                    id="research-fuzz-engine"
                    value={engine}
                    onChange={(event) => {
                      setEngine(event.target.value);
                      setCampaignEngine(event.target.value);
                    }}
                  >
                    {ENGINES.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </Select>
                </div>
              </div>
              {harnessError ? (
                <p role="alert" className="text-xs text-danger">
                  {harnessError}
                </p>
              ) : null}
              <Button type="submit" loading={busy === 'harness'}>
                {t('fuzzHarnessButton')}
              </Button>
            </form>
            {harness ? (
              <div className="space-y-1 rounded-none border border-border bg-surface-2 p-3 text-xs">
                <p>
                  {t('fuzzHarnessArtifact')}:{' '}
                  <span className="break-all font-mono">{harness.artifact_id}</span>
                </p>
                <p className="break-all">
                  {t('fuzzHarnessSha')}: <span className="font-mono">{harness.sha256}</span>
                </p>
                <p className="text-muted">
                  {harness.entrypoint} · {harness.engine} · {t('sourceFileCount')}: {harness.files?.length ?? 0}
                </p>
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('fuzzCampaignTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('fuzzCampaignDescription')}</p>
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={submitCampaign}>
              {!runId ? <p className="text-xs text-warning">{t('noRun')}</p> : null}
              <div className="space-y-1">
                <label htmlFor="research-fuzz-target" className="text-xs text-muted">
                  {t('fuzzSourceLabel')}
                </label>
                <Select
                  id="research-fuzz-target"
                  value={targetSourceId}
                  onChange={(event) => setTargetSourceId(event.target.value)}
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
                  <label htmlFor="research-fuzz-harness-id" className="text-xs text-muted">
                    {t('fuzzHarnessIdLabel')}
                  </label>
                  <Input
                    id="research-fuzz-harness-id"
                    value={harnessArtifactId}
                    onChange={(event) => setHarnessArtifactId(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-fuzz-campaign-engine" className="text-xs text-muted">
                    {t('fuzzEngineLabel')}
                  </label>
                  <Select
                    id="research-fuzz-campaign-engine"
                    value={campaignEngine}
                    onChange={(event) => setCampaignEngine(event.target.value)}
                  >
                    {ENGINES.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </Select>
                </div>
              </div>
              <fieldset className="space-y-2 rounded-none border border-border p-3">
                <legend className="px-1 text-xs font-semibold text-text">{t('fuzzBudgetTitle')}</legend>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  <label className="space-y-1 text-xs text-muted">
                    <span>{t('fuzzBudgetTime')}</span>
                    <Input
                      type="number"
                      min={1}
                      max={3600}
                      value={budgetTime}
                      onChange={(event) => setBudgetTime(event.target.value)}
                    />
                  </label>
                  <label className="space-y-1 text-xs text-muted">
                    <span>{t('fuzzBudgetCpus')}</span>
                    <Input
                      type="number"
                      min={1}
                      max={4}
                      value={budgetCpus}
                      onChange={(event) => setBudgetCpus(event.target.value)}
                    />
                  </label>
                  <label className="space-y-1 text-xs text-muted">
                    <span>{t('fuzzBudgetMemory')}</span>
                    <Input
                      type="number"
                      value={budgetMemory}
                      onChange={(event) => setBudgetMemory(event.target.value)}
                    />
                  </label>
                  <label className="space-y-1 text-xs text-muted">
                    <span>{t('fuzzBudgetCrashes')}</span>
                    <Input
                      type="number"
                      min={1}
                      max={100}
                      value={budgetCrashes}
                      onChange={(event) => setBudgetCrashes(event.target.value)}
                    />
                  </label>
                  <label className="space-y-1 text-xs text-muted">
                    <span>{t('fuzzBudgetInput')}</span>
                    <Input
                      type="number"
                      value={budgetInput}
                      onChange={(event) => setBudgetInput(event.target.value)}
                    />
                  </label>
                </div>
                <p className="break-all font-mono text-[11px] text-muted">
                  {clampedBudget.fuzz_time_seconds}s · {clampedBudget.cpus} CPU · {clampedBudget.memory_bytes}B ·{' '}
                  {clampedBudget.max_crashes} crashes · {clampedBudget.max_input_bytes}B
                </p>
              </fieldset>
              <p className="text-xs text-muted">{t('fuzzCampaignApprovalNote')}</p>
              {campaignError ? (
                <p role="alert" className="text-xs text-danger">
                  {campaignError}
                </p>
              ) : null}
              {campaignNotice ? (
                <p role="status" className="text-xs text-success">
                  {campaignNotice}
                </p>
              ) : null}
              <Button type="submit" loading={busy === 'campaign'}>
                {t('fuzzCampaignButton')}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2">
          <CardTitle as="h3">{t('fuzzCampaignsTitle')}</CardTitle>
          <Button size="sm" variant="ghost" onClick={() => void loadCampaigns()}>
            {t('refresh')}
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          {error ? (
            <ErrorState title={t('requestFailed')} message={error} onRetry={() => void loadCampaigns()} retryLabel={t('retry')} />
          ) : loading ? (
            <LoadingBlock label={t('loading')} />
          ) : campaigns.length === 0 ? (
            <EmptyState title={t('fuzzCampaignsEmpty')} />
          ) : (
            <div className="space-y-2">
              {campaigns.map((campaign) => (
                <div
                  key={campaign.id}
                  className={`rounded-none border p-3 text-xs ${
                    selectedCampaignId === campaign.id
                      ? 'border-primary bg-primary/5'
                      : 'border-border bg-surface-2'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <p className="break-all font-mono text-text">{campaign.id}</p>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-muted">
                        <StatusBadge status={campaign.status} />
                        <span>
                          {t('fuzzEngine')}: {campaign.engine}
                        </span>
                        <span className="break-all">
                          {t('fuzzSourceLabel')}: {campaign.target_source_id}
                        </span>
                      </div>
                      {campaign.budget_json ? (
                        <p className="mt-1 break-all font-mono text-[11px] text-muted">{campaign.budget_json}</p>
                      ) : null}
                      {campaign.error ? <p className="mt-1 break-words text-danger">{campaign.error}</p> : null}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => {
                          setSelectedCampaignId(campaign.id);
                          setCrashError('');
                          void loadCrashes(campaign.id);
                        }}
                      >
                        {t('fuzzCrashLoad')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        loading={busy === `stop-${campaign.id}`}
                        onClick={() => void stopCampaign(campaign.id)}
                      >
                        {t('fuzzCampaignStop')}
                      </Button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {selectedCampaignId ? (
        <Card>
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle as="h3">{t('fuzzCrashesTitle')}</CardTitle>
            <Button size="sm" variant="ghost" onClick={() => void loadCrashes(selectedCampaignId)}>
              {t('refresh')}
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {convertNotice ? (
              <p role="status" className="text-xs text-success">
                {convertNotice}
              </p>
            ) : null}
            {crashError ? (
              <ErrorState title={t('requestFailed')} message={crashError} onRetry={() => void loadCrashes(selectedCampaignId)} retryLabel={t('retry')} />
            ) : crashLoading ? (
              <LoadingBlock label={t('loading')} />
            ) : crashes.length === 0 ? (
              <EmptyState title={t('fuzzCrashesEmpty')} />
            ) : (
              <div className="space-y-2">
                {crashes.map((crash) => (
                  <div key={crash.id} className="rounded-none border border-border bg-surface-2 p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <p className="break-all font-mono text-text">{crash.id}</p>
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge status={crash.status} />
                          <span>
                            {t('fuzzCrashStackHash')}:{' '}
                            <span className="font-mono">{crash.stack_hash}</span>
                          </span>
                          {crash.finding_id ? (
                            <Badge tone="warning">
                              {t('fuzzCrashConvertQueued')} {crash.finding_id}
                            </Badge>
                          ) : null}
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={busy === `minimize-${crash.id}`}
                          onClick={() => void minimize(crash.id)}
                        >
                          {t('fuzzCrashMinimize')}
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            setConvertCrashId(convertCrashId === crash.id ? '' : crash.id);
                            setConvertError('');
                            setConvertNotice('');
                          }}
                        >
                          {t('fuzzCrashConvertButton')}
                        </Button>
                      </div>
                    </div>
                    {crash.triage_json ? (
                      <div className="mt-2">
                        <ResearchPre title={t('fuzzCrashTriage')}>{crash.triage_json}</ResearchPre>
                      </div>
                    ) : null}
                    {crash.minimized_input_artifact_id ? (
                      <p className="mt-1 break-all text-muted">
                        {t('fuzzCrashMinInput')}: <span className="font-mono">{crash.minimized_input_artifact_id}</span>
                      </p>
                    ) : null}
                    {convertCrashId === crash.id ? (
                      <form
                        className="mt-3 space-y-2 rounded-none border border-border p-3"
                        onSubmit={(event) => {
                          event.preventDefault();
                          void convert(crash);
                        }}
                      >
                        <p className="font-semibold text-text">{t('fuzzCrashConvertTitle')}</p>
                        <p className="text-muted">{t('fuzzCrashConvertNote')}</p>
                        <div className="grid gap-2 sm:grid-cols-3">
                          <div className="space-y-1 sm:col-span-2">
                            <label htmlFor={`convert-title-${crash.id}`} className="text-muted">
                              {t('fuzzCrashConvertTitlePlaceholder')}
                            </label>
                            <Input
                              id={`convert-title-${crash.id}`}
                              value={convertTitle}
                              placeholder={t('fuzzCrashConvertTitlePlaceholder')}
                              onChange={(event) => setConvertTitle(event.target.value)}
                            />
                          </div>
                          <div className="space-y-1">
                            <label htmlFor={`convert-severity-${crash.id}`} className="text-muted">
                              {t('fuzzCrashSeverityLabel')}
                            </label>
                            <Select
                              id={`convert-severity-${crash.id}`}
                              value={convertSeverity}
                              onChange={(event) => setConvertSeverity(event.target.value)}
                            >
                              {SEVERITIES.map((sev) => (
                                <option key={sev} value={sev}>
                                  {sev}
                                </option>
                              ))}
                            </Select>
                          </div>
                          <div className="space-y-1">
                            <label htmlFor={`convert-confidence-${crash.id}`} className="text-muted">
                              {t('fuzzCrashConfidenceLabel')}
                            </label>
                            <Input
                              id={`convert-confidence-${crash.id}`}
                              value={convertConfidence}
                              onChange={(event) => setConvertConfidence(event.target.value)}
                            />
                          </div>
                        </div>
                        {convertError ? (
                          <p role="alert" className="text-danger">
                            {convertError}
                          </p>
                        ) : null}
                        {convertNotice ? (
                          <p role="status" className="text-success">
                            {convertNotice}
                          </p>
                        ) : null}
                        <Button type="submit" size="sm" loading={busy === `convert-${crash.id}`}>
                          {t('fuzzCrashConvertButton')}
                        </Button>
                      </form>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
