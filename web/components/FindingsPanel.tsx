'use client';

import {useCallback, useEffect, useMemo, useState} from 'react';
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
  Select,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';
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
  buildResearchCveCandidate,
  getResearchCveCandidate,
  listCaseItems,
  listFindingEvidence,
  listRunFindings,
  listSourceFindings,
  listSources,
  verifyResearchFinding,
} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  CaseItem,
  Evidence,
  Finding,
  SourceFinding,
} from '@/lib/types';

type SourceFindingRow = SourceFinding & {assetUri?: string};

function errCode(err: unknown): string {
  return err instanceof ApiError ? err.code : '';
}

function parseObject(raw: unknown): Record<string, unknown> {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, unknown>;
  if (typeof raw !== 'string' || raw.trim() === '') return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function hypothesisLocation(item: CaseItem): string {
  const content = parseObject(item.content_json);
  const file = typeof content.path === 'string' ? content.path : typeof content.file === 'string' ? content.file : '';
  const line = typeof content.line === 'number' ? content.line : undefined;
  if (file && typeof line === 'number') return `${file}:${line}`;
  if (file) return file;
  return '—';
}

export default function FindingsPanel({
  engagementId,
  runId,
}: {
  engagementId: string;
  runId: string;
}) {
  const t = useTranslations('Research');
  const {token, ready} = useToken();

  const [findings, setFindings] = useState<Finding[]>([]);
  const [hypotheses, setHypotheses] = useState<CaseItem[]>([]);
  const [sourceFindings, setSourceFindings] = useState<SourceFindingRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [selectedFindingId, setSelectedFindingId] = useState('');
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState('');

  const [verifyMode, setVerifyMode] = useState<'lab_replica' | 'live_target'>('lab_replica');
  const [requireMinimized, setRequireMinimized] = useState(false);
  const step = useResearchStepUp();
  const [pendingVerify, setPendingVerify] = useState<Finding | null>(null);
  const [capError, setCapError] = useState<unknown>(null);
  const [toolError, setToolError] = useState('');
  const [job, setJob] = useState<{label: string; id: string} | null>(null);
  const [busy, setBusy] = useState('');
  const [actionNotice, setActionNotice] = useState('');
  const [candidate, setCandidate] = useState<Record<string, unknown> | null>(null);
  const [candidateNotice, setCandidateNotice] = useState('');

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) return;
      setLoading(true);
      try {
        const [runFindings, cases, sources] = await Promise.all([
          runId ? listRunFindings(runId, {signal}) : Promise.resolve([]),
          runId ? listCaseItems(runId, {signal}) : Promise.resolve([]),
          engagementId
            ? listSources({engagement_id: engagementId}, {signal})
            : Promise.resolve([]),
        ]);
        if (signal?.aborted) return;
        const caseList = Array.isArray(cases) ? cases : [];
        setFindings(Array.isArray(runFindings) ? runFindings : []);
        setHypotheses(caseList.filter((item) => item.kind === 'hypothesis'));
        const sourceRows: SourceFindingRow[] = [];
        const limited = (Array.isArray(sources) ? sources : []).slice(0, 10);
        const resultGroups = await Promise.all(
          limited.map(async (asset) => {
            try {
              const list = await listSourceFindings(asset.id, {signal});
              return (Array.isArray(list) ? list : []).map((item) => ({
                ...item,
                assetUri: asset.uri,
              }));
            } catch {
              return [];
            }
          }),
        );
        if (signal?.aborted) return;
        for (const group of resultGroups) sourceRows.push(...group);
        setSourceFindings(sourceRows);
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
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, token, load]);

  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedFindingId) ?? null,
    [findings, selectedFindingId],
  );

  const selectedMetadata = useMemo(
    () => parseObject(selectedFinding?.metadata_json),
    [selectedFinding],
  );

  function clearStepUp() {
    step.clear();
    setPendingVerify(null);
  }

  function handleErr(err: unknown, verifyFinding?: Finding): string {
    setCapError(null);
    setToolError('');
    if (step.capture(err)) {
      if (verifyFinding) setPendingVerify(verifyFinding);
      return '';
    }
    if (verifyFinding) setPendingVerify(null);
    const code = errCode(err);
    if (code === 'cap_reached') {
      setCapError(err);
      return '';
    }
    if (code === 'tool_unavailable') {
      setToolError(errorMessage(err));
      return '';
    }
    return errorMessage(err);
  }

  async function loadEvidence(findingId: string) {
    setSelectedFindingId(findingId);
    setEvidence([]);
    setEvidenceError('');
    setCandidate(null);
    setCandidateNotice('');
    setActionNotice('');
    step.clearError();
    setCapError(null);
    setToolError('');
    setEvidenceLoading(true);
    try {
      const list = await listFindingEvidence(findingId);
      setEvidence(Array.isArray(list) ? list : []);
    } catch (err) {
      setEvidenceError(errorMessage(err));
    } finally {
      setEvidenceLoading(false);
    }
  }

  async function requestVerify(
    finding: Finding,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    setActionNotice('');
    step.clearError();
    setCapError(null);
    setToolError('');
    setBusy(`verify-${finding.id}`);
    try {
      const res = await verifyResearchFinding(finding.id, {
        mode: verifyMode,
        require_minimized: requireMinimized,
        ...credentials,
      });
      clearStepUp();
      setActionNotice(`${t('verifyQueued')} (${res.job_id})`);
      setJob({label: t('verifyQueued'), id: res.job_id});
    } catch (err) {
      const message = handleErr(err, finding);
      if (message) setActionNotice(message);
    } finally {
      setBusy('');
    }
  }

  async function retryStepUp() {
    const credentials = step.credentials;
    if (!pendingVerify || !credentials.approval_id || !credentials.approval_hash) return;
    step.setRetrying(true);
    try {
      await requestVerify(pendingVerify, credentials);
    } finally {
      step.setRetrying(false);
    }
  }

  async function loadCandidate(finding: Finding) {
    setCandidateNotice('');
    setCandidate(null);
    step.clearError();
    setCapError(null);
    setBusy(`candidate-load-${finding.id}`);
    try {
      const report = await getResearchCveCandidate(finding.id);
      setCandidate(report && typeof report === 'object' ? report : {});
    } catch (err) {
      if (errCode(err) === 'not_found') setCandidateNotice(t('cveCandidateEmpty'));
      else setCandidateNotice(errorMessage(err));
    } finally {
      setBusy('');
    }
  }

  async function buildCandidate(finding: Finding) {
    setCandidateNotice('');
    step.clearError();
    setCapError(null);
    setBusy(`candidate-build-${finding.id}`);
    try {
      const res = await buildResearchCveCandidate(finding.id);
      setCandidateNotice(`${t('cveCandidateQueued')} (${res.job_id})`);
      setJob({label: t('cveCandidateQueued'), id: res.job_id});
    } catch (err) {
      const message = handleErr(err);
      if (message) setCandidateNotice(message);
    } finally {
      setBusy('');
    }
  }

  if (!ready) return <LoadingBlock label={t('loading')} />;
  if (!token) {
    return <ErrorState title={t('authRequiredTitle')} message={t('authRequiredDescription')} />;
  }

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
        idPrefix="research-finding-step-up"
      />
      <CapNotice error={capError} />
      {toolError ? <ToolUnavailableNotice message={toolError} /> : null}
      {job ? <JobNotice jobId={job.id} label={job.label} /> : null}
      {error ? (
        <ErrorState title={t('requestFailed')} message={error} onRetry={() => void load()} retryLabel={t('retry')} />
      ) : null}

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2">
          <CardTitle as="h3">{t('findingsTitle')}</CardTitle>
          <Button size="sm" variant="ghost" onClick={() => void load()}>
            {t('refresh')}
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          {!runId ? <p className="text-xs text-warning">{t('findingsSelectRun')}</p> : null}
          {loading ? (
            <LoadingBlock label={t('loading')} />
          ) : findings.length === 0 ? (
            <EmptyState title={t('findingsEmpty')} description={t('verifyCandidateNote')} />
          ) : (
            <div className="space-y-2">
              {findings.map((finding) => (
                <div
                  key={finding.id}
                  className={`rounded-none border p-3 text-xs ${
                    selectedFindingId === finding.id
                      ? 'border-primary bg-primary/5'
                      : 'border-border bg-surface-2'
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <p className="font-semibold text-text">{finding.title}</p>
                      <div className="flex flex-wrap items-center gap-2 text-muted">
                        <StatusBadge status={finding.status} />
                        <Badge tone="warning">{finding.severity}</Badge>
                        <span>
                          {t('findingsPolicy')}:{' '}
                          {finding.verification_policy === 'research_repro'
                            ? t('policyResearchRepro')
                            : t('policyStandard')}
                        </span>
                        <span>
                          {t('findingConfidence')}: {finding.confidence}
                        </span>
                      </div>
                      {finding.summary ? (
                        <p className="break-words text-muted">{finding.summary}</p>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        loading={evidenceLoading && selectedFindingId === finding.id}
                        onClick={() => void loadEvidence(finding.id)}
                      >
                        {t('findingsLoadEvidence')}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        loading={busy === `candidate-load-${finding.id}`}
                        onClick={() => void loadCandidate(finding)}
                      >
                        {t('cveCandidateLoad')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        loading={busy === `candidate-build-${finding.id}`}
                        onClick={() => void buildCandidate(finding)}
                      >
                        {t('cveCandidateBuild')}
                      </Button>
                    </div>
                  </div>
                  {selectedFindingId === finding.id ? (
                    <div className="mt-3 space-y-3">
                      <div className="rounded-none border border-border bg-surface p-3">
                        <p className="text-xs font-semibold text-text">{t('verifyTitle')}</p>
                        <p className="mt-1 text-xs text-muted">{t('verifyCandidateNote')}</p>
                        <div className="mt-2 flex flex-wrap items-end gap-3">
                          <div className="min-w-64 space-y-1">
                            <label htmlFor={`verify-mode-${finding.id}`} className="text-xs text-muted">
                              {t('verifyModeLabel')}
                            </label>
                            <Select
                              id={`verify-mode-${finding.id}`}
                              value={verifyMode}
                              onChange={(event) =>
                                setVerifyMode(
                                  event.target.value === 'live_target' ? 'live_target' : 'lab_replica',
                                )
                              }
                            >
                              <option value="lab_replica">{t('verifyModeLab')}</option>
                              <option value="live_target">{t('verifyModeLive')}</option>
                            </Select>
                          </div>
                          <label className="flex items-center gap-2 text-xs text-text">
                            <input
                              type="checkbox"
                              checked={requireMinimized}
                              onChange={(event) => setRequireMinimized(event.target.checked)}
                            />
                            {t('verifyRequireMinimized')}
                          </label>
                          <Button
                            size="sm"
                            loading={busy === `verify-${finding.id}`}
                            onClick={() => void requestVerify(finding)}
                          >
                            {t('verifyButton')}
                          </Button>
                        </div>
                        {actionNotice ? (
                          <p role="status" className="mt-2 text-xs text-success">
                            {actionNotice}
                          </p>
                        ) : null}
                      </div>

                      <div className="space-y-2">
                        <p className="text-xs font-semibold text-text">{t('findingsEvidence')}</p>
                        {evidenceError ? (
                          <p role="alert" className="text-xs text-danger">
                            {evidenceError}
                          </p>
                        ) : evidenceLoading ? (
                          <LoadingBlock label={t('loading')} />
                        ) : evidence.length === 0 ? (
                          <p className="text-xs text-muted">{t('findingsEvidenceEmpty')}</p>
                        ) : (
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead>{t('findingsEvidenceTitle')}</TableHead>
                                <TableHead>{t('findingsEvidenceCitation')}</TableHead>
                                <TableHead>{t('findingsEvidenceTrust')}</TableHead>
                                <TableHead>{t('findingsEvidenceArtifact')}</TableHead>
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {evidence.map((ev) => (
                                <TableRow key={ev.id}>
                                  <TableCell className="break-words text-xs">{ev.title}</TableCell>
                                  <TableCell className="break-all font-mono text-xs">{ev.citation}</TableCell>
                                  <TableCell>
                                    <Badge tone={ev.trust === 'verified' ? 'success' : ev.trust === 'derived' ? 'info' : 'warning'}>
                                      {ev.trust}
                                    </Badge>
                                  </TableCell>
                                  <TableCell className="break-all font-mono text-xs">{ev.artifact_id || t('na')}</TableCell>
                                </TableRow>
                              ))}
                            </TableBody>
                          </Table>
                        )}
                      </div>

                      <div className="space-y-2 rounded-none border border-border bg-surface p-3">
                        <p className="text-xs font-semibold text-text">{t('cveCandidateTitle')}</p>
                        <p className="text-xs text-muted">{t('cveCandidateNoSubmission')}</p>
                        {selectedMetadata.root_cause ? (
                          <p className="text-xs text-muted">
                            {t('cveCandidateRootCause')}: {String(selectedMetadata.root_cause)}
                          </p>
                        ) : null}
                        {candidateNotice ? (
                          <p role="status" className="text-xs text-muted">
                            {candidateNotice}
                          </p>
                        ) : null}
                        {candidate ? (
                          <ResearchPre title={t('cveCandidateTitle')}>
                            {JSON.stringify(candidate, null, 2)}
                          </ResearchPre>
                        ) : null}
                      </div>
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('hypothesesTitle')}</CardTitle>
          </CardHeader>
          <CardContent>
            {hypotheses.length === 0 ? (
              <EmptyState title={t('hypothesesEmpty')} />
            ) : (
              <div className="space-y-2">
                {hypotheses.map((item) => (
                  <div key={item.id} className="rounded-none border border-border bg-surface-2 p-3 text-xs">
                    <p className="font-semibold text-text">{item.title}</p>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-muted">
                      <Badge tone="warning">{t('candidateOnly')}</Badge>
                      <span>{hypothesisLocation(item)}</span>
                      <span>
                        {t('hypothesisTrust')}:{' '}
                        {item.trust === 'verified'
                          ? t('trustVerified')
                          : item.trust === 'derived'
                            ? t('trustDerived')
                            : t('trustUntrusted')}
                      </span>
                    </div>
                    <p className="mt-1 break-words text-muted">
                      {typeof item.content_json === 'string'
                        ? item.content_json
                        : JSON.stringify(item.content_json)}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('sourceFindingsTitle')}</CardTitle>
          </CardHeader>
          <CardContent>
            {sourceFindings.length === 0 ? (
              <EmptyState title={t('sourceFindingsEmpty')} />
            ) : (
              <div className="space-y-2">
                {sourceFindings.map((finding) => (
                  <div key={finding.id} className="rounded-none border border-border bg-surface-2 p-3 text-xs">
                    <p className="font-semibold text-text">{finding.title}</p>
                    <p className="mt-1 break-all font-mono text-muted">
                      {finding.path}:{finding.line}
                    </p>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-muted">
                      <Badge tone="warning">{t('candidateOnly')}</Badge>
                      <span>{finding.kind}</span>
                      <span>{finding.severity}</span>
                      <span>{finding.status}</span>
                    </div>
                    <p className="mt-1 break-words text-muted">{finding.description}</p>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
