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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Textarea,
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
  importResearchPatch,
  listResearchPatches,
  listSources,
  refreshResearchPatches,
  requestSourcePatchVariants,
} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  ResearchPatch,
  SourceAsset,
  SourcePatchVariantResult,
} from '@/lib/types';

function errorKind(err: unknown): 'step_up' | 'cap' | 'tool' | 'other' {
  if (err instanceof ApiError) {
    if (err.code === 'step_up_required') return 'step_up';
    if (err.code === 'cap_reached') return 'cap';
    if (err.code === 'tool_unavailable') return 'tool';
  }
  return 'other';
}

export default function PatchesPanel({engagementId}: {engagementId: string}) {
  const t = useTranslations('Research');
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [patches, setPatches] = useState<ResearchPatch[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const step = useResearchStepUp();
  const [pendingStepAction, setPendingStepAction] = useState<'import' | 'variant' | ''>('');
  const [capError, setCapError] = useState<unknown>(null);
  const [toolError, setToolError] = useState('');
  const [job, setJob] = useState<{label: string; id: string} | null>(null);
  const [busy, setBusy] = useState('');

  const [query, setQuery] = useState('');
  const [cveFilter, setCveFilter] = useState('');
  const [sources, setSources] = useState<SourceAsset[]>([]);

  const [importCve, setImportCve] = useState('');
  const [importTitle, setImportTitle] = useState('');
  const [importSource, setImportSource] = useState('');
  const [importRepo, setImportRepo] = useState('');
  const [importLicense, setImportLicense] = useState('');
  const [importLicenseNote, setImportLicenseNote] = useState('');
  const [importProvenance, setImportProvenance] = useState('');
  const [importDiff, setImportDiff] = useState('');
  const [importError, setImportError] = useState('');
  const [importNotice, setImportNotice] = useState('');

  const [patchId, setPatchId] = useState('');
  const [sourceId, setSourceId] = useState('');
  const [variantResult, setVariantResult] = useState<SourcePatchVariantResult | null>(null);
  const [variantError, setVariantError] = useState('');

  const loadPatches = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) return;
      setLoading(true);
      try {
        const list = await listResearchPatches(
          {
            query: query.trim() || undefined,
            cve_id: cveFilter.trim() || undefined,
            limit: 50,
          },
          {signal},
        );
        if (signal?.aborted) return;
        setPatches(Array.isArray(list) ? list : []);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [cveFilter, query, token],
  );

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    void loadPatches(controller.signal);
    return () => controller.abort();
  }, [ready, token, loadPatches, retryTick]);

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

  const selectedPatch = useMemo(
    () => patches.find((patch) => patch.id === patchId) ?? patches[0] ?? null,
    [patches, patchId],
  );

  const handleErr = useCallback(
    (err: unknown, fallback: string, action?: 'import' | 'variant') => {
      setCapError(null);
      setToolError('');
      if (step.capture(err)) {
        if (action) setPendingStepAction(action);
        return '';
      }
      setPendingStepAction('');
      const kind = errorKind(err);
      if (kind === 'cap') setCapError(err);
      else if (kind === 'tool') setToolError(errorMessage(err));
      else return errorMessage(err) || fallback;
      return '';
    },
    [step.capture],
  );

  function clearStepUp() {
    step.clear();
    setPendingStepAction('');
  }

  async function searchPatches(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await loadPatches();
  }

  async function refreshPatches() {
    setError('');
    step.clearError();
    setCapError(null);
    setToolError('');
    setJob(null);
    setBusy('refresh');
    try {
      const res = await refreshResearchPatches();
      setJob({label: t('patchRefreshQueued'), id: res.job_id});
      window.setTimeout(() => void loadPatches(), 1500);
    } catch (err) {
      const message = handleErr(err, t('requestFailed'));
      if (message) setError(message);
    } finally {
      setBusy('');
    }
  }

  async function submitImport(
    event?: FormEvent<HTMLFormElement>,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    event?.preventDefault();
    setImportError('');
    setImportNotice('');
    step.clearError();
    setCapError(null);
    if (
      !importCve.trim() ||
      !importTitle.trim() ||
      !importLicense.trim() ||
      !importProvenance.trim() ||
      !importDiff.trim()
    ) {
      setImportError(t('patchImportRequired'));
      return;
    }
    setBusy('import');
    try {
      await importResearchPatch({
        engagement_id: engagementId || undefined,
        cve_id: importCve.trim(),
        title: importTitle.trim(),
        source: importSource.trim() || undefined,
        repo_url: importRepo.trim() || undefined,
        license: importLicense.trim(),
        license_note: importLicenseNote.trim() || undefined,
        provenance: importProvenance.trim(),
        diff: importDiff,
        ...credentials,
      });
      clearStepUp();
      setImportNotice(t('patchImportSuccess'));
      setImportCve('');
      setImportTitle('');
      setImportSource('');
      setImportRepo('');
      setImportLicense('');
      setImportLicenseNote('');
      setImportProvenance('');
      setImportDiff('');
      toast({title: t('patchImportSuccess'), tone: 'success'});
      await loadPatches();
    } catch (err) {
      const message = handleErr(err, t('patchImportError'), 'import');
      setImportError(message ? `${t('patchImportError')} ${message}` : '');
    } finally {
      setBusy('');
    }
  }

  async function runVariants(
    event?: FormEvent<HTMLFormElement>,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    event?.preventDefault();
    setVariantError('');
    step.clearError();
    setCapError(null);
    if (!selectedPatch) {
      setVariantError(t('variantNoPatch'));
      return;
    }
    if (!sourceId) {
      setVariantError(t('variantNoSource'));
      return;
    }
    setBusy('variant');
    setVariantResult(null);
    try {
      const result = await requestSourcePatchVariants(sourceId, {
        patch_id: selectedPatch.id,
        source_asset_ids: [sourceId],
        ...credentials,
      });
      clearStepUp();
      setVariantResult(result);
    } catch (err) {
      const message = handleErr(err, t('requestFailed'), 'variant');
      setVariantError(message ? `${t('requestFailed')} ${message}` : '');
    } finally {
      setBusy('');
    }
  }

  async function retryStepUp() {
    const credentials = step.credentials;
    if (!pendingStepAction || !credentials.approval_id || !credentials.approval_hash) return;
    step.setRetrying(true);
    try {
      if (pendingStepAction === 'import') await submitImport(undefined, credentials);
      else if (pendingStepAction === 'variant') await runVariants(undefined, credentials);
    } finally {
      step.setRetrying(false);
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
        idPrefix="research-patch-step-up"
      />
      <CapNotice error={capError} />
      {toolError ? <ToolUnavailableNotice message={toolError} /> : null}
      {job ? <JobNotice jobId={job.id} label={job.label} /> : null}
      {error ? (
        <ErrorState
          title={t('requestFailed')}
          message={error}
          onRetry={() => setRetryTick((tick) => tick + 1)}
          retryLabel={t('retry')}
        />
      ) : null}

      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle as="h3">{t('patchesTitle')}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="ghost" onClick={() => setRetryTick((tick) => tick + 1)}>
              {t('refresh')}
            </Button>
            <Button size="sm" variant="secondary" loading={busy === 'refresh'} onClick={refreshPatches}>
              {t('patchRefreshButton')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <form className="flex flex-wrap items-end gap-2" onSubmit={searchPatches}>
            <div className="min-w-56 flex-1 space-y-1">
              <label htmlFor="research-patch-query" className="text-xs text-muted">
                {t('patchesSearchLabel')}
              </label>
              <Input
                id="research-patch-query"
                value={query}
                placeholder={t('patchesSearchPlaceholder')}
                onChange={(event) => setQuery(event.target.value)}
              />
            </div>
            <div className="w-40 space-y-1">
              <label htmlFor="research-patch-cve" className="text-xs text-muted">
                {t('patchCveId')}
              </label>
              <Input
                id="research-patch-cve"
                value={cveFilter}
                placeholder="CVE-2026-..."
                onChange={(event) => setCveFilter(event.target.value)}
              />
            </div>
            <Button type="submit" variant="secondary">
              {t('patchesSearchButton')}
            </Button>
          </form>
          {loading ? (
            <LoadingBlock label={t('loading')} />
          ) : patches.length === 0 ? (
            <EmptyState title={t('patchesEmpty')} />
          ) : (
            <div className="space-y-2">
              {patches.map((patch) => (
                <div
                  key={patch.id}
                  className={`rounded-none border p-3 text-xs ${
                    selectedPatch?.id === patch.id
                      ? 'border-primary bg-primary/5'
                      : 'border-border bg-surface-2'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="font-semibold text-text">
                      {patch.cve_id || t('na')} — {patch.title}
                    </p>
                    <div className="flex items-center gap-2">
                      <Badge tone="info">
                        {patch.trust === 'verified'
                          ? t('trustVerified')
                          : patch.trust === 'curated'
                            ? t('trustCurated')
                            : t('trustUntrusted')}
                      </Badge>
                      <Button
                        size="sm"
                        variant={selectedPatch?.id === patch.id ? 'primary' : 'secondary'}
                        onClick={() => {
                          setPatchId(patch.id);
                          setVariantResult(null);
                        }}
                      >
                        {t('selectSource')}
                      </Button>
                    </div>
                  </div>
                  <dl className="mt-2 grid gap-1 sm:grid-cols-2">
                    <div>
                      <dt className="text-muted">{t('patchSource')}</dt>
                      <dd className="break-words text-text">{patch.source || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('patchLicense')}</dt>
                      <dd className="text-text">{patch.license || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('patchRepo')}</dt>
                      <dd className="break-all font-mono text-text">{patch.repo_url || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('patchDiffSha')}</dt>
                      <dd className="break-all font-mono text-text">{patch.diff_sha256}</dd>
                    </div>
                  </dl>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('variantTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('variantDescription')}</p>
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={runVariants}>
              <div className="space-y-1">
                <label htmlFor="research-variant-source" className="text-xs text-muted">
                  {t('variantSourceLabel')}
                </label>
                <Select
                  id="research-variant-source"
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
              <p className="text-xs text-muted">
                {t('variantPatchLabel')}: {selectedPatch ? `${selectedPatch.cve_id || selectedPatch.id} — ${selectedPatch.title}` : t('none')}
              </p>
              {variantError ? (
                <p role="alert" className="text-xs text-danger">
                  {variantError}
                </p>
              ) : null}
              <Button type="submit" loading={busy === 'variant'}>
                {t('variantRunButton')}
              </Button>
              <p className="text-xs text-muted">{t('variantCandidateNote')}</p>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('patchImportTitle')}</CardTitle>
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={submitImport}>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="research-import-cve" className="text-xs text-muted">
                    {t('patchImportCve')} <span>({t('required')})</span>
                  </label>
                  <Input
                    id="research-import-cve"
                    value={importCve}
                    placeholder="CVE-2026-1234"
                    onChange={(event) => setImportCve(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-import-license" className="text-xs text-muted">
                    {t('patchImportLicense')} <span>({t('required')})</span>
                  </label>
                  <Input
                    id="research-import-license"
                    value={importLicense}
                    placeholder={t('licensePlaceholder')}
                    onChange={(event) => setImportLicense(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-import-license-note" className="text-xs text-muted">
                    {t('patchImportLicenseNote')}
                  </label>
                  <Input
                    id="research-import-license-note"
                    value={importLicenseNote}
                    placeholder={t('licensePlaceholder')}
                    onChange={(event) => setImportLicenseNote(event.target.value)}
                  />
                </div>
              </div>
              <div className="space-y-1">
                <label htmlFor="research-import-title" className="text-xs text-muted">
                  {t('patchImportTitleLabel')} <span>({t('required')})</span>
                </label>
                <Input
                  id="research-import-title"
                  value={importTitle}
                  onChange={(event) => setImportTitle(event.target.value)}
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="research-import-source" className="text-xs text-muted">
                    {t('patchImportSourceLabel')}
                  </label>
                  <Input
                    id="research-import-source"
                    value={importSource}
                    onChange={(event) => setImportSource(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-import-repo" className="text-xs text-muted">
                    {t('patchImportRepo')}
                  </label>
                  <Input
                    id="research-import-repo"
                    value={importRepo}
                    placeholder="https://..."
                    onChange={(event) => setImportRepo(event.target.value)}
                  />
                </div>
              </div>
              <div className="space-y-1">
                <label htmlFor="research-import-provenance" className="text-xs text-muted">
                  {t('patchImportProvenance')} <span>({t('required')})</span>
                </label>
                <Textarea
                  id="research-import-provenance"
                  value={importProvenance}
                  onChange={(event) => setImportProvenance(event.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="research-import-diff" className="text-xs text-muted">
                  {t('patchImportDiff')} <span>({t('required')})</span>
                </label>
                <Textarea
                  id="research-import-diff"
                  value={importDiff}
                  onChange={(event) => setImportDiff(event.target.value)}
                />
              </div>
              {importError ? (
                <p role="alert" className="text-xs text-danger">
                  {importError}
                </p>
              ) : null}
              {importNotice ? (
                <p role="status" className="text-xs text-success">
                  {importNotice}
                </p>
              ) : null}
              <Button type="submit" variant="secondary" loading={busy === 'import'}>
                {t('patchImportButton')}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      {variantResult ? (
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('variantHits')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-xs text-muted">{t('variantCandidateNote')}</p>
            {variantResult.hits.length === 0 ? (
              <p className="text-xs text-muted">{t('variantNoHits')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('findingPath')}</TableHead>
                    <TableHead>{t('findingLine')}</TableHead>
                    <TableHead>{t('findingConfidence')}</TableHead>
                    <TableHead>{t('variantReason')}</TableHead>
                    <TableHead>{t('findingsVerification')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {variantResult.hits.map((hit, idx) => (
                    <TableRow key={`${hit.source_asset_id}-${hit.file_path}-${hit.line}-${idx}`}>
                      <TableCell className="break-all font-mono text-xs">{hit.file_path}</TableCell>
                      <TableCell className="font-mono text-xs">{hit.line}</TableCell>
                      <TableCell>{hit.confidence}</TableCell>
                      <TableCell className="break-words text-xs">{hit.reason}</TableCell>
                      <TableCell>
                        <StatusBadge status="candidate" />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            {variantResult.hypotheses && variantResult.hypotheses.length > 0 ? (
              <p className="text-xs text-muted">
                {t('variantHypotheses')}: {variantResult.hypotheses.length}
              </p>
            ) : null}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
