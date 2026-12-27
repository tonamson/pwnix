'use client';

import {useCallback, useEffect, useMemo, useRef, useState, type FormEvent} from 'react';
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
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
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
  buildSource,
  getSource,
  getSourceFileContent,
  indexSource,
  listSourceDeps,
  listSourceEdges,
  listSourceFiles,
  listSourceFindings,
  listSourceRoutes,
  listSourceSinks,
  listSourceSymbols,
  listSources,
  registerSourceRepo,
  runSourceStaticScan,
  searchSource,
  uploadSourceArchive,
} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  SourceAsset,
  SourceDep,
  SourceEdge,
  SourceFileContent,
  SourceFileRecord,
  SourceFinding,
  SourceRoute,
  SourceSearchHit,
  SourceSink,
  SourceSymbol,
} from '@/lib/types';

const BUILD_PROFILES = ['go_build', 'go_test', 'c_compile', 'python_compile'];
const ANALYZERS = ['builtin', 'semgrep', 'codeql', 'all'];

type Counts = Record<string, {file_count?: number; finding_count?: number; language?: string}>;

function parseMetadata(raw: unknown): Record<string, unknown> {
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

function sourceLanguage(asset: SourceAsset, meta: Record<string, unknown>): string {
  const build = meta.build;
  if (build && typeof build === 'object' && !Array.isArray(build)) {
    const language = (build as {language?: unknown}).language;
    if (typeof language === 'string' && language.trim() !== '') return language;
  }
  return '';
}

function errorKind(err: unknown): 'step_up' | 'cap' | 'tool' | 'other' {
  if (err instanceof ApiError) {
    if (err.code === 'step_up_required') return 'step_up';
    if (err.code === 'cap_reached') return 'cap';
    if (err.code === 'tool_unavailable') return 'tool';
  }
  return 'other';
}

export default function SourcePanel({
  engagementId,
}: {
  engagementId: string;
}) {
  const t = useTranslations('Research');
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [sources, setSources] = useState<SourceAsset[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const step = useResearchStepUp();
  const [pendingStepAction, setPendingStepAction] = useState<'build' | 'static' | ''>('');
  const [capError, setCapError] = useState<unknown>(null);
  const [toolUnavailable, setToolUnavailable] = useState('');
  const [buildUnavailable, setBuildUnavailable] = useState(false);
  const [job, setJob] = useState<{label: string; id: string} | null>(null);
  const [busy, setBusy] = useState('');

  const [archiveFile, setArchiveFile] = useState<File | null>(null);
  const [license, setLicense] = useState('');
  const [authNote, setAuthNote] = useState('');
  const [attestation, setAttestation] = useState(false);
  const [uploadError, setUploadError] = useState('');
  const [uploadNotice, setUploadNotice] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [repoLicense, setRepoLicense] = useState('');
  const [repoAuthNote, setRepoAuthNote] = useState('');
  const [repoError, setRepoError] = useState('');
  const [repoNotice, setRepoNotice] = useState('');

  const [selectedId, setSelectedId] = useState('');
  const [files, setFiles] = useState<SourceFileRecord[]>([]);
  const [selectedFileId, setSelectedFileId] = useState('');
  const [content, setContent] = useState<SourceFileContent | null>(null);
  const [contentLoading, setContentLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [hits, setHits] = useState<SourceSearchHit[]>([]);
  const [searchError, setSearchError] = useState('');
  const [searching, setSearching] = useState(false);
  const [symbols, setSymbols] = useState<SourceSymbol[]>([]);
  const [routes, setRoutes] = useState<SourceRoute[]>([]);
  const [sinks, setSinks] = useState<SourceSink[]>([]);
  const [deps, setDeps] = useState<SourceDep[]>([]);
  const [edges, setEdges] = useState<SourceEdge[]>([]);
  const [findings, setFindings] = useState<SourceFinding[]>([]);
  const [browserTab, setBrowserTab] = useState('symbols');
  const [buildProfile, setBuildProfile] = useState('go_build');
  const [analyzer, setAnalyzer] = useState('builtin');
  const [createHypotheses, setCreateHypotheses] = useState(true);
  const [pollTimers, setPollTimers] = useState<number[]>([]);

  const clearPoll = useCallback(() => {
    setPollTimers((timers) => {
      for (const id of timers) window.clearTimeout(id);
      return [];
    });
  }, []);

  useEffect(() => () => clearPoll(), [clearPoll]);

  const addPoll = useCallback((fn: () => void, delay: number) => {
    const id = window.setTimeout(fn, delay);
    setPollTimers((timers) => [...timers, id]);
  }, []);

  const loadSources = useCallback(
    async (signal?: AbortSignal) => {
      if (!token || !engagementId) {
        setSources([]);
        return;
      }
      setLoading(true);
      try {
        const list = await listSources({engagement_id: engagementId}, {signal});
        const detailed = await Promise.all(
          list.map(async (asset) => {
            try {
              const detail = await getSource(asset.id, {signal});
              return {...asset, ...detail};
            } catch {
              return asset;
            }
          }),
        );
        if (signal?.aborted) return;
        setSources(detailed);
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
    if (!ready) return;
    const controller = new AbortController();
    void loadSources(controller.signal);
    return () => controller.abort();
  }, [ready, loadSources, retryTick]);

  const handleActionError = useCallback(
    (err: unknown, fallback: string, action?: 'build' | 'static') => {
      setCapError(null);
      setToolUnavailable('');
      if (step.capture(err)) {
        if (action) setPendingStepAction(action);
        return '';
      }
      setPendingStepAction('');
      const kind = errorKind(err);
      if (kind === 'cap') setCapError(err);
      else if (kind === 'tool') setToolUnavailable(errorMessage(err));
      else setError(errorMessage(err) || fallback);
      return '';
    },
    [step.capture],
  );

  function clearStepUp() {
    step.clear();
    setPendingStepAction('');
  }

  const selected = useMemo(() => sources.find((s) => s.id === selectedId) ?? null, [sources, selectedId]);

  const loadSourceDetails = useCallback(
    async (assetId: string, signal?: AbortSignal) => {
      if (!assetId) return;
      try {
        const [fileList, findingList] = await Promise.all([
          listSourceFiles(assetId, {signal}),
          listSourceFindings(assetId, {signal}),
        ]);
        if (signal?.aborted) return;
        setFiles(Array.isArray(fileList) ? fileList : []);
        setFindings(Array.isArray(findingList) ? findingList : []);
        const [sym, rt, sk, dp, ed] = await Promise.all([
          listSourceSymbols(assetId, {limit: 100}, {signal}),
          listSourceRoutes(assetId, {signal}),
          listSourceSinks(assetId, {signal}),
          listSourceDeps(assetId, {signal}),
          listSourceEdges(assetId, {signal}),
        ]);
        if (signal?.aborted) return;
        setSymbols(Array.isArray(sym) ? sym : []);
        setRoutes(Array.isArray(rt) ? rt : []);
        setSinks(Array.isArray(sk) ? sk : []);
        setDeps(Array.isArray(dp) ? dp : []);
        setEdges(Array.isArray(ed) ? ed : []);
      } catch (err) {
        if (!signal?.aborted) setError(errorMessage(err));
      }
    },
    [],
  );

  const selectSource = useCallback(
    (asset: SourceAsset) => {
      setSelectedId(asset.id);
      setSelectedFileId('');
      setContent(null);
      setHits([]);
      setSearchError('');
      setError('');
      clearStepUp();
      setCapError(null);
      setToolUnavailable('');
      setJob(null);
      const meta = parseMetadata(asset.metadata_json);
      const lang = sourceLanguage(asset, meta);
      if (lang === 'c') setBuildProfile('c_compile');
      else if (lang === 'python') setBuildProfile('python_compile');
      else if (lang === 'go') setBuildProfile('go_build');
      void loadSourceDetails(asset.id);
    },
    [loadSourceDetails],
  );

  const loadFile = useCallback(
    async (assetId: string, fileId: string) => {
      if (!assetId || !fileId) return;
      setSelectedFileId(fileId);
      setContentLoading(true);
      try {
        const next = await getSourceFileContent(assetId, fileId);
        setContent(next);
        setError('');
      } catch (err) {
        setContent(null);
        setError(errorMessage(err));
      } finally {
        setContentLoading(false);
      }
    },
    [],
  );

  async function submitUpload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setUploadError('');
    setUploadNotice('');
    if (!archiveFile) return setUploadError(t('uploadMissingFile'));
    if (!license.trim()) return setUploadError(t('uploadMissingLicense'));
    if (!authNote.trim()) return setUploadError(t('uploadMissingAuth'));
    if (!attestation) return setUploadError(t('uploadMissingAttestation'));
    if (!engagementId) return setUploadError(t('noEngagement'));
    setBusy('upload');
    try {
      await uploadSourceArchive({
        engagement_id: engagementId,
        license: license.trim(),
        authorization_note: authNote.trim(),
        file: archiveFile,
      });
      // Never echo or retain file bytes; clear the file input reference.
      setArchiveFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setUploadNotice(t('uploadSuccess'));
      toast({title: t('uploadSuccess'), tone: 'success'});
      await loadSources();
    } catch (err) {
      setUploadError(`${t('uploadError')} ${errorMessage(err)}`);
    } finally {
      setBusy('');
    }
  }

  async function submitRepo(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setRepoError('');
    setRepoNotice('');
    if (!engagementId || !repoUrl.trim() || !repoLicense.trim() || !repoAuthNote.trim()) {
      setRepoError(t('repoError'));
      return;
    }
    setBusy('repo');
    try {
      await registerSourceRepo({
        engagement_id: engagementId,
        repo_url: repoUrl.trim(),
        ref: repoRef.trim() || undefined,
        license: repoLicense.trim(),
        authorization_note: repoAuthNote.trim(),
      });
      setRepoNotice(t('repoSuccess'));
      await loadSources();
    } catch (err) {
      setRepoError(`${t('repoError')} ${errorMessage(err)}`);
    } finally {
      setBusy('');
    }
  }

  async function indexSelected() {
    if (!selectedId) return;
    setError('');
    step.clearError();
    setCapError(null);
    setToolUnavailable('');
    setJob(null);
    setBusy('index');
    try {
      const res = await indexSource(selectedId);
      setJob({label: t('indexQueued'), id: res.job_id});
      addPoll(() => {
        void loadSources();
        void loadSourceDetails(selectedId);
      }, 1500);
    } catch (err) {
      handleActionError(err, t('requestFailed'));
    } finally {
      setBusy('');
    }
  }

  async function buildSelected(credentials: ResearchApprovalCredentials = step.credentials) {
    if (!selectedId) return;
    setError('');
    step.clearError();
    setCapError(null);
    setToolUnavailable('');
    setJob(null);
    setBusy('build');
    try {
      const res = await buildSource(selectedId, {profile: buildProfile, ...credentials});
      clearStepUp();
      setBuildUnavailable(false);
      setJob({label: t('buildQueued'), id: res.job_id});
      addPoll(() => void loadSources(), 1500);
    } catch (err) {
      if (step.capture(err)) {
        setPendingStepAction('build');
        return;
      }
      const kind = errorKind(err);
      if (kind === 'tool') {
        setBuildUnavailable(true);
        setToolUnavailable(t('buildUnavailable'));
      } else {
        handleActionError(err, t('buildUnavailable'));
      }
    } finally {
      setBusy('');
    }
  }

  async function runStaticScan(
    event?: FormEvent<HTMLFormElement>,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    event?.preventDefault();
    if (!selectedId) return;
    setError('');
    step.clearError();
    setCapError(null);
    setToolUnavailable('');
    setJob(null);
    setBusy('static');
    try {
      const res = await runSourceStaticScan(selectedId, {
        analyzer,
        create_hypotheses: createHypotheses,
        ...credentials,
      });
      clearStepUp();
      setJob({label: t('staticScanQueued'), id: res.job_id});
      addPoll(() => void loadSourceDetails(selectedId), 1500);
    } catch (err) {
      handleActionError(err, t('toolUnavailableDescription'), 'static');
    } finally {
      setBusy('');
    }
  }

  async function retryStepUp() {
    const credentials = step.credentials;
    if (!pendingStepAction || !credentials.approval_id || !credentials.approval_hash) return;
    step.setRetrying(true);
    try {
      if (pendingStepAction === 'build') await buildSelected(credentials);
      else if (pendingStepAction === 'static') await runStaticScan(undefined, credentials);
    } finally {
      step.setRetrying(false);
    }
  }

  async function runSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedId) return;
    const q = search.trim();
    if (!q) return;
    setSearching(true);
    setSearchError('');
    try {
      const result = await searchSource(selectedId, {q, limit: 10});
      setHits(Array.isArray(result) ? result : []);
    } catch (err) {
      setSearchError(errorMessage(err));
      setHits([]);
    } finally {
      setSearching(false);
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
  if (!engagementId) {
    return <EmptyState title={t('noEngagement')} />;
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
        idPrefix="research-source-step-up"
      />
      <CapNotice error={capError} />
      {toolUnavailable ? <ToolUnavailableNotice message={toolUnavailable} /> : null}
      {job ? <JobNotice jobId={job.id} label={job.label} /> : null}
      {error ? (
        <ErrorState
          title={t('requestFailed')}
          message={error}
          onRetry={() => setRetryTick((tick) => tick + 1)}
          retryLabel={t('retry')}
        />
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('uploadTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('uploadDescription')}</p>
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={submitUpload}>
              <div className="space-y-1">
                <label htmlFor="research-archive-file" className="text-xs font-medium text-text">
                  {t('uploadFileLabel')} <span className="text-muted">({t('required')})</span>
                </label>
                <input
                  id="research-archive-file"
                  ref={fileInputRef}
                  type="file"
                  accept=".zip,.tar.gz,.tgz,application/zip,application/gzip"
                  className="block w-full text-xs text-text file:mr-3 file:rounded-none file:border file:border-border file:bg-surface-2 file:px-3 file:py-1.5 file:text-xs file:text-text"
                  onChange={(event) => setArchiveFile(event.target.files?.[0] ?? null)}
                />
                <p className="text-xs text-muted">{t('uploadFileHint')}</p>
              </div>
              <div className="space-y-1">
                <label htmlFor="research-license" className="text-xs font-medium text-text">
                  {t('licenseLabel')} <span className="text-muted">({t('required')})</span>
                </label>
                <Input
                  id="research-license"
                  value={license}
                  placeholder={t('licensePlaceholder')}
                  onChange={(event) => setLicense(event.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="research-auth-note" className="text-xs font-medium text-text">
                  {t('authNoteLabel')} <span className="text-muted">({t('required')})</span>
                </label>
                <Input
                  id="research-auth-note"
                  value={authNote}
                  placeholder={t('authNotePlaceholder')}
                  onChange={(event) => setAuthNote(event.target.value)}
                />
              </div>
              <label className="flex items-start gap-2 text-xs text-text">
                <input
                  type="checkbox"
                  checked={attestation}
                  onChange={(event) => setAttestation(event.target.checked)}
                  className="mt-0.5"
                />
                <span>{t('attestationLabel')}</span>
              </label>
              {uploadError ? (
                <p role="alert" className="text-xs text-danger">
                  {uploadError}
                </p>
              ) : null}
              {uploadNotice ? (
                <p role="status" className="text-xs text-success">
                  {uploadNotice}
                </p>
              ) : null}
              <Button type="submit" loading={busy === 'upload'} disabled={!attestation || !archiveFile}>
                {busy === 'upload' ? t('uploading') : t('uploadButton')}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('repoTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('repoDescription')}</p>
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={submitRepo}>
              <div className="space-y-1">
                <label htmlFor="research-repo-url" className="text-xs font-medium text-text">
                  {t('repoUrlLabel')} <span className="text-muted">({t('required')})</span>
                </label>
                <Input
                  id="research-repo-url"
                  value={repoUrl}
                  placeholder={t('repoUrlPlaceholder')}
                  onChange={(event) => setRepoUrl(event.target.value)}
                />
                <p className="text-xs text-muted">{t('repoAllowlistHint')}</p>
              </div>
              <div className="space-y-1">
                <label htmlFor="research-repo-ref" className="text-xs font-medium text-text">
                  {t('repoRefLabel')}
                </label>
                <Input
                  id="research-repo-ref"
                  value={repoRef}
                  placeholder={t('repoRefPlaceholder')}
                  onChange={(event) => setRepoRef(event.target.value)}
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="research-repo-license" className="text-xs font-medium text-text">
                    {t('licenseLabel')} <span className="text-muted">({t('required')})</span>
                  </label>
                  <Input
                    id="research-repo-license"
                    value={repoLicense}
                    placeholder={t('licensePlaceholder')}
                    onChange={(event) => setRepoLicense(event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="research-repo-auth" className="text-xs font-medium text-text">
                    {t('authNoteLabel')} <span className="text-muted">({t('required')})</span>
                  </label>
                  <Input
                    id="research-repo-auth"
                    value={repoAuthNote}
                    placeholder={t('authNotePlaceholder')}
                    onChange={(event) => setRepoAuthNote(event.target.value)}
                  />
                </div>
              </div>
              {repoError ? (
                <p role="alert" className="text-xs text-danger">
                  {repoError}
                </p>
              ) : null}
              {repoNotice ? (
                <p role="status" className="text-xs text-success">
                  {repoNotice}
                </p>
              ) : null}
              <Button type="submit" variant="secondary" loading={busy === 'repo'}>
                {busy === 'repo' ? t('registeringRepo') : t('registerRepoButton')}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2">
          <CardTitle as="h3">{t('sourcesTitle')}</CardTitle>
          <Button size="sm" variant="ghost" onClick={() => setRetryTick((tick) => tick + 1)}>
            {t('refresh')}
          </Button>
        </CardHeader>
        <CardContent>
          {loading ? (
            <LoadingBlock label={t('loading')} />
          ) : sources.length === 0 ? (
            <EmptyState title={t('sourcesEmpty')} description={t('sourcesEmptyHint')} />
          ) : (
            <div className="space-y-3">
              {sources.map((asset) => {
                const meta = parseMetadata(asset.metadata_json);
                const lang = sourceLanguage(asset, meta);
                return (
                  <div
                    key={asset.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-none border border-border bg-surface-2 p-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <p className="break-all font-mono text-xs text-text">{asset.uri}</p>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                        <StatusBadge status={asset.status} />
                        <span>
                          {t('sourceKind')}: {asset.kind}
                        </span>
                        {lang ? (
                          <span>
                            {t('sourceLanguage')}: {lang}
                          </span>
                        ) : null}
                        <span>
                          {t('sourceFileCount')}: {asset.file_count ?? 0}
                        </span>
                        <span>
                          {t('sourceFindingsCount')}: {asset.finding_count ?? 0}
                        </span>
                        <span>
                          {t('sourceLicense')}: {asset.license || t('na')}
                        </span>
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant={selectedId === asset.id ? 'primary' : 'secondary'}
                      onClick={() => selectSource(asset)}
                    >
                      {t('selectSource')}
                    </Button>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {selected ? (
        <div className="grid gap-4 xl:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('sourceDetailTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <dl className="grid gap-2 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-muted">{t('sourceUri')}</dt>
                  <dd className="break-all font-mono text-text">{selected.uri}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('sourceStatus')}</dt>
                  <dd>
                    <StatusBadge status={selected.status} />
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">{t('sourceLicense')}</dt>
                  <dd className="text-text">{selected.license || t('na')}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('sourceArtifact')}</dt>
                  <dd className="break-all font-mono text-text">{selected.artifact_id || t('na')}</dd>
                </div>
              </dl>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="secondary" loading={busy === 'index'} onClick={indexSelected}>
                  {busy === 'index' ? t('indexing') : t('indexButton')}
                </Button>
              </div>
              <div className="space-y-2 rounded-none border border-border p-3">
                <p className="text-xs font-semibold text-text">{t('buildTitle')}</p>
                <div className="flex flex-wrap items-end gap-2">
                  <div className="min-w-44 space-y-1">
                    <label htmlFor="research-build-profile" className="text-xs text-muted">
                      {t('buildProfileLabel')}
                    </label>
                    <Select
                      id="research-build-profile"
                      value={buildProfile}
                      onChange={(event) => setBuildProfile(event.target.value)}
                    >
                      {BUILD_PROFILES.map((profile) => (
                        <option key={profile} value={profile}>
                          {profile}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <Button
                    variant="secondary"
                    loading={busy === 'build'}
                    disabled={buildUnavailable}
                    onClick={() => void buildSelected()}
                  >
                    {busy === 'build'
                      ? t('building')
                      : buildUnavailable
                        ? t('buildUnavailableButton')
                        : t('buildButton')}
                  </Button>
                </div>
                {toolUnavailable ? <p className="text-xs text-warning">{buildUnavailable ? t('buildUnavailable') : toolUnavailable}</p> : null}
              </div>

              <form className="space-y-2 rounded-none border border-border p-3" onSubmit={runStaticScan}>
                <p className="text-xs font-semibold text-text">{t('staticScanTitle')}</p>
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="space-y-1">
                    <label htmlFor="research-static-analyzer" className="text-xs text-muted">
                      {t('staticAnalyzerLabel')}
                    </label>
                    <Select
                      id="research-static-analyzer"
                      value={analyzer}
                      onChange={(event) => setAnalyzer(event.target.value)}
                    >
                      {ANALYZERS.map((name) => (
                        <option key={name} value={name}>
                          {name === 'builtin'
                            ? t('analyzerBuiltin')
                            : name === 'semgrep'
                              ? t('analyzerSemgrep')
                              : name === 'codeql'
                                ? t('analyzerCodeql')
                                : t('analyzerAll')}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <label className="flex items-start gap-2 self-end text-xs text-text">
                    <input
                      type="checkbox"
                      checked={createHypotheses}
                      onChange={(event) => setCreateHypotheses(event.target.checked)}
                      className="mt-0.5"
                    />
                    <span>{t('createHypothesesLabel')}</span>
                  </label>
                </div>
                <Button type="submit" variant="secondary" loading={busy === 'static'}>
                  {t('staticScanButton')}
                </Button>
              </form>

              <div className="space-y-2">
                <p className="text-xs font-semibold text-text">{t('sourceFindingsTitle')}</p>
                {findings.length === 0 ? (
                  <p className="text-xs text-muted">{t('sourceFindingsEmpty')}</p>
                ) : (
                  <div className="space-y-2">
                    {findings.map((finding) => (
                      <div key={finding.id} className="rounded-none border border-border p-2 text-xs">
                        <p className="font-semibold text-text">{finding.title}</p>
                        <p className="break-all font-mono text-muted">
                          {finding.path}:{finding.line}
                        </p>
                        <p className="mt-1 text-muted">{finding.description}</p>
                        <div className="mt-1 flex flex-wrap items-center gap-2">
                          <Badge tone="warning">{t('candidateOnly')}</Badge>
                          <span>{finding.kind}</span>
                          <span>{finding.severity}</span>
                          <span>
                            {t('findingConfidence')}: {finding.confidence}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('browserTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('browserHint')}</p>
            </CardHeader>
            <CardContent className="space-y-4">
              <form className="flex flex-wrap items-end gap-2" onSubmit={runSearch}>
                <div className="min-w-56 flex-1 space-y-1">
                  <label htmlFor="research-source-search" className="text-xs text-muted">
                    {t('searchLabel')}
                  </label>
                  <Input
                    id="research-source-search"
                    value={search}
                    placeholder={t('searchPlaceholder')}
                    onChange={(event) => setSearch(event.target.value)}
                  />
                </div>
                <Button type="submit" variant="secondary" loading={searching}>
                  {searching ? t('searching') : t('searchButton')}
                </Button>
              </form>
              {searchError ? (
                <p role="alert" className="text-xs text-danger">
                  {searchError}
                </p>
              ) : null}
              {hits.length > 0 ? (
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-text">{t('searchResults')}</p>
                  {hits.map((hit, idx) => (
                    <button
                      key={`${hit.source_file_id}-${idx}`}
                      type="button"
                      className="block w-full rounded-none border border-border p-2 text-left text-xs hover:bg-surface-2"
                      onClick={() => {
                        const file = files.find((f) => f.id === hit.source_file_id);
                        if (file) void loadFile(selected.id, file.id);
                      }}
                    >
                      <span className="break-all font-mono text-text">{hit.path}</span>
                      <p className="mt-1 whitespace-pre-wrap break-words text-muted">{hit.snippet}</p>
                    </button>
                  ))}
                </div>
              ) : null}

              <div className="grid gap-3 md:grid-cols-2">
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-text">{t('sourceFilesTitle')}</p>
                  {files.length === 0 ? (
                    <p className="text-xs text-muted">{t('sourceFilesEmpty')}</p>
                  ) : (
                    <div className="max-h-64 space-y-1 overflow-auto">
                      {files.map((file) => (
                        <button
                          key={file.id}
                          type="button"
                          className={`block w-full rounded-none border px-2 py-1.5 text-left font-mono text-xs ${
                            selectedFileId === file.id
                              ? 'border-primary bg-primary/10 text-primary'
                              : 'border-border text-text hover:bg-surface-2'
                          }`}
                          onClick={() => void loadFile(selected.id, file.id)}
                        >
                          {file.path}
                          <span className="ml-2 text-muted">
                            {file.language} · {file.size}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-text">{t('sourceContentTitle')}</p>
                  <p className="text-xs text-muted">{t('sourceContentHint')}</p>
                  {contentLoading ? (
                    <LoadingBlock label={t('loading')} />
                  ) : content ? (
                    <div className="space-y-1">
                      <p className="break-all font-mono text-xs text-muted">
                        {content.path} ·{' '}
                        {content.trust === 'verified'
                          ? t('trustVerified')
                          : content.trust === 'derived'
                            ? t('trustDerived')
                            : t('trustUntrusted')}{' '}
                        · {t('sha256')}: {content.sha256}
                      </p>
                      {content.truncated ? (
                        <p className="text-xs text-warning">{t('sourceContentTruncated')}</p>
                      ) : null}
                      <ResearchPre title={content.path}>{content.content}</ResearchPre>
                    </div>
                  ) : (
                    <p className="text-xs text-muted">{t('sourceContentEmpty')}</p>
                  )}
                </div>
              </div>

              <div className="space-y-2">
                <Tabs value={browserTab} onValueChange={setBrowserTab}>
                  <TabsList>
                    <TabsTrigger value="symbols">{t('browserTabSymbols')}</TabsTrigger>
                    <TabsTrigger value="routes">{t('browserTabRoutes')}</TabsTrigger>
                    <TabsTrigger value="sinks">{t('browserTabSinks')}</TabsTrigger>
                    <TabsTrigger value="deps">{t('browserTabDeps')}</TabsTrigger>
                  </TabsList>
                  <TabsContent value="symbols">
                    {symbols.length === 0 ? (
                      <p className="text-xs text-muted">{t('symbolsEmpty')}</p>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('symbolName')}</TableHead>
                            <TableHead>{t('symbolKind')}</TableHead>
                            <TableHead>{t('symbolLine')}</TableHead>
                            <TableHead>{t('symbolSignature')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {symbols.slice(0, 100).map((sym) => (
                            <TableRow key={sym.id}>
                              <TableCell className="font-mono text-xs">{sym.name}</TableCell>
                              <TableCell>{sym.kind}</TableCell>
                              <TableCell>{sym.line}</TableCell>
                              <TableCell className="break-all font-mono text-xs">{sym.signature}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                  </TabsContent>
                  <TabsContent value="routes">
                    {routes.length === 0 ? (
                      <p className="text-xs text-muted">{t('routesEmpty')}</p>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('routeMethod')}</TableHead>
                            <TableHead>{t('routePath')}</TableHead>
                            <TableHead>{t('routeHandler')}</TableHead>
                            <TableHead>{t('routeAuth')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {routes.map((route) => (
                            <TableRow key={route.id}>
                              <TableCell className="font-mono text-xs">{route.method}</TableCell>
                              <TableCell className="break-all font-mono text-xs">{route.path}</TableCell>
                              <TableCell className="font-mono text-xs">{route.handler}</TableCell>
                              <TableCell>{route.auth_required ? t('yes') : t('no')}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                  </TabsContent>
                  <TabsContent value="sinks">
                    {sinks.length === 0 ? (
                      <p className="text-xs text-muted">{t('sinksEmpty')}</p>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('sinkKind')}</TableHead>
                            <TableHead>{t('sinkLine')}</TableHead>
                            <TableHead>{t('sinkConfidence')}</TableHead>
                            <TableHead>{t('sinkSnippetHash')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {sinks.map((sink) => (
                            <TableRow key={sink.id}>
                              <TableCell className="font-mono text-xs">{sink.kind}</TableCell>
                              <TableCell>{sink.line}</TableCell>
                              <TableCell>{sink.confidence}</TableCell>
                              <TableCell className="break-all font-mono text-xs">{sink.snippet_hash}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                  </TabsContent>
                  <TabsContent value="deps">
                    {deps.length === 0 ? (
                      <p className="text-xs text-muted">{t('depsEmpty')}</p>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('depName')}</TableHead>
                            <TableHead>{t('depVersion')}</TableHead>
                            <TableHead>{t('depEcosystem')}</TableHead>
                            <TableHead>{t('depLicense')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {deps.map((dep) => (
                            <TableRow key={dep.id}>
                              <TableCell className="font-mono text-xs">{dep.name}</TableCell>
                              <TableCell className="font-mono text-xs">{dep.version}</TableCell>
                              <TableCell>{dep.ecosystem}</TableCell>
                              <TableCell>{dep.license || t('na')}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                  </TabsContent>
                </Tabs>
                {edges.length > 0 ? (
                  <p className="text-xs text-muted">
                    {t('sourceEdgesCount')}: {edges.length}
                  </p>
                ) : null}
              </div>
            </CardContent>
          </Card>
        </div>
      ) : null}
    </div>
  );
}
