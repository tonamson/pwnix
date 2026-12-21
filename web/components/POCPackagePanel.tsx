'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Select,
  Skeleton,
  useToast,
} from '@/components/ui';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {
  createPOCPackage,
  getPOCPackage,
  listPOCruns,
  requestPOCReplayApproval,
  submitPOCReplay,
} from '@/lib/api';
import {
  buildPOCPackagePayload,
  buildPOCReplayApprovalPayload,
  buildPOCReplayRequestPayload,
  parseReplayArgsInput,
} from '@/lib/reportProfile.mjs';
import {useLocale} from 'next-intl';
import type {
  Approval,
  POCManifestMetadata,
  POCPackageResponse,
  POCPreviewView,
  POCReplayResponse,
  POCRunView,
} from '@/lib/types';

type PendingReplayApproval = {
  pocID: string;
  findingID: string;
  mode: string;
  interpreter: string;
  args: string[];
  targetRef: string;
  timeoutS: number | undefined;
  approvalID: string;
  approvalHash: string;
};

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

export default function POCPackagePanel({
  defaultPocId = '',
}: {
  defaultPocId?: string;
}) {
  const t = useTranslations('Reports');
  const locale = useLocale();
  const {toast} = useToast();
  const [pocId, setPocId] = useState(defaultPocId || queryParam('poc_id') || '');
  const [findingId, setFindingId] = useState(queryParam('finding_id') || '');
  const [preview, setPreview] = useState<POCPreviewView | null>(null);
  const [manifest, setManifest] = useState<POCManifestMetadata | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [mode, setMode] = useState('lab_replica');
  const [interpreter, setInterpreter] = useState('python3');
  const [argsText, setArgsText] = useState('');
  const [targetRef, setTargetRef] = useState('');
  const [timeoutText, setTimeoutText] = useState('120');
  const [approval, setApproval] = useState<PendingReplayApproval | null>(null);
  const [replayResult, setReplayResult] = useState<POCReplayResponse | null>(null);
  const [runs, setRuns] = useState<POCRunView[]>([]);
  const [runsError, setRunsError] = useState('');

  useEffect(() => {
    const id = defaultPocId || queryParam('poc_id');
    if (id) setPocId(id);
  }, [defaultPocId]);

  async function handlePreview() {
    const id = pocId.trim();
    if (!id) {
      setError(t('poc.pocIdRequired'));
      return;
    }
    setLoading(true);
    setError('');
    try {
      const view = await getPOCPackage(id);
      setPreview(view);
      if (view.interpreter) setInterpreter(view.interpreter);
      setManifest(null);
    } catch (err) {
      setPreview(null);
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleBuild() {
    const id = pocId.trim();
    if (!id) {
      setError(t('poc.pocIdRequired'));
      return;
    }
    setBusy('build');
    setError('');
    try {
      const payload = buildPOCPackagePayload({redact_pii: true});
      const result: POCPackageResponse = await createPOCPackage(
        id,
        payload as {redact_pii?: boolean},
      );
      setPreview(result.preview);
      setManifest(result.manifest_metadata);
      if (result.preview.interpreter) setInterpreter(result.preview.interpreter);
      toast({title: t('poc.buildSuccess'), tone: 'success'});
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy('');
    }
  }

  async function refreshRuns(id: string) {
    if (!id) return;
    setRunsError('');
    try {
      const body = await listPOCruns({poc_id: id, limit: 20});
      setRuns(Array.isArray(body?.data) ? body.data : []);
    } catch (err) {
      setRunsError(errorMessage(err));
    }
  }

  async function handleRequestReplayApproval() {
    const id = pocId.trim();
    if (!id) {
      setError(t('poc.pocIdRequired'));
      return;
    }
    const args = parseReplayArgsInput(argsText);
    if (args === null) {
      setError(t('poc.argsInvalid'));
      return;
    }
    const timeoutS = Number(timeoutText);
    if (timeoutText.trim() !== '' && (!Number.isInteger(timeoutS) || timeoutS <= 0)) {
      setError(t('poc.timeoutInvalid'));
      return;
    }
    setBusy('approval');
    setError('');
    try {
      const payload = buildPOCReplayApprovalPayload({
        poc_id: id,
        finding_id: findingId.trim(),
        mode,
        interpreter: interpreter.trim(),
        args,
        target_ref: targetRef.trim(),
        timeout_s: timeoutText.trim() === '' ? undefined : timeoutS,
      });
      const appr: Approval = await requestPOCReplayApproval(payload as {
        poc_id: string;
        finding_id?: string;
        mode: string;
        interpreter: string;
        args?: string[];
        target_ref?: string;
        timeout_s?: number;
      });
      setApproval({
        pocID: id,
        findingID: findingId.trim(),
        mode,
        interpreter: interpreter.trim(),
        args,
        targetRef: targetRef.trim(),
        timeoutS: timeoutText.trim() === '' ? undefined : timeoutS,
        approvalID: appr.approval_id || appr.id,
        approvalHash: appr.approval_hash || appr.invocation_hash,
      });
      setReplayResult(null);
      toast({title: t('poc.approvalRequested'), tone: 'info'});
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy('');
    }
  }

  async function handleSubmitReplay() {
    const id = pocId.trim();
    if (!id) {
      setError(t('poc.pocIdRequired'));
      return;
    }
    if (!approval || approval.pocID !== id) {
      setError(t('poc.approvalRequired'));
      return;
    }
    setBusy('replay');
    setError('');
    try {
      const payload = buildPOCReplayRequestPayload({
        finding_id: approval.findingID,
        mode: approval.mode,
        interpreter: approval.interpreter,
        args: approval.args,
        target_ref: approval.targetRef,
        timeout_s: approval.timeoutS,
        approval_id: approval.approvalID,
        approval_hash: approval.approvalHash,
      });
      const result = await submitPOCReplay(
        id,
        payload as {
          finding_id?: string;
          mode: string;
          interpreter: string;
          args?: string[];
          target_ref?: string;
          timeout_s?: number;
          approval_id: string;
          approval_hash: string;
        },
      );
      setReplayResult(result);
      toast({title: t('poc.replayQueued'), tone: 'success'});
      await refreshRuns(id);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy('');
    }
  }

  return (
    <Card data-testid="poc-package-panel">
      <CardHeader>
        <CardTitle>{t('poc.title')}</CardTitle>
        <p className="text-xs text-muted">{t('poc.subtitle')}</p>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="poc-id-input" className="block text-xs font-medium text-muted">
              {t('poc.pocIdLabel')}
            </label>
            <input
              id="poc-id-input"
              data-testid="poc-id-input"
              value={pocId}
              onChange={(event) => setPocId(event.target.value)}
              className="h-9 w-full rounded-card border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              placeholder={t('poc.pocIdPlaceholder')}
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="poc-finding-input" className="block text-xs font-medium text-muted">
              {t('poc.findingIdLabel')}
            </label>
            <input
              id="poc-finding-input"
              data-testid="poc-finding-id-input"
              value={findingId}
              onChange={(event) => setFindingId(event.target.value)}
              className="h-9 w-full rounded-card border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              placeholder={t('poc.findingIdPlaceholder')}
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            data-testid="poc-preview-button"
            size="sm"
            variant="secondary"
            loading={loading}
            onClick={() => void handlePreview()}
          >
            {t('poc.previewPackage')}
          </Button>
          <Button
            data-testid="poc-build-button"
            size="sm"
            loading={busy === 'build'}
            disabled={busy !== ''}
            onClick={() => void handleBuild()}
          >
            {t('poc.buildPackage')}
          </Button>
          <Button
            data-testid="poc-refresh-runs-button"
            size="sm"
            variant="secondary"
            onClick={() => void refreshRuns(pocId.trim())}
          >
            {t('poc.refreshRuns')}
          </Button>
        </div>
        {error ? (
          <p role="alert" className="text-xs text-danger">
            {error}
          </p>
        ) : null}
        {loading ? <Skeleton className="h-24" /> : null}
        {preview ? (
          <div className="space-y-3" data-testid="poc-package-preview">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="neutral">{preview.poc_id}</Badge>
              <Badge tone={preview.status === 'verified' ? 'success' : 'info'}>
                {preview.status}
              </Badge>
              <Badge tone="neutral">{preview.language}</Badge>
              <Badge tone="neutral">{preview.interpreter}</Badge>
              {preview.redaction_count > 0 ? (
                <Badge tone="warning">
                  {t('poc.redactions', {count: preview.redaction_count})}
                </Badge>
              ) : null}
            </div>
            <dl className="grid gap-2 text-xs sm:grid-cols-2">
              <div className="min-w-0">
                <dt className="text-muted">{t('poc.packageId')}</dt>
                <dd className="break-all font-mono">{preview.package_id}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-muted">{t('poc.entrypoint')}</dt>
                <dd className="break-all font-mono">{preview.entrypoint}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-muted">{t('poc.manifestHash')}</dt>
                <dd className="break-all font-mono">{preview.manifest_sha256}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-muted">{t('poc.verificationHash')}</dt>
                <dd className="break-all font-mono">{preview.verification_hash}</dd>
              </div>
              <div className="min-w-0 sm:col-span-2">
                <dt className="text-muted">{t('poc.licenseNote')}</dt>
                <dd className="break-words">{preview.license_note || '—'}</dd>
              </div>
            </dl>
            {manifest ? (
              <p className="text-xs text-muted">
                {t('poc.manifestMetadata', {
                  files: manifest.files.length,
                  created: formatDateTimeLocal(manifest.created_at, locale),
                })}
              </p>
            ) : null}
            {preview.warnings.length > 0 ? (
              <ul className="list-disc space-y-0.5 pl-5 text-xs text-warning">
                {preview.warnings.map((warning, index) => (
                  <li key={`${warning}-${index}`}>{warning}</li>
                ))}
              </ul>
            ) : null}
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('poc.filesLabel')}
              </h3>
              <ul className="space-y-2">
                {preview.files.map((file) => (
                  <li
                    key={file.path}
                    className="rounded-card border border-border bg-surface p-2.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className="break-all font-mono text-text">{file.path}</strong>
                      <Badge tone="neutral">{file.role}</Badge>
                      <Badge tone="neutral">{file.size} B</Badge>
                      {file.redacted ? <Badge tone="warning">{t('poc.redacted')}</Badge> : null}
                      {file.truncated ? (
                        <Badge tone="info">{t('poc.truncated')}</Badge>
                      ) : null}
                    </div>
                    <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface-2 p-2 font-mono text-[11px] text-text">
                      {file.excerpt}
                    </pre>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        ) : null}

        <div className="space-y-3 border-t border-border pt-3">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
            {t('poc.replayTitle')}
          </h3>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="poc-mode" className="block text-xs font-medium text-muted">
                {t('poc.modeLabel')}
              </label>
              <Select
                id="poc-mode"
                data-testid="poc-mode"
                value={mode}
                onChange={(event) => setMode(event.target.value)}
              >
                <option value="lab_replica">{t('poc.modeLab')}</option>
                <option value="in_scope_target">{t('poc.modeInScope')}</option>
              </Select>
            </div>
            <div className="space-y-1">
              <label htmlFor="poc-interpreter" className="block text-xs font-medium text-muted">
                {t('poc.interpreterLabel')}
              </label>
              <input
                id="poc-interpreter"
                data-testid="poc-interpreter-input"
                value={interpreter}
                onChange={(event) => setInterpreter(event.target.value)}
                className="h-9 w-full rounded-card border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="poc-args" className="block text-xs font-medium text-muted">
                {t('poc.argsLabel')}
              </label>
              <input
                id="poc-args"
                data-testid="poc-args-input"
                value={argsText}
                onChange={(event) => setArgsText(event.target.value)}
                className="h-9 w-full rounded-card border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                placeholder={t('poc.argsPlaceholder')}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="poc-timeout" className="block text-xs font-medium text-muted">
                {t('poc.timeoutLabel')}
              </label>
              <input
                id="poc-timeout"
                data-testid="poc-timeout-input"
                value={timeoutText}
                onChange={(event) => setTimeoutText(event.target.value)}
                className="h-9 w-full rounded-card border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </div>
            <div className="space-y-1 sm:col-span-2">
              <label htmlFor="poc-target" className="block text-xs font-medium text-muted">
                {t('poc.targetRefLabel')}
              </label>
              <input
                id="poc-target"
                data-testid="poc-target-input"
                value={targetRef}
                onChange={(event) => setTargetRef(event.target.value)}
                className="h-9 w-full rounded-card border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                placeholder={t('poc.targetRefPlaceholder')}
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              data-testid="poc-request-approval-button"
              size="sm"
              variant="secondary"
              loading={busy === 'approval'}
              disabled={busy !== ''}
              onClick={() => void handleRequestReplayApproval()}
            >
              {t('poc.requestReplayApproval')}
            </Button>
            <Button
              data-testid="poc-submit-replay-button"
              size="sm"
              loading={busy === 'replay'}
              disabled={busy !== '' || !approval}
              onClick={() => void handleSubmitReplay()}
            >
              {t('poc.submitReplay')}
            </Button>
          </div>
          {approval ? (
            <div
              data-testid="poc-replay-approval"
              className="space-y-2 rounded-card border border-warning/40 bg-warning/10 p-3 text-xs"
            >
              <p className="font-medium text-text">{t('poc.replayApprovalPending')}</p>
              <p className="break-all font-mono">{approval.approvalID}</p>
              <p className="break-all font-mono text-muted">{approval.approvalHash}</p>
              <Link
                href="/approvals"
                className="font-medium text-primary underline underline-offset-2"
              >
                {t('poc.openApprovals')}
              </Link>
            </div>
          ) : null}
          {replayResult ? (
            <div
              data-testid="poc-replay-result"
              className="rounded-card border border-info/40 bg-info/10 p-3 text-xs"
            >
              <p className="font-medium text-text">{t('poc.replayQueued')}</p>
              <p className="break-all font-mono">
                {t('poc.jobId')}: {replayResult.job_id}
              </p>
              <p className="break-all font-mono">
                {t('poc.replayRequestId')}: {replayResult.replay_request_id}
              </p>
              <p>{t('poc.pendingNote')}</p>
            </div>
          ) : null}
        </div>

        <div className="space-y-2 border-t border-border pt-3">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
            {t('poc.runsTitle')}
          </h3>
          {runsError ? (
            <p role="alert" className="text-xs text-danger">
              {runsError}
            </p>
          ) : runs.length === 0 ? (
            <p className="text-xs text-muted">{t('poc.noRuns')}</p>
          ) : (
            <ul data-testid="poc-runs-list" className="space-y-2">
              {runs.map((run) => (
                <li
                  key={run.id}
                  className="rounded-card border border-border bg-surface p-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge
                      tone={
                        run.result === 'pass'
                          ? 'success'
                          : run.result === 'fail'
                            ? 'warning'
                            : 'danger'
                      }
                    >
                      {run.result}
                    </Badge>
                    <Badge tone="neutral">{run.mode}</Badge>
                    <span className="break-all font-mono text-muted">{run.id}</span>
                  </div>
                  {run.evidence_id ? (
                    <div className="mt-1 flex flex-wrap items-center gap-2">
                      <span className="text-muted">{t('poc.evidenceLabel')}:</span>
                      <Link
                        href={{
                          pathname: '/findings',
                          query: {
                            finding_id: run.finding_id,
                            evidence_id: run.evidence_id,
                          },
                        }}
                        className="break-all font-mono text-primary underline underline-offset-2"
                      >
                        {run.evidence_id}
                      </Link>
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
