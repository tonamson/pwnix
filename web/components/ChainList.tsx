'use client';

import {useId, useMemo, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  ConfirmDialog,
  EmptyState,
  Input,
  Modal,
  Select,
  Textarea,
  useToast,
} from '@/components/ui';
import {ApiError, apiPaths, rejectChain, verifyChain} from '@/lib/api';
import {
  chainStatusLabelKey,
  chainStatusTone,
  collectChainEvidence,
  findingStatusLabelKey,
  indexFindings,
  isChainSafeForScope,
  normalizeSteps,
  parseEvidenceRefs,
  parsePrerequisites,
  parseVerificationRecord,
  severityLabelKey,
  stepRoleLabelKey,
} from '@/lib/chainsUi.mjs';
import {formatDateTimeLocal, humanizeEnum, severityTone, statusTone} from '@/lib/format';
import {sanitizeErrorText, parseStringListInput} from '@/lib/notificationsUi.mjs';
import {errorMessage} from '@/lib/run';
import type {
  Finding,
  FindingChainStep,
  FindingChainVerifyInput,
  FindingChainWithSteps,
} from '@/lib/types';

export type ChainListProps = {
  chains: FindingChainWithSteps[];
  findings?: Finding[];
  engagementId?: string;
  runId?: string;
  selectedChainId?: string | null;
  onSelectChain?: (chainId: string) => void;
  onChanged?: () => void | Promise<void>;
  emptyLabel?: string;
};

type StepUpState = {
  chainId: string;
  approvalId: string;
  approvalHash: string;
  approvalKind: string;
  requiredClasses: string[];
  reason: string;
  pending: boolean;
};

type PendingVerification = {
  chainId: string;
  body: FindingChainVerifyInput;
};

type ReplayRow = {
  findingId: string;
  pocRunId: string;
  artifactId: string;
  passed: boolean;
};

const VERIFY_SEVERITIES = ['low', 'medium', 'high', 'critical'];

function uniqueMemberIDs(steps: FindingChainStep[]): string[] {
  const seen = new Set<string>();
  const ids: string[] = [];
  for (const step of steps) {
    if (!step.finding_id || seen.has(step.finding_id)) continue;
    seen.add(step.finding_id);
    ids.push(step.finding_id);
  }
  return ids;
}

export default function ChainList({
  chains,
  findings = [],
  engagementId,
  runId,
  selectedChainId = null,
  onSelectChain,
  onChanged,
  emptyLabel,
}: ChainListProps) {
  const t = useTranslations('Chains');
  const locale = useLocale();
  const {toast} = useToast();
  const baseId = useId();

  const [stepUp, setStepUp] = useState<StepUpState | null>(null);
  const [pendingVerification, setPendingVerification] = useState<PendingVerification | null>(null);
  const [retrying, setRetrying] = useState(false);

  const [verifyTarget, setVerifyTarget] = useState<FindingChainWithSteps | null>(null);
  const [verifyRows, setVerifyRows] = useState<ReplayRow[]>([]);
  const [verifyEvidenceIds, setVerifyEvidenceIds] = useState('');
  const [verifyReproductionIds, setVerifyReproductionIds] = useState('');
  const [verifyImpact, setVerifyImpact] = useState('');
  const [verifySeverity, setVerifySeverity] = useState('high');
  const [verifyVerifiedBy, setVerifyVerifiedBy] = useState('verifier');
  const [verifyError, setVerifyError] = useState('');
  const [verifying, setVerifying] = useState(false);

  const [rejectTarget, setRejectTarget] = useState<FindingChainWithSteps | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [rejectError, setRejectError] = useState('');
  const [rejecting, setRejecting] = useState(false);

  const chainStatusText = (status: string) => {
    const key = chainStatusLabelKey(status);
    return key ? t(key) : humanizeEnum(status);
  };
  const findingStatusText = (status: string) => {
    const key = findingStatusLabelKey(status);
    return key ? t(key) : humanizeEnum(status);
  };
  const severityText = (severity: string) => {
    const key = severityLabelKey(severity);
    return key ? t(key) : humanizeEnum(severity);
  };
  const roleText = (role: string) => {
    const key = stepRoleLabelKey(role);
    return key ? t(key) : humanizeEnum(role);
  };

  const safeChains = useMemo(
    () =>
      (Array.isArray(chains) ? chains : []).filter((chain) =>
        isChainSafeForScope(chain, findings, {
          engagementId: (engagementId ?? '').trim() || chain.engagement_id,
          runId: (runId ?? '').trim() || chain.run_id,
        }),
      ),
    [chains, findings, engagementId, runId],
  );
  const findingByID = useMemo(() => indexFindings(findings), [findings]);

  function openVerify(chain: FindingChainWithSteps) {
    const steps = normalizeSteps(chain);
    const rows: ReplayRow[] = uniqueMemberIDs(steps).map((findingId) => ({
      findingId,
      pocRunId: '',
      artifactId: '',
      passed: true,
    }));
    setVerifyTarget(chain);
    setVerifyRows(rows);
    setVerifyEvidenceIds('');
    setVerifyReproductionIds('');
    setVerifyImpact('');
    setVerifySeverity(
      VERIFY_SEVERITIES.includes(chain.proposed_severity)
        ? chain.proposed_severity
        : VERIFY_SEVERITIES.includes(chain.chain_severity)
          ? chain.chain_severity
          : 'high',
    );
    setVerifyVerifiedBy('verifier');
    setVerifyError('');
  }

  function closeVerify() {
    if (verifying) return;
    setVerifyTarget(null);
    setVerifyRows([]);
    setVerifyError('');
  }

  function memberIDsFor(chain: FindingChainWithSteps): string[] {
    return uniqueMemberIDs(normalizeSteps(chain)).slice().sort();
  }

  function clientValidationError(chain: FindingChainWithSteps): string {
    const members = memberIDsFor(chain);
    const completeRows = verifyRows.filter(
      (row) =>
        row.findingId.trim() !== '' &&
        row.pocRunId.trim() !== '' &&
        row.artifactId.trim() !== '',
    );
    for (const memberId of members) {
      if (!completeRows.some((row) => row.findingId === memberId)) {
        return t('verifyValidation');
      }
    }
    if (verifyImpact.trim() === '' || !VERIFY_SEVERITIES.includes(verifySeverity)) {
      return t('verifyValidation');
    }
    return '';
  }

  function buildVerifyBody(chain: FindingChainWithSteps): FindingChainVerifyInput {
    return {
      member_finding_ids: memberIDsFor(chain),
      replay_passes: verifyRows
        .filter(
          (row) =>
            row.findingId.trim() !== '' &&
            row.pocRunId.trim() !== '' &&
            row.artifactId.trim() !== '',
        )
        .map((row) => ({
          poc_run_id: row.pocRunId.trim(),
          artifact_id: row.artifactId.trim(),
          finding_id: row.findingId.trim(),
          passed: row.passed === true,
          mode: 'lab_replica',
        })),
      mode: 'lab_replica',
      evidence_ids: parseStringListInput(verifyEvidenceIds),
      reproduction_artifact_ids: parseStringListInput(verifyReproductionIds),
      demonstrated_impact: verifyImpact.trim(),
      demonstrated_severity: verifySeverity,
      verified_by: verifyVerifiedBy.trim() || 'verifier',
    };
  }

  async function submitVerify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!verifyTarget) return;
    const validation = clientValidationError(verifyTarget);
    if (validation) {
      setVerifyError(validation);
      return;
    }
    const body = buildVerifyBody(verifyTarget);
    setVerifying(true);
    setVerifyError('');
    try {
      await verifyChain(verifyTarget.id, body);
      setVerifyTarget(null);
      setStepUp(null);
      setPendingVerification(null);
      toast({title: t('verifySuccess'), tone: 'success'});
      await onChanged?.();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'step_up_required' && verifyTarget) {
        const info = err.details ?? {};
        setStepUp({
          chainId: verifyTarget.id,
          approvalId: info.approvalId ?? '',
          approvalHash: info.approvalHash ?? '',
          approvalKind: info.approvalKind ?? '',
          requiredClasses: Array.isArray(info.requiredClasses) ? info.requiredClasses : [],
          reason: info.reason ?? err.message,
          pending: false,
        });
        setPendingVerification({chainId: verifyTarget.id, body});
        setVerifyTarget(null);
        setVerifyRows([]);
      } else {
        const message = sanitizeErrorText(errorMessage(err)) || t('verifyError');
        setVerifyError(message);
        toast({title: t('verifyError'), description: message, tone: 'danger'});
      }
    } finally {
      setVerifying(false);
    }
  }

  async function retryStepUp() {
    if (!stepUp || !pendingVerification) return;
    setRetrying(true);
    try {
      await verifyChain(stepUp.chainId, {
        ...pendingVerification.body,
        approval_id: stepUp.approvalId,
        approval_hash: stepUp.approvalHash,
      });
      setStepUp(null);
      setPendingVerification(null);
      toast({title: t('verifySuccess'), tone: 'success'});
      await onChanged?.();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'step_up_required') {
        const info = err.details ?? {};
        setStepUp((current) =>
          current
            ? {
                ...current,
                approvalId: info.approvalId || current.approvalId,
                approvalHash: info.approvalHash || current.approvalHash,
                approvalKind: info.approvalKind || current.approvalKind,
                requiredClasses:
                  Array.isArray(info.requiredClasses) && info.requiredClasses.length > 0
                    ? info.requiredClasses
                    : current.requiredClasses,
                reason: info.reason || current.reason,
                pending: true,
              }
            : current,
        );
      } else {
        toast({
          title: t('verifyError'),
          description: sanitizeErrorText(errorMessage(err)) || t('verifyError'),
          tone: 'danger',
        });
      }
    } finally {
      setRetrying(false);
    }
  }

  function openReject(chain: FindingChainWithSteps) {
    setRejectTarget(chain);
    setRejectReason('');
    setRejectError('');
  }

  async function submitReject() {
    if (!rejectTarget) return;
    const reason = rejectReason.trim();
    if (reason === '') {
      setRejectError(t('rejectReasonRequired'));
      return;
    }
    setRejecting(true);
    setRejectError('');
    try {
      await rejectChain(rejectTarget.id, reason);
      setRejectTarget(null);
      setRejectReason('');
      toast({title: t('rejectSuccess'), tone: 'success'});
      await onChanged?.();
    } catch (err) {
      const message = sanitizeErrorText(errorMessage(err)) || t('rejectError');
      setRejectError(message);
      toast({title: t('rejectError'), description: message, tone: 'danger'});
    } finally {
      setRejecting(false);
    }
  }

  function updateReplayRow(index: number, field: keyof ReplayRow, value: string | boolean) {
    setVerifyRows((current) =>
      current.map((row, rowIndex) =>
        rowIndex === index ? ({...row, [field]: value} as ReplayRow) : row,
      ),
    );
  }

  function addReplayRow() {
    if (!verifyTarget) return;
    const members = memberIDsFor(verifyTarget);
    setVerifyRows((current) => [
      ...current,
      {
        findingId: current[current.length - 1]?.findingId ?? members[0] ?? '',
        pocRunId: '',
        artifactId: '',
        passed: true,
      },
    ]);
  }

  const verifyFormId = `${baseId}-verify-form`;
  const verifyMembers = verifyTarget ? memberIDsFor(verifyTarget) : [];
  const verifyTargetTitle = (findingId: string) => {
    const finding = findingByID.get(findingId);
    return finding?.title || findingId;
  };

  if (safeChains.length === 0) {
    return (
      <div data-testid="chain-list">
        <EmptyState title={emptyLabel ?? t('empty')} className="py-6" />
      </div>
    );
  }

  return (
    <div className="space-y-4" data-testid="chain-list">
      {safeChains.map((chain) => {
        const steps = normalizeSteps(chain);
        const record = parseVerificationRecord(chain);
        const prerequisites = parsePrerequisites(chain);
        const evidence = collectChainEvidence(chain, steps);
        const chainTone = chainStatusTone(chain.status);
        const isSelected = selectedChainId === chain.id;
        const severityLabelKeyName =
          chain.status === 'verified' ? 'verifiedSeverity' : 'chainSeverity';
        return (
          <article
            key={chain.id}
            data-testid="chain-card"
            data-chain-id={chain.id}
            data-chain-status={chain.status}
            className="space-y-3 rounded-none border border-border bg-surface p-4 shadow-none"
          >
            <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
              <div className="min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={chainTone} data-testid="chain-status-badge">
                    {chainStatusText(chain.status)}
                  </Badge>
                  <Badge
                    tone={severityTone(chain.chain_severity)}
                    data-testid="chain-severity-badge"
                  >
                    {t(severityLabelKeyName)}: {severityText(chain.chain_severity)}
                  </Badge>
                  {chain.proposed_severity ? (
                    <Badge tone="neutral" data-testid="chain-proposed-severity-badge">
                      {t('proposedSeverity')}: {severityText(chain.proposed_severity)}
                    </Badge>
                  ) : null}
                  <Badge tone="neutral">
                    {t('memberSummary', {count: String(uniqueMemberIDs(steps).length)})}
                  </Badge>
                </div>
                <h3 className="break-words text-base font-semibold text-text">
                  {chain.title || '—'}
                </h3>
                {chain.summary ? (
                  <p className="whitespace-pre-wrap break-words text-sm text-muted">
                    {chain.summary}
                  </p>
                ) : null}
              </div>
              <div className="flex shrink-0 flex-wrap items-center gap-2">
                {onSelectChain ? (
                  <Button
                    variant={isSelected ? 'primary' : 'secondary'}
                    size="sm"
                    data-testid="chain-view-graph-button"
                    aria-pressed={isSelected}
                    onClick={() => onSelectChain(chain.id)}
                  >
                    {isSelected ? t('selectedGraph') : t('viewGraph')}
                  </Button>
                ) : null}
                {chain.status === 'candidate' ? (
                  <>
                    <Button
                      size="sm"
                      data-testid="chain-verify-button"
                      onClick={() => openVerify(chain)}
                    >
                      {t('verify')}
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      data-testid="chain-reject-button"
                      onClick={() => openReject(chain)}
                    >
                      {t('reject')}
                    </Button>
                  </>
                ) : null}
              </div>
            </div>

            <p className="text-xs text-muted">
              {chain.status === 'verified'
                ? t('verifiedNote')
                : chain.status === 'rejected'
                  ? t('rejectedNote')
                  : t('candidateNote')}
            </p>

            {prerequisites.length > 0 ? (
              <div className="space-y-1">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('prerequisites')}
                </div>
                <ul className="list-disc space-y-1 pl-5 text-xs text-text">
                  {prerequisites.map((item, index) => (
                    <li key={`${item}-${index}`} className="break-words">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {chain.impact ? (
              <div className="space-y-1">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('impact')}
                </div>
                <p className="whitespace-pre-wrap break-words text-xs text-text">{chain.impact}</p>
              </div>
            ) : null}

            {chain.remediation ? (
              <div className="space-y-1">
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('remediation')}
                </div>
                <p className="whitespace-pre-wrap break-words text-xs text-text">
                  {chain.remediation}
                </p>
              </div>
            ) : null}

            <div className="space-y-2">
              <div className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('steps')}
              </div>
              <ol className="space-y-2">
                {steps.map((step) => {
                  const finding = findingByID.get(step.finding_id);
                  if (!finding) return null;
                  const refs = parseEvidenceRefs(step);
                  return (
                    <li
                      key={step.id || `${step.seq}-${step.finding_id}`}
                      data-testid="chain-step"
                      data-step-seq={step.seq}
                      className="space-y-1.5 rounded-none border border-border bg-surface-2/40 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="neutral">{t('step', {seq: String(step.seq)})}</Badge>
                        <Badge tone={severityTone(finding.severity)}>
                          {t('memberSeverity')}: {severityText(finding.severity)}
                        </Badge>
                        <Badge tone={statusTone(finding.status)}>
                          {t('verificationState')}: {findingStatusText(finding.status)}
                        </Badge>
                        <span className="text-muted">{roleText(step.step_role)}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <strong className="break-words text-sm text-text">
                          {finding.title || finding.id}
                        </strong>
                        <Link
                          href={{
                            pathname: '/findings',
                            query: {
                              engagement_id: chain.engagement_id,
                              run_id: chain.run_id,
                              finding_id: finding.id,
                            },
                          }}
                          className="break-all font-mono text-primary underline underline-offset-2 hover:opacity-80"
                        >
                          {finding.id}
                        </Link>
                      </div>
                      {step.description ? (
                        <p className="whitespace-pre-wrap break-words text-text">
                          {step.description}
                        </p>
                      ) : null}
                      {refs.refs.length > 0 || refs.artifactIds.length > 0 ? (
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-muted">
                          <span>{t('evidence')}:</span>
                          {refs.refs.length > 0 ? (
                            <span className="break-words">{refs.refs.join(', ')}</span>
                          ) : null}
                          {refs.artifactIds.map((artifactId) => (
                            <a
                              key={artifactId}
                              data-testid="chain-evidence-link"
                              href={apiPaths.artifact(artifactId)}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="break-all font-mono text-primary underline underline-offset-2 hover:opacity-80"
                            >
                              {artifactId}
                            </a>
                          ))}
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ol>
            </div>

            {chain.status === 'verified' ||
            record.verifiedBy ||
            record.demonstratedImpact ||
            record.demonstratedSeverity ||
            record.replayPasses.length > 0 ? (
              <div className="space-y-2 rounded-none border border-border bg-surface-2/40 p-3 text-xs">
                <div className="font-medium text-text">{t('verificationRecord')}</div>
                <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-2">
                  {chain.verification_artifact_id ? (
                    <div className="min-w-0">
                      <dt className="text-muted">{t('verificationArtifact')}</dt>
                      <dd className="mt-0.5">
                        <a
                          data-testid="chain-verification-artifact"
                          href={apiPaths.artifact(chain.verification_artifact_id)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="break-all font-mono text-primary underline underline-offset-2 hover:opacity-80"
                        >
                          {chain.verification_artifact_id}
                        </a>
                      </dd>
                    </div>
                  ) : null}
                  {chain.approval_id || record.approvalID ? (
                    <div className="min-w-0">
                      <dt className="text-muted">{t('approvalId')}</dt>
                      <dd className="mt-0.5 break-all font-mono text-text">
                        {chain.approval_id || record.approvalID}
                      </dd>
                    </div>
                  ) : null}
                  {record.verifiedBy ? (
                    <div className="min-w-0">
                      <dt className="text-muted">{t('verifiedBy')}</dt>
                      <dd className="mt-0.5 break-words text-text">{record.verifiedBy}</dd>
                    </div>
                  ) : null}
                  {record.verifiedAt ? (
                    <div className="min-w-0">
                      <dt className="text-muted">{t('verifiedAt')}</dt>
                      <dd className="mt-0.5 break-words text-text">
                        {formatDateTimeLocal(record.verifiedAt, locale) !== 'N/A'
                          ? formatDateTimeLocal(record.verifiedAt, locale)
                          : record.verifiedAt}
                      </dd>
                    </div>
                  ) : null}
                  {record.demonstratedImpact ? (
                    <div className="min-w-0 sm:col-span-2">
                      <dt className="text-muted">{t('demonstratedImpact')}</dt>
                      <dd className="mt-0.5 whitespace-pre-wrap break-words text-text">
                        {record.demonstratedImpact}
                      </dd>
                    </div>
                  ) : null}
                  {record.demonstratedSeverity ? (
                    <div className="min-w-0">
                      <dt className="text-muted">{t('demonstratedSeverity')}</dt>
                      <dd className="mt-0.5 text-text">
                        {severityText(record.demonstratedSeverity)}
                      </dd>
                    </div>
                  ) : null}
                </dl>
                {record.replayPasses.length > 0 ? (
                  <p className="text-muted">
                    {t('replayPassCount', {count: String(record.replayPasses.length)})}
                  </p>
                ) : record.valid ? (
                  <p className="text-muted">{t('noReplayPasses')}</p>
                ) : null}
                {evidence.artifactIds.length > 0 ? (
                  <div className="space-y-1">
                    <div className="font-medium text-muted">{t('evidenceArtifacts')}</div>
                    <ul className="flex flex-wrap gap-x-3 gap-y-1">
                      {evidence.artifactIds.map((artifactId) => (
                        <li key={artifactId}>
                          <a
                            data-testid="chain-evidence-link"
                            href={apiPaths.artifact(artifactId)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="break-all font-mono text-primary underline underline-offset-2 hover:opacity-80"
                          >
                            {artifactId}
                          </a>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            ) : null}

            {stepUp && stepUp.chainId === chain.id ? (
              <div
                role="alert"
                data-testid="chain-step-up-required"
                className="space-y-3 rounded-none border border-warning/40 bg-warning/10 p-4 text-sm text-text"
              >
                <div>
                  <div className="font-semibold text-warning">{t('stepUpTitle')}</div>
                  <p className="mt-0.5 text-xs text-muted">{t('stepUpDescription')}</p>
                </div>
                <dl className="grid gap-2 text-xs sm:grid-cols-2">
                  <div className="min-w-0">
                    <dt className="text-muted">{t('approvalId')}</dt>
                    <dd
                      data-testid="chain-step-up-approval-id"
                      className="break-all font-mono text-text"
                    >
                      {stepUp.approvalId || '—'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">{t('approvalHash')}</dt>
                    <dd
                      data-testid="chain-step-up-approval-hash"
                      className="break-all font-mono text-text"
                    >
                      {stepUp.approvalHash || '—'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">{t('requiredClasses')}</dt>
                    <dd className="break-words text-text">
                      {stepUp.requiredClasses.length > 0
                        ? stepUp.requiredClasses.join(', ')
                        : '—'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">{t('statusLabel')}</dt>
                    <dd className="break-words text-text">
                      {stepUp.pending ? t('stepUpPending') : stepUp.reason || '—'}
                    </dd>
                  </div>
                </dl>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    data-testid="chain-step-up-retry"
                    loading={retrying}
                    disabled={retrying || !pendingVerification}
                    onClick={() => void retryStepUp()}
                  >
                    {retrying ? t('retrying') : t('retryVerify')}
                  </Button>
                  <Link
                    href={{
                      pathname: '/approvals',
                      query: {engagement_id: chain.engagement_id, id: stepUp.approvalId},
                    }}
                    data-testid="chain-step-up-approvals-link"
                    className="text-xs font-medium text-primary underline underline-offset-2 hover:opacity-80"
                  >
                    {t('openApprovals')}
                  </Link>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={retrying}
                    onClick={() => {
                      setStepUp(null);
                      setPendingVerification(null);
                    }}
                  >
                    {t('dismiss')}
                  </Button>
                </div>
              </div>
            ) : null}
          </article>
        );
      })}

      <Modal
        open={verifyTarget !== null}
        onClose={closeVerify}
        title={t('verifyTitle')}
        closeLabel={t('close')}
        size="lg"
        footer={
          <>
            <Button variant="secondary" onClick={closeVerify} disabled={verifying}>
              {t('cancel')}
            </Button>
            <Button type="submit" form={verifyFormId} loading={verifying}>
              {verifying ? t('verifying') : t('verifySubmit')}
            </Button>
          </>
        }
      >
        <form
          id={verifyFormId}
          data-testid="chain-verify-form"
          onSubmit={submitVerify}
          noValidate
          className="space-y-3"
        >
          <p className="text-xs text-muted">{t('verifyDescription')}</p>
          {verifyError ? (
            <div
              role="alert"
              className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
            >
              {verifyError}
            </div>
          ) : null}
          <fieldset className="space-y-2 rounded-none border border-border p-3">
            <legend className="px-1 text-xs font-medium text-muted">{t('replayPasses')}</legend>
            {verifyRows.map((row, index) => (
              <div key={index} className="space-y-2 rounded-none border border-border p-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-text">
                    {t('replayPass', {index: String(index + 1)})}
                  </span>
                  <Badge tone="neutral">{t('replayModeLabReplica')}</Badge>
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="space-y-1">
                    <label
                      htmlFor={`${baseId}-replay-${index}-finding`}
                      className="text-[11px] text-muted"
                    >
                      {t('findingLabel')}
                    </label>
                    <Select
                      id={`${baseId}-replay-${index}-finding`}
                      aria-label={`${t('findingLabel')} ${index + 1}`}
                      value={row.findingId}
                      onChange={(event) => updateReplayRow(index, 'findingId', event.target.value)}
                    >
                      {verifyMembers.map((memberId) => (
                        <option key={memberId} value={memberId}>
                          {verifyTargetTitle(memberId)} ({memberId})
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor={`${baseId}-replay-${index}-poc`}
                      className="text-[11px] text-muted"
                    >
                      {t('pocRunId')}
                    </label>
                    <Input
                      id={`${baseId}-replay-${index}-poc`}
                      aria-label={`${t('pocRunId')} ${index + 1}`}
                      value={row.pocRunId}
                      onChange={(event) => updateReplayRow(index, 'pocRunId', event.target.value)}
                    />
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor={`${baseId}-replay-${index}-artifact`}
                      className="text-[11px] text-muted"
                    >
                      {t('artifactId')}
                    </label>
                    <Input
                      id={`${baseId}-replay-${index}-artifact`}
                      aria-label={`${t('artifactId')} ${index + 1}`}
                      value={row.artifactId}
                      onChange={(event) =>
                        updateReplayRow(index, 'artifactId', event.target.value)
                      }
                    />
                  </div>
                  <div className="flex items-end gap-2 pb-2">
                    <label className="flex items-center gap-2 text-xs text-text">
                      <input
                        type="checkbox"
                        className="h-4 w-4 rounded-none border border-border accent-[var(--primary)]"
                        checked={row.passed}
                        onChange={(event) =>
                          updateReplayRow(index, 'passed', event.target.checked)
                        }
                      />
                      {t('passed')}
                    </label>
                    {verifyRows.length > 1 ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        type="button"
                        onClick={() =>
                          setVerifyRows((current) =>
                            current.filter((_, rowIndex) => rowIndex !== index),
                          )
                        }
                      >
                        {t('removeReplayPass')}
                      </Button>
                    ) : null}
                  </div>
                </div>
              </div>
            ))}
            <Button variant="secondary" size="sm" type="button" onClick={addReplayRow}>
              {t('addReplayPass')}
            </Button>
          </fieldset>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label
                htmlFor={`${baseId}-verify-evidence`}
                className="text-xs font-medium text-muted"
              >
                {t('evidenceIds')}
              </label>
              <Textarea
                id={`${baseId}-verify-evidence`}
                value={verifyEvidenceIds}
                onChange={(event) => setVerifyEvidenceIds(event.target.value)}
                rows={2}
                aria-describedby={`${baseId}-verify-evidence-hint`}
              />
              <p id={`${baseId}-verify-evidence-hint`} className="text-[11px] text-muted">
                {t('evidenceIdsHint')}
              </p>
            </div>
            <div className="space-y-1">
              <label
                htmlFor={`${baseId}-verify-repro`}
                className="text-xs font-medium text-muted"
              >
                {t('reproductionArtifactIds')}
              </label>
              <Textarea
                id={`${baseId}-verify-repro`}
                value={verifyReproductionIds}
                onChange={(event) => setVerifyReproductionIds(event.target.value)}
                rows={2}
                aria-describedby={`${baseId}-verify-repro-hint`}
              />
              <p id={`${baseId}-verify-repro-hint`} className="text-[11px] text-muted">
                {t('reproductionArtifactIdsHint')}
              </p>
            </div>
          </div>

          <div className="space-y-1">
            <label
              htmlFor={`${baseId}-verify-impact`}
              className="text-xs font-medium text-muted"
            >
              {t('demonstratedImpact')}
            </label>
            <Textarea
              id={`${baseId}-verify-impact`}
              value={verifyImpact}
              onChange={(event) => setVerifyImpact(event.target.value)}
              rows={2}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label
                htmlFor={`${baseId}-verify-severity`}
                className="text-xs font-medium text-muted"
              >
                {t('demonstratedSeverity')}
              </label>
              <Select
                id={`${baseId}-verify-severity`}
                value={verifySeverity}
                onChange={(event) => setVerifySeverity(event.target.value)}
              >
                {VERIFY_SEVERITIES.map((severity) => (
                  <option key={severity} value={severity}>
                    {severityText(severity)}
                  </option>
                ))}
              </Select>
            </div>
            <div className="space-y-1">
              <label
                htmlFor={`${baseId}-verify-by`}
                className="text-xs font-medium text-muted"
              >
                {t('verifiedBy')}
              </label>
              <Input
                id={`${baseId}-verify-by`}
                value={verifyVerifiedBy}
                onChange={(event) => setVerifyVerifiedBy(event.target.value)}
              />
            </div>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={rejectTarget !== null}
        title={t('rejectTitle')}
        description={t('rejectDescription')}
        confirmLabel={rejecting ? t('rejecting') : t('rejectSubmit')}
        cancelLabel={t('cancel')}
        loading={rejecting}
        onCancel={() => {
          if (!rejecting) setRejectTarget(null);
        }}
        onConfirm={() => {
          void submitReject();
        }}
      >
        <form data-testid="chain-reject-form" onSubmit={(event) => event.preventDefault()}>
          {rejectError ? (
            <p role="alert" className="mb-2 text-xs text-danger">
              {rejectError}
            </p>
          ) : null}
          <label htmlFor={`${baseId}-reject-reason`} className="text-xs font-medium text-muted">
            {t('rejectReason')}
          </label>
          <Textarea
            id={`${baseId}-reject-reason`}
            className="mt-1"
            value={rejectReason}
            onChange={(event) => {
              setRejectReason(event.target.value);
              if (rejectError) setRejectError('');
            }}
            rows={3}
          />
        </form>
      </ConfirmDialog>
    </div>
  );
}
