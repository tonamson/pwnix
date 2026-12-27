'use client';

import {useId} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {Badge} from '@/components/ui';
import {apiPaths} from '@/lib/api';
import {cn} from '@/lib/cn';
import {
  chainStatusLabelKey,
  chainStatusTone,
  collectChainEvidence,
  findingStatusLabelKey,
  indexFindings,
  isChainSafeForScope,
  normalizeSteps,
  parseEvidenceRefs,
  parseVerificationRecord,
  severityLabelKey,
  stepRoleLabelKey,
} from '@/lib/chainsUi.mjs';
import {humanizeEnum, severityTone, statusTone} from '@/lib/format';
import type {Finding, FindingChainWithSteps} from '@/lib/types';

export type ChainGraphProps = {
  chain: FindingChainWithSteps;
  findings: Finding[];
  engagementId?: string;
  runId?: string;
  ariaLabel?: string;
};

const NODE_WIDTH = 560;
const NODE_HEIGHT = 172;
const GAP_Y = 44;
const PADDING = 20;

export default function ChainGraph({
  chain,
  findings,
  engagementId,
  runId,
  ariaLabel,
}: ChainGraphProps) {
  const t = useTranslations('Chains');
  const markerId = `chain-arrow-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`;

  // Defense in depth: never render nodes whose member findings are not all in
  // the selected engagement/run, even if the API returned a foreign chain.
  if (
    !isChainSafeForScope(chain, findings, {
      engagementId: (engagementId ?? '').trim() || chain.engagement_id,
      runId: (runId ?? '').trim() || chain.run_id,
    })
  ) {
    return null;
  }

  const steps = normalizeSteps(chain);
  if (steps.length === 0) return null;

  const findingByID = indexFindings(findings);
  const record = parseVerificationRecord(chain);
  const evidence = collectChainEvidence(chain, steps);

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

  const chainTone = chainStatusTone(chain.status);
  const frameClass =
    chainTone === 'success'
      ? 'border-success/50 bg-success/5'
      : chainTone === 'warning'
        ? 'border-warning/50 bg-warning/5'
        : chainTone === 'danger'
          ? 'border-danger/50 bg-danger/5'
          : 'border-border bg-surface';

  const width = NODE_WIDTH + PADDING * 2;
  const height = PADDING * 2 + steps.length * NODE_HEIGHT + (steps.length - 1) * GAP_Y;
  const nodeX = PADDING;
  const centerX = nodeX + NODE_WIDTH / 2;

  const statusNote =
    chain.status === 'verified'
      ? t('verifiedNote')
      : chain.status === 'rejected'
        ? t('rejectedNote')
        : t('candidateNote');

  return (
    <section
      data-testid="chain-graph"
      data-chain-id={chain.id}
      data-chain-status={chain.status}
      aria-label={ariaLabel ?? t('graphAriaLabel')}
      className={cn('space-y-3 rounded-none border p-4', frameClass)}
    >
      <header className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold text-text">{t('graphTitle')}</span>
          <Badge tone={chainTone} data-testid="chain-graph-status">
            {chainStatusText(chain.status)}
          </Badge>
          <Badge
            tone={severityTone(chain.chain_severity)}
            data-testid="chain-graph-severity"
          >
            {t('chainSeverity')}: {severityText(chain.chain_severity)}
          </Badge>
          {chain.proposed_severity ? (
            <Badge tone="neutral" data-testid="chain-graph-proposed-severity">
              {t('proposedSeverity')}: {severityText(chain.proposed_severity)}
            </Badge>
          ) : null}
        </div>
        <p className="break-words text-sm font-medium text-text">{chain.title || '—'}</p>
        {chain.summary ? (
          <p className="whitespace-pre-wrap break-words text-xs text-muted">{chain.summary}</p>
        ) : null}
        <p className="text-xs text-muted">{statusNote}</p>
        {record.valid && record.demonstratedImpact ? (
          <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
            <div className="min-w-0">
              <dt className="text-muted">{t('demonstratedImpact')}</dt>
              <dd className="break-words text-text">{record.demonstratedImpact}</dd>
            </div>
            {record.demonstratedSeverity ? (
              <div className="min-w-0">
                <dt className="text-muted">{t('demonstratedSeverity')}</dt>
                <dd className="text-text">{severityText(record.demonstratedSeverity)}</dd>
              </div>
            ) : null}
            {record.verifiedBy ? (
              <div className="min-w-0">
                <dt className="text-muted">{t('verifiedBy')}</dt>
                <dd className="break-words text-text">{record.verifiedBy}</dd>
              </div>
            ) : null}
            {record.verifiedAt ? (
              <div className="min-w-0">
                <dt className="text-muted">{t('verifiedAt')}</dt>
                <dd className="break-all font-mono text-text">{record.verifiedAt}</dd>
              </div>
            ) : null}
          </dl>
        ) : null}
        {chain.verification_artifact_id ? (
          <p className="text-xs text-muted">
            {t('verificationArtifact')}:{' '}
            <a
              data-testid="chain-graph-verification-artifact"
              href={apiPaths.artifact(chain.verification_artifact_id)}
              target="_blank"
              rel="noopener noreferrer"
              className="break-all font-mono text-primary underline underline-offset-2 hover:opacity-80"
            >
              {chain.verification_artifact_id}
            </a>
          </p>
        ) : null}
        {evidence.artifactIds.length > 0 ? (
          <div className="space-y-1 text-xs">
            <div className="font-medium text-muted">{t('evidenceArtifacts')}</div>
            <ul className="flex flex-wrap gap-1.5">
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
      </header>

      <div
        role="group"
        aria-label={t('graphAriaLabel')}
        className="max-h-[70vh] overflow-auto rounded-none border border-border bg-surface-2/40"
      >
        <div className="relative" style={{width, height}}>
          <svg
            width={width}
            height={height}
            viewBox={`0 0 ${width} ${height}`}
            aria-hidden="true"
            className="absolute left-0 top-0"
            fill="none"
          >
            <defs>
              <marker
                id={markerId}
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="8"
                markerHeight="8"
                markerUnits="userSpaceOnUse"
                orient="auto"
              >
                <path
                  d="M0,0 L10,5 L0,10 z"
                  style={{
                    fill:
                      chain.status === 'verified'
                        ? 'var(--success)'
                        : chain.status === 'rejected'
                          ? 'var(--danger)'
                          : 'var(--warning)',
                  }}
                />
              </marker>
            </defs>
            {steps.slice(0, -1).map((step, index) => {
              const fromY = PADDING + index * (NODE_HEIGHT + GAP_Y) + NODE_HEIGHT;
              const toY = PADDING + (index + 1) * (NODE_HEIGHT + GAP_Y);
              const midY = (fromY + toY) / 2;
              const path = `M${centerX},${fromY} C${centerX},${midY} ${centerX},${midY} ${centerX},${toY}`;
              return (
                <path
                  key={`${step.id}-${index}`}
                  data-testid="chain-edge"
                  d={path}
                  strokeWidth={2}
                  strokeLinecap="round"
                  markerEnd={`url(#${markerId})`}
                  style={{
                    stroke:
                      chain.status === 'verified'
                        ? 'var(--success)'
                        : chain.status === 'rejected'
                          ? 'var(--danger)'
                          : 'var(--warning)',
                  }}
                />
              );
            })}
          </svg>
          <div role="list" aria-label={t('graphNodesLabel')}>
            {steps.map((step, index) => {
              const finding = findingByID.get(step.finding_id);
              if (!finding) return null;
              const top = PADDING + index * (NODE_HEIGHT + GAP_Y);
              const stepEvidence = parseEvidenceRefs(step);
              return (
                <div
                  key={step.id || `${step.finding_id}-${index}`}
                  role="listitem"
                  data-testid="chain-graph-node"
                  data-seq={step.seq}
                  data-finding-id={step.finding_id}
                  data-finding-status={finding.status}
                  className="absolute"
                  style={{left: nodeX, top, width: NODE_WIDTH, height: NODE_HEIGHT}}
                >
                  <article
                    className={cn(
                      'flex h-full w-full flex-col gap-1.5 overflow-hidden rounded-none border bg-surface p-3 text-left shadow-none',
                      finding.status === 'verified' ? 'border-success/40' : 'border-border',
                    )}
                  >
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <Badge tone="neutral">{t('step', {seq: String(step.seq)})}</Badge>
                      <Badge tone={severityTone(finding.severity)}>
                        {severityText(finding.severity)}
                      </Badge>
                      <Badge tone={statusTone(finding.status)}>
                        {findingStatusText(finding.status)}
                      </Badge>
                      <span className="text-muted">{roleText(step.step_role)}</span>
                    </div>
                    <p className="break-words text-sm font-semibold text-text">
                      {finding.title || finding.id}
                    </p>
                    <p className="break-all font-mono text-[11px] text-muted">
                      {t('findingId')}: {finding.id}
                    </p>
                    {step.description ? (
                      <p className="break-words text-xs text-text">{step.description}</p>
                    ) : null}
                    <div className="mt-auto flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                      <Link
                        href={{
                          pathname: '/findings',
                          query: {
                            engagement_id: chain.engagement_id,
                            run_id: chain.run_id,
                            finding_id: finding.id,
                          },
                        }}
                        data-testid="chain-node-finding-link"
                        className="font-medium text-primary underline underline-offset-2 hover:opacity-80"
                      >
                        {t('openFinding')}
                      </Link>
                      {stepEvidence.refs.length > 0 ? (
                        <span className="min-w-0 break-words text-muted">
                          {t('evidence')}: {stepEvidence.refs.join(', ')}
                        </span>
                      ) : null}
                      {stepEvidence.artifactIds.map((artifactId) => (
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
                  </article>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
