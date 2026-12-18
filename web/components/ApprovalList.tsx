'use client';

import {useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {Badge, Button, Input} from '@/components/ui';
import {approveApproval, denyApproval} from '@/lib/api';
import {
  formatDateTimeLocal,
  humanizeEnum,
  severityTone,
  statusTone,
  truncate,
} from '@/lib/format';
import {parseApprovalProposalAction} from '@/lib/m6Ui.mjs';
import {errorMessage} from '@/lib/run';
import type {Approval} from '@/lib/types';

export type ApprovalListProps = {
  approvals: Approval[];
  onDecided?: () => void | Promise<void>;
  emptyLabel?: string;
  showRunLink?: boolean;
  /** When provided, cards become selectable buttons for a master/detail layout. */
  selectable?: boolean;
  selectedId?: string | null;
  onSelect?: (approval: Approval) => void;
};

const RISK_KEYS: Record<string, string> = {
  low: 'riskLow',
  medium: 'riskMedium',
  high: 'riskHigh',
  critical: 'riskCritical',
};

const APPROVAL_KIND_KEYS: Record<string, string> = {
  tool_invocation: 'kindToolInvocation',
  session_action: 'kindSessionAction',
  batch: 'kindBatch',
  phase: 'kindPhase',
  cloud_action: 'kindCloudAction',
  service_action: 'kindServiceAction',
  poc_replay: 'kindPocReplay',
  research_action: 'kindResearchAction',
  report_export: 'kindReportExport',
};

function hasConsumed(value: string | null | undefined): boolean {
  if (!value) return false;
  return !value.startsWith('0001-01-01') && !Number.isNaN(Date.parse(value));
}

const NETWORK_KEYS: Record<string, string> = {
  gateway: 'networkGateway',
  proxy: 'networkProxy',
  offline: 'networkOffline',
  research: 'networkResearch',
  local: 'networkLocal',
  none: 'networkNone',
};

const CAP_FIELDS: Array<{key: string; labelKey: string}> = [
  {key: 'packets_per_second', labelKey: 'capPacketsPerSecond'},
  {key: 'packet_burst', labelKey: 'capPacketBurst'},
  {key: 'connections_per_minute', labelKey: 'capConnectionsPerMinute'},
  {key: 'connection_burst', labelKey: 'capConnectionBurst'},
  {key: 'max_concurrent', labelKey: 'capMaxConcurrent'},
  {key: 'dns_queries_per_minute', labelKey: 'capDNSQueriesPerMinute'},
  {key: 'dns_burst', labelKey: 'capDNSBurst'},
];

// Parsing of proposed_action_json fields (normalized_argv, image_id,
// scope_rule_count, matched_scope_rule_ids, network_mode, approval_class,
// l3_policy, effective_l3_caps) lives in parseApprovalProposalAction so the
// component only receives validated plain strings/numbers for React text nodes.
export function ApprovalProposalSummary({approval}: {approval: Approval}) {
  const t = useTranslations('Approvals');
  const tTools = useTranslations('Tools');
  const view = parseApprovalProposalAction(approval.proposed_action_json);

  if (!view.valid) {
    if (!view.rawText) {
      return <p className="text-xs text-muted">{t('proposedActionEmpty')}</p>;
    }
    return (
      <div className="space-y-1.5">
        <p className="text-xs text-warning">{t('proposedActionMalformed')}</p>
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
          {view.rawText}
        </pre>
      </div>
    );
  }

  const risk = view.risk || approval.risk || '';
  const riskKey = RISK_KEYS[risk.trim().toLowerCase()];
  const riskText = riskKey ? t(riskKey) : humanizeEnum(risk);
  const networkKey = NETWORK_KEYS[view.networkMode.trim().toLowerCase()];
  const networkText = view.networkMode
    ? networkKey
      ? tTools(networkKey)
      : humanizeEnum(view.networkMode)
    : '';
  const matchedCount = view.matchedScopeRuleIds.length;

  return (
    <div className="space-y-3 text-xs" data-testid="approval-proposal-summary">
      <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-2">
        {view.tool ? (
          <div className="min-w-0">
            <dt className="text-muted">{t('toolLabel')}</dt>
            <dd className="mt-0.5 break-all font-mono text-text">{view.tool}</dd>
          </div>
        ) : null}
        <div className="min-w-0">
          <dt className="text-muted">{t('effectiveRiskLabel')}</dt>
          <dd className="mt-0.5">
            <Badge tone={severityTone(risk)}>{riskText}</Badge>
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-muted">{t('effectiveApprovalClassLabel')}</dt>
          <dd className="mt-0.5 break-all font-mono text-text">
            {view.approvalClass || '—'}
          </dd>
        </div>
        {view.networkMode ? (
          <div className="min-w-0">
            <dt className="text-muted">{t('networkModeLabel')}</dt>
            <dd className="mt-0.5">
              <Badge
                tone={view.networkMode.trim().toLowerCase() === 'gateway' ? 'warning' : 'neutral'}
                data-testid="approval-network-mode"
                title={view.networkMode}
              >
                {networkText}
              </Badge>
            </dd>
          </div>
        ) : null}
        {view.toolClass ? (
          <div className="min-w-0">
            <dt className="text-muted">{t('toolClassLabel')}</dt>
            <dd className="mt-0.5 break-all font-mono text-text">{view.toolClass}</dd>
          </div>
        ) : null}
        {view.actionKey ? (
          <div className="min-w-0">
            <dt className="text-muted">{t('actionKeyLabel')}</dt>
            <dd className="mt-0.5 break-all font-mono text-text">{view.actionKey}</dd>
          </div>
        ) : null}
      </dl>

      {view.argv.length > 0 ? (
        <div>
          <div className="text-muted">{t('argvLabel')}</div>
          <pre
            data-testid="approval-argv"
            className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface-2 p-2.5 font-mono text-text"
          >
            {view.argv.join('\n')}
          </pre>
        </div>
      ) : null}

      {view.image || view.imageId ? (
        <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-2">
          {view.image ? (
            <div className="min-w-0">
              <dt className="text-muted">{t('imageLabel')}</dt>
              <dd className="mt-0.5 break-all font-mono text-text">{view.image}</dd>
            </div>
          ) : null}
          {view.imageId ? (
            <div className="min-w-0">
              <dt className="text-muted">{t('imageDigestLabel')}</dt>
              <dd className="mt-0.5 break-all font-mono text-text">{view.imageId}</dd>
            </div>
          ) : null}
        </dl>
      ) : null}

      <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-2">
        {view.scopeRuleCount !== null ? (
          <div className="min-w-0">
            <dt className="text-muted">{t('scopeRulesLabel')}</dt>
            <dd className="mt-0.5 tabular-nums text-text">{view.scopeRuleCount}</dd>
          </div>
        ) : null}
        {view.matchedScopeRuleIds.length > 0 || view.scopeRuleCount !== null ? (
          <div className="min-w-0">
            <dt className="text-muted">{t('matchedRulesLabel')}</dt>
            <dd className="mt-0.5 tabular-nums text-text">{matchedCount}</dd>
          </div>
        ) : null}
        {view.matchedScopeRuleIds.length > 0 ? (
          <div className="min-w-0 sm:col-span-2">
            <dt className="text-muted">{t('matchedRuleIdsLabel')}</dt>
            <dd className="mt-0.5 break-all font-mono text-text">
              {view.matchedScopeRuleIds.join(', ')}
            </dd>
          </div>
        ) : null}
        {view.resolvedIps.length > 0 ? (
          <div className="min-w-0 sm:col-span-2">
            <dt className="text-muted">{t('resolvedIPsLabel')}</dt>
            <dd className="mt-0.5 break-all font-mono text-text">
              {view.resolvedIps.join(', ')}
            </dd>
          </div>
        ) : null}
      </dl>

      {view.l3Available ? (
        <section
          className="space-y-2 rounded-card border border-border bg-surface-2/40 p-3"
          data-testid="approval-l3-summary"
        >
          <div className="font-medium uppercase tracking-wide text-muted">{t('l3SummaryTitle')}</div>
          <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-2">
            {view.gatewayProtocols.length > 0 ? (
              <div className="min-w-0">
                <dt className="text-muted">{t('gatewayProtocolsLabel')}</dt>
                <dd className="mt-0.5 break-all font-mono text-text">
                  {view.gatewayProtocols.join(', ')}
                </dd>
              </div>
            ) : null}
            {view.l3SegmentName || view.l3SegmentCidr ? (
              <div className="min-w-0">
                <dt className="text-muted">{t('l3SegmentLabel')}</dt>
                <dd className="mt-0.5 break-all font-mono text-text">
                  {[view.l3SegmentName, view.l3SegmentCidr].filter(Boolean).join(' · ')}
                </dd>
              </div>
            ) : null}
          </dl>

          <div>
            <div className="text-muted">{t('l3AllowRulesLabel')}</div>
            {view.l3Allow.length > 0 ? (
              <ul className="mt-1 space-y-1 font-mono text-text">
                {view.l3Allow.map((rule, index) => (
                  <li
                    key={`${rule.target}-${rule.protocol}-${rule.port}-${index}`}
                    className="break-all"
                    data-testid="approval-l3-allow-rule"
                  >
                    {rule.target || '—'} {rule.protocol || '—'}/{rule.port || '—'}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-1 text-muted">{t('l3NoAllowRules')}</p>
            )}
          </div>

          {view.l3DnsAllow.length > 0 ? (
            <div>
              <div className="text-muted">{t('l3DnsAllowLabel')}</div>
              <div className="mt-1 break-all font-mono text-text">
                {view.l3DnsAllow.join(', ')}
              </div>
            </div>
          ) : null}

          {view.l3Exclude.length > 0 ? (
            <div>
              <div className="text-muted">{t('l3ExcludesLabel')}</div>
              <div className="mt-1 break-all font-mono text-text">
                {view.l3Exclude.join(', ')}
              </div>
            </div>
          ) : null}

          {view.caps ? (
            <div>
              <div className="text-muted">{t('effectiveCapsTitle')}</div>
              <dl className="mt-1 grid gap-x-4 gap-y-1 sm:grid-cols-2">
                {CAP_FIELDS.map(({key, labelKey}) => (
                  <div key={key} className="flex items-baseline justify-between gap-2">
                    <dt className="text-muted">{t(labelKey)}</dt>
                    <dd className="font-medium tabular-nums text-text">
                      {view.caps
                        ? ((view.caps as Record<string, number | null>)[key] ?? '—')
                        : '—'}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          ) : null}
        </section>
      ) : null}

      <details className="rounded-card border border-border bg-surface-2/60">
        <summary className="cursor-pointer px-3 py-2 text-muted">
          {t('rawProposedAction')}
        </summary>
        <pre className="max-h-56 overflow-auto border-t border-border p-3 font-mono text-text">
          {view.parsedText || view.rawText}
        </pre>
      </details>
    </div>
  );
}

export default function ApprovalList({
  approvals,
  onDecided,
  emptyLabel,
  showRunLink = false,
  selectable,
  selectedId = null,
  onSelect,
}: ApprovalListProps) {
  const t = useTranslations('Approvals');
  const locale = useLocale();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [deciding, setDeciding] = useState<{id: string; action: 'approve' | 'deny'} | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const isSelectable = selectable ?? onSelect !== undefined;

  const statusLabels: Record<string, string> = {
    pending: t('statusPending'),
    approved: t('statusApproved'),
    denied: t('statusDenied'),
    expired: t('statusExpired'),
  };
  const statusText = (status: string) => statusLabels[status] ?? humanizeEnum(status);
  const riskText = (risk: string) => {
    const key = RISK_KEYS[risk.trim().toLowerCase()];
    return key ? t(key) : humanizeEnum(risk);
  };
  const approvalKindText = (kind: string | undefined) => {
    const key = APPROVAL_KIND_KEYS[(kind ?? '').trim().toLowerCase()];
    return key ? t(key) : humanizeEnum(kind || 'tool_invocation');
  };

  async function decide(id: string, action: 'approve' | 'deny') {
    setDeciding({id, action});
    setError('');
    setNotice('');
    try {
      const reason = reasons[id] ?? '';
      if (action === 'approve') {
        await approveApproval(id, reason);
      } else {
        await denyApproval(id, reason);
      }
      setReasons((current) => {
        const next = {...current};
        delete next[id];
        return next;
      });
      setNotice(t(action === 'approve' ? 'approved' : 'denied'));
      if (onDecided) {
        await onDecided();
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setDeciding(null);
    }
  }

  if (approvals.length === 0) {
    return <p className="text-sm text-muted">{emptyLabel ?? t('empty')}</p>;
  }

  if (isSelectable) {
    return (
      <ul className="space-y-3" aria-label={t('listAriaLabel')}>
        {approvals.map((approval) => {
          const selected = selectedId === approval.id;
          return (
            <li key={approval.id}>
              <button
                type="button"
                aria-pressed={selected}
                onClick={() => onSelect?.(approval)}
                className={
                  'w-full space-y-2.5 rounded-card border p-4 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-surface ' +
                  (selected
                    ? 'border-primary bg-primary/10'
                    : 'border-border bg-surface hover:bg-surface-2/60')
                }
              >
                <span className="flex flex-wrap items-start justify-between gap-2">
                  <span className="min-w-0 break-words text-sm font-semibold text-text">
                    {approval.description || '—'}
                  </span>
                  <span className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={severityTone(approval.risk)}>
                      {t('risk')}: {riskText(approval.risk)}
                    </Badge>
                    <Badge tone={statusTone(approval.status)}>{statusText(approval.status)}</Badge>
                  </span>
                </span>
                <span className="block space-y-1 text-xs text-muted">
                  <span className="block break-all font-mono">
                    {t('approvalId')}: {approval.approval_id || approval.id || '—'}
                  </span>
                  <span className="block">
                    {t('approvalKind')}: {approvalKindText(approval.approval_kind)}
                  </span>
                  {(approval.required_classes ?? []).length > 0 ? (
                    <span className="block break-words">
                      {t('requiredClasses')}: {(approval.required_classes ?? []).join(', ')}
                    </span>
                  ) : null}
                  {approval.approval_hash || approval.invocation_hash ? (
                    <span className="block break-all font-mono">
                      {t('approvalHash')}:{' '}
                      {truncate(approval.approval_hash || approval.invocation_hash, 24)}
                    </span>
                  ) : null}
                  <span className="block">
                    {t('requestedAt')}: {formatDateTimeLocal(approval.requested_at, locale)}
                  </span>
                  {approval.expires_at && !approval.expires_at.startsWith('0001-01-01') ? (
                    <span className="block">
                      {t('expiresAt')}: {formatDateTimeLocal(approval.expires_at, locale)}
                    </span>
                  ) : null}
                  {hasConsumed(approval.consumed_at) ? (
                    <span className="block">
                      {t('consumedAt')}: {formatDateTimeLocal(approval.consumed_at, locale)}
                      {approval.consumed_ref ? ` · ${t('consumedRef')}: ${approval.consumed_ref}` : ''}
                    </span>
                  ) : null}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    );
  }

  return (
    <div className="space-y-3">
      {error && (
        <p
          role="alert"
          className="rounded-card border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
        >
          {error}
        </p>
      )}
      {notice && (
        <p
          role="status"
          className="rounded-card border border-success/40 bg-success/10 px-3 py-2 text-sm text-success"
        >
          {notice}
        </p>
      )}
      <div className="space-y-3">
        {approvals.map((approval) => {
          const isPending = approval.status === 'pending';
          return (
            <article
              key={approval.id}
              className="space-y-3 rounded-card border border-border bg-surface p-4 shadow-sm"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <strong className="min-w-0 break-words text-sm font-semibold text-text">
                  {approval.description || '—'}
                </strong>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={severityTone(approval.risk)}>
                    {t('risk')}: {riskText(approval.risk)}
                  </Badge>
                  <Badge tone={statusTone(approval.status)}>
                    {t('status')}: {statusText(approval.status)}
                  </Badge>
                </div>
              </div>

              <dl className="grid gap-x-4 gap-y-1 text-xs text-muted sm:grid-cols-2">
                <div className="min-w-0 break-all">
                  <dt className="inline">{t('approvalId')}: </dt>
                  <dd className="inline font-mono text-text">
                    {approval.approval_id || approval.id || '—'}
                  </dd>
                </div>
                <div className="min-w-0 break-all">
                  <dt className="inline">{t('approvalKind')}: </dt>
                  <dd className="inline text-text">{approvalKindText(approval.approval_kind)}</dd>
                </div>
                {approval.approval_hash || approval.invocation_hash ? (
                  <div className="min-w-0 break-all">
                    <dt className="inline">{t('approvalHash')}: </dt>
                    <dd
                      className="inline font-mono text-text"
                      title={approval.approval_hash || approval.invocation_hash}
                    >
                      {truncate(approval.approval_hash || approval.invocation_hash, 24)}
                    </dd>
                  </div>
                ) : null}
                {(approval.required_classes ?? []).length > 0 ? (
                  <div className="min-w-0 break-all">
                    <dt className="inline">{t('requiredClasses')}: </dt>
                    <dd className="inline text-text">
                      {(approval.required_classes ?? []).join(', ')}
                    </dd>
                  </div>
                ) : null}
                <div className="min-w-0 break-all">
                  <dt className="inline">{t('node')}: </dt>
                  <dd className="inline font-mono text-text">{approval.node_id || '—'}</dd>
                </div>
                <div className="min-w-0 break-all">
                  <dt className="inline">{t('run')}: </dt>
                  <dd className="inline font-mono text-text">
                    {approval.run_id ? (
                      showRunLink ? (
                        <Link
                          href={{pathname: '/runs', query: {id: approval.run_id}}}
                          className="text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          {approval.run_id}
                        </Link>
                      ) : (
                        approval.run_id
                      )
                    ) : (
                      '—'
                    )}
                  </dd>
                </div>
                {approval.tool_invocation_id ? (
                  <div className="min-w-0 break-all">
                    <dt className="inline">{t('toolInvocation')}: </dt>
                    <dd className="inline font-mono text-text">{approval.tool_invocation_id}</dd>
                  </div>
                ) : null}
                {approval.invocation_hash ? (
                  <div className="min-w-0 break-all">
                    <dt className="inline">{t('invocationHash')}: </dt>
                    <dd
                      className="inline font-mono text-text"
                      title={approval.invocation_hash}
                    >
                      {truncate(approval.invocation_hash, 24)}
                    </dd>
                  </div>
                ) : null}
              </dl>

              <div>
                <div className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('proposedAction')}
                </div>
                <div className="mt-1">
                  <ApprovalProposalSummary approval={approval} />
                </div>
              </div>

              <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                <span>
                  {t('requestedAt')}: {formatDateTimeLocal(approval.requested_at, locale)}
                </span>
                <span>
                  {t('expiresAt')}: {formatDateTimeLocal(approval.expires_at, locale)}
                </span>
                {approval.decided_at && !approval.decided_at.startsWith('0001-01-01') && (
                  <span>
                    {t('decidedAt')}: {formatDateTimeLocal(approval.decided_at, locale)}
                  </span>
                )}
                <span>
                  {t('consumedAt')}:{' '}
                  {hasConsumed(approval.consumed_at)
                    ? formatDateTimeLocal(approval.consumed_at, locale)
                    : t('notConsumed')}
                </span>
                {approval.consumed_ref ? (
                  <span>
                    {t('consumedRef')}: {approval.consumed_ref}
                  </span>
                ) : null}
              </div>

              {isPending ? (
                <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
                  <Input
                    value={reasons[approval.id] ?? ''}
                    onChange={(event) =>
                      setReasons({...reasons, [approval.id]: event.target.value})
                    }
                    placeholder={t('reasonPlaceholder')}
                    aria-label={t('reasonExisting')}
                    className="h-9 sm:min-w-56 sm:flex-1"
                  />
                  <div className="flex gap-2">
                    <Button
                      size="sm"
                      loading={deciding?.id === approval.id && deciding.action === 'approve'}
                      disabled={deciding !== null}
                      onClick={() => {
                        void decide(approval.id, 'approve');
                      }}
                    >
                      {t('approve')}
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      loading={deciding?.id === approval.id && deciding.action === 'deny'}
                      disabled={deciding !== null}
                      onClick={() => {
                        void decide(approval.id, 'deny');
                      }}
                    >
                      {t('deny')}
                    </Button>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-muted">
                  {t('reason')}: {approval.reason || '—'}
                </p>
              )}
            </article>
          );
        })}
      </div>
    </div>
  );
}
