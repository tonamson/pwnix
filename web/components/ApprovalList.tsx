'use client';

import {useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {Badge, Button, Input} from '@/components/ui';
import {approveApproval, denyApproval} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, severityTone, statusTone, truncate} from '@/lib/format';
import {errorMessage, prettyJSON} from '@/lib/run';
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
                    {t('id')}: {approval.id || '—'}
                  </span>
                  <span className="block">
                    {t('requestedAt')}: {formatDateTimeLocal(approval.requested_at, locale)}
                  </span>
                  {approval.expires_at && !approval.expires_at.startsWith('0001-01-01') ? (
                    <span className="block">
                      {t('expiresAt')}: {formatDateTimeLocal(approval.expires_at, locale)}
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
          const proposed = prettyJSON(approval.proposed_action_json);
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
                  <dt className="inline">{t('id')}: </dt>
                  <dd className="inline font-mono text-text">{approval.id || '—'}</dd>
                </div>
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
                <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface-2 p-2.5 font-mono text-xs text-text">
                  {proposed || approval.proposed_action_json || '—'}
                </pre>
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
