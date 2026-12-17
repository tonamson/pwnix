'use client';

import {useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {apiFetch, apiPaths} from '@/lib/api';
import type {Approval} from '@/lib/types';

export type ApprovalListProps = {
  approvals: Approval[];
  onDecided?: () => void | Promise<void>;
  emptyLabel?: string;
  showRunLink?: boolean;
};

function displayDate(value: string): string {
  if (!value || value.startsWith('0001-01-01')) return '—';
  return value;
}

function textOf(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '';
  }
}

export default function ApprovalList({approvals, onDecided, emptyLabel, showRunLink = false}: ApprovalListProps) {
  const t = useTranslations('Approvals');
  const locale = useLocale();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [decidingId, setDecidingId] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const statusLabels: Record<string, string> = {
    pending: t('statusPending'),
    approved: t('statusApproved'),
    denied: t('statusDenied'),
    expired: t('statusExpired'),
  };
  const statusText = (status: string) => statusLabels[status] ?? status;

  async function decide(id: string, action: 'approve' | 'deny') {
    setDecidingId(id);
    setError('');
    try {
      await apiFetch(apiPaths.approvalDecision(id, action), {
        method: 'POST',
        body: JSON.stringify({reason: reasons[id] ?? ''}),
      });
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
      setNotice('');
      setError((err as Error).message);
    } finally {
      setDecidingId(null);
    }
  }

  if (approvals.length === 0) {
    return <p>{emptyLabel ?? t('empty')}</p>;
  }

  return (
    <div>
      {error && (
        <p role="alert" style={{color: '#ff9c9c'}}>
          {error}
        </p>
      )}
      {notice && (
        <p role="status" style={{color: '#9fe3a8'}}>
          {notice}
        </p>
      )}
      <div style={{display: 'grid', gap: 12}}>
        {approvals.map((approval) => {
          const isPending = approval.status === 'pending';
          return (
            <article
              key={approval.id}
              style={{border: '1px solid #2a3755', borderRadius: 8, padding: 12, background: '#0e1526'}}
            >
              <div style={{display: 'flex', flexWrap: 'wrap', gap: 8, justifyContent: 'space-between'}}>
                <strong>{approval.description || '—'}</strong>
                <span style={{fontSize: 13}}>
                  {t('risk')}: {approval.risk || '—'} · {t('status')}: {statusText(approval.status)}
                </span>
              </div>
              <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 4}}>
                {t('id')}: {approval.id || '—'} · {t('node')}: {approval.node_id || '—'} ·{' '}
                {t('run')}:{' '}
                {approval.run_id ? (
                  showRunLink ? (
                    <a href={`/${locale}/runs?id=${encodeURIComponent(approval.run_id)}`} style={{color: '#9cc2ff'}}>
                      {approval.run_id}
                    </a>
                  ) : (
                    approval.run_id
                  )
                ) : (
                  '—'
                )}
                {approval.tool_invocation_id ? ` · ${approval.tool_invocation_id}` : ''}
              </div>

              <div style={{marginTop: 8}}>
                <div style={{fontSize: 12, color: '#8fa2c8'}}>{t('proposedAction')}</div>
                <pre
                  style={{
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-word',
                    margin: '4px 0 0',
                    padding: 8,
                    background: '#0b1020',
                    border: '1px solid #1c2944',
                    borderRadius: 6,
                    fontSize: 12,
                  }}
                >
                  {textOf(approval.proposed_action_json) || '—'}
                </pre>
              </div>

              <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 8, display: 'flex', flexWrap: 'wrap', gap: 12}}>
                <span>
                  {t('requestedAt')}: {displayDate(approval.requested_at)}
                </span>
                <span>
                  {t('expiresAt')}: {displayDate(approval.expires_at)}
                </span>
                {approval.decided_at && !approval.decided_at.startsWith('0001-01-01') && (
                  <span>
                    {t('decidedAt')}: {displayDate(approval.decided_at)}
                  </span>
                )}
              </div>

              <div style={{marginTop: 8, display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center'}}>
                {isPending ? (
                  <>
                    <input
                      value={reasons[approval.id] ?? ''}
                      onChange={(event) => setReasons({...reasons, [approval.id]: event.target.value})}
                      placeholder={t('reasonPlaceholder')}
                      aria-label={t('reasonExisting')}
                      style={{minWidth: 240, flex: '1 1 240px'}}
                    />
                    <button
                      type="button"
                      disabled={decidingId !== null}
                      onClick={() => decide(approval.id, 'approve')}
                    >
                      {t('approve')}
                    </button>
                    <button type="button" disabled={decidingId !== null} onClick={() => decide(approval.id, 'deny')}>
                      {t('deny')}
                    </button>
                  </>
                ) : (
                  <span style={{fontSize: 13}}>
                    {t('reason')}: {approval.reason || '—'}
                  </span>
                )}
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
