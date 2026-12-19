'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {confirmAssistantAction, rejectAssistantAction, ApiError} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import type {AssistantAction, AssistantActionField, AssistantActionSummary} from '@/lib/types';
import {
  assistantActionErrorKey,
  assistantActionTitleKey,
  assistantResultLinks,
  assistantStatusKey,
  assistantConsequenceKey,
  assistantFieldLabel,
  parseAssistantAction,
  parseAssistantSummary,
} from '@/lib/assistantUi.mjs';
import {Badge, Button, Textarea} from '@/components/ui';

type AssistantActionCardProps = {
  action: AssistantAction;
  threadId: string;
  onChanged?: () => void;
};

function formatFieldValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    const parts = value.map((item) => formatFieldValue(item)).filter((item) => item !== '');
    return parts.length > 0 ? parts.join(', ') : '—';
  }
  try {
    return JSON.stringify(value);
  } catch {
    return '—';
  }
}

function fieldValue(field: AssistantActionField): string {
  if ('from' in field || 'to' in field) {
    return `${formatFieldValue(field.from)} → ${formatFieldValue(field.to)}`;
  }
  return formatFieldValue(field.value);
}

function formatRemaining(milliseconds: number): string {
  const totalMinutes = Math.max(1, Math.ceil(milliseconds / 60000));
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (hours > 0 && minutes > 0) return `${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h`;
  return `${minutes}m`;
}

export default function AssistantActionCard({
  action,
  threadId,
  onChanged,
}: AssistantActionCardProps) {
  const t = useTranslations('Assistant');
  const locale = useLocale();
  const [current, setCurrent] = useState(action);
  const [review, setReview] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    setCurrent(action);
    setError('');
    setReview(false);
    setRejecting(false);
    setReason('');
    setBusy(false);
  }, [action]);

  useEffect(() => {
    if (current.status !== 'pending') return;
    const timer = window.setInterval(() => setNow(Date.now()), 30000);
    return () => window.clearInterval(timer);
  }, [current.status]);

  const summary: AssistantActionSummary = parseAssistantSummary(current.summary_json);
  const titleKey = assistantActionTitleKey(current.action_type);
  const title = titleKey ? t(titleKey) : humanizeEnum(current.action_type);
  const statusKey = assistantStatusKey(current.status);
  const statusLabel = statusKey ? t(statusKey) : humanizeEnum(current.status);
  const canConfirm =
    current.status === 'pending' && summary.complete && current.payload_hash.trim() !== '';
  const canReject = current.status === 'pending';
  const resultLinks = current.status === 'succeeded' ? assistantResultLinks(current) : [];
  const expiresAt = current.expires_at ? Date.parse(current.expires_at) : Number.NaN;
  let expiryText = '';
  if (Number.isFinite(expiresAt) && current.status === 'pending') {
    const remaining = expiresAt - now;
    expiryText =
      remaining <= 0
        ? t('actionExpired')
        : t('actionExpiresIn', {time: formatRemaining(remaining)});
  }

  async function confirm() {
    if (!canConfirm || busy) return;
    setBusy(true);
    setError('');
    try {
      const response = await confirmAssistantAction(current.id, {
        thread_id: threadId,
        payload_hash: current.payload_hash,
      });
      const parsed = parseAssistantAction(response.action);
      if (parsed) setCurrent(parsed);
      else setCurrent((value) => ({...value, status: 'succeeded'}));
      onChanged?.();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : '';
      const key = assistantActionErrorKey(code);
      setError(key ? t(key) : errorMessage(err));
      if (
        code === 'action_stale' ||
        code === 'action_expired' ||
        code === 'action_superseded' ||
        code === 'action_cross_thread'
      ) {
        onChanged?.();
      }
    } finally {
      setBusy(false);
    }
  }

  async function reject() {
    if (!canReject || busy) return;
    setBusy(true);
    setError('');
    try {
      const response = await rejectAssistantAction(current.id, {
        thread_id: threadId,
        reason: reason.trim() || undefined,
      });
      const parsed = parseAssistantAction(response);
      if (parsed) setCurrent(parsed);
      else setCurrent((value) => ({...value, status: 'rejected'}));
      setRejecting(false);
      setReason('');
      onChanged?.();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : '';
      const key = assistantActionErrorKey(code);
      setError(key ? t(key) : errorMessage(err));
      if (code === 'action_expired' || code === 'action_cross_thread') {
        onChanged?.();
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <article
      aria-busy={busy || undefined}
      className="rounded-card border border-border bg-surface p-3 text-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <strong className="break-words text-sm text-text">{title}</strong>
          <Badge tone={statusTone(current.status)}>{statusLabel}</Badge>
        </div>
        <span className="text-xs text-muted">
          {current.created_at ? formatDateTimeLocal(current.created_at, locale) : ''}
        </span>
      </div>

      {summary.target.label || summary.target.kind ? (
        <div className="mt-2 break-words text-xs text-muted">
          {summary.target.label ? <span className="text-text">{summary.target.label}</span> : null}
          {summary.target.label && (summary.target.kind || summary.target.id) ? ' · ' : null}
          {summary.target.kind ? humanizeEnum(summary.target.kind) : null}
          {summary.target.kind && summary.target.id ? ' ' : null}
          {summary.target.id ? <span className="break-all font-mono">{summary.target.id}</span> : null}
        </div>
      ) : null}

      {summary.consequences.length > 0 ? (
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted">
          {summary.consequences.map((consequence) => {
            const key = assistantConsequenceKey(consequence);
            return key ? <li key={consequence}>{t(key)}</li> : null;
          })}
        </ul>
      ) : null}

      {expiryText ? <p className="mt-2 text-xs text-muted">{expiryText}</p> : null}

      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          aria-expanded={review}
          onClick={() => setReview((value) => !value)}
        >
          {t('reviewAction')}
        </Button>
      </div>

      {review ? (
        <div className="mt-2 rounded-card border border-border bg-surface-2/40 p-2">
          <dl className="grid gap-1.5 text-xs">
            {summary.fields.map((field, index) => {
              const label = assistantFieldLabel(field.key);
              const labelText = label ? t(label.key, label.values) : humanizeEnum(field.key);
              return (
                <div key={`${field.key}-${index}`} className="flex flex-wrap gap-1.5">
                  <dt className="min-w-24 font-medium text-muted">{labelText}</dt>
                  <dd className="m-0 min-w-0 break-words text-text">{fieldValue(field)}</dd>
                </div>
              );
            })}
          </dl>
        </div>
      ) : null}

      {current.status === 'succeeded' ? (
        <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
          <span className="font-medium text-success">{t('actionSucceeded')}</span>
          {resultLinks.length === 0 ? (
            <span className="text-muted">{t('actionNoResult')}</span>
          ) : (
            resultLinks.map((link) => (
              <Link
                key={link.href}
                href={link.href}
                className="break-all font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {t('actionResultOpen')}
                {link.label ? `: ${link.label}` : ''}
              </Link>
            ))
          )}
        </div>
      ) : null}

      {current.status === 'failed' ||
      current.status === 'rejected' ||
      current.status === 'expired' ||
      current.status === 'superseded' ? (
        <div className="mt-2 space-y-1 text-xs text-muted">
          <p className="m-0 font-medium text-text">
            {current.status === 'failed'
              ? t('actionFailed')
              : current.status === 'rejected'
                ? t('actionRejected')
                : current.status === 'expired'
                  ? t('actionExpired')
                  : t('actionSuperseded')}
          </p>
          {current.error_message ? (
            <p className="m-0 break-words">{current.error_message}</p>
          ) : null}
          {current.error_code ? (
            <p className="m-0 break-all font-mono">{current.error_code}</p>
          ) : null}
        </div>
      ) : null}

      {error ? (
        <p role="alert" className="mt-2 break-words text-xs text-danger">
          {error}
        </p>
      ) : null}

      {canConfirm || canReject ? (
        <div className="mt-2 space-y-1.5">
          <p className="m-0 text-xs text-muted">{t('actionConfirmHint')}</p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              loading={busy}
              disabled={!canConfirm || busy}
              onClick={() => void confirm()}
            >
              {busy ? t('actionConfirming') : t('confirmAction')}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={!canReject || busy}
              onClick={() => setRejecting((value) => !value)}
            >
              {t('rejectAction')}
            </Button>
          </div>
        </div>
      ) : null}

      {rejecting && canReject ? (
        <form
          className="mt-2 space-y-1.5"
          onSubmit={(event) => {
            event.preventDefault();
            void reject();
          }}
        >
          <label htmlFor={`assistant-reject-${current.id}`} className="sr-only">
            {t('actionRejectReason')}
          </label>
          <Textarea
            id={`assistant-reject-${current.id}`}
            value={reason}
            maxLength={300}
            rows={2}
            placeholder={t('actionRejectPlaceholder')}
            onChange={(event) => setReason(event.target.value)}
            disabled={busy}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" variant="danger" size="sm" loading={busy} disabled={busy}>
              {t('rejectAction')}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={busy}
              onClick={() => setRejecting(false)}
            >
              {t('cancel')}
            </Button>
          </div>
        </form>
      ) : null}
    </article>
  );
}

export type {AssistantActionCardProps};
