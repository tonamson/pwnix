'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {confirmAssistantAction, rejectAssistantAction, ApiError} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import type {AssistantAction, AssistantActionField, AssistantActionSummary} from '@/lib/types';
import {
  assistantActionCardRefresh,
  assistantActionErrorKey,
  assistantActionTitleKey,
  assistantResultLinks,
  assistantStatusKey,
  assistantConsequenceKey,
  assistantFieldLabel,
  canConfirmAssistantAction,
  mergeAssistantActionResult,
  parseAssistantAction,
  parseAssistantSummary,
} from '@/lib/assistantUi.mjs';
import {Badge, Button, Textarea} from '@/components/ui';

type AssistantActionCardProps = {
  action: AssistantAction;
  threadId: string;
  onChanged?: () => void;
  // Called after a successful confirm, when the backend starts the automatic
  // follow-up assistant turn, so the chat can show the responding indicator.
  onConfirmed?: () => void;
};

// resultLinkLabelKey picks a context-specific label for a result link so a
// project link reads "Open project" rather than the generic "Open result" —
// making it obvious the link leads into the created project (and its supervisor
// chat). Falls back to the generic key for other targets.
function resultLinkLabelKey(href: string): string {
  if (href.startsWith('/engagements')) return 'actionResultOpenProject';
  if (href.startsWith('/runs')) return 'actionResultOpenRun';
  if (href.startsWith('/playbooks')) return 'actionResultOpenPlaybook';
  return 'actionResultOpen';
}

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
  onConfirmed,
}: AssistantActionCardProps) {
  const t = useTranslations('Assistant');
  const locale = useLocale();
  const [current, setCurrent] = useState(action);
  const [cardUi, setCardUi] = useState(() => assistantActionCardRefresh(null, action.id));
  const [now, setNow] = useState(() => Date.now());
  const {review, rejecting, reason, busy, error} = cardUi;

  function setReview(value: boolean) {
    setCardUi((previous) => ({...previous, review: value}));
  }
  function setRejecting(value: boolean) {
    setCardUi((previous) => ({...previous, rejecting: value}));
  }
  function setReason(value: string) {
    setCardUi((previous) => ({...previous, reason: value}));
  }
  function setBusy(value: boolean) {
    setCardUi((previous) => ({...previous, busy: value}));
  }
  function setError(value: string) {
    setCardUi((previous) => ({...previous, error: value}));
  }

  useEffect(() => {
    setCurrent(action);
    setCardUi((previous) => assistantActionCardRefresh(previous, action.id));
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
  const isExecuting = current.status === 'executing';
  const controlsVisible = current.status === 'pending' || isExecuting;
  const canConfirm = canConfirmAssistantAction(current, summary, busy);
  const canReject = current.status === 'pending' && !busy;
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
      const merged = mergeAssistantActionResult(response.action, response.result);
      if (merged) setCurrent(merged);
      else if (response.result) {
        setCurrent((value) => ({...value, status: 'succeeded', result_json: response.result}));
      } else setCurrent((value) => ({...value, status: 'succeeded'}));
      onConfirmed?.();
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
      aria-busy={busy || isExecuting || undefined}
      className="rounded-none border border-border bg-surface p-3 text-sm"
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
          {summary.target.label && (summary.target.kind || (summary.target.id && controlsVisible)) ? ' · ' : null}
          {summary.target.kind ? humanizeEnum(summary.target.kind) : null}
          {/* The raw id is noise once the action is done; keep it only while the
              operator is deciding whether to confirm. */}
          {summary.target.kind && summary.target.id && controlsVisible ? ' ' : null}
          {summary.target.id && controlsVisible ? (
            <span className="break-all font-mono">{summary.target.id}</span>
          ) : null}
        </div>
      ) : null}

      {summary.consequences.length > 0 && controlsVisible ? (
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted">
          {summary.consequences.map((consequence) => {
            const key = assistantConsequenceKey(consequence);
            return key ? <li key={consequence}>{t(key)}</li> : null;
          })}
        </ul>
      ) : null}

      {expiryText ? <p className="mt-2 text-xs text-muted">{expiryText}</p> : null}

      {/* The review toggle (and its field detail) is only useful before
          confirming; a terminal card stays compact. */}
      {controlsVisible ? (
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            aria-expanded={review}
            onClick={() => setReview(!review)}
          >
            {t('reviewAction')}
          </Button>
        </div>
      ) : null}

      {review && controlsVisible ? (
        <div className="mt-2 rounded-none border border-border bg-surface-2/40 p-2">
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
                className="font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {t(resultLinkLabelKey(link.href))}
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

      {controlsVisible ? (
        <div className="mt-2 space-y-1.5">
          <p className="m-0 text-xs text-muted">{t('actionConfirmHint')}</p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              loading={busy || isExecuting}
              disabled={!canConfirm || busy || isExecuting}
              onClick={() => void confirm()}
            >
              {busy || isExecuting ? t('actionConfirming') : t('confirmAction')}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={!canReject || busy}
              onClick={() => setRejecting(!rejecting)}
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
