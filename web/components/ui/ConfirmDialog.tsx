'use client';

import {useEffect, useId, useState, type ReactNode} from 'react';
import {useTranslations} from 'next-intl';
import {Modal} from './Modal';
import {Button} from './Button';
import {Input} from './Input';

export interface ConfirmDialogProps {
  open: boolean;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: 'danger' | 'primary';
  loading?: boolean;
  consequences?: string[];
  requireReason?: boolean;
  requireTypedWord?: string;
  hash?: string;
  risk?: string;
  onConfirm: (details?: {reason?: string; typedWord?: string}) => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  children,
  confirmLabel,
  cancelLabel,
  tone = 'danger',
  loading = false,
  consequences = [],
  requireReason = false,
  requireTypedWord,
  hash,
  risk,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const t = useTranslations('Common');
  const idBase = useId();
  const [reason, setReason] = useState('');
  const [typedWord, setTypedWord] = useState('');

  useEffect(() => {
    if (!open) {
      setReason('');
      setTypedWord('');
    }
  }, [open]);

  const resolvedConfirmLabel = confirmLabel ?? t('confirm');
  const resolvedCancelLabel = cancelLabel ?? t('cancel');
  const trimmedReason = reason.trim();
  const typedRequired = (requireTypedWord ?? '').trim();
  const typedOk = typedRequired === '' || typedWord.trim() === typedRequired;
  const canConfirm = (!requireReason || trimmedReason !== '') && typedOk;

  return (
    <Modal
      open={open}
      onClose={loading ? () => undefined : onCancel}
      title={title}
      description={description}
      size="sm"
      showCloseButton={false}
      footer={
        <>
          <Button variant="secondary" onClick={onCancel} disabled={loading}>
            {resolvedCancelLabel}
          </Button>
          <Button
            variant={tone}
            onClick={() => onConfirm({reason: trimmedReason || undefined, typedWord: typedWord.trim() || undefined})}
            loading={loading}
            disabled={!canConfirm}
          >
            {resolvedConfirmLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {consequences.length > 0 ? (
          <div>
            <p className="font-mono text-xs uppercase tracking-wider text-muted">{t('consequences')}</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs text-text">
              {consequences.map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          </div>
        ) : null}
        {hash || risk ? (
          <dl className="grid gap-1 text-xs sm:grid-cols-2">
            {risk ? (
              <div>
                <dt className="text-muted">{t('riskLabel')}</dt>
                <dd className="text-text">{risk}</dd>
              </div>
            ) : null}
            {hash ? (
              <div className="min-w-0">
                <dt className="text-muted">{t('hashLabel')}</dt>
                <dd className="break-all font-mono text-text">{hash}</dd>
              </div>
            ) : null}
          </dl>
        ) : null}
        {children}
        {requireReason ? (
          <div className="space-y-1">
            <label htmlFor={`${idBase}-reason`} className="block text-xs font-medium text-muted">
              {t('reasonLabel')}
            </label>
            <Input
              id={`${idBase}-reason`}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              aria-describedby={`${idBase}-reason-hint`}
              aria-invalid={!canConfirm && requireReason ? true : undefined}
            />
            <p id={`${idBase}-reason-hint`} className="text-xs text-muted">
              {t('reasonRequired')}
            </p>
          </div>
        ) : null}
        {typedRequired ? (
          <div className="space-y-1">
            <label htmlFor={`${idBase}-typed`} className="block text-xs font-medium text-muted">
              {t('typedWordLabel', {word: typedRequired})}
            </label>
            <Input
              id={`${idBase}-typed`}
              value={typedWord}
              onChange={(event) => setTypedWord(event.target.value)}
              aria-describedby={`${idBase}-typed-hint`}
              aria-invalid={!typedOk ? true : undefined}
            />
            <p id={`${idBase}-typed-hint`} className="text-xs text-muted">
              {t('typedWordRequired', {word: typedRequired})}
            </p>
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

export default ConfirmDialog;
