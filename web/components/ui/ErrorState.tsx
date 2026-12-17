'use client';

import type {ReactNode} from 'react';
import {useTranslations} from 'next-intl';
import {cn} from '@/lib/cn';
import {Button} from './Button';

export interface ErrorStateProps {
  title?: ReactNode;
  message?: ReactNode;
  onRetry?: () => void;
  retryLabel?: string;
  className?: string;
}

export function ErrorState({
  title,
  message,
  onRetry,
  retryLabel,
  className,
}: ErrorStateProps) {
  const t = useTranslations('Common');
  const resolvedTitle = title ?? t('errorTitle');
  const resolvedRetryLabel = retryLabel ?? t('retry');
  return (
    <div
      role="alert"
      className={cn(
        'flex flex-col items-center justify-center gap-2 rounded-card border border-danger/40 bg-danger/10 px-6 py-8 text-center',
        className,
      )}
    >
      <div className="text-sm font-semibold text-danger">{resolvedTitle}</div>
      {message ? <p className="max-w-md break-words text-sm text-muted">{message}</p> : null}
      {onRetry ? (
        <Button variant="secondary" size="sm" className="mt-2" onClick={onRetry}>
          {resolvedRetryLabel}
        </Button>
      ) : null}
    </div>
  );
}

export default ErrorState;
