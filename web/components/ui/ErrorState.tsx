import type {ReactNode} from 'react';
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
  title = 'Something went wrong',
  message,
  onRetry,
  retryLabel = 'Retry',
  className,
}: ErrorStateProps) {
  return (
    <div
      role="alert"
      className={cn(
        'flex flex-col items-center justify-center gap-2 rounded-card border border-danger/40 bg-danger/10 px-6 py-8 text-center',
        className,
      )}
    >
      <div className="text-sm font-semibold text-danger">{title}</div>
      {message ? <p className="max-w-md break-words text-sm text-muted">{message}</p> : null}
      {onRetry ? (
        <Button variant="secondary" size="sm" className="mt-2" onClick={onRetry}>
          {retryLabel}
        </Button>
      ) : null}
    </div>
  );
}

export default ErrorState;
