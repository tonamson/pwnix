import type {ReactNode} from 'react';
import {cn} from '@/lib/cn';

export interface PageHeaderProps {
  title: ReactNode;
  purpose?: ReactNode;
  status?: ReactNode;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  meta?: ReactNode;
  breadcrumb?: ReactNode;
  className?: string;
}

export function PageHeader({
  title,
  purpose,
  status,
  primaryAction,
  secondaryActions,
  meta,
  breadcrumb,
  className,
}: PageHeaderProps) {
  return (
    <header
      data-testid="page-header"
      className={cn(
        'flex flex-col gap-3 border-b border-border pb-4 sm:flex-row sm:items-start sm:justify-between',
        className,
      )}
    >
      <div className="min-w-0 space-y-1">
        {breadcrumb ? <div className="text-xs text-muted">{breadcrumb}</div> : null}
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="font-mono text-2xl font-bold uppercase tracking-tight text-text">{title}</h1>
          {status ? <div>{status}</div> : null}
        </div>
        {purpose ? <p className="max-w-3xl text-sm text-muted">{purpose}</p> : null}
        {meta ? <div className="flex flex-wrap items-center gap-2 text-xs text-muted">{meta}</div> : null}
      </div>
      {primaryAction || secondaryActions ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {secondaryActions}
          {primaryAction}
        </div>
      ) : null}
    </header>
  );
}

export default PageHeader;
