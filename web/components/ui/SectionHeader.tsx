import type {ReactNode} from 'react';
import {cn} from '@/lib/cn';

export interface SectionHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  as?: 'h2' | 'h3';
  className?: string;
}

export function SectionHeader({title, description, actions, as: Tag = 'h2', className}: SectionHeaderProps) {
  return (
    <div
      data-testid="section-header"
      className={cn('flex flex-wrap items-start justify-between gap-3 border-b border-border pb-2', className)}
    >
      <div className="min-w-0 space-y-1">
        <Tag className="font-mono text-sm font-semibold uppercase tracking-wider text-text">{title}</Tag>
        {description ? <p className="text-xs text-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export default SectionHeader;
