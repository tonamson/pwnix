import type {ReactNode} from 'react';
import {cn} from '@/lib/cn';

export interface InlineHelpProps {
  children: ReactNode;
  id?: string;
  tone?: 'muted' | 'warning' | 'danger';
  className?: string;
}

const TONES = {
  muted: 'text-muted',
  warning: 'text-warning',
  danger: 'text-danger',
};

export function InlineHelp({children, id, tone = 'muted', className}: InlineHelpProps) {
  return (
    <p id={id} className={cn('text-xs', TONES[tone], className)}>
      {children}
    </p>
  );
}

export default InlineHelp;
