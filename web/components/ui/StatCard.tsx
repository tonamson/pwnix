import type {ReactNode} from 'react';
import {cn} from '@/lib/cn';
import type {Tone} from '@/lib/format';

export interface StatCardProps {
  label: ReactNode;
  value: ReactNode;
  hint?: ReactNode;
  tone?: Tone;
  icon?: ReactNode;
  className?: string;
}

const VALUE_TONE: Record<Tone, string> = {
  success: 'text-success',
  warning: 'text-warning',
  danger: 'text-danger',
  info: 'text-primary',
  neutral: 'text-text',
};

export function StatCard({label, value, hint, tone = 'neutral', icon, className}: StatCardProps) {
  return (
    <div
      className={cn(
        'flex min-w-0 flex-col gap-2 rounded-card border border-border bg-surface p-3 sm:p-5',
        className,
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="font-mono text-[0.6875rem] font-medium uppercase tracking-wider text-muted">{label}</div>
        {icon ? <div className="text-muted">{icon}</div> : null}
      </div>
      <div className={cn('font-display text-2xl break-words sm:text-3xl font-bold tracking-tight tabular-nums', VALUE_TONE[tone])}>{value}</div>
      {hint ? <div className="text-xs text-muted">{hint}</div> : null}
    </div>
  );
}

export default StatCard;
