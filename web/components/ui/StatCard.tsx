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
        'flex flex-col gap-1 rounded-card border border-border bg-surface p-4 shadow-sm',
        className,
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="text-xs font-medium uppercase tracking-wide text-muted">{label}</div>
        {icon ? <div className="text-muted">{icon}</div> : null}
      </div>
      <div className={cn('text-2xl font-semibold tabular-nums', VALUE_TONE[tone])}>{value}</div>
      {hint ? <div className="text-xs text-muted">{hint}</div> : null}
    </div>
  );
}

export default StatCard;
