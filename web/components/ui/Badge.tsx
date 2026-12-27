import type {HTMLAttributes} from 'react';
import {cn} from '@/lib/cn';
import type {Tone} from '@/lib/format';

export type BadgeTone = Tone;

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
}

const TONE_CLASS: Record<BadgeTone, string> = {
  success: 'border-success/30 bg-success/15 text-success',
  warning: 'border-warning/30 bg-warning/15 text-warning',
  danger: 'border-danger/30 bg-danger/10 text-danger',
  info: 'border-primary/30 bg-primary/5 text-primary',
  neutral: 'border-border bg-surface-2 text-muted',
};

export function Badge({tone = 'neutral', className, ...rest}: BadgeProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center whitespace-nowrap rounded-none border px-2 py-0.5 font-mono text-xs font-medium',
        TONE_CLASS[tone],
        className,
      )}
      {...rest}
    />
  );
}

export default Badge;
