import {cn} from '@/lib/cn';

export type SpinnerSize = 'sm' | 'md' | 'lg';

const SPINNER_SIZE: Record<SpinnerSize, string> = {
  sm: 'h-4 w-4',
  md: 'h-6 w-6',
  lg: 'h-9 w-9',
};

export interface SpinnerProps {
  size?: SpinnerSize;
  className?: string;
  /** Accessible label; shown visibly when `showLabel`, otherwise sr-only. */
  label?: string;
  showLabel?: boolean;
}

/**
 * Flame-coloured ring spinner. Honours prefers-reduced-motion via `motion-safe`
 * so the ring holds still (rather than spinning) when reduced motion is set.
 */
export function Spinner({size = 'md', className, label, showLabel = false}: SpinnerProps) {
  return (
    <span
      role="status"
      aria-live="polite"
      className={cn('inline-flex items-center gap-2 text-primary', className)}
    >
      <svg
        className={cn('motion-safe:animate-spin', SPINNER_SIZE[size])}
        viewBox="0 0 24 24"
        fill="none"
        aria-hidden="true"
      >
        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
        <path className="opacity-80" fill="currentColor" d="M4 12a8 8 0 018-8v3a5 5 0 00-5 5H4z" />
      </svg>
      {label ? (
        <span className={showLabel ? 'text-sm text-muted' : 'sr-only'}>{label}</span>
      ) : null}
    </span>
  );
}

export interface LoadingDotsProps {
  className?: string;
  /** Accessible label announced via an sr-only node. */
  label?: string;
}

/**
 * Three flame dots with a staggered bounce (`.pwnix-dot` in globals.css),
 * static under prefers-reduced-motion. For inline "working…" cues.
 */
export function LoadingDots({className, label}: LoadingDotsProps) {
  return (
    <span role="status" aria-live="polite" className={cn('inline-flex items-center gap-1', className)}>
      {label ? <span className="sr-only">{label}</span> : null}
      <span className="pwnix-dot" aria-hidden="true" />
      <span className="pwnix-dot" aria-hidden="true" />
      <span className="pwnix-dot" aria-hidden="true" />
    </span>
  );
}

export default Spinner;
