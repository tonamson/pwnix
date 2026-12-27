import type {HTMLAttributes} from 'react';
import {cn} from '@/lib/cn';

export type SkeletonVariant = 'block' | 'line' | 'avatar' | 'card';

// Shape presets. `block` keeps the original behaviour so existing callers
// (which pass explicit height/width via className) are unchanged.
const VARIANT_CLASS: Record<SkeletonVariant, string> = {
  block: 'rounded-none',
  line: 'h-4 w-full rounded-none',
  avatar: 'aspect-square rounded-none',
  card: 'h-full w-full rounded-none',
};

export interface SkeletonProps extends HTMLAttributes<HTMLDivElement> {
  variant?: SkeletonVariant;
}

/**
 * Brand placeholder block. A flame-tinted shimmer sweeps across while content
 * loads; it collapses to a static surface under prefers-reduced-motion (see
 * `.pwnix-skeleton` in globals.css). Decorative — wrap groups in an element
 * carrying role="status"/aria-busy and an sr-only label for announcements.
 */
export function Skeleton({className, variant = 'block', ...rest}: SkeletonProps) {
  return (
    <div
      aria-hidden="true"
      className={cn('pwnix-skeleton', VARIANT_CLASS[variant], className)}
      {...rest}
    />
  );
}

export default Skeleton;
