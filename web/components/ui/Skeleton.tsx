import type {HTMLAttributes} from 'react';
import {cn} from '@/lib/cn';

export function Skeleton({className, ...rest}: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      aria-hidden="true"
      className={cn('animate-pulse rounded-card bg-surface-2', className)}
      {...rest}
    />
  );
}

export default Skeleton;
