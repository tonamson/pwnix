import {forwardRef, type HTMLAttributes} from 'react';
import {cn} from '@/lib/cn';

export const Card = forwardRef<HTMLDivElement, HTMLAttributes<HTMLDivElement>>(function Card(
  {className, ...rest},
  ref,
) {
  return (
    <div
      ref={ref}
      className={cn('rounded-card border border-border bg-surface shadow-sm', className)}
      {...rest}
    />
  );
});

export const CardHeader = forwardRef<HTMLDivElement, HTMLAttributes<HTMLDivElement>>(
  function CardHeader({className, ...rest}, ref) {
    return (
      <div
        ref={ref}
        className={cn('flex flex-col gap-1 p-5 pb-3', className)}
        {...rest}
      />
    );
  },
);

export const CardTitle = forwardRef<HTMLHeadingElement, HTMLAttributes<HTMLHeadingElement>>(
  function CardTitle({className, ...rest}, ref) {
    return (
      <h3
        ref={ref}
        className={cn('text-base font-semibold text-text', className)}
        {...rest}
      />
    );
  },
);

export const CardContent = forwardRef<HTMLDivElement, HTMLAttributes<HTMLDivElement>>(
  function CardContent({className, ...rest}, ref) {
    return <div ref={ref} className={cn('p-5 pt-0 text-sm text-text', className)} {...rest} />;
  },
);

export default Card;
