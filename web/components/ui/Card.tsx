import {forwardRef, type HTMLAttributes} from 'react';
import {cn} from '@/lib/cn';

export const Card = forwardRef<HTMLDivElement, HTMLAttributes<HTMLDivElement>>(function Card(
  {className, ...rest},
  ref,
) {
  return (
    <div
      ref={ref}
      className={cn('min-w-0 border border-border bg-surface', className)}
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

export type CardTitleLevel = 'h2' | 'h3' | 'h4';

export interface CardTitleProps extends HTMLAttributes<HTMLHeadingElement> {
  /** Heading level for this card title. Defaults to h2 for direct page sections. */
  as?: CardTitleLevel;
}

export const CardTitle = forwardRef<HTMLHeadingElement, CardTitleProps>(
  function CardTitle({className, as: Tag = 'h2', ...rest}, ref) {
    return (
      <Tag
        ref={ref}
        className={cn('font-mono text-sm font-semibold uppercase tracking-wider text-text', className)}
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
