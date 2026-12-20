import {forwardRef, type HTMLAttributes, type TableHTMLAttributes, type TdHTMLAttributes, type ThHTMLAttributes} from 'react';
import {cn} from '@/lib/cn';

export const Table = forwardRef<HTMLTableElement, TableHTMLAttributes<HTMLTableElement>>(
  function Table({className, ...rest}, ref) {
    return (
      <div className="relative w-full overflow-x-auto rounded-card border border-border bg-surface">
        <table ref={ref} className={cn('w-full border-collapse text-left text-sm', className)} {...rest} />
      </div>
    );
  },
);

export const TableHeader = forwardRef<HTMLTableSectionElement, HTMLAttributes<HTMLTableSectionElement>>(
  function TableHeader({className, ...rest}, ref) {
    return (
      <thead
        ref={ref}
        className={cn('bg-surface-2 font-mono text-[0.6875rem] uppercase tracking-wider text-muted', className)}
        {...rest}
      />
    );
  },
);

export const TableBody = forwardRef<HTMLTableSectionElement, HTMLAttributes<HTMLTableSectionElement>>(
  function TableBody({className, ...rest}, ref) {
    return <tbody ref={ref} className={cn('divide-y divide-border', className)} {...rest} />;
  },
);

export const TableRow = forwardRef<HTMLTableRowElement, HTMLAttributes<HTMLTableRowElement>>(
  function TableRow({className, ...rest}, ref) {
    return (
      <tr
        ref={ref}
        className={cn('transition-colors hover:bg-primary/5', className)}
        {...rest}
      />
    );
  },
);

export const TableHead = forwardRef<HTMLTableCellElement, ThHTMLAttributes<HTMLTableCellElement>>(
  function TableHead({className, ...rest}, ref) {
    return (
      <th
        ref={ref}
        scope="col"
        className={cn('whitespace-nowrap px-3 py-3 font-medium text-muted', className)}
        {...rest}
      />
    );
  },
);

export const TableCell = forwardRef<HTMLTableCellElement, TdHTMLAttributes<HTMLTableCellElement>>(
  function TableCell({className, ...rest}, ref) {
    return <td ref={ref} className={cn('px-3 py-3 align-top text-text', className)} {...rest} />;
  },
);

export const TableCaption = forwardRef<HTMLTableCaptionElement, HTMLAttributes<HTMLTableCaptionElement>>(
  function TableCaption({className, ...rest}, ref) {
    return <caption ref={ref} className={cn('px-3 py-3 text-left text-xs text-muted', className)} {...rest} />;
  },
);

export default Table;
