import type {ReactNode} from 'react';
import {cn} from '@/lib/cn';
import {EmptyState} from './EmptyState';
import {ErrorState} from './ErrorState';
import {Skeleton} from './Skeleton';
import {Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow} from './Table';

export type DataTableColumn<T> = {
  key: string;
  header: ReactNode;
  render?: (row: T) => ReactNode;
  align?: 'left' | 'center' | 'right';
  sortKey?: string;
  className?: string;
};

export interface DataTableProps<T> {
  caption: string;
  columns: DataTableColumn<T>[];
  rows: T[];
  getRowId: (row: T) => string;
  loading?: boolean;
  error?: ReactNode;
  empty?: ReactNode;
  onRetry?: () => void;
  rowActions?: (row: T) => ReactNode;
  mobile?: 'cards' | 'scroll';
  className?: string;
}

const ALIGN: Record<NonNullable<DataTableColumn<unknown>['align']>, string> = {
  left: 'text-left',
  center: 'text-center',
  right: 'text-right',
};

export function DataTable<T>({
  caption,
  columns,
  rows,
  getRowId,
  loading = false,
  error,
  empty,
  onRetry,
  rowActions,
  mobile = 'scroll',
  className,
}: DataTableProps<T>) {
  return (
    <section
      aria-busy={loading ? 'true' : undefined}
      data-testid="data-table"
      data-mobile={mobile}
      className={cn('space-y-3', className)}
    >
      {error ? (
        <ErrorState
          title={typeof error === 'string' ? error : undefined}
          message={typeof error === 'string' ? undefined : error}
          onRetry={onRetry}
        />
      ) : loading ? (
        <div className="space-y-2" role="status" aria-live="polite">
          <span className="sr-only">{caption}</span>
          {Array.from({length: 4}).map((_, index) => (
            <Skeleton key={index} className="h-10 w-full" />
          ))}
        </div>
      ) : rows.length === 0 ? (
        empty ?? <EmptyState title={caption} />
      ) : (
        <div className="overflow-x-auto">
          <Table>
            <TableCaption>{caption}</TableCaption>
            <TableHeader className="sticky top-0 z-10">
              <TableRow>
                {columns.map((column) => (
                  <TableHead
                    key={column.key}
                    scope="col"
                    data-sort-key={column.sortKey}
                    className={cn(ALIGN[column.align ?? 'left'])}
                  >
                    {column.header}
                  </TableHead>
                ))}
                {rowActions ? (
                  <TableHead scope="col" className="text-right">
                    {caption}
                  </TableHead>
                ) : null}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((row) => {
                const id = getRowId(row);
                return (
                  <TableRow key={id} data-row-id={id}>
                    {columns.map((column) => (
                      <TableCell
                        key={column.key}
                        className={cn(ALIGN[column.align ?? 'left'], column.className)}
                      >
                        {column.render ? column.render(row) : String((row as Record<string, unknown>)[column.key] ?? '')}
                      </TableCell>
                    ))}
                    {rowActions ? <TableCell className="text-right">{rowActions(row)}</TableCell> : null}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

export default DataTable;
