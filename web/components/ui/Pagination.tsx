'use client';

import {useTranslations} from 'next-intl';
import {Button} from './Button';

export interface PaginationProps {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  disabled?: boolean;
  className?: string;
}

export function Pagination({page, pageSize, total, onPageChange, disabled = false, className}: PaginationProps) {
  const t = useTranslations('Common');
  const pages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total, page * pageSize);
  return (
    <nav aria-label={t('paginationLabel')} data-testid="pagination" className={className}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-mono text-xs text-muted">
          {t('paginationRange', {from, to, total, page, pages})}
        </p>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="secondary"
            disabled={disabled || page <= 1}
            onClick={() => onPageChange(page - 1)}
          >
            {t('paginationPrev')}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            disabled={disabled || page >= pages}
            onClick={() => onPageChange(page + 1)}
          >
            {t('paginationNext')}
          </Button>
        </div>
      </div>
    </nav>
  );
}

export default Pagination;
