'use client';

import {useTranslations} from 'next-intl';
import {Badge} from './Badge';
import {Button} from './Button';
import {Input, Select} from './Input';
import {cn} from '@/lib/cn';

export type FilterDef = {
  id: string;
  label: string;
  type?: 'text' | 'select';
  options?: Array<{value: string; label: string}>;
  placeholder?: string;
  help?: string;
};

export interface FilterBarProps {
  filters: FilterDef[];
  value: Record<string, string>;
  onChange: (next: Record<string, string>) => void;
  onClear?: () => void;
  resultCount?: number;
  clientOnly?: boolean;
  className?: string;
}

export function FilterBar({filters, value, onChange, onClear, resultCount, clientOnly = false, className}: FilterBarProps) {
  const t = useTranslations('Common');
  const update = (id: string, nextValue: string) => onChange({...value, [id]: nextValue});
  return (
    <section
      aria-label={t('filtersLabel')}
      data-testid="filter-bar"
      data-client-only={clientOnly ? 'true' : undefined}
      className={cn('space-y-3 border border-border bg-surface p-4', className)}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-mono text-xs uppercase tracking-wider text-muted">{t('filtersLabel')}</h2>
        <div className="flex flex-wrap items-center gap-2">
          {clientOnly ? <Badge tone="neutral">{t('clientOnlyFilter')}</Badge> : null}
          {typeof resultCount === 'number' ? (
            <span role="status" className="font-mono text-xs text-muted">
              {t('resultCount', {count: resultCount})}
            </span>
          ) : null}
          {onClear ? (
            <Button type="button" size="sm" variant="secondary" onClick={onClear}>
              {t('clearFilters')}
            </Button>
          ) : null}
        </div>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {filters.map((filter) => {
          const helpId = `${filter.id}-help`;
          return (
            <div key={filter.id} className="space-y-1">
              <label htmlFor={`filter-${filter.id}`} className="block text-xs font-medium text-muted">
                {filter.label}
              </label>
              {filter.type === 'select' ? (
                <Select
                  id={`filter-${filter.id}`}
                  value={value[filter.id] ?? ''}
                  aria-describedby={filter.help ? helpId : undefined}
                  onChange={(event) => update(filter.id, event.target.value)}
                >
                  {(filter.options ?? []).map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              ) : (
                <Input
                  id={`filter-${filter.id}`}
                  value={value[filter.id] ?? ''}
                  placeholder={filter.placeholder}
                  aria-describedby={filter.help ? helpId : undefined}
                  onChange={(event) => update(filter.id, event.target.value)}
                />
              )}
              {filter.help ? (
                <p id={helpId} className="text-xs text-muted">
                  {filter.help}
                </p>
              ) : null}
            </div>
          );
        })}
      </div>
    </section>
  );
}

export default FilterBar;
