'use client';

import {useTranslations} from 'next-intl';
import {Button} from '@/components/ui';

export default function ApiUnavailable() {
  const t = useTranslations('Shell');
  const common = useTranslations('Common');
  return (
    <section className="connection-panel">
      <div className="space-y-4">
        <div className="flex items-center gap-3 font-mono text-xs tracking-widest text-primary">
          <span aria-hidden="true" className="brand-stripes" />
          PWNIX / API
        </div>
        <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
          {t('apiUnavailableTitle')}
        </h2>
        <p className="text-sm leading-relaxed text-muted">{t('apiUnavailableDescription')}</p>
        <Button onClick={() => window.location.reload()} className="mt-2">
          <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M20 10a8 8 0 1 0-1 6M20 4v6h-6" />
          </svg>
          {common('retry')}
        </Button>
      </div>
    </section>
  );
}
