'use client';

import {useTranslations} from 'next-intl';

export default function Loading() {
  const t = useTranslations('Common');
  return (
    <div className="rt-screen" role="status" aria-live="polite">
      <div className="rt-radar" aria-hidden="true">
        <div className="rt-radar-sweep" />
        <div className="rt-radar-ping" />
        <div className="rt-radar-core" />
      </div>
      <div className="font-mono text-sm tracking-widest text-primary">
        {t('loading').toUpperCase()}
        <span className="rt-caret">_</span>
      </div>
      <p className="max-w-xs text-xs text-muted">{t('loadingHint')}</p>
    </div>
  );
}
