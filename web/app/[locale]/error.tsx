'use client';

import {useEffect} from 'react';
import {useTranslations} from 'next-intl';
import {Button} from '@/components/ui';

export default function Error({
  error,
  reset,
}: {
  error: Error & {digest?: string};
  reset: () => void;
}) {
  const t = useTranslations('Common');
  useEffect(() => {
    // eslint-disable-next-line no-console
    console.error(error);
  }, [error]);

  return (
    <div className="rt-screen">
      <div className="rt-code" data-text="FAULT" aria-hidden="true">
        FAULT
      </div>
      <div
        role="alert"
        className="rt-panel w-full max-w-lg rounded-none border border-danger/40 bg-danger/10 px-5 py-4 text-left text-xs"
      >
        <div className="text-sm font-semibold text-danger">
          {t('errorBoundaryTitle')}
        </div>
        <p className="mt-1 text-muted">{t('errorBoundaryMessage')}</p>
        <pre className="mt-3 overflow-x-auto rounded-none border border-border bg-bg/60 p-3 text-[11px] text-muted">
          <span className="text-danger">stderr&gt;</span>{' '}
          {error.message || 'unknown fault'}
          {error.digest ? `\ndigest> ${error.digest}` : ''}
          <span className="rt-caret">_</span>
        </pre>
      </div>
      <Button variant="danger" size="md" onClick={reset}>
        {t('retry')}
      </Button>
    </div>
  );
}
