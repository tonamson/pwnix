'use client';

import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {Button} from '@/components/ui';

export default function NotFound() {
  const t = useTranslations('Common');
  return (
    <div className="rt-screen">
      <div className="rt-code" data-text="404" aria-hidden="true">
        404
      </div>
      <div className="rt-panel rounded-card border border-border bg-surface/70 px-5 py-3 text-left text-xs text-muted">
        <span className="text-danger">$</span> locate --target{' '}
        <span className="text-text">&lt;unknown&gt;</span>
        <br />
        <span className="text-danger">!</span> {t('notFoundTitle')}
        <span className="rt-caret">_</span>
      </div>
      <p className="max-w-md text-sm text-muted">{t('notFoundMessage')}</p>
      <Link href="/">
        <Button variant="primary" size="md">
          {t('backHome')}
        </Button>
      </Link>
    </div>
  );
}
