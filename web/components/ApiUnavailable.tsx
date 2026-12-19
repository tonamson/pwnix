import {useTranslations} from 'next-intl';
import {EmptyState} from '@/components/ui';

export default function ApiUnavailable() {
  const t = useTranslations('Shell');
  return (
    <EmptyState
      title={t('apiUnavailableTitle')}
      description={t('apiUnavailableDescription')}
    />
  );
}
