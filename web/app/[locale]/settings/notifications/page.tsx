import {setRequestLocale} from 'next-intl/server';
import NotificationsClient from '@/components/NotificationsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <NotificationsClient />;
}
