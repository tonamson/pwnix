import {setRequestLocale} from 'next-intl/server';
import LogsClient from '@/components/LogsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <LogsClient />;
}
