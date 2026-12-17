import {setRequestLocale} from 'next-intl/server';
import StatsClient from '@/components/StatsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <StatsClient />;
}
