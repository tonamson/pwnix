import {setRequestLocale} from 'next-intl/server';
import SystemMetricsClient from '@/components/SystemMetricsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <SystemMetricsClient />;
}
