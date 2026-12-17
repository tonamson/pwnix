import {setRequestLocale} from 'next-intl/server';
import ReportsClient from '@/components/ReportsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <ReportsClient />;
}
