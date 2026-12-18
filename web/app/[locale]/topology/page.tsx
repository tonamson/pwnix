import {setRequestLocale} from 'next-intl/server';
import TopologyClient from '@/components/TopologyClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <TopologyClient />;
}
