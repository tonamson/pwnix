import {setRequestLocale} from 'next-intl/server';
import CuratorClient from '@/components/CuratorClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <CuratorClient />;
}
