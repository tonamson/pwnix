import {setRequestLocale} from 'next-intl/server';
import ProvidersClient from '@/components/ProvidersClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <ProvidersClient />;
}
