import {setRequestLocale} from 'next-intl/server';
import FindingsClient from '@/components/FindingsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <FindingsClient />;
}
