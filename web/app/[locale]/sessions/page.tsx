import {setRequestLocale} from 'next-intl/server';
import SessionsClient from '@/components/SessionsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <SessionsClient />;
}
