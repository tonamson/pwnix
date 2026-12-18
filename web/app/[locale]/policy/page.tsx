import {setRequestLocale} from 'next-intl/server';
import PolicyClient from '@/components/PolicyClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <PolicyClient />;
}
