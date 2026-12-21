import {setRequestLocale} from 'next-intl/server';
import CryptoSettingsClient from '@/components/CryptoSettingsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <CryptoSettingsClient />;
}
