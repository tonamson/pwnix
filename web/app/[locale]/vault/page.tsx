import {setRequestLocale} from 'next-intl/server';
import VaultClient from '@/components/VaultClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <VaultClient />;
}
