import {setRequestLocale} from 'next-intl/server';
import PartnerClient from '@/components/PartnerClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <PartnerClient />;
}
