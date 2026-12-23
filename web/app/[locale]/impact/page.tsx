import {setRequestLocale} from 'next-intl/server';
import ImpactCampaignClient from '@/components/ImpactCampaignClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <ImpactCampaignClient />;
}
