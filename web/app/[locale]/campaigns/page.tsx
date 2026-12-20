import {setRequestLocale} from 'next-intl/server';
import CampaignChat from '@/components/CampaignChat';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <CampaignChat mode="list" />;
}
