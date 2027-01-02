import {setRequestLocale} from 'next-intl/server';
import CampaignSkillsPanel from '@/components/CampaignSkillsPanel';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <CampaignSkillsPanel />;
}
