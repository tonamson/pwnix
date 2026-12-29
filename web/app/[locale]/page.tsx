import {setRequestLocale} from 'next-intl/server';
import CampaignChat from '@/components/CampaignChat';

// The home screen is the Supervisor chat: name a target and the system runs the
// whole pentest from there. The dashboard overview now lives behind the
// Campaigns list; DashboardClient is kept for reuse in the results view.
export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <CampaignChat mode="new" />;
}
