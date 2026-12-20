import {setRequestLocale} from 'next-intl/server';
import PlatformSettingsClient from '@/components/PlatformSettingsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <PlatformSettingsClient />;
}
