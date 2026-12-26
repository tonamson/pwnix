import {setRequestLocale} from 'next-intl/server';
import PlatformSettingsClient from '@/components/PlatformSettingsClient';
import M10AssignedTargetsPanel from '@/components/M10AssignedTargetsPanel';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return (
    <div className="space-y-6">
      <M10AssignedTargetsPanel />
      <PlatformSettingsClient />
    </div>
  );
}
