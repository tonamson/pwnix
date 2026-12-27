import {setRequestLocale} from 'next-intl/server';
import AutonomousAPTClient from '@/components/AutonomousAPTClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <AutonomousAPTClient />;
}
