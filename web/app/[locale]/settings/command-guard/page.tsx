import {setRequestLocale} from 'next-intl/server';
import CommandGuardClient from '@/components/CommandGuardClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <CommandGuardClient />;
}
