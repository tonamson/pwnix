import {setRequestLocale} from 'next-intl/server';
import LabClient from '@/components/LabClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <LabClient />;
}
