import {setRequestLocale} from 'next-intl/server';
import EngagementsClient from '@/components/EngagementsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <EngagementsClient />;
}
