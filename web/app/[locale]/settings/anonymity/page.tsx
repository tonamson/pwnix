import {setRequestLocale} from 'next-intl/server';
import AnonymityClient from '@/components/AnonymityClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <AnonymityClient />;
}
