import {setRequestLocale} from 'next-intl/server';
import ApprovalsClient from '@/components/ApprovalsClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <ApprovalsClient />;
}
