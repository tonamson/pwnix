import {setRequestLocale} from 'next-intl/server';
import EngagementsClient from '@/components/EngagementsClient';

// The app opens on the project list. The Supervisor chat lives inside each
// project's detail view.
export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <EngagementsClient />;
}
