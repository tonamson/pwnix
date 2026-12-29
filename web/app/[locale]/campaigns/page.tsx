import {redirect} from '@/i18n/navigation';

// The former standalone "campaign" list has been merged into engagements: a
// campaign is just a project's automated workflow (same id, 1:1). Old links are
// redirected to the engagement — to the specific one when an id is supplied.
export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{locale: string}>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const {locale} = await params;
  const sp = await searchParams;
  const raw = sp.engagement_id;
  const engagementId = (Array.isArray(raw) ? raw[0] : raw)?.trim();
  if (engagementId) {
    redirect({href: {pathname: '/engagements', query: {id: engagementId}}, locale});
  }
  redirect({href: '/engagements', locale});
}
