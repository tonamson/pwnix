import {redirect} from '@/i18n/navigation';

// Creating a campaign is now the same as creating a project: a new engagement
// gets an implicit workflow on demand. Redirect the old entry point to the
// engagements page where projects are created.
export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  redirect({href: '/engagements', locale});
}
