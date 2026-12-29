'use client';

import {useEffect} from 'react';
import {useRouter} from '@/i18n/navigation';

// The standalone "campaign" list is merged into engagements: a campaign is just
// a project's workflow (same id, 1:1). This legacy route redirects to the
// engagement — to the specific one when an engagement_id is supplied. The app
// is a static export, so the query is read on the client rather than at build.
export default function Page() {
  const router = useRouter();
  useEffect(() => {
    const raw = new URLSearchParams(window.location.search).get('engagement_id');
    const id = raw?.trim();
    router.replace(id ? {pathname: '/engagements', query: {id}} : '/engagements');
  }, [router]);
  return null;
}
