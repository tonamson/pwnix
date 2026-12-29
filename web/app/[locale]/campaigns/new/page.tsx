'use client';

import {useEffect} from 'react';
import {useRouter} from '@/i18n/navigation';

// Creating a campaign is now the same as creating a project: a new engagement
// gets an implicit workflow on demand. This legacy entry point redirects to the
// engagements page where projects are created.
export default function Page() {
  const router = useRouter();
  useEffect(() => {
    router.replace('/engagements');
  }, [router]);
  return null;
}
