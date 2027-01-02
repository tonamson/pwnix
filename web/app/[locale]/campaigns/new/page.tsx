'use client';

import {useEffect} from 'react';
import {useRouter} from '@/i18n/navigation';

// One way to create a project: the chat-first "new pentest" home page.
export default function Page() {
  const router = useRouter();
  useEffect(() => {
    router.replace('/');
  }, [router]);
  return null;
}
