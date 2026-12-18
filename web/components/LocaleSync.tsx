'use client';

import {useEffect} from 'react';
import {useLocale} from 'next-intl';
import {buildLocaleCookie} from '@/lib/locale.mjs';

// Persists the active URL locale in a cookie so reopening the site at `/`
// (handled by the rtd static server) redirects back to the chosen language
// instead of always falling back to English.
export default function LocaleSync() {
  const locale = useLocale();

  useEffect(() => {
    if (typeof document === 'undefined') return;
    document.cookie = buildLocaleCookie(locale);
  }, [locale]);

  return null;
}
