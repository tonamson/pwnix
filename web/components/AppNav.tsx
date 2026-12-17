'use client';

import {useEffect, useState} from 'react';
import {usePathname} from 'next/navigation';
import {useLocale, useTranslations} from 'next-intl';
import {useToken} from '@/lib/token';

export default function AppNav() {
  const t = useTranslations('Nav');
  const locale = useLocale();
  const pathname = usePathname();
  const {token, ready, saveToken} = useToken();
  const [tokenInput, setTokenInput] = useState('');

  useEffect(() => {
    if (ready) setTokenInput(token);
  }, [ready, token]);

  const otherLocale = locale === 'en' ? 'vi' : 'en';
  const currentPath = pathname ?? `/${locale}/providers`;
  const otherPath = currentPath.replace(/^\/(en|vi)(?=\/|$)/, `/${otherLocale}`);

  function onSaveToken(event: React.FormEvent) {
    event.preventDefault();
    saveToken(tokenInput);
  }

  const links = [
    {href: `/${locale}/providers`, label: t('providers')},
    {href: `/${locale}/engagements`, label: t('engagements')},
    {href: `/${locale}/runs`, label: t('runs')},
    {href: `/${locale}/approvals`, label: t('approvals')},
    {href: `/${locale}/settings/rate-limits`, label: t('rateLimits')},
  ];

  return (
    <nav
      aria-label={t('navigation')}
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        gap: 12,
        alignItems: 'center',
        justifyContent: 'space-between',
        padding: '12px 0',
        borderBottom: '1px solid #223',
        marginBottom: 24,
      }}
    >
      <div style={{display: 'flex', gap: 12, flexWrap: 'wrap'}}>
        {links.map((link) => (
          <a key={link.href} href={link.href} style={{color: '#9cc2ff'}}>
            {link.label}
          </a>
        ))}
      </div>
      <form onSubmit={onSaveToken} style={{display: 'flex', gap: 8, alignItems: 'center'}}>
        <input
          type="password"
          value={tokenInput}
          onChange={(event) => setTokenInput(event.target.value)}
          placeholder={t('token')}
          aria-label={t('token')}
          style={{minWidth: 220}}
        />
        <button type="submit">{t('saveToken')}</button>
      </form>
      <a href={otherPath} style={{color: '#9cc2ff'}}>
        {t('language')}: {otherLocale.toUpperCase()}
      </a>
    </nav>
  );
}
