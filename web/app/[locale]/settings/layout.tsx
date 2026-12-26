'use client';

import type {ReactNode} from 'react';
import {useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {cn} from '@/lib/cn';

type SettingsTab = {
  href: string;
  labelKey: string;
  matches: (pathname: string) => boolean;
};

const TABS: SettingsTab[] = [
  {
    href: '/settings/general',
    labelKey: 'tabGeneral',
    matches: (pathname) =>
      pathname === '/settings' ||
      pathname === '/settings/general' ||
      pathname.startsWith('/settings/general/'),
  },
  {
    href: '/settings/rate-limits',
    labelKey: 'tabRateLimits',
    matches: (pathname) =>
      pathname === '/settings/rate-limits' || pathname.startsWith('/settings/rate-limits/'),
  },
  {
    href: '/settings/anonymity',
    labelKey: 'tabAnonymity',
    matches: (pathname) =>
      pathname === '/settings/anonymity' || pathname.startsWith('/settings/anonymity/'),
  },
  {
    href: '/settings/cve-research',
    labelKey: 'tabCveResearch',
    matches: (pathname) =>
      pathname === '/settings/cve-research' || pathname.startsWith('/settings/cve-research/'),
  },
  {
    href: '/settings/tools',
    labelKey: 'tabTools',
    matches: (pathname) => pathname === '/settings/tools' || pathname.startsWith('/settings/tools/'),
  },
  {
    href: '/settings/platforms',
    labelKey: 'tabPlatforms',
    matches: (pathname) =>
      pathname === '/settings/platforms' || pathname.startsWith('/settings/platforms/'),
  },
  {
    href: '/settings/cloud',
    labelKey: 'tabCloud',
    matches: (pathname) => pathname === '/settings/cloud' || pathname.startsWith('/settings/cloud/'),
  },
  {
    href: '/settings/lab',
    labelKey: 'tabLab',
    matches: (pathname) => pathname === '/settings/lab' || pathname.startsWith('/settings/lab/'),
  },
  {
    href: '/settings/skills',
    labelKey: 'tabSkills',
    matches: (pathname) =>
      pathname === '/settings/skills' || pathname.startsWith('/settings/skills/'),
  },
  {
    href: '/settings/crypto',
    labelKey: 'tabCrypto',
    matches: (pathname) =>
      pathname === '/settings/crypto' || pathname.startsWith('/settings/crypto/'),
  },
  {
    href: '/settings/notifications',
    labelKey: 'tabNotifications',
    matches: (pathname) =>
      pathname === '/settings/notifications' ||
      pathname.startsWith('/settings/notifications/'),
  },
  {
    href: '/settings/retention',
    labelKey: 'tabRetention',
    matches: (pathname) =>
      pathname === '/settings/retention' || pathname.startsWith('/settings/retention/'),
  },
];

function isSettingsTabActive(pathname: string, tab: SettingsTab): boolean {
  const normalized = pathname || '/settings/general';
  return tab.matches(normalized);
}

export default function SettingsLayout({children}: {children: ReactNode}) {
  const t = useTranslations('Settings');
  const pathname = usePathname() ?? '/settings/general';

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </header>

      <nav aria-label={t('tabsLabel')} className="border-b border-border">
        <ul className="-mb-px flex flex-wrap gap-1">
          {TABS.map((tab) => {
            const active = isSettingsTabActive(pathname, tab);
            return (
              <li key={tab.href}>
                <Link
                  href={tab.href}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'inline-flex items-center border-b-2 px-3 py-2 text-sm font-medium transition-colors',
                    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg',
                    active
                      ? 'border-primary text-primary'
                      : 'border-transparent text-muted hover:border-border hover:text-text',
                  )}
                >
                  {t(tab.labelKey)}
                </Link>
              </li>
            );
          })}
        </ul>
      </nav>

      <div>{children}</div>
    </div>
  );
}
