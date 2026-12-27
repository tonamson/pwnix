'use client';

import type {ReactNode} from 'react';
import {useTranslations} from 'next-intl';
import {Link, usePathname, useRouter} from '@/i18n/navigation';
import {cn} from '@/lib/cn';

type SettingsTab = {
  key: string;
  href: string;
  labelKey: string;
  matches: (pathname: string) => boolean;
};

type SettingsSection = {
  key: 'connection' | 'capabilities' | 'security';
  labelKey: string;
  tabs: string[];
};

const TABS: SettingsTab[] = [
  {
    key: 'general',
    href: '/settings/general',
    labelKey: 'tabGeneral',
    matches: (pathname) =>
      pathname === '/settings' ||
      pathname === '/settings/general' ||
      pathname.startsWith('/settings/general/'),
  },
  {
    key: 'rate-limits',
    href: '/settings/rate-limits',
    labelKey: 'tabRateLimits',
    matches: (pathname) =>
      pathname === '/settings/rate-limits' || pathname.startsWith('/settings/rate-limits/'),
  },
  {
    key: 'anonymity',
    href: '/settings/anonymity',
    labelKey: 'tabAnonymity',
    matches: (pathname) =>
      pathname === '/settings/anonymity' || pathname.startsWith('/settings/anonymity/'),
  },
  {
    key: 'cve-research',
    href: '/settings/cve-research',
    labelKey: 'tabCveResearch',
    matches: (pathname) =>
      pathname === '/settings/cve-research' || pathname.startsWith('/settings/cve-research/'),
  },
  {
    key: 'tools',
    href: '/settings/tools',
    labelKey: 'tabTools',
    matches: (pathname) => pathname === '/settings/tools' || pathname.startsWith('/settings/tools/'),
  },
  {
    key: 'platforms',
    href: '/settings/platforms',
    labelKey: 'tabPlatforms',
    matches: (pathname) =>
      pathname === '/settings/platforms' || pathname.startsWith('/settings/platforms/'),
  },
  {
    key: 'cloud',
    href: '/settings/cloud',
    labelKey: 'tabCloud',
    matches: (pathname) => pathname === '/settings/cloud' || pathname.startsWith('/settings/cloud/'),
  },
  {
    key: 'lab',
    href: '/settings/lab',
    labelKey: 'tabLab',
    matches: (pathname) => pathname === '/settings/lab' || pathname.startsWith('/settings/lab/'),
  },
  {
    key: 'skills',
    href: '/settings/skills',
    labelKey: 'tabSkills',
    matches: (pathname) =>
      pathname === '/settings/skills' || pathname.startsWith('/settings/skills/'),
  },
  {
    key: 'crypto',
    href: '/settings/crypto',
    labelKey: 'tabCrypto',
    matches: (pathname) =>
      pathname === '/settings/crypto' || pathname.startsWith('/settings/crypto/'),
  },
  {
    key: 'notifications',
    href: '/settings/notifications',
    labelKey: 'tabNotifications',
    matches: (pathname) =>
      pathname === '/settings/notifications' ||
      pathname.startsWith('/settings/notifications/'),
  },
  {
    key: 'retention',
    href: '/settings/retention',
    labelKey: 'tabRetention',
    matches: (pathname) =>
      pathname === '/settings/retention' || pathname.startsWith('/settings/retention/'),
  },
];

// Grouped settings sections (Task 2). `skills` is the actual reconciled route
// for the plan's `agent-skills` alias; `crypto` is grouped with capabilities.
const SETTINGS_SECTIONS: SettingsSection[] = [
  {key: 'connection', labelKey: 'sectionConnection', tabs: ['general', 'rate-limits', 'notifications']},
  {
    key: 'capabilities',
    labelKey: 'sectionCapabilities',
    tabs: ['tools', 'cloud', 'lab', 'cve-research', 'platforms', 'skills', 'crypto'],
  },
  {key: 'security', labelKey: 'sectionSecurity', tabs: ['anonymity', 'retention']},
];

const TAB_BY_KEY = new Map(TABS.map((tab) => [tab.key, tab]));

function isSettingsTabActive(pathname: string, tab: SettingsTab): boolean {
  const normalized = pathname || '/settings/general';
  return tab.matches(normalized);
}

export default function SettingsLayout({children}: {children: ReactNode}) {
  const t = useTranslations('Settings');
  const pathname = usePathname() ?? '/settings/general';
  const router = useRouter();
  const activeTab = TABS.find((tab) => isSettingsTabActive(pathname, tab)) ?? TABS[0];

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </header>

      <div className="lg:hidden">
        <label htmlFor="settings-section-select" className="mb-1 block font-mono text-xs uppercase tracking-wider text-muted">
          {t('tabsLabel')}
        </label>
        <select
          id="settings-section-select"
          value={activeTab.key}
          onChange={(event) => {
            const next = TAB_BY_KEY.get(event.target.value);
            if (next) router.push(next.href);
          }}
          className="h-10 w-full rounded-card border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {SETTINGS_SECTIONS.map((section) => (
            <optgroup key={section.key} label={t(section.labelKey)}>
              {section.tabs.map((tabKey) => {
                const tab = TAB_BY_KEY.get(tabKey);
                if (!tab) return null;
                return (
                  <option key={tab.key} value={tab.key}>
                    {t(tab.labelKey)}
                  </option>
                );
              })}
            </optgroup>
          ))}
        </select>
      </div>

      <nav data-testid="settings-nav" aria-label={t('tabsLabel')} className="hidden border-b border-border lg:block">
        <div className="flex flex-wrap items-start gap-6">
          {SETTINGS_SECTIONS.map((section) => (
            <section key={section.key} aria-labelledby={`settings-section-${section.key}`} className="min-w-0">
              <h2
                id={`settings-section-${section.key}`}
                className="mb-1 font-mono text-[11px] uppercase tracking-wider text-muted"
              >
                {t(section.labelKey)}
              </h2>
              <ul className="-mb-px flex flex-wrap gap-1">
                {section.tabs.map((tabKey) => {
                  const tab = TAB_BY_KEY.get(tabKey);
                  if (!tab) return null;
                  const active = isSettingsTabActive(pathname, tab);
                  return (
                    <li key={tab.key}>
                      <Link
                        href={tab.href}
                        data-settings-tab={tab.key}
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
            </section>
          ))}
        </div>
      </nav>

      <div>{children}</div>
    </div>
  );
}
