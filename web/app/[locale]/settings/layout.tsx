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
    key: 'command-guard',
    href: '/settings/command-guard',
    labelKey: 'tabCommandGuard',
    matches: (pathname) =>
      pathname === '/settings/command-guard' ||
      pathname.startsWith('/settings/command-guard/'),
  },
];

const SETTINGS_SECTIONS: SettingsSection[] = [
  {key: 'connection', labelKey: 'sectionConnection', tabs: ['general']},
  {key: 'security', labelKey: 'sectionSecurity', tabs: ['command-guard']},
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
          className="h-10 w-full rounded-none border border-border bg-surface px-3 text-sm text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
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
