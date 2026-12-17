'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {routing} from '@/i18n/routing';
import {cn} from '@/lib/cn';
import {useToken} from '@/lib/token';
import ThemeToggle from './ThemeToggle';
import {matchNavItem} from './Sidebar';

function searchToQuery(search: string): Record<string, string | string[]> {
  const query: Record<string, string | string[]> = {};
  const params = new URLSearchParams(search);
  for (const [key, value] of params.entries()) {
    const existing = query[key];
    if (existing === undefined) {
      query[key] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      query[key] = [existing, value];
    }
  }
  return query;
}

function LocaleSwitch() {
  const t = useTranslations('Shell');
  const locale = useLocale();
  const pathname = usePathname() ?? '/';
  const [search, setSearch] = useState('');

  useEffect(() => {
    const sync = () => setSearch(window.location.search);
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, [pathname]);

  const otherLocale = routing.locales.find((item) => item !== locale) ?? routing.defaultLocale;
  const currentLabel = locale === 'vi' ? t('languageVi') : t('languageEn');
  const otherLabel = otherLocale === 'vi' ? t('languageVi') : t('languageEn');
  const label = t('languageSwitchTo', {current: currentLabel, other: otherLabel});
  const query = searchToQuery(search);
  const href =
    Object.keys(query).length > 0
      ? {pathname: pathname || '/', query}
      : pathname || '/';

  return (
    <Link
      href={href}
      locale={otherLocale}
      hrefLang={otherLocale}
      aria-label={label}
      title={t('languageSwitchTitle', {language: otherLabel})}
      className="inline-flex h-9 items-center gap-2 rounded-card border border-border bg-surface px-2.5 text-sm font-medium text-text transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <svg
        className="h-4 w-4 shrink-0"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth={1.8}
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18" />
      </svg>
      <span aria-hidden="true" className="text-xs font-semibold">
        {otherLocale.toUpperCase()}
      </span>
    </Link>
  );
}

export default function Topbar({
  menuOpen,
  onOpenMenu,
  onOpenToken,
}: {
  menuOpen: boolean;
  onOpenMenu: () => void;
  onOpenToken: () => void;
}) {
  const tNav = useTranslations('Nav');
  const tShell = useTranslations('Shell');
  const pathname = usePathname() ?? '/';
  const match = matchNavItem(pathname);
  const groupLabel = match ? tNav(match.group.key) : '';
  const itemLabel = match ? tNav(match.item.labelKey) : '';
  const {token, ready} = useToken();
  const tokenStatus =
    ready && token
      ? tShell('tokenConfigured')
      : ready
        ? tShell('tokenMissing')
        : tShell('tokenButton');
  const tokenLabel = tShell('tokenButtonAria', {status: tokenStatus});

  return (
    <header className="sticky top-0 z-30 border-b border-border bg-surface">
      <div className="flex h-16 items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
        <div className="flex min-w-0 items-center gap-2">
          <button
            type="button"
            onClick={onOpenMenu}
            aria-label={tNav('openMenu')}
            aria-controls={menuOpen ? 'app-sidebar-mobile' : undefined}
            aria-expanded={menuOpen}
            className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-card border border-border bg-surface text-text transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring lg:hidden"
          >
            <svg
              className="h-5 w-5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth={2}
              strokeLinecap="round"
              aria-hidden="true"
            >
              <path d="M4 7h16M4 12h16M4 17h16" />
            </svg>
          </button>

          <nav aria-label={tShell('breadcrumb')} className="min-w-0">
            <ol className="flex min-w-0 items-center gap-1.5 text-sm">
              {groupLabel && groupLabel !== itemLabel ? (
                <>
                  <li className="hidden shrink-0 text-muted sm:block">{groupLabel}</li>
                  <li aria-hidden="true" className="hidden shrink-0 text-muted sm:block">
                    /
                  </li>
                </>
              ) : null}
              <li className="truncate font-semibold text-text" aria-current="page">
                {itemLabel || tShell('appName')}
              </li>
            </ol>
          </nav>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <LocaleSwitch />
          <ThemeToggle />
          <button
            type="button"
            onClick={onOpenToken}
            aria-label={tokenLabel}
            aria-haspopup="dialog"
            title={tokenLabel}
            className="inline-flex h-9 items-center gap-1.5 rounded-card border border-border bg-surface px-2.5 text-sm text-text transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <span
              aria-hidden="true"
              className={cn(
                'h-2 w-2 shrink-0 rounded-full',
                !ready ? 'bg-muted' : token ? 'bg-success' : 'bg-warning',
              )}
            />
            <svg
              className="h-4 w-4 shrink-0"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth={1.8}
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <circle cx="8" cy="15" r="4" />
              <path d="M10.8 12.2L20 3M15 8l3 3M18 5l2 2" />
            </svg>
            <span className="hidden sm:inline">{tNav('token')}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
