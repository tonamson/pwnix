'use client';

import {useLocale, useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {routing} from '@/i18n/routing';
import {buildLocaleCookie, buildLocalePath} from '@/lib/locale.mjs';
import ThemeToggle from './ThemeToggle';
import ModeToggle from './ModeToggle';
import {matchNavItem} from './Sidebar';

function LocaleSwitch() {
  const t = useTranslations('Shell');
  const locale = useLocale();

  const otherLocale = routing.locales.find((item) => item !== locale) ?? routing.defaultLocale;
  const currentLabel = locale === 'vi' ? t('languageVi') : t('languageEn');
  const otherLabel = otherLocale === 'vi' ? t('languageVi') : t('languageEn');
  const label = t('languageSwitchTo', {current: currentLabel, other: otherLabel});

  function switchLocale() {
    // Persist the chosen locale before navigation so a later reopen at `/`
    // redirects to it (the rtd static server reads the rt_locale cookie).
    document.cookie = buildLocaleCookie(otherLocale);
    // Read the live location at click time: detail views update the query
    // string with history.replaceState, which does not trigger popstate.
    const target = buildLocalePath(
      window.location.pathname,
      otherLocale,
      window.location.search,
      window.location.hash,
    );
    window.location.assign(target);
  }

  return (
    <button
      type="button"
      onClick={switchLocale}
      lang={otherLocale}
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
    </button>
  );
}

export default function Topbar({
  menuOpen,
  onOpenMenu,
}: {
  menuOpen: boolean;
  onOpenMenu: () => void;
}) {
  const tNav = useTranslations('Nav');
  const tShell = useTranslations('Shell');
  const pathname = usePathname() ?? '/';
  const match = matchNavItem(pathname);
  const groupLabel = match ? tNav(match.group.key) : '';
  const itemLabel = match ? tNav(match.item.labelKey) : '';

  return (
    <header className="sticky top-0 z-30 border-b border-border bg-surface">
      <div className="flex h-16 items-center justify-between gap-3 px-4 sm:px-6 lg:pr-8">
        <div className="flex min-w-0 items-center gap-2">
          <button
            type="button"
            onClick={onOpenMenu}
            aria-label={tNav('openMenu')}
            aria-haspopup="dialog"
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

          <Link href="/" className="pwnix-logo" aria-label={tShell('appName')} />
          <nav aria-label={tShell('breadcrumb')} className="ml-4 hidden min-w-0 border-l border-border pl-6 sm:block">
            <ol className="flex min-w-0 items-center gap-3 text-sm">
              {groupLabel && groupLabel !== itemLabel ? (
                <>
                  <li className="hidden shrink-0 font-mono text-xs text-muted sm:block">{groupLabel}</li>
                  <li aria-hidden="true" className="hidden shrink-0 font-mono text-xs text-muted sm:block">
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
          <ModeToggle />
          <LocaleSwitch />
          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
