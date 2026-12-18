// Pure helpers for building locale-prefixed URLs. The Next.js app uses
// `output: 'export'` with next-intl, so locale switches navigate via a full
// location assignment to the built path instead of relying on client state.

const LOCALE_PREFIX_RE = /^\/[A-Za-z]{2}(?:-[A-Za-z0-9]{2,8})?(?=\/|$)/;

export const LOCALE_COOKIE_NAME = 'rt_locale';
export const SUPPORTED_LOCALES = ['en', 'vi'];
const DEFAULT_LOCALE = 'en';

export function normalizeLocale(value) {
  return typeof value === 'string' && SUPPORTED_LOCALES.includes(value)
    ? value
    : DEFAULT_LOCALE;
}

export function buildLocaleCookie(locale) {
  const target = normalizeLocale(locale);
  return `${LOCALE_COOKIE_NAME}=${target}; Path=/; Max-Age=31536000; SameSite=Lax`;
}

function withLeadingMarker(value, marker) {
  if (typeof value !== 'string' || value === '') return '';
  if (value === marker) return '';
  return value.startsWith(marker) ? value : `${marker}${value}`;
}

function normalizePathname(pathname) {
  let path = typeof pathname === 'string' && pathname !== '' ? pathname : '/';
  if (!path.startsWith('/')) path = `/${path}`;
  // next-intl's usePathname strips the locale prefix, but window.location
  // includes it. Strip any leading locale segment so both inputs behave alike.
  const withoutLocale = path.replace(LOCALE_PREFIX_RE, '');
  return withoutLocale === '' ? '/' : withoutLocale;
}

export function buildLocalePath(pathname, locale, search = '', hash = '') {
  const targetLocale = typeof locale === 'string' && locale !== '' ? locale : 'en';
  const path = normalizePathname(pathname);
  const suffix = path === '/' ? '' : path;
  const query = withLeadingMarker(search, '?');
  const fragment = withLeadingMarker(hash, '#');
  return `/${targetLocale}${suffix}${query}${fragment}`;
}
