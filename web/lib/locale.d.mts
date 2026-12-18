export const LOCALE_COOKIE_NAME: string;
export const SUPPORTED_LOCALES: string[];
export function normalizeLocale(value: unknown): string;
export function buildLocaleCookie(locale: string): string;

export function buildLocalePath(
  pathname: string,
  locale: string,
  search?: string,
  hash?: string,
): string;
