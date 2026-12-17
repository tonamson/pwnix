// Theme preference persistence. Light/dark/system; defaults to dark, matching
// the pre-hydration script in public/theme-init.js and layout data-theme.

export type Theme = 'light' | 'dark' | 'system';
export type ResolvedTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'rt_theme';
export const THEME_EVENT = 'rt-theme-changed';
export const DEFAULT_THEME: Theme = 'dark';

export function isTheme(value: unknown): value is Theme {
  return value === 'light' || value === 'dark' || value === 'system';
}

export function getStoredTheme(): Theme {
  if (typeof window === 'undefined') return DEFAULT_THEME;
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    return isTheme(stored) ? stored : DEFAULT_THEME;
  } catch {
    return DEFAULT_THEME;
  }
}

export function resolveTheme(theme: Theme): ResolvedTheme {
  if (theme === 'light' || theme === 'dark') return theme;
  if (typeof window !== 'undefined') {
    try {
      if (window.matchMedia('(prefers-color-scheme: light)').matches) return 'light';
    } catch {
      // ignore matchMedia failures
    }
  }
  return 'dark';
}

export function applyTheme(theme: Theme): ResolvedTheme {
  if (typeof document === 'undefined') return resolveTheme(theme);
  const resolved = resolveTheme(theme);
  document.documentElement.setAttribute('data-theme', resolved);
  return resolved;
}

export function setTheme(theme: Theme): ResolvedTheme {
  if (typeof window === 'undefined') return resolveTheme(theme);
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // localStorage may be unavailable (private mode); still apply theme.
  }
  const resolved = applyTheme(theme);
  window.dispatchEvent(new CustomEvent<Theme>(THEME_EVENT, {detail: theme}));
  return resolved;
}
