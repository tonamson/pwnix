'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {
  DEFAULT_THEME,
  THEME_EVENT,
  THEME_STORAGE_KEY,
  applyTheme,
  getStoredTheme,
  isTheme,
  setTheme,
  type Theme,
} from '@/lib/theme';
import {syncStoredTheme} from '@/lib/theme-sync.mjs';

const NEXT_THEME: Record<Theme, Theme> = {
  light: 'dark',
  dark: 'system',
  system: 'light',
};

const THEME_LABEL_KEYS: Record<Theme, string> = {
  light: 'themeLight',
  dark: 'themeDark',
  system: 'themeSystem',
};

function ThemeIcon({theme}: {theme: Theme}) {
  const common = {
    className: 'h-4 w-4 shrink-0',
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.8,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true,
  };
  if (theme === 'light') {
    return (
      <svg {...common}>
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
      </svg>
    );
  }
  if (theme === 'system') {
    return (
      <svg {...common}>
        <rect x="3" y="4" width="18" height="12" rx="2" />
        <path d="M8 20h8M12 16v4" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <path d="M20 14.5A8.5 8.5 0 019.5 4a8.5 8.5 0 1010.5 10.5z" />
    </svg>
  );
}

export default function ThemeToggle() {
  const t = useTranslations('Shell');
  const [theme, setThemeState] = useState<Theme>(DEFAULT_THEME);

  useEffect(() => {
    const syncFromStorage = () =>
      syncStoredTheme({
        getStoredTheme,
        applyTheme,
        setThemeState,
      });
    syncFromStorage();

    const onTheme = (event: Event) => {
      const detail = (event as CustomEvent<Theme>).detail;
      if (isTheme(detail)) {
        applyTheme(detail);
        setThemeState(detail);
      } else {
        syncFromStorage();
      }
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === THEME_STORAGE_KEY || event.key === null) syncFromStorage();
    };

    window.addEventListener(THEME_EVENT, onTheme);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener(THEME_EVENT, onTheme);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  useEffect(() => {
    if (theme !== 'system') return;
    let mq: MediaQueryList;
    try {
      mq = window.matchMedia('(prefers-color-scheme: light)');
    } catch {
      return;
    }
    const onChange = () => {
      applyTheme('system');
    };
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, [theme]);

  const next = NEXT_THEME[theme];
  const currentLabel = t(THEME_LABEL_KEYS[theme]);
  const nextLabel = t(THEME_LABEL_KEYS[next]);
  const label = t('themeSwitchTo', {current: currentLabel, next: nextLabel});

  function cycleTheme() {
    const target = NEXT_THEME[theme];
    setTheme(target);
    setThemeState(target);
  }

  return (
    <button
      type="button"
      onClick={cycleTheme}
      aria-label={label}
      title={label}
      className="inline-flex h-9 items-center gap-2 rounded-card border border-border bg-surface px-2.5 text-sm text-text transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <ThemeIcon theme={theme} />
      <span className="hidden sm:inline">{currentLabel}</span>
    </button>
  );
}
