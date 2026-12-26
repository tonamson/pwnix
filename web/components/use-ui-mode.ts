'use client';

import {useEffect, useState} from 'react';
import {
  DEFAULT_UI_MODE,
  UI_MODE_EVENT,
  UI_MODE_STORAGE_KEY,
  getStoredUiMode,
  isUiMode,
  setUiMode,
} from '@/lib/ui-mode.mjs';

export type UiMode = 'simple' | 'advanced';

// Shared source of truth for the Simple/Advanced view. Reads the persisted
// preference on mount and keeps every consumer (Sidebar, ModeToggle, pages)
// in step through the custom event and cross-tab storage events.
//
// Hydration note: the static export prerenders with DEFAULT_UI_MODE and the
// stored value is applied in useEffect after mount, exactly like the theme
// system. Because the nav is React-tree content (not just an attribute), a
// pre-paint script like public/theme-init.js cannot swap it without a real
// hydration mismatch. We accept a brief one-frame nav flash for the minority
// who chose Advanced; the default (Simple) path and all new users are
// flash-free. Deliberate tradeoff, not an oversight.
export function useUiMode(): [UiMode, (mode: UiMode) => void] {
  const [mode, setMode] = useState<UiMode>(DEFAULT_UI_MODE as UiMode);

  useEffect(() => {
    const sync = () => setMode(getStoredUiMode() as UiMode);
    sync();

    const onEvent = (event: Event) => {
      const detail = (event as CustomEvent).detail;
      if (isUiMode(detail)) setMode(detail as UiMode);
      else sync();
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === UI_MODE_STORAGE_KEY || event.key === null) sync();
    };

    window.addEventListener(UI_MODE_EVENT, onEvent);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener(UI_MODE_EVENT, onEvent);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  const update = (next: UiMode) => {
    const applied = setUiMode(next) as UiMode;
    setMode(applied);
  };

  return [mode, update];
}
