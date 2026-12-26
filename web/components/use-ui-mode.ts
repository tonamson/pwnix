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
