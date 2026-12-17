// Cross-tab theme synchronization helper. Reads the persisted theme and
// updates both the document (<html data-theme>) and React state so storage
// events from other tabs never leave the DOM stale.

export function syncStoredTheme({getStoredTheme, applyTheme, setThemeState}) {
  const nextTheme = getStoredTheme();
  applyTheme(nextTheme);
  setThemeState(nextTheme);
  return nextTheme;
}
