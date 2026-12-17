export function syncStoredTheme<T extends string>(options: {
  getStoredTheme: () => T;
  applyTheme: (theme: T) => unknown;
  setThemeState: (theme: T) => void;
}): T;
