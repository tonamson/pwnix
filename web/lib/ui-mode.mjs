// UI density preference: "simple" shows only the handful of pages an
// end-user touches every day, with plain labels and a one-line description;
// "advanced" restores the full operator UI. Persisted per browser and synced
// across tabs, mirroring the theme preference in lib/theme.ts.

export const UI_MODE_STORAGE_KEY = 'rt_ui_mode';
export const UI_MODE_EVENT = 'rt-ui-mode-changed';
export const DEFAULT_UI_MODE = 'advanced';

export function isUiMode(value) {
  return value === 'simple' || value === 'advanced';
}

export function getStoredUiMode() {
  if (typeof window === 'undefined') return DEFAULT_UI_MODE;
  try {
    const stored = window.localStorage.getItem(UI_MODE_STORAGE_KEY);
    return isUiMode(stored) ? stored : DEFAULT_UI_MODE;
  } catch {
    return DEFAULT_UI_MODE;
  }
}

export function setUiMode(mode) {
  const next = isUiMode(mode) ? mode : DEFAULT_UI_MODE;
  if (typeof window === 'undefined') return next;
  try {
    window.localStorage.setItem(UI_MODE_STORAGE_KEY, next);
  } catch {
    // localStorage may be unavailable (private mode); still broadcast.
  }
  try {
    window.dispatchEvent(new CustomEvent(UI_MODE_EVENT, {detail: next}));
  } catch {
    // CustomEvent may be unavailable in non-DOM contexts.
  }
  return next;
}

// Split the navigation for the active mode. Advanced mode keeps every group
// untouched. Simple mode keeps only items tagged tier:'core' (dropping groups
// that end up empty) and collects everything else into `advanced`, so the
// directory can still list and search it. Nothing is ever removed.
export function partitionNav(groups, mode) {
  if (mode !== 'simple') {
    return {groups, advanced: []};
  }
  const advanced = [];
  const coreGroups = [];
  for (const group of groups) {
    const core = [];
    for (const item of group.items) {
      if (item.tier === 'core') core.push(item);
      else advanced.push(item);
    }
    if (core.length) coreGroups.push({...group, items: core});
  }
  return {groups: coreGroups, advanced};
}
