export type UiMode = 'simple' | 'advanced';

export const UI_MODE_STORAGE_KEY: string;
export const UI_MODE_EVENT: string;
export const DEFAULT_UI_MODE: UiMode;

export function isUiMode(value: unknown): value is UiMode;
export function getStoredUiMode(): UiMode;
export function setUiMode(mode: UiMode): UiMode;

export function partitionNav<
  G extends {key: string; items: Array<{href: string; tier?: 'core' | 'advanced'}>},
>(groups: G[], mode: UiMode): {groups: G[]; advanced: G['items'][number][]};
