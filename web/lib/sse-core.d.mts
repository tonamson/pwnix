export type SSEFrame = {
  id?: string;
  event?: string;
  data: string;
};

export type SSEParser = {
  feed(chunk: string): SSEFrame[];
  flush(): SSEFrame[];
  readonly lastEventId: string | undefined;
};

export type ReconnectBackoffOptions = {
  baseDelayMs?: number;
  maxDelayMs?: number;
  jitter?: number;
  random?: () => number;
};

export type SSEReconnectRequestOptions = {
  base?: string;
  cursor?: string | number | null;
  afterSeq?: number | string;
};

export type SSEReconnectRequest = {
  url: string;
  headers: Record<string, string>;
};

export const DEFAULT_BASE_DELAY_MS: number;
export const DEFAULT_MAX_DELAY_MS: number;
export const DEFAULT_JITTER: number;

export function updateSSECursor(
  current: string | undefined,
  eventId: string | undefined | null,
): string | undefined;
export function isSequenceCursor(cursor: string | number | null | undefined): boolean;
export function buildSSEReconnectRequest(
  path: string,
  options?: SSEReconnectRequestOptions,
): SSEReconnectRequest;
export function nextReconnectDelay(attempt: number, options?: ReconnectBackoffOptions): number;
export class ReconnectBackoff {
  constructor(options?: ReconnectBackoffOptions);
  readonly options: ReconnectBackoffOptions;
  attempt: number;
  next(): number;
  reset(): void;
}
export function createSSEParser(): SSEParser;
