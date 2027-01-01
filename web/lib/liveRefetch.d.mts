export function debounceSignal(
  fn: () => void,
  ms: number,
): {trigger: () => void; cancel: () => void};

export function shouldPollMessages(disconnected: boolean, awaitingReply: boolean): boolean;

export function livenessLabel(
  lastEventAt: number | null,
  now: number,
  t: (key: string, values?: Record<string, number>) => string,
): string;
