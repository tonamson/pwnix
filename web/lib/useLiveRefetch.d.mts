export function debounceSignal(
  fn: () => void,
  ms: number,
): {trigger: () => void; cancel: () => void};

export function livenessLabel(lastEventAt: number | null, now: number): string;
