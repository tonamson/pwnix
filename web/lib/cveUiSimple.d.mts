export type ScanAvailabilityInput = {
  enabled?: boolean;
  paused?: boolean;
  activeRun?: boolean;
  activeJob?: boolean;
  pausedRun?: boolean;
};

export type ScanAvailability = {
  blocked: boolean;
  hintKey: string;
};

export function statusLabelKey(status: unknown): string;
export function statusHelpKey(status: unknown): string;
export function severityLabelKey(severity: unknown): string;
export function scanAvailability(input?: ScanAvailabilityInput): ScanAvailability;
export function scanErrorKey(status: unknown): string;
