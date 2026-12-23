export const IMPACT_STATUS_KEYS: Readonly<Record<string, string>>;
export function impactStatusKey(status: string): string;
export function impactStatusTone(status: string): 'success' | 'warning' | 'danger' | 'neutral' | 'info';
export const IMPACT_STOP_REASON_KEYS: Readonly<Record<string, string>>;
export function impactStopReasonKey(reason: string): string;
export function impactStopReasonTone(reason: string): 'success' | 'warning' | 'danger' | 'neutral' | 'info';
export const IMPACT_GOAL_KEYS: Readonly<Record<string, string>>;
export function impactGoalKey(goal: string): string;
export function impactAlertKind(
  status: string,
  stopReason: string,
  cleanupComplete?: boolean,
): '' | 'budget' | 'stalled' | 'approval' | 'cleanup';
export function impactBudgetPercent(used: number, limit: number): number;
export function formatImpactDurationMs(value: number): string;
export function formatImpactPercent(value: number): string;
export function normalizeImpactReasonInput(value: string): string;
