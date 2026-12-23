export type SessionHealthKey = 'healthStarting' | 'healthHealthy' | 'healthUnhealthy' | 'healthUnknown';

export const SESSION_STATUS_KEYS: Readonly<Record<string, string>>;
export function sessionStatusKey(status: string): string;
export const SESSION_HEALTH_KEYS: Readonly<Record<string, string>>;
export function sessionHealthKey(health: string): string;
export const SERVICE_KIND_KEYS: Readonly<Record<string, string>>;
export function serviceKindKey(kind: string): string;
export const SESSION_OP_KEYS: Readonly<Record<string, string>>;
export const SESSION_OPS: readonly string[];
export function sessionOpKey(op: string): string;
export const SESSION_ACTION_STATUS_KEYS: Readonly<Record<string, string>>;
export function sessionActionStatusKey(status: string): string;
export const CLEANUP_STATUS_KEYS: Readonly<Record<string, string>>;
export function cleanupStatusKey(status: string): string;
export const CLOUD_RESOURCE_STATUS_KEYS: Readonly<Record<string, string>>;
export function cloudResourceStatusKey(status: string): string;
export const TACTIC_KEYS: Readonly<Record<string, string>>;
export const ATTACK_TACTICS: readonly string[];
export function tacticKey(tactic: string): string;
export function providerKey(provider: string): string;
export function metricKey(metric: string): string;

export function parseJsonObjectInput(text: string): {
  ok: boolean;
  value?: Record<string, unknown>;
  error?: 'invalid' | 'object';
};

export function buildSessionActionBody(input: {
  op: string;
  action?: string;
  input?: Record<string, unknown>;
  credentialRef?: string;
  approvalId?: string;
  approvalHash?: string;
}): Record<string, unknown>;

export function stepUpFromError(error: unknown): {
  approvalId: string;
  approvalHash: string;
  requiredClasses: string[];
  requiredApprovals?: Array<{
    actionClass: string;
    approvalId: string;
    approvalHash: string;
  }>;
  reason: string;
} | null;

export function capFromError(error: unknown): {
  metric: string;
  limit?: number;
  value?: number;
} | null;

export function maskedSecretText(credential: Record<string, unknown> | null | undefined): string;

export function cleanupReportSummary(report: Record<string, unknown> | null | undefined): {
  allDone: boolean;
  total: number;
  done: number;
  failed: number;
  pending: number;
  running: number;
  skipped: number;
  actions: unknown[];
  attestation: Record<string, unknown>;
};

export function isAllowedQueryId(value: unknown): boolean;
