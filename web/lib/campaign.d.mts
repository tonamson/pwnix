export const LAB_SEED_MASK: string;

export type CoverageFilter = {
  kind?: string;
  status?: string;
  runId?: string;
};

export type CampaignCoverageLike = {
  kind: string;
  status: string;
  run_id?: string;
};

export function filterCoverageItems<T extends CampaignCoverageLike>(
  items: T[] | null | undefined,
  filters?: CoverageFilter,
): T[];

export function coverageCounts(items: Array<{kind?: string; status?: string}> | null | undefined): {
  total: number;
  openGaps: number;
  chains: number;
  goals: number;
  leads: number;
};

export function maskSeedRows(spec: unknown): Array<{role: string; username: string; credential: string}>;

export function validateLabCreateInput(input: {
  sourceArtifactId?: string;
  serviceName?: string;
  port?: string | number;
}): {
  ok: true;
  payload: {kind: 'source_build'; source_artifact_id: string; service_name: string; port: number};
} | {ok: false; errorKey: 'labCreateRequiresSource' | 'labServiceNameRequired' | 'labPortInvalid'};

export function buildLabPromotePayload(opsecPlan?: string): {opsec_plan: string} | null;
export function briefField(brief: unknown, key: string): string;
export function planGoalText(plan: unknown): string;
export function convergenceSummary(value: unknown): {passed: boolean; gaps: number; hash: string} | null;
export function isAbortError(error: unknown, signal?: AbortSignal): boolean;
export function createAbortableTask<T = unknown>(
  task?: (signal: AbortSignal) => T | Promise<T>,
): {
  signal: AbortSignal;
  abort: () => void;
  isSettled: () => boolean;
  promise: Promise<T | undefined>;
};
export function closeSSESubscription(subscription: {close?: () => void} | null | undefined): boolean;

export type CampaignVerdictKind =
  | 'hacked'
  | 'inconclusive'
  | 'clean'
  | 'running'
  | 'pending'
  | 'paused'
  | 'blocked'
  | 'unknown';

export function campaignVerdict(input?: {
  state?: string;
  sections?: {verified?: unknown[]; unverified?: unknown[]; rejected?: unknown[]} | null;
}): {kind: CampaignVerdictKind; verifiedCount: number; topSeverity: string};
