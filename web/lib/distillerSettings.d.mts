export type DistillSettingsDraft = {
  enabled: boolean;
  provider_profile_id: string;
  model: string;
  prompt_version: string;
  max_output_tokens: string;
  token_budget_per_run: string;
  max_backlog: string;
  batch_size: string;
  max_attempts: string;
};

export type DistillSettingsPatch = {
  enabled?: boolean;
  provider_profile_id?: string;
  model?: string;
  prompt_version?: string;
  max_output_tokens?: number;
  token_budget_per_run?: number;
  max_backlog?: number;
  batch_size?: number;
  max_attempts?: number;
};

export type DistillStatusCountsView = {
  ready: number;
  pending: number;
  running: number;
  needs_review: number;
  failed: number;
  stale: number;
  queue_active: number;
};

export type ParsedCveIdList = {
  ids: string[];
  invalid: string[];
  duplicates: number;
  overflow: number;
};

export const DISTILL_PROMPT_VERSIONS: string[];
export const DISTILL_MAX_BATCH_IDS: number;

export function normalizeCveId(value: unknown): string;
export function parseCveIdList(
  input: unknown,
  options?: {cap?: number},
): ParsedCveIdList;
export function distillDraftFromSettings(settings: unknown): DistillSettingsDraft;
export function parseBoundedInteger(
  value: unknown,
  min: number,
  max: number,
): number | null;
export function validateDistillDraft(
  draft: unknown,
  modelOptions?: string[],
): Record<string, string>;
export function distillSettingsPatch(
  settings: unknown,
  draft: unknown,
): DistillSettingsPatch;
export function distillCompileErrorKey(error: unknown): string;
export function distillRunStatusKey(status: unknown): string;
export function distillStatusCounts(
  status: unknown,
  settings?: unknown,
): DistillStatusCountsView;
