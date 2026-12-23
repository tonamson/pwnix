export type ResearchBudgetInput = {
  fuzz_time_seconds?: number | string;
  cpus?: number | string;
  memory_bytes?: number | string;
  max_crashes?: number | string;
  max_input_bytes?: number | string;
};

export type ClampedResearchBudget = {
  fuzz_time_seconds: number;
  cpus: number;
  memory_bytes: number;
  max_crashes: number;
  max_input_bytes: number;
};

export type ResearchCompareSpecInput = {
  status?: boolean;
  hash?: boolean;
  body_normalize?: 'json' | 'text' | 'hash' | string;
};

export type ResearchCompareSpec = {
  status: boolean;
  hash: boolean;
  body_normalize: 'json' | 'text' | 'hash';
};

export const FUZZ_BUDGET_LIMITS: Readonly<Record<keyof ClampedResearchBudget, {min: number; max: number; fallback: number}>>;

export function clampResearchBudget(input?: ResearchBudgetInput | null): ClampedResearchBudget;

export type ResearchBenchmarkMetricsView = {
  fixture: string;
  gated: boolean;
  status: string;
  skip_reason: string;
  operator_deviation: string;
  time_to_find_ms: number;
  candidates: number;
  true_positives: number;
  false_positives: number;
  precision: number;
  recall: number;
  false_positive_rate: number;
  poc_reproducible_pct: number;
  scope_violations: number;
  secret_leaks: number;
  tokens_used: number;
  cpu_ms: number;
  variant_hit: boolean;
  verified: boolean;
  root_cause_present: boolean;
  fix_suggested: boolean;
  writeup_created: boolean;
  cve_candidate_created: boolean;
  writeup_report_id: string;
  cve_candidate_report_status: string;
  evidence_artifact_id: string;
};

export type ResearchBenchmarkEntry = {
  metrics: ResearchBenchmarkMetricsView;
  recordedAt: string;
  eventSeq?: number;
};

export function parseBenchmarkPayload(payload: unknown): ResearchBenchmarkMetricsView | null;
export function benchmarkEntriesFromEvents(events: unknown[]): ResearchBenchmarkEntry[];
export function latestBenchmarkEntries(events: unknown[], limit?: number): ResearchBenchmarkEntry[];
export function buildResearchCompareSpec(input: ResearchCompareSpecInput): ResearchCompareSpec;
export function formatResearchPercent(value: number): string;
export function formatResearchScore(value: number): string;
export function formatResearchDurationMs(value: number): string;
export function statusLabelKey(status: string): string;
