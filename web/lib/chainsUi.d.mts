export const CHAIN_STATUSES: string[];
export const FINDING_STATUSES: string[];
export const CHAIN_STATUS_LABEL_KEYS: Record<string, string>;
export const FINDING_STATUS_LABEL_KEYS: Record<string, string>;
export const CHAIN_SEVERITY_LABEL_KEYS: Record<string, string>;
export const STEP_ROLE_LABEL_KEYS: Record<string, string>;
export function chainStatusLabelKey(value: string | null | undefined): string;
export function findingStatusLabelKey(value: string | null | undefined): string;
export function severityLabelKey(value: string | null | undefined): string;
export function stepRoleLabelKey(value: string | null | undefined): string;
export function chainStatusTone(value: string | null | undefined): 'success' | 'warning' | 'danger' | 'neutral';
export function parseJSONValue(raw: unknown): unknown;
export type ChainScope = {engagementId?: string; runId?: string};
export type VerificationRecordView = {
  valid: boolean;
  memberFindingIDs: string[];
  replayPOCRunIDs: string[];
  replayArtifactIDs: string[];
  evidenceIDs: string[];
  reproductionArtifactIDs: string[];
  mode: string;
  demonstratedImpact: string;
  demonstratedSeverity: string;
  verifiedBy: string;
  approvalID: string;
  approvalHash: string;
  consumedRef: string;
  verifiedAt: string;
  replayPasses: Array<{findingId: string; pocRunId: string; artifactId: string; mode: string}>;
};
export function normalizeSteps<T extends {seq?: number; finding_id?: string}>(chain: {steps?: T[]} | null | undefined): T[];
export function indexFindings<T extends {id?: string}>(findings: T[] | null | undefined): Map<string, T>;
export function isChainSafeForScope(
  chain: unknown,
  findings: unknown,
  scope?: ChainScope,
): boolean;
export function safeChainsForScope<T>(
  chains: T[] | null | undefined,
  findings: unknown,
  scope?: ChainScope,
): T[];
export type ChainEscalationStats = {
  totalChains: number;
  verifiedChains: number;
  maxSteps: number;
  findingsInChains: number;
  topSeverity: string;
};
export function chainEscalationStats(chains: unknown): ChainEscalationStats;
export function parseEvidenceRefs(step: {evidence_ref_json?: string} | null | undefined): {
  refs: string[];
  artifactIds: string[];
};
export function parseVerificationRecord(chain: {verification_record_json?: string} | null | undefined): VerificationRecordView;
export function parsePrerequisites(chain: {prerequisites_json?: string} | null | undefined): string[];
export function collectChainEvidence(
  chain: {verification_artifact_id?: string; verification_record_json?: string} | null | undefined,
  steps: unknown[],
): {artifactIds: string[]; evidenceIds: string[]};
