export const ARTIFACT_TARGET_KINDS: readonly string[];
export const PLATFORM_LAB_KINDS: readonly string[];
export const PLATFORM_LAB_PROFILES: readonly string[];
export const CAPABILITY_STATUSES: readonly string[];
export const TARGET_KIND_LABEL_KEYS: Record<string, string>;
export const LAB_KIND_LABEL_KEYS: Record<string, string>;

export function capabilityStatusKey(status: unknown): string;
export function capabilityStatusTone(
  status: unknown,
): 'success' | 'warning' | 'danger' | 'info' | 'neutral';
export function statusLabelKey(status: unknown): string;
export function artifactUploadErrorKey(error: unknown): string;
export function evidenceCanReveal(row: unknown): boolean;
export function artifactUploadValidation(
  draft:
    | {
        target_kind?: string;
        file?: unknown;
        authorization_note?: string;
      }
    | null
    | undefined,
): Record<string, string>;
export function parseCommaList(value: unknown): string[];
export function labCreatePayload(
  draft: Record<string, unknown> | null | undefined,
): {
  kind: string;
  target_id?: string;
  app_artifact_id?: string;
  profile?: string;
  iap_fixture_id?: string;
  required_goals?: string[];
};
export function mitmCanStop(status: unknown): boolean;

export const KNOWN_STATUS_VALUES: readonly string[];
export const REA_ANALYSIS_COMMANDS: readonly string[];
export function allowedCommandsForTargetKind(targetKind: unknown): string[];
export function reaAnalysisValidation(
  draft: Record<string, unknown> | null | undefined,
): Record<string, string>;
export function reaAnalysisCreatePayload(
  draft: Record<string, unknown> | null | undefined,
): {
  artifact_id: string;
  provider_id?: string;
  target_kind?: string;
  run_id?: string;
  node_id?: string;
  scope_ref?: string;
  approval_id?: string;
  finding_id?: string;
  command?: string;
  max_bytes?: number;
  timeout_seconds?: number;
};
