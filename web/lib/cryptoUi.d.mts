export const CRYPTO_MAINNET_CONFIRMATION_PHRASE: string;
export const CRYPTO_CHAINS: readonly string[];
export const CRYPTO_NETWORKS: readonly string[];
export const CRYPTO_PROOF_KINDS: readonly string[];
export const CRYPTO_SOURCE_KINDS: readonly string[];
export const CRYPTO_KEY_FORMATS: readonly string[];
export const CRYPTO_ASSET_KINDS: readonly string[];
export const CRYPTO_VERIFICATION_MODES: readonly string[];
export const CRYPTO_RPC_KINDS: readonly string[];
export const CRYPTO_CAPABILITY_NAMES: readonly string[];
export const CRYPTO_SECRET_CLASSES: readonly string[];

export const CRYPTO_CHAIN_LABEL_KEYS: Record<string, string>;
export const CRYPTO_NETWORK_LABEL_KEYS: Record<string, string>;
export const CRYPTO_PROOF_KIND_LABEL_KEYS: Record<string, string>;
export const CRYPTO_SOURCE_KIND_LABEL_KEYS: Record<string, string>;
export const CRYPTO_KEY_FORMAT_LABEL_KEYS: Record<string, string>;
export const CRYPTO_ASSET_KIND_LABEL_KEYS: Record<string, string>;
export const CRYPTO_VERIFICATION_MODE_LABEL_KEYS: Record<string, string>;
export const CRYPTO_RPC_KIND_LABEL_KEYS: Record<string, string>;
export const CRYPTO_SECRET_CLASS_LABEL_KEYS: Record<string, string>;
export const CRYPTO_EVIDENCE_KIND_LABEL_KEYS: Record<string, string>;
export const CRYPTO_CAPABILITY_LABEL_KEYS: Record<string, string>;
export const CRYPTO_MILESTONE_LABEL_KEYS: Record<string, string>;
export const CRYPTO_PHASE_LABEL_KEYS: Record<string, string>;
export const CRYPTO_APPROVAL_KIND_LABEL_KEYS: Record<string, string>;
export const CRYPTO_CAP_FIELDS: ReadonlyArray<{key: string; labelKey: string}>;
export const CRYPTO_PROOF_STATUSES: readonly string[];

export function labelKeyFor(map: Record<string, string> | null | undefined, value: unknown): string;
export function evidenceClassOf(row: unknown): string;
export function isPromotedLabSeed(row: unknown): boolean;
export function isOperatorClass(row: unknown): boolean;
export function evidenceCanReveal(row: unknown): boolean;
export function evidenceDisplayPreview(row: unknown): string;
export function evidenceRawNoticeKey(row: unknown): string;
export function validateMainnetConfirmation(enabled: unknown, phrase: unknown): boolean;
export function buildCryptoSettingsPayload(
  state:
    | {
        mainnet_enabled?: boolean;
        confirm_mainnet?: string;
        default_network?: string;
        caps?: Record<string, unknown>;
      }
    | null
    | undefined,
): {
  ok: boolean;
  errorKey: string;
  payload: {
    mainnet_enabled: boolean;
    default_network?: string;
    confirm_mainnet?: string;
    caps?: Record<string, unknown>;
  } | null;
};
export function parsePositiveInt(value: unknown): number | null;
export function mergeCapsDraft(
  baseCaps: Record<string, unknown> | null | undefined,
  draft: Record<string, unknown> | null | undefined,
): {ok: boolean; errorKey: string; caps: Record<string, unknown> | null};
export function parseTokenAllowlistInput(value: unknown): string[];
export function validateDestinationDraft(
  draft: Record<string, unknown> | null | undefined,
): Record<string, string>;
export function buildDestinationPayload(
  draft: Record<string, unknown> | null | undefined,
): {chain: string; address: string; label?: string};
export function buildCreateProofPayload(
  draft: Record<string, unknown> | null | undefined,
): {
  kind: string;
  chain: string;
  network: string;
  source_kind: string;
  source_ref?: string;
  key_finding_id?: string;
  destination_id?: string;
  dry_run?: boolean;
};
export function validateCreateProofDraft(
  draft: Record<string, unknown> | null | undefined,
  config: {mainnet_enabled?: boolean} | null | undefined,
): Record<string, string>;
export function parseMaybeObject(value: unknown): Record<string, unknown>;
export function proofResultField(proof: unknown, key: string): string;
export function proofResultFieldOr(proof: unknown, key: string, fallback?: string): string;
export function proofActionAvailability(proof: unknown): {
  canPreview: boolean;
  canSignPreview: boolean;
  canRequestApprovals: boolean;
  canFinalizeApproval: boolean;
  canExecute: boolean;
  canVerify: boolean;
  canWaive: boolean;
};
export function signPreviewSummary(result: unknown): {
  transferId: string;
  status: string;
  txHash: string;
  rawSignedArtifactId: string;
  signedTxSha256: string;
  dryRun: boolean;
  signOnly: boolean;
} | null;
export function mainnetSignPreviewComplete(proof: unknown, signPreview: unknown): boolean;
export function buildApprovePayload(
  proof: unknown,
  approvalRequest: unknown,
): {
  tool_approval_id: string;
  tool_hash: string;
  intent_hash: string;
  impact_approval_id?: string;
  impact_hash?: string;
};
export function buildExecutePayload(
  proof: unknown,
  approvalRequest: unknown,
  dryRun: boolean,
): Record<string, unknown>;
export function cryptoTriggersForProof(triggers: unknown, proofId: unknown): Array<Record<string, unknown>>;
export function triggerMilestone(trigger: unknown): string;
export function telegramDeliveryState(trigger: unknown): {
  notified: boolean;
  labelKey: string;
  tone: 'success' | 'neutral';
};
export function capabilitySkipRows(rows: unknown): Array<Record<string, unknown>>;
export function capabilityLabelKey(name: unknown): string;
export function previewFromPlan(plan: unknown): Record<string, unknown> | null;
export function previewSkipRows(preview: unknown): Array<Record<string, unknown>>;
export function decodeRawEvidenceBytes(value: unknown): {
  kind: 'text' | 'binary';
  encoding: 'utf-8' | 'hex';
  text: string;
};
export function findingEvidenceRow(
  finding: unknown,
  evidenceRows: unknown,
): Record<string, unknown> | null;
