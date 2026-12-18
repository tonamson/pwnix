export const NETWORK_MODES: string[];

export const L3_CAP_KEYS: string[];

export const L3_OVERRIDE_FIELD_MAP: Record<string, string>;

export type L3CapKey =
  | 'packets_per_second'
  | 'packet_burst'
  | 'connections_per_minute'
  | 'connection_burst'
  | 'max_concurrent'
  | 'dns_queries_per_minute'
  | 'dns_burst';

export type L3CapsView = Record<L3CapKey, number | null>;

export type L3Source = 'global' | 'override' | 'clamped';

export type EffectiveL3Preview = {
  effective: Record<L3CapKey, number>;
  source: Record<L3CapKey, L3Source>;
  clamped: boolean;
};

export type L3AllowRuleView = {
  target: string;
  cidr: string;
  ip: string;
  port: string;
  protocol: string;
};

export type ApprovalProposalView = {
  valid: boolean;
  rawText: string;
  parsedText: string;
  tool: string;
  argv: string[];
  image: string;
  imageId: string;
  scopeRuleCount: number | null;
  matchedScopeRuleIds: string[];
  resolvedIps: string[];
  networkMode: string;
  risk: string;
  approvalClass: string;
  toolClass: string;
  actionKey: string;
  requiresApproval: boolean | null;
  gatewayProtocols: string[];
  l3Available: boolean;
  l3SegmentName: string;
  l3SegmentId: string;
  l3SegmentCidr: string;
  l3Allow: L3AllowRuleView[];
  l3Exclude: string[];
  l3DnsAllow: string[];
  l3MatchedScopeRuleIds: string[];
  l3ResolvedIps: string[];
  caps: L3CapsView | null;
};

export function parseApprovalProposalAction(raw: unknown): ApprovalProposalView;

export type ActionClassSummaryEntry = {action: string; approvalClass: string};

export function summarizeActionClasses(
  actionClasses: unknown,
): ActionClassSummaryEntry[];

export type OastFormState = {
  enabled: boolean;
  server_url: string;
  allow_private: boolean;
  token: string;
};

export type OastUpdatePayload = {
  enabled: boolean;
  server_url: string;
  allow_private: boolean;
  token?: string;
};

export type OastValidationResult =
  | {ok: true; payload: OastUpdatePayload}
  | {ok: false; error: string};

export function oastFormFromSettings(settings: unknown): OastFormState;

export function validateOastSettingsForm(values: unknown): OastValidationResult;

export function effectiveL3Preview(
  globalCaps: unknown,
  overrideCaps: unknown,
): EffectiveL3Preview;
