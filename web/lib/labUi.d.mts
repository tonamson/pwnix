export type LabProfileName = 'lab-isolated' | 'lab-windows' | 'lab-cloud';

export type LabSettingsFormState = {
  allowed_lab_profiles: string[];
  enabled_services: string[];
};

export type LabPolicyLike = {
  approval_mode?: string;
  passive_sources_enabled?: string[];
  allowed_packs_tools?: string[];
  max_rate_per_min?: number;
  auto_web_research?: boolean;
  cve_watch_enabled?: boolean;
  default_budget_tokens?: number;
  l3_gateway_enabled?: boolean;
  l3_max_packets_per_second?: number;
  l3_max_packet_burst?: number;
  l3_max_connections_per_minute?: number;
  l3_max_connection_burst?: number;
  l3_max_concurrent?: number;
  l3_dns_queries_per_minute?: number;
  l3_dns_burst?: number;
  cloud_enabled?: boolean;
  phase3_enabled?: boolean;
  lab_profiles?: string[];
  campaign_rules_json?: string;
  caps_json?: string;
  step_up_classes_json?: string;
  allowed_capabilities_json?: string;
};

export type LabPolicyPayload = Required<
  Pick<
    LabPolicyLike,
    | 'approval_mode'
    | 'passive_sources_enabled'
    | 'allowed_packs_tools'
    | 'max_rate_per_min'
    | 'auto_web_research'
    | 'cve_watch_enabled'
    | 'default_budget_tokens'
    | 'l3_gateway_enabled'
    | 'l3_max_packets_per_second'
    | 'l3_max_packet_burst'
    | 'l3_max_connections_per_minute'
    | 'l3_max_connection_burst'
    | 'l3_max_concurrent'
    | 'l3_dns_queries_per_minute'
    | 'l3_dns_burst'
    | 'cloud_enabled'
    | 'phase3_enabled'
    | 'lab_profiles'
    | 'campaign_rules_json'
    | 'caps_json'
    | 'step_up_classes_json'
    | 'allowed_capabilities_json'
  >
>;

export const LAB_PROFILES: LabProfileName[];

export const LAB_POLICY_V2_DEFAULTS: Readonly<{
  campaign_rules_json: string;
  caps_json: string;
  step_up_classes_json: string;
  allowed_capabilities_json: string;
}>;

export function isUnsetLabTimestamp(value: unknown): boolean;

export function labSettingsFormFromResponse(settings: {
  allowed_lab_profiles?: string[];
  enabled_services?: string[];
} | null | undefined): LabSettingsFormState;

export function labEnableRequiresConfirm(form: Partial<LabSettingsFormState> | null | undefined): boolean;

export function labSettingsUpdatePayload(
  form: Partial<LabSettingsFormState> | null | undefined,
  confirm: boolean,
): {allowed_lab_profiles: string[]; enabled_services: string[]; confirm: boolean};

export function toggleLabListValue(list: string[] | null | undefined, value: string, checked: boolean): string[];

export function labServiceCanStop(status: string): boolean;

export function policyUpdatePayloadFrom(
  policy: LabPolicyLike | null | undefined,
  overrides?: Partial<Pick<LabPolicyLike, 'cloud_enabled' | 'phase3_enabled' | 'lab_profiles'>>,
): LabPolicyPayload;
