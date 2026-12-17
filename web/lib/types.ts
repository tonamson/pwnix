// Shared TypeScript types matching the rt-research API responses. Fields that
// carry arbitrary JSON from the backend stay `unknown` so callers must narrow
// them safely before rendering.

export type ListResponse<T> = {
  data: T[];
};

export type EngagementStatus = 'draft' | 'active' | 'archived';

export type Engagement = {
  id: string;
  name: string;
  client: string;
  contract_ref: string;
  authorized_by: string;
  valid_from: string;
  valid_to: string;
  status: EngagementStatus;
  notes: string;
  created_at: string;
  updated_at: string;
};

export type EngagementInput = {
  name: string;
  client?: string;
  contract_ref?: string;
  authorized_by?: string;
  valid_from?: string;
  valid_to?: string;
  notes?: string;
};

export type ScopeRule = {
  id: string;
  engagement_id: string;
  type: string;
  value: string;
  ports: string;
  note: string;
  created_at: string;
};

export type ScopeRuleInput = {
  type: string;
  value: string;
  ports?: string;
  note?: string;
};

export type Policy = {
  engagement_id: string;
  approval_mode: string;
  passive_sources_enabled: string[];
  allowed_packs_tools: string[];
  max_rate_per_min: number;
  auto_web_research: boolean;
  cve_watch_enabled: boolean;
  default_budget_tokens: number;
  updated_at: string;
};

export type PolicyInput = {
  approval_mode: string;
  passive_sources_enabled: string[];
  allowed_packs_tools: string[];
  max_rate_per_min: number;
  auto_web_research: boolean;
  cve_watch_enabled: boolean;
  default_budget_tokens: number;
};

// Provider profiles. The raw API key is never returned by the API; only the
// masked value and a boolean indicating whether one is stored are exposed.
export type ProviderProtocol = 'anthropic_messages' | 'openai_responses' | 'openai_chat';

export type ProviderAuthStyle = 'x_api_key' | 'bearer' | 'custom';

export type ProviderProfile = {
  id: string;
  name: string;
  protocol: ProviderProtocol | string;
  base_url: string;
  auth_style: ProviderAuthStyle | string;
  auth_header_name: string;
  default_model: string;
  models: string[];
  status: string;
  api_key_set: boolean;
  api_key_masked: string;
  extra_header_names: string[];
  created_at: string;
  updated_at: string;
};

// Convenience alias used by callers that refer to the provider response as a
// Provider.
export type Provider = ProviderProfile;

export type ProviderInput = {
  name: string;
  protocol: ProviderProtocol | string;
  base_url: string;
  api_key?: string;
  auth_style?: ProviderAuthStyle | string;
  auth_header_name?: string;
  extra_headers?: Record<string, string>;
  clear_extra_headers?: boolean;
  default_model: string;
  models: string[];
  price_table_json?: string;
};

export type ProviderUsage = {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  estimated: boolean;
};

export type ProviderTestResponse = {
  ok: boolean;
  usage: ProviderUsage;
};

export type RunStatus =
  | 'queued'
  | 'running'
  | 'pausing'
  | 'paused'
  | 'stopping'
  | 'stopped'
  | 'completed'
  | 'failed';

export type RunOrigin = 'api' | 'supervisor';

export type Run = {
  id: string;
  engagement_id: string;
  goal: string;
  origin: RunOrigin | string;
  status: RunStatus;
  pause_requested: boolean;
  stop_requested: boolean;
  checkpoint_id: string;
  budget_tokens: number;
  model_routing: unknown;
  error: string;
  created_at: string;
  started_at: string;
  ended_at: string;
};

export type RunCreateInput = {
  goal: string;
  model_routing?: Record<string, unknown> | string | null;
};

export type NodeType = 'plan' | 'agent' | 'tool' | 'approval_gate' | 'report';

export type NodeStatus =
  | 'pending'
  | 'ready'
  | 'running'
  | 'waiting_approval'
  | 'paused'
  | 'done'
  | 'failed'
  | 'skipped'
  | 'cancelled';

export type Node = {
  id: string;
  run_id: string;
  type: NodeType;
  agent_role: string;
  status: NodeStatus;
  title: string;
  input_json: unknown;
  output_json: unknown;
  attempts: number;
  created_at: string;
  updated_at: string;
};

export type NodeEdge = {
  from_node: string;
  to_node: string;
  kind: string;
};

export type RunGraph = {
  nodes: Node[];
  edges: NodeEdge[];
};

export type GraphSnapshot = {
  id: string;
  run_id: string;
  seq: number;
  label: string;
  nodes: unknown;
  edges: unknown;
  artifact_id: string;
  created_at: string;
};

export type CaseKind = 'observation' | 'hypothesis' | 'finding' | 'question' | 'note';

export type CaseTrust = 'untrusted' | 'derived' | 'verified';

export type CaseStatus = 'open' | 'verified' | 'rejected' | 'closed';

export type CaseItem = {
  id: string;
  run_id: string;
  kind: CaseKind;
  trust: CaseTrust;
  status: CaseStatus;
  title: string;
  content_json: unknown;
  provenance_agent: string;
  provenance_node: string;
  provenance_source: string;
  artifact_refs_json: unknown;
  created_at: string;
  updated_at: string;
};

export type ReportResponse = {
  report: CaseItem;
};

export type SupervisorThread = {
  id: string;
  engagement_id: string;
  title: string;
  created_at: string;
  updated_at: string;
};

export type SupervisorRole = 'operator' | 'supervisor' | 'system';

export type SupervisorMessage = {
  id: string;
  thread_id: string;
  role: SupervisorRole | string;
  content_json: unknown;
  agent_run_id: string;
  usage_record_id: string;
  created_at: string;
};

export type PostSupervisorMessageResponse = {
  message: SupervisorMessage;
  job_id: string;
};

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

export type Approval = {
  id: string;
  run_id: string;
  node_id: string;
  tool_invocation_id: string;
  description: string;
  risk: string;
  proposed_action_json: string;
  invocation_hash: string;
  status: ApprovalStatus;
  reason: string;
  requested_at: string;
  expires_at: string;
  decided_at: string;
};

export type EventRecord = {
  seq: number;
  run_id?: string | null;
  ts: string;
  kind: string;
  actor_type: string;
  actor_id: string;
  node_id: string;
  payload_json: unknown;
  prev_hash: string;
  hash: string;
};

export type LogEvent = EventRecord;

export type LogEventsResponse = {
  data: LogEvent[];
  verify: {
    ok: boolean;
    error?: string;
  };
};

export type RateLimitSettings = {
  default_requests_per_minute: number;
  default_burst: number;
  default_max_concurrent: number;
  default_dns_queries_per_minute: number;
  default_max_requests_per_run_per_domain: number;
  updated_at: string;
  updated_by: string;
};

export type RateLimitSettingsInput = {
  default_requests_per_minute: number;
  default_burst: number;
  default_max_concurrent: number;
  default_dns_queries_per_minute: number;
  default_max_requests_per_run_per_domain: number;
};

export type RateLimitRule = {
  id: string;
  pattern: string;
  requests_per_minute: number;
  burst: number;
  max_concurrent: number;
  dns_queries_per_minute: number;
  max_requests_per_run_per_domain: number;
  enabled: boolean;
  note: string;
  updated_at: string;
};

export type RateLimitRuleInput = {
  pattern: string;
  requests_per_minute: number;
  burst: number;
  max_concurrent: number;
  dns_queries_per_minute: number;
  max_requests_per_run_per_domain: number;
  enabled?: boolean;
  note?: string;
};

export type IntelProviderKind =
  | 'nvd'
  | 'osv'
  | 'github'
  | 'kev'
  | 'epss'
  | 'exploitdb'
  | 'search:brave'
  | 'search:tavily'
  | 'search:serper'
  | 'search:searxng';

export type IntelProvider = {
  id: string;
  kind: IntelProviderKind | string;
  name: string;
  base_url: string;
  enabled: boolean;
  api_key_set: boolean;
  api_key_masked: string;
  extra_headers: Record<string, string>;
  extra_header_names: string[];
  created_at: string;
  updated_at: string;
};

export type IntelProviderInput = {
  kind?: IntelProviderKind | string;
  name?: string;
  base_url?: string;
  api_key?: string;
  enabled?: boolean;
  extra_headers?: Record<string, string>;
  clear_extra_headers?: boolean;
  clear_api_key?: boolean;
};

export type IntelProviderTestResponse = {
  ok: boolean;
  detail?: string;
};

export type IntelSettings = {
  enabled_sources: string[];
  cache_ttl_sec: number;
  fresh_since_days: number;
  auto_web_research: boolean;
  watch_interval_hours: number;
  research_allowlist: string[];
  default_quota_per_minute: number;
  updated_at: string;
  providers: IntelProvider[];
};

export type IntelSettingsInput = {
  enabled_sources?: string[];
  cache_ttl_sec?: number;
  fresh_since_days?: number;
  auto_web_research?: boolean;
  watch_interval_hours?: number;
  research_allowlist?: string[];
  default_quota_per_minute?: number;
};

export type Tool = {
  name: string;
  description: string;
  pack: string;
  class: string;
  image: string;
  risk: string;
  network_mode: string;
  input_schema: unknown;
  requires_approval: boolean;
  allowed_roles: string[];
  timeout_max_s: number;
  max_output_bytes: number;
  version: string;
};

export type Artifact = {
  id: string;
  run_id: string;
  path: string;
  media_type: string;
  size: number;
  sha256: string;
  provenance: string;
  trust: string;
  created_at: string;
};

export type UsageStats = {
  model: string;
  provider_profile_id: string;
  agent_role: string;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  requests: number;
};

export type Health = {
  status: string;
};
