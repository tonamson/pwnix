// Shared TypeScript types matching the pwnix API responses. Fields that
// carry arbitrary JSON from the backend stay `unknown` so callers must narrow
// them safely before rendering.

export type ListResponse<T> = {
  data: T[];
};

export type EngagementStatus = 'draft' | 'active' | 'archived';
export type EngagementProfile = 'web' | 'apt_internal' | 'cloud' | 'research';
export type EngagementEnvironment = 'lab' | 'production';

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
  profile?: EngagementProfile;
  environment?: EngagementEnvironment;
  test_type?: string;
  source_ref?: string;
  // Only sent by the paginated list; absent means unknown, not zero.
  active_severity?: ActiveSeverity;
  // Only sent by the paginated list: source_ref or first scope rule value.
  target?: string;
  created_at: string;
  updated_at: string;
};

export type EngagementPage = {
  data: Engagement[];
  total: number;
};

export type EngagementInput = {
  name: string;
  client?: string;
  contract_ref?: string;
  authorized_by?: string;
  valid_from?: string;
  valid_to?: string;
  notes?: string;
  test_type?: string;
  source_ref?: string;
  environment?: string;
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
  auto_approve_low_risk: boolean;
  auto_approve_http_fetch: boolean;
  cve_watch_enabled: boolean;
  default_budget_tokens: number;
  l3_gateway_enabled: boolean;
  l3_max_packets_per_second: number;
  l3_max_packet_burst: number;
  l3_max_connections_per_minute: number;
  l3_max_connection_burst: number;
  l3_max_concurrent: number;
  l3_dns_queries_per_minute: number;
  l3_dns_burst: number;
  cloud_enabled: boolean;
  phase3_enabled: boolean;
  lab_profiles: string[];
  campaign_rules_json: string;
  caps_json: string;
  step_up_classes_json: string;
  allowed_capabilities_json: string;
  updated_at: string;
};

export type PolicyInput = {
  approval_mode: string;
  passive_sources_enabled: string[];
  allowed_packs_tools: string[];
  max_rate_per_min: number;
  auto_web_research: boolean;
  auto_approve_low_risk: boolean;
  auto_approve_http_fetch: boolean;
  cve_watch_enabled: boolean;
  default_budget_tokens: number;
  l3_gateway_enabled: boolean;
  l3_max_packets_per_second: number;
  l3_max_packet_burst: number;
  l3_max_connections_per_minute: number;
  l3_max_connection_burst: number;
  l3_max_concurrent: number;
  l3_dns_queries_per_minute: number;
  l3_dns_burst: number;
  cloud_enabled?: boolean;
  phase3_enabled?: boolean;
  lab_profiles?: string[];
  campaign_rules_json?: string;
  caps_json?: string;
  step_up_classes_json?: string;
  allowed_capabilities_json?: string;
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

export type ProviderProbeResponse = {
  streaming_ok: boolean;
  reasoning_content: boolean;
  tool_calls: boolean;
  tool_arguments_json: boolean;
  usage_reported: boolean;
  finish_reason: string;
  strict_json_ok: boolean;
  latency_ms: number;
  output_tokens: number;
  reasoning_tokens: number;
  warnings: string[];
};

export type ProviderCyberProbeStatus =
  | 'allowed'
  | 'soft_refused'
  | 'hard_refused'
  | 'error';

export type ProviderCyberProbeResponse = {
  status: ProviderCyberProbeStatus;
  model: string;
  reply_excerpt: string;
  latency_ms: number;
  error?: string;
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

export type WorkerActivity = {
  kind: 'assistant' | 'tool_call' | 'tool_result' | string;
  text?: string;
  tool_name?: string;
  arguments?: string;
  status?: string;
};

export type WorkerToolCall = {
  tool_name: string;
  arguments?: string;
  truncated?: boolean;
};

export type WorkerToolResult = {
  tool_name: string;
  status: string;
};

export type WorkerMessage = {
  id: string;
  role: string;
  created_at: string;
  text?: string;
  tool_calls?: WorkerToolCall[];
  tool_results?: WorkerToolResult[];
  truncated?: boolean;
};

export type RunWorker = {
  node_id: string;
  node_type: string;
  agent_role: string;
  title: string;
  status: NodeStatus;
  attempts: number;
  thread_id?: string;
  message_count: number;
  input?: unknown;
  output?: unknown;
  last_activity: WorkerActivity;
  messages: WorkerMessage[];
  updated_at: string;
};

export type RunWorkersSummary = {
  total: number;
  running: number;
  waiting_approval: number;
  active: number;
  pending: number;
  done: number;
  failed: number;
};

export type RunWorkersResponse = {
  summary: RunWorkersSummary;
  workers: RunWorker[];
};

export type RunGraph = {
  nodes: Node[];
  edges: NodeEdge[];
};

// PentestMap is the engagement-wide impact map (GET /engagements/{id}/map),
// distinct from RunGraph (one run). severity is "" for non-finding/unresolved.
export type Lifecycle =
  | 'unverified'
  | 'verified'
  | 'fixed'
  | 'stale'
  | 'absent'
  | 'rejected';

export type MapNode = {
  id: string;
  kind: string;
  phase: string;
  label: string;
  verified: boolean;
  severity: string;
  lifecycle?: Lifecycle; // absent on non-finding nodes
  active: boolean;
  badges?: string[]; // e.g. "retest_due" when stale
  honeypot?: boolean; // present only when true
  scope?: 'out' | 'unknown'; // absent when in scope
};

export type MapEdge = {
  from: string;
  to: string;
  kind: string;
};

// active-only finding counts by severity bucket (critical/high/medium/low).
export type ActiveSeverity = {c: number; h: number; m: number; l: number};

// per-goal reachability: cut_by holds finding node ids that break the path.
export type GoalReach = {reachable: boolean; cut_by: string[]};

// active manual identity override; node_b is absent for split.
export type MapOverride = {
  id: string;
  kind: 'merge' | 'split';
  node_a: string;
  node_b?: string;
};

export type PentestMap = {
  nodes: MapNode[];
  edges: MapEdge[];
  goal_reach?: Record<string, GoalReach>; // keyed by goal node id
  active_severity?: ActiveSeverity; // optional: Lát 1 callers omit it, adapter derives
  overrides?: MapOverride[]; // omitted when none exist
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

export type ReportListEntry = {
  run_id: string;
  engagement_id: string;
  engagement_name: string;
  run_status: RunStatus | string;
  run_goal: string;
  report_case_item_id: string;
  title: string;
  summary: string;
  verified_findings: number;
  unverified_findings: number;
  rejected_findings: number;
  persistence: 'present' | 'not_performed' | '' | string;
  languages: string[];
  created_at: string;
  updated_at: string;
};

export type ReportsListResponse = {
  data: ReportListEntry[];
  total: number;
  limit: number;
  offset: number;
};

export type ReportCitationRef = {
  id: string;
  cve_id: string;
  title: string;
  url: string;
  label: string;
};

export type ReportFinding = {
  id: string;
  title: string;
  severity: string;
  affected_asset: string;
  confidence: string;
  verification_status: string;
  provenance_agent?: string;
  provenance_node?: string;
  summary?: string;
  cve_refs: ReportCitationRef[];
};

export type ReportGraph = {
  snapshot_seq?: number;
  mermaid?: string;
  nodes?: unknown[];
  edges?: unknown[];
};

export type ReportModel = {
  version?: number;
  generated_at?: string;
  run_id?: string;
  engagement_id?: string;
  goal?: string;
  status?: string;
  verified_findings?: ReportFinding[] | unknown[];
  unverified_findings?: ReportFinding[] | unknown[];
  rejected_findings?: ReportFinding[] | unknown[];
  persistence_not_performed?: boolean;
  graph?: ReportGraph;
  runs?: unknown[];
  warnings?: string[];
  narrative?: string;
  [key: string]: unknown;
};

export type RunReportModelResponse = {
  run_id: string;
  case_item_id: string;
  model: ReportModel;
};

export type EngagementReportResponse = {
  engagement_id: string;
  generated_at: string;
  model: ReportModel | null;
  markdown_en: string;
  markdown_vi: string;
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
  /** Operator rating: 1 (thumbs up), -1 (thumbs down) or 0/absent when unrated. */
  feedback_rating?: ChatFeedbackRating;
};

export type PostSupervisorMessageResponse = {
  message: SupervisorMessage;
  job_id: string;
};

// Global site assistant. Raw JSON columns are narrowed by
// `lib/assistantUi.mjs` before rendering; no payload_json is ever accepted by
// the client action view.
export type AssistantContext = {
  page_path?: string;
  locale?: string;
  engagement_id?: string;
  run_id?: string;
  finding_id?: string;
  cve_id?: string;
  approval_id?: string;
  loot_id?: string;
  curator_run_id?: string;
  asset_id?: string;
  selected_tab?: string;
};

export type AssistantThread = {
  id: string;
  title: string;
  context_json: AssistantContext | unknown;
  created_at: string;
  updated_at: string;
};

export type AssistantRole = 'operator' | 'assistant' | 'system';

export type AssistantMessage = {
  id: string;
  thread_id: string;
  role: AssistantRole | string;
  content_json: unknown;
  context_json: AssistantContext | unknown;
  usage_record_id: string;
  created_at: string;
  /** Operator rating: 1 (thumbs up), -1 (thumbs down) or 0/absent when unrated. */
  feedback_rating?: ChatFeedbackRating;
};

export type ChatFeedbackRating = -1 | 0 | 1;

export type AssistantCitation = {
  label: string;
  href: string;
};

export type AssistantParsedContent = {
  images?: string[];
  text: string;
  citations: AssistantCitation[];
  truncated: boolean;
  reasoning?: string;
};

export type AssistantActionTarget = {
  kind: string;
  id: string;
  label: string;
  ui_path: string;
};

export type AssistantActionField = {
  key: string;
  from?: unknown;
  to?: unknown;
  value?: unknown;
};

export type AssistantActionSummary = {
  complete: boolean;
  target: AssistantActionTarget;
  fields: AssistantActionField[];
  consequences: string[];
};

export type AssistantAction = {
  id: string;
  thread_id: string;
  request_message_id: string;
  reply_message_id: string;
  action_type: string;
  status: string;
  summary_json: AssistantActionSummary;
  payload_hash: string;
  result_json: Record<string, unknown> | null;
  error_code: string;
  error_message: string;
  created_at: string;
  updated_at: string;
  expires_at: string;
  confirmed_at: string;
  executed_at: string;
};

export type AssistantPostResponse = {
  message: AssistantMessage;
  job_id: string;
};

export type AssistantConfirmResponse = {
  action: AssistantAction;
  result: Record<string, unknown> | null;
};

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

export type ApprovalKind =
  | 'tool_invocation'
  | 'session_action'
  | 'batch'
  | 'phase'
  | 'cloud_action'
  | 'service_action'
  | 'poc_replay'
  | 'research_action'
  | 'report_export'
  | 'impact_confirmation';

export type Approval = {
  id: string;
  approval_id?: string;
  approval_kind?: ApprovalKind | string;
  engagement_id?: string;
  session_id?: string;
  session_action_id?: string;
  run_id: string;
  node_id: string;
  tool_invocation_id: string;
  plan_node_ids_json?: string;
  blast_radius_json?: string;
  cleanup_plan_json?: string;
  description: string;
  risk: string;
  proposed_action_json: string;
  required_classes?: string[];
  invocation_hash: string;
  approval_hash?: string;
  status: ApprovalStatus;
  reason: string;
  requested_at: string;
  expires_at: string;
  decided_at: string;
  consumed_at?: string;
  consumed_ref?: string;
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

export type SystemLogEntry = Record<string, unknown>;

export type SystemLogsResponse = {
  files: string[];
  file: string;
  entries: SystemLogEntry[];
  truncated: boolean;
};

export type DownloadFile = {
  blob: Blob;
  filename: string;
};

export type AuditExportResponse = DownloadFile & {
  verifyOk: boolean | null;
  truncated: boolean | null;
  exported: number | null;
};

export type RateLimitSettings = {
  default_requests_per_minute: number;
  default_burst: number;
  default_max_concurrent: number;
  default_dns_queries_per_minute: number;
  default_max_requests_per_run_per_domain: number;
  default_l3_packets_per_second: number;
  default_l3_packet_burst: number;
  default_l3_connections_per_minute: number;
  default_l3_connection_burst: number;
  default_l3_max_concurrent: number;
  default_l3_dns_queries_per_minute: number;
  default_l3_dns_burst: number;
  updated_at: string;
  updated_by: string;
};

export type RateLimitSettingsInput = {
  default_requests_per_minute: number;
  default_burst: number;
  default_max_concurrent: number;
  default_dns_queries_per_minute: number;
  default_max_requests_per_run_per_domain: number;
  default_l3_packets_per_second: number;
  default_l3_packet_burst: number;
  default_l3_connections_per_minute: number;
  default_l3_connection_burst: number;
  default_l3_max_concurrent: number;
  default_l3_dns_queries_per_minute: number;
  default_l3_dns_burst: number;
};

export type L3RateCaps = {
  packets_per_second: number;
  packet_burst: number;
  connections_per_minute: number;
  connection_burst: number;
  max_concurrent: number;
  dns_queries_per_minute: number;
  dns_burst: number;
};

export type L3RateSource = 'global' | 'override' | 'clamped';

export type EffectiveL3Rate = {
  engagement_id: string;
  l3_gateway_enabled: boolean;
  effective: L3RateCaps;
  global: L3RateCaps;
  override: L3RateCaps;
  source: Record<keyof L3RateCaps, L3RateSource>;
  clamped: boolean;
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

// Cloud settings, engagement-scoped accounts and write-only credentials. The
// API only ever returns masked credential metadata (secret_set + "****").
export type CloudProvider = 'aws' | 'azure' | 'gcp';

export type CloudRateLimit = {
  requests_per_minute: number;
  burst: number;
  max_concurrent: number;
};

export type CloudSettings = {
  endpoint_allowlist: Record<string, string[]>;
  lab_cloud_enabled: boolean;
  allow_insecure_lab_endpoints: boolean;
  credential_ttl_seconds: number;
  rate_limit: CloudRateLimit;
  updated_at: string;
};

export type CloudSettingsInput = Omit<CloudSettings, 'updated_at'>;

export type CloudAccount = {
  id: string;
  engagement_id: string;
  provider: CloudProvider | string;
  account_id: string;
  display_name: string;
  regions: string[];
  labels: Record<string, string>;
  enabled: boolean;
  created_at: string;
  updated_at: string;
};

export type CloudAccountInput = {
  provider: CloudProvider;
  account_id: string;
  display_name?: string;
  regions?: string[];
  labels?: Record<string, string>;
  enabled?: boolean;
};

export type CloudCredentialStatus = 'active' | 'revoked';

export type CloudCredentialScope = {
  credential_ref: string;
  provider: CloudProvider | string;
  account_id: string;
  regions: string[];
  projects: string[];
  scopes: string[];
  read_only: boolean;
};

export type CloudCredential = {
  id: string;
  credential_ref?: string;
  engagement_id: string;
  cloud_account_id: string;
  provider: CloudProvider | string;
  label: string;
  credential_type: string;
  status: CloudCredentialStatus | string;
  secret_set: boolean;
  secret_masked: string;
  metadata_json?: unknown;
  scope?: CloudCredentialScope;
  created_at: string;
  updated_at: string;
};

export type CloudCredentialInput = {
  cloud_account_id: string;
  label?: string;
  credential_type: string;
  secret: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  provider?: CloudProvider;
  account_id?: string;
  regions?: string[];
  projects?: string[];
  scopes?: string[];
  read_only?: boolean;
};

export type CloudCredentialVaultView = {
  id: string;
  credential_ref: string;
  engagement_id: string;
  kind: string;
  principal: string;
  domain: string;
  target: string;
  metadata_json: string;
  status: string;
  valid_until?: string;
  has_secret: boolean;
  secret_masked: string;
  created_at: string;
  updated_at: string;
};

export type CloudResourceStatus = 'discovered' | 'created' | 'deleted' | 'orphaned';

export type CloudResource = {
  id: string;
  engagement_id: string;
  run_id: string;
  provider: string;
  account: string;
  region: string;
  resource_id: string;
  arn: string;
  kind: string;
  name: string;
  tags: Record<string, unknown>;
  status: CloudResourceStatus | string;
  cleanup_action_id: string;
  cleanup_action_status: string;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
};

export type CloudResourcesQuery = {
  status?: string;
  provider?: string;
};

export type CloudCredentialRevokeResponse = {
  id: string;
  status: string;
};

// Phase 3 lab settings, availability overlays, services and actions. Responses
// carry metadata only; no secrets or credential material is exposed.
export type LabProfile = 'lab-cloud' | 'lab-isolated' | 'lab-windows';

export type LabDescriptorAction = {
  name: string;
  risk: string;
  requires_approval: boolean;
  mutating: boolean;
  input_schema?: Record<string, unknown> | null;
};

export type LabDescriptor = {
  name: string;
  title: string;
  version?: string;
  license: string;
  license_note?: string;
  lab_profile: LabProfile | string;
  lab_only: boolean;
  production_allowable?: boolean;
  approval_class: string;
  risk: string;
  network_profile?: string;
  requires_privileged_network?: boolean;
  capabilities?: string[];
  optional?: boolean;
  actions: LabDescriptorAction[];
  image: string;
  availability: boolean;
  availability_reason: string;
  max_instances_per_engagement?: number;
};

export type LabAvailabilityEntry = {
  name: string;
  available: boolean;
  reason: string;
  updated_at: string;
};

export type LabSkippedTool = {
  name: string;
  image_ref: string;
  reason: string;
  license?: string;
  license_note?: string;
};

export type LabSettings = {
  allowed_lab_profiles: string[];
  enabled_services: string[];
  updated_at: string;
  descriptors: LabDescriptor[];
  runner_availability: LabAvailabilityEntry[];
  image_build_status: LabAvailabilityEntry[];
  skipped_tools: LabSkippedTool[];
};

export type LabSettingsInput = {
  allowed_lab_profiles: string[];
  enabled_services: string[];
  confirm: boolean;
};

export type LabServiceStatus =
  | 'creating'
  | 'running'
  | 'stopping'
  | 'stopped'
  | 'failed'
  | 'cleaned'
  | string;

export type LabService = {
  id: string;
  engagement_id: string;
  run_id: string;
  node_id: string;
  service_name: string;
  image_ref: string;
  status: LabServiceStatus;
  health: string;
  cleanup_state: string;
  last_error: string;
  lab_profile: string;
  container_id: string;
  expires_at: string;
  created_at: string;
  updated_at: string;
  stopped_at: string;
  labels: Record<string, string>;
  credential_ref?: string;
  lab_only?: boolean;
  requires_lab_default?: boolean;
  capabilities?: string[];
};

export type LabServiceStopResponse = {
  job_id: string;
  status: string;
};

export type LabRecordedServiceAction = {
  id: string;
  action: string;
  status: string;
  approval_id: string;
  output_artifact_id: string;
  created_at: string;
  ended_at: string;
};

export type LabServiceActions = {
  service_id: string;
  service_name: string;
  lab_profile: string;
  approval_class: string;
  actions: LabDescriptorAction[];
  recorded_actions: LabRecordedServiceAction[];
  recorded_limit?: number;
  recorded_offset?: number;
  recorded_truncated?: boolean;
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
  | 'search:searxng'
  | 'crtsh'
  | 'urlscan'
  | 'shodan'
  | 'censys'
  | 'securitytrails';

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
  internal?: boolean;
  license?: string;
  license_note?: string;
  uses_credentials?: boolean;
  data_inputs?: string[];
  gateway_protocols?: string[];
  approval_class?: string;
  action_classes?: Record<string, string>;
  lab_profile?: string;
  lab_limits?: unknown;
  sandbox_limits?: unknown;
  attack_technique_ids?: string[];
};

// OAST / Interactsh settings. The API only returns token_set; the token is
// write-only and must never be rendered or echoed back by the client.
export type OastSettings = {
  enabled: boolean;
  server_url: string;
  allow_private: boolean;
  token_set: boolean;
};

export type OastSettingsInput = {
  enabled: boolean;
  server_url: string;
  allow_private: boolean;
  token?: string;
};

// Acronym-preserving aliases for callers that prefer uppercase naming.
export type OASTSettings = OastSettings;

export type TraceCaptureMode = 'off' | 'metadata' | 'full';

export type TrainingCaptureSettings = {
  default_trace_capture_mode: TraceCaptureMode;
  assistant_trace_capture_mode: TraceCaptureMode;
};
export type OASTSettingsInput = OastSettingsInput;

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
  secret_class?: 'operator' | 'target_evidence' | 'lab_seed' | string;
  engagement_id?: string;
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

export type UsageMetrics = {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  requests: number;
  estimated_requests: number;
  latency_ms: number;
  avg_latency_ms: number;
};

export type UsageBucket = Partial<
  Pick<UsageBucketKey, 'model' | 'provider_profile_id' | 'agent_role' | 'run_id' | 'day'>
> &
  UsageMetrics;

export type UsageBucketKey = {
  model: string;
  provider_profile_id: string;
  agent_role: string;
  run_id: string;
  day: string;
};

export type UsageBreakdownResponse = {
  group_by: string;
  data: UsageBucket[];
  totals: UsageMetrics;
  limit: number;
  offset: number;
};

export type StatsOverview = {
  generated_at: string;
  usage: {
    totals: UsageMetrics;
    by_role: UsageBucket[];
  };
  kb: KBStats;
  runs: {
    total: number;
    by_status: Record<string, number>;
  };
};

export type Health = {
  status: string;
};

// ---------------------------------------------------------------------------
// Knowledge base (CVE Library)
// ---------------------------------------------------------------------------

export type KBStatus = 'pending' | 'ready' | 'needs_review' | 'stale';

export type KBCitation = {
  source?: string;
  kind?: string;
  url?: string;
  title?: string;
  ref_id?: string;
  fetched_at?: string;
  sha256?: string;
  artifact_id?: string;
  license_note?: string;
  trust?: string;
};

export type KBHit = {
  cve_id: string;
  title?: string;
  summary?: string;
  severity?: string;
  cvss_score: number;
  kev: boolean;
  epss: number;
  published_at?: string;
  updated_at?: string;
  status?: KBStatus | string;
  confidence?: number;
  has_poc: boolean;
  has_writeup: boolean;
  vendors?: string[];
  products?: string[];
  tags?: string[];
  vuln_class?: string;
  source_primary?: string;
  score?: number;
  last_checked_at?: string;
  stale?: boolean;
  freshness_note?: string;
  citations?: KBCitation[];
};

export type KBSearchResponse = {
  items: KBHit[];
  total: number;
  limit: number;
  offset: number;
  sort: string;
  has_more: boolean;
  stale?: boolean;
  last_checked_at?: string;
  freshness_note?: string;
  fallback_recommended?: boolean;
  untrusted?: boolean;
  trust?: string;
};

export type KBProduct = {
  id?: string;
  cve_id?: string;
  vendor: string;
  product: string;
  versions: string[];
  cpes: string[];
  source?: string;
};

export type KBSource = {
  id: string;
  cve_id: string;
  kind: string;
  url: string;
  title: string;
  fetched_at: string;
  artifact_id?: string;
  sha256?: string;
  license_note?: string;
  trust: string;
};

export type KBWriteup = {
  id: string;
  cve_id: string;
  source_id?: string;
  title: string;
  summary?: string;
  language?: string;
  extracted_steps: string[];
  artifact_id?: string;
  sha256?: string;
  created_at: string;
  source_url?: string;
  license_note?: string;
  trust?: string;
  citation?: KBCitation | null;
};

export type KBPocInfo = {
  id: string;
  cve_id: string;
  source_id?: string;
  repo_url?: string;
  file_url?: string;
  language?: string;
  artifact_id?: string;
  sha256?: string;
  license_note?: string;
  summary?: string;
  created_at: string;
  trust: string;
  untrusted: boolean;
  text_only: boolean;
  source_url?: string;
  citation?: KBCitation | null;
};

export type KBFreshness = {
  stale: boolean;
  reason?: string;
  last_checked_at?: string;
  age_days: number;
  stale_after_days: number;
  fallback_recommended: boolean;
  note: string;
};

export type KBEntry = {
  id: string;
  cve_id: string;
  title: string;
  summary: string;
  description: string;
  cvss_score: number;
  cvss_vector: string;
  severity: string;
  cisa_kev: boolean;
  epss_score: number;
  published_at: string;
  updated_at: string;
  status: KBStatus | string;
  confidence: number;
  last_checked_at: string;
  created_at: string;
  vuln_class: string;
  poc_summary: string;
  detection: string;
  remediation: string;
  has_poc: boolean;
  has_writeup: boolean;
  source_primary: string;
  tags: string[];
  prerequisites: string[];
  exploitation_steps: string[];
  references: string[];
  products: KBProduct[];
  sources: KBSource[];
  writeups: KBWriteup[];
  pocs: KBPocInfo[];
  citations: KBCitation[];
  freshness: KBFreshness;
  freshness_note: string;
  stale: boolean;
  fallback_recommended: boolean;
  untrusted: boolean;
  trust: string;
  kev: boolean;
  epss: number;
};

export type KBPOCResult = {
  metadata: KBPocInfo;
  code_text: string;
  truncated: boolean;
  untrusted: boolean;
  trust: string;
  text_only: boolean;
  sanitized: boolean;
  executed: boolean;
  size: number;
  returned_bytes: number;
  citation: KBCitation;
  citations: KBCitation[];
};

export type KBStats = {
  total: number;
  ready: number;
  pending: number;
  needs_review: number;
  stale: number;
  kev: number;
  has_poc: number;
  has_writeup: number;
  products: number;
  sources: number;
  writeups: number;
  pocs: number;
  last_updated?: string;
  last_checked_at?: string;
};

export type KBRebuildFTSResponse = {
  ok: boolean;
  entries: number;
};

// ---------------------------------------------------------------------------
// CVE knowledge distiller (dossier doc, attack ideas, settings, status)
// ---------------------------------------------------------------------------

export type DistillDocStatus =
  | 'pending'
  | 'running'
  | 'ready'
  | 'needs_review'
  | 'failed'
  | 'stale';

export type DistillTrust = 'untrusted' | 'derived' | 'verified';

export type DistillStatusCounts = {
  ready: number;
  pending: number;
  running: number;
  needs_review: number;
  failed: number;
  stale: number;
  queue_active: number;
};

export type DistillReference = {
  url?: string;
  title?: string;
  ref_id?: string;
  artifact_id?: string;
  sha256?: string;
  license_note?: string;
  trust?: string;
};

export type DistillCitation = DistillReference & {
  kind?: string;
  source?: string;
};

export type DistillProbe = {
  tool?: string;
  intent?: string;
  expected_signal?: string;
  risk?: string;
};

export type DistillProvenance = {
  cve_id?: string;
  doc_version?: number;
  provider_profile_id?: string;
  provider_name?: string;
  model?: string;
  prompt_version?: string;
  schema_version?: string;
  source_hash?: string;
  content_hash?: string;
  generated_at?: string;
  [key: string]: unknown;
};

export type DistillSettings = {
  enabled: boolean;
  provider_profile_id: string;
  provider_name?: string;
  model: string;
  models?: string[];
  prompt_version: string;
  max_output_tokens: number;
  token_budget_per_run: number;
  max_backlog: number;
  batch_size: number;
  max_attempts: number;
  paused: boolean;
  last_run_at?: string | null;
  status?: DistillStatusCounts;
  updated_at?: string;
  updated_by?: string;
};

export type DistillSettingsInput = Partial<{
  enabled: boolean;
  provider_profile_id: string;
  model: string;
  prompt_version: string;
  max_output_tokens: number;
  token_budget_per_run: number;
  max_backlog: number;
  batch_size: number;
  max_attempts: number;
}>;

export type DistillDoc = {
  id: string;
  cve_id: string;
  status: DistillDocStatus;
  version: number;
  source_hash?: string;
  model?: string;
  prompt_version?: string;
  schema_version?: string;
  provider_profile_id?: string;
  provider_name?: string;
  trust?: DistillTrust | string;
  verified_by?: string;
  verified_at?: string | null;
  latest_verification?: VerificationSummary | null;
  license_note?: string;
  content_hash?: string;
  knowledge_item_id?: string;
  title?: string;
  vuln_class?: string;
  cwe?: string[];
  capec?: string[];
  root_cause?: string;
  affected_component?: string;
  preconditions?: string[];
  attack_primitive?: string;
  data_flow?: string;
  exploitation_methodology?: string[];
  methodology_text?: string;
  constraints?: string[];
  failure_modes?: string[];
  detection?: string;
  remediation?: string;
  references?: DistillReference[];
  future_target_hypotheses?: string[];
  unresolved_gaps?: string[];
  sources?: unknown[];
  provenance?: DistillProvenance | string;
  confidence?: number;
  attempts?: number;
  last_error?: string;
  last_run_id?: string;
  created_at?: string;
  updated_at?: string;
  completed_at?: string;
  ideas?: AttackIdea[];
  cwe_json?: string;
  capec_json?: string;
  preconditions_json?: string;
  exploitation_methodology_json?: string;
  constraints_json?: string;
  failure_modes_json?: string;
  references_json?: string;
  future_target_hypotheses_json?: string;
  unresolved_gaps_json?: string;
  sources_json?: string;
  provenance_json?: string;
  doc_json?: string;
};

export type AttackIdea = {
  id: string;
  doc_id?: string;
  cve_id: string;
  vuln_class?: string;
  title: string;
  pattern_type: string;
  applies_when?: string[];
  target_clues?: string[];
  source_code_signals?: string[];
  grep_heuristics?: string[];
  attack_hypothesis?: string;
  suggested_probes?: DistillProbe[];
  citations?: DistillCitation[];
  tools?: string[];
  cwe?: string[];
  capec?: string[];
  attack_technique_ids?: string[];
  confidence?: number;
  trust?: DistillTrust | string;
  verified_by?: string;
  verified_at?: string | null;
  latest_verification?: VerificationSummary | null;
  content_hash?: string;
  knowledge_item_id?: string;
  provenance?: DistillProvenance | string;
  created_at?: string;
  updated_at?: string;
  applies_when_json?: string;
  applies_when_text?: string;
  target_clues_json?: string;
  target_clues_text?: string;
  source_code_signals_json?: string;
  source_code_signals_text?: string;
  grep_heuristics_json?: string;
  grep_heuristics_text?: string;
  suggested_probes_json?: string;
  citations_json?: string;
  tools_json?: string;
  tools_csv?: string;
  tools_text?: string;
  cwe_json?: string;
  cwe_csv?: string;
  cwe_text?: string;
  capec_json?: string;
  capec_csv?: string;
  capec_text?: string;
  attack_technique_ids_json?: string;
  attack_technique_ids_csv?: string;
  attack_techniques_text?: string;
  provenance_json?: string;
};

export type DistillDocResponse = {
  doc: DistillDoc;
  ideas?: AttackIdea[];
  citations?: DistillCitation[];
  provenance?: DistillProvenance | string;
  knowledge_item_id?: string;
  status?: DistillDocStatus;
  stale?: boolean;
  untrusted?: boolean;
  trust?: DistillTrust | string;
  verified_by?: string;
  verified_at?: string | null;
  latest_verification?: VerificationSummary | null;
};

export type DistillDocSummary = {
  id: string;
  cve_id: string;
  status: DistillDocStatus;
  version: number;
  title?: string;
  vuln_class?: string;
  stale?: boolean;
  idea_count?: number;
  provider_name?: string;
  model?: string;
  prompt_version?: string;
  trust?: string;
  verified_by?: string;
  verified_at?: string | null;
  latest_verification?: VerificationSummary | null;
  confidence?: number;
  source_hash?: string;
  content_hash?: string;
  updated_at?: string;
  completed_at?: string;
  last_error?: string;
};

export type DistillIdeaItem = {
  id: string;
  doc_id: string;
  cve_ids: string[];
  title: string;
  pattern_type: string;
  vuln_class?: string;
  applies_when?: string[];
  target_clues?: string[];
  source_code_signals?: string[];
  grep_heuristics?: string[];
  attack_hypothesis?: string;
  suggested_probes?: DistillProbe[];
  tools?: string[];
  cwe?: string[];
  capec?: string[];
  attack_technique_ids?: string[];
  confidence?: number;
  applicability?: string;
  trust?: DistillTrust | string;
  citations?: DistillCitation[];
  provenance?: DistillProvenance;
  content_hash?: string;
  score?: number;
};

export type DistillCorpusDoc = {
  id: string;
  cve_id: string;
  status: string;
  version: number;
  title: string;
  vuln_class: string;
  source_hash?: string;
  model?: string;
  prompt_version?: string;
  schema_version?: string;
  provider_profile_id?: string;
  trust: string;
  license_note?: string;
  content_hash: string;
  root_cause?: string;
  affected_component?: string;
  attack_primitive?: string;
  data_flow?: string;
  detection?: string;
  remediation?: string;
  methodology?: string;
  cwe?: string[];
  capec?: string[];
  preconditions?: string[];
  exploitation_methodology?: string[];
  constraints?: string[];
  failure_modes?: string[];
  future_target_hypotheses?: string[];
  unresolved_gaps?: string[];
  references?: DistillReference[];
  provenance?: DistillProvenance;
  doc_json?: string;
  confidence?: number;
  created_at?: string;
  updated_at?: string;
  completed_at?: string;
};

export type DistillIdeaResponse = {
  schema_version: string;
  id: string;
  kind: 'idea' | 'kdoc' | string;
  doc: DistillCorpusDoc | null;
  idea: DistillIdeaItem | null;
  ideas: DistillIdeaItem[];
  citations: DistillCitation[];
  provenance: DistillProvenance;
  version: number;
  content_hash: string;
  truncated?: boolean;
  untrusted: boolean;
  no_secrets: boolean;
};

export type DistillCompileResponse = {
  run_id: string;
  job_id?: string;
  cve_id: string;
  status: DistillDocStatus | string;
};

export type DistillBatchInput = {
  cve_ids?: string[];
  limit?: number;
  force?: boolean;
};

export type DistillBatchResponse = {
  run_id: string;
  enqueued: number;
  skipped: number;
  cve_ids?: string[];
};

export type DistillControlResponse = {
  paused?: boolean;
  status?: 'paused' | 'resumed' | string;
};

export type DistillRun = {
  id: string;
  trigger?: string;
  status?: string;
  requested_by?: string;
  model?: string;
  prompt_version?: string;
  cve_ids?: string[];
  docs_compiled?: number;
  docs_skipped?: number;
  docs_failed?: number;
  tokens_input?: number;
  tokens_output?: number;
  error?: string;
  started_at?: string;
  completed_at?: string;
  created_at?: string;
  updated_at?: string;
};

export type DistillStatusResponse = {
  enabled: boolean;
  paused: boolean;
  status: DistillStatusCounts;
  runs?: {
    queued: number;
    running: number;
    completed: number;
    failed: number;
    partial: number;
  };
  last_run?: DistillRun | null;
};

export type DistillStatus = DistillStatusResponse;

export type DistillDocsResponse = {
  data: DistillDocSummary[];
  total?: number;
  limit?: number;
  offset?: number;
};

export type DistillPromoteResponse = {
  trust: string;
  doc?: DistillDoc;
  verified_by?: string;
  verified_at?: string | null;
  latest_verification?: VerificationSummary | null;
};

// ---------------------------------------------------------------------------
// Automated CVE research and independent verification
// ---------------------------------------------------------------------------

export type AutoVerifyWarning = {
  code: string;
  source_key?: string;
  detail?: string;
};

export type VerificationSummary = {
  kind: string;
  id: string;
  cve_id: string;
  research_run_id?: string;
  doc_id: string;
  doc_version: number;
  doc_content_hash: string;
  evidence_manifest_hash: string;
  verifier_provider_profile_id: string;
  verifier_model: string;
  verifier_prompt_version: string;
  verifier_schema_version: string;
  prompt_sha256: string;
  prompt_hash?: string;
  skill_hashes: string[];
  independence: string;
  verdict: string;
  gate_passed: boolean;
  promoted: boolean;
  gate_policy_version?: string;
  gate_config_hash?: string;
  reason_codes: string[];
  verifier_confidence: number;
  verifier_score: number;
  confidence: number;
  score: number;
  claims_total: number;
  claims_supported: number;
  claims_unsupported: number;
  claims_contradicted: number;
  claims_unclear: number;
  usage_record_ids?: number[];
  tokens_input?: number;
  tokens_output?: number;
  attempts?: number;
  warnings: AutoVerifyWarning[];
  warning_codes: string[];
  warning_count: number;
  error: string;
  promotion_error?: string;
  created_at?: string | null;
  updated_at?: string | null;
  completed_at?: string | null;
  promoted_at?: string | null;
};

export type AutoVerifyStatusCounts = {
  verified_ai: number;
  verified_operator: number;
  derived: number;
  rejected: number;
  inconclusive: number;
  needs_review: number;
  pending: number;
  promotion_pending: number;
  stale: number;
  queue_active: number;
};

export type AutoVerifyResearchRunCounts = {
  queued: number;
  running: number;
  completed: number;
  failed: number;
  needs_review: number;
  total: number;
};

export type AutoVerifyVerificationRunCounts = {
  total: number;
  verified: number;
  rejected: number;
  inconclusive: number;
  error: number;
  gate_passed: number;
  promoted: number;
};

export type AutoVerifyRunCounts = {
  research: AutoVerifyResearchRunCounts;
  verify: AutoVerifyVerificationRunCounts;
  queued: number;
  running: number;
  completed: number;
  failed: number;
  needs_review: number;
  total: number;
};

export type AutoVerifyRun = {
  kind?: string;
  id: string;
  cve_id: string;
  batch_id?: string;
  trigger?: string;
  status?: string;
  requested_by?: string;
  research_provider_profile_id?: string;
  research_model?: string;
  research_prompt_version?: string;
  research_schema_version?: string;
  prompt_sha256?: string;
  prompt_hash?: string;
  skill_hashes?: string[];
  evidence_manifest_hash?: string;
  doc_id?: string;
  doc_version?: number;
  doc_content_hash?: string;
  claim_count?: number;
  evidence_count?: number;
  verifier_provider_profile_id?: string;
  verifier_model?: string;
  verifier_prompt_version?: string;
  verifier_schema_version?: string;
  independence?: string;
  verdict?: string;
  gate_passed?: boolean;
  promoted?: boolean;
  gate_policy_version?: string;
  gate_config_hash?: string;
  reason_codes?: string[];
  verifier_confidence?: number;
  verifier_score?: number;
  confidence?: number;
  score?: number;
  claims_total?: number;
  claims_supported?: number;
  claims_unsupported?: number;
  claims_contradicted?: number;
  claims_unclear?: number;
  usage_record_ids?: number[];
  tokens_input?: number;
  tokens_output?: number;
  attempts?: number;
  warnings?: AutoVerifyWarning[];
  warning_codes?: string[];
  warning_count?: number;
  error?: string;
  promotion_error?: string;
  started_at?: string | null;
  completed_at?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  promoted_at?: string | null;
};

export type AutoVerifySettings = {
  enabled: boolean;
  auto_promote: boolean;
  research_provider_profile_id: string;
  research_provider_name: string;
  research_model: string;
  research_models: string[];
  verifier_provider_profile_id: string;
  verifier_provider_name: string;
  verifier_model: string;
  verifier_models: string[];
  research_prompt_version?: string;
  verify_prompt_version?: string;
  max_output_tokens: number;
  token_budget_per_run: number;
  max_backlog: number;
  batch_size: number;
  max_attempts: number;
  min_verifier_confidence: number;
  min_verifier_score: number;
  max_unsupported_claims: number;
  max_contradictions: number;
  verifier_independence_required: string;
  effective_verifier_provider_profile_id?: string;
  effective_verifier_model?: string;
  effective_independence?: string;
  evidence_ttl_hours: number;
  paused: boolean;
  last_run_at?: string | null;
  status: AutoVerifyStatusCounts;
  verified_ai: number;
  verified_operator: number;
  derived: number;
  rejected: number;
  inconclusive: number;
  needs_review: number;
  pending: number;
  promotion_pending: number;
  stale: number;
  queue_active: number;
  updated_at?: string;
  updated_by?: string;
};

export type AutoVerifySettingsInput = Partial<{
  enabled: boolean;
  auto_promote: boolean;
  research_provider_profile_id: string;
  research_model: string;
  verifier_provider_profile_id: string;
  verifier_model: string;
  research_prompt_version: string;
  verify_prompt_version: string;
  max_output_tokens: number;
  token_budget_per_run: number;
  max_backlog: number;
  batch_size: number;
  max_attempts: number;
  min_verifier_confidence: number;
  min_verifier_score: number;
  max_unsupported_claims: number;
  max_contradictions: number;
  verifier_independence_required: string;
  evidence_ttl_hours: number;
}>;

export type AutoVerifyStatus = {
  enabled: boolean;
  paused: boolean;
  status: AutoVerifyStatusCounts;
  verified_ai: number;
  verified_operator: number;
  derived: number;
  rejected: number;
  inconclusive: number;
  needs_review: number;
  pending: number;
  promotion_pending: number;
  stale: number;
  queue_active: number;
  runs: AutoVerifyRunCounts;
  last_research?: AutoVerifyRun | null;
  last_verification?: VerificationSummary | null;
  last_run_at?: string | null;
  updated_at?: string;
  updated_by?: string;
};

export type AutoVerifyResearchResponse = {
  run_id: string;
  job_id: string;
  cve_id: string;
  status: string;
};

export type AutoVerifyBatchResponse = {
  batch_id: string;
  run_id?: string;
  enqueued: number;
  skipped: number;
  cve_ids: string[];
};

export type AutoVerifyControlResponse = {
  paused: boolean;
  status: string;
};

export type AutoVerifyRunsResponse = {
  kind: string;
  data: AutoVerifyRun[];
  total: number;
  limit: number;
  offset: number;
};

export type AutoVerifyCVEState = {
  cve_id: string;
  stage: string;
  attempts: number;
  next_retry_at?: string | null;
  last_error?: string;
  last_research_run_id?: string;
  last_verification_id?: string;
  doc_id?: string;
  doc_version: number;
  doc_content_hash?: string;
  evidence_manifest_hash?: string;
  warning_codes: string[];
  warning_count: number;
  last_attempted_at?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
};

export type AutoVerifyEvidence = {
  id: string;
  cve_id: string;
  source_key: string;
  url: string;
  title: string;
  media_type?: string;
  artifact_id: string;
  raw_sha256: string;
  text_sha256: string;
  text_bytes: number;
  truncated: boolean;
  stale: boolean;
  http_status?: number;
  warnings: AutoVerifyWarning[];
  warning_codes: string[];
  fetched_at?: string | null;
  expires_at?: string | null;
  updated_at?: string | null;
};

export type AutoVerifyCVEResponse = {
  cve_id: string;
  state: AutoVerifyCVEState;
  latest_research?: AutoVerifyRun | null;
  latest_verification?: VerificationSummary | null;
  evidence: AutoVerifyEvidence[];
};

// ---------------------------------------------------------------------------
// Curator settings, status, runs and control responses
// ---------------------------------------------------------------------------

export type CuratorRouteConfig = {
  provider_profile_id?: string;
  profile_id?: string;
  model?: string;
};

export type CuratorSettings = {
  enabled: boolean;
  interval_minutes: number;
  initial_backfill_days: number;
  pending_recheck_days: number;
  max_items_per_run: number;
  token_budget_per_run: number;
  model_routing: Record<string, CuratorRouteConfig>;
  model_routing_json: Record<string, CuratorRouteConfig>;
  enabled_sources: string[];
  enabled_sources_json: string[];
  paused: boolean;
  last_run_at: string | null;
  updated_at: string;
  updated_by: string;
};

export type CuratorSettingsInput = {
  enabled?: boolean;
  interval_minutes?: number;
  initial_backfill_days?: number;
  pending_recheck_days?: number;
  max_items_per_run?: number;
  token_budget_per_run?: number;
  model_routing?: Record<string, CuratorRouteConfig>;
  enabled_sources?: string[];
};

export type CuratorRunCounters = {
  discovered: number;
  new: number;
  updated: number;
  processed: number;
  enriched: number;
  fetched: number;
  writeups: number;
  pocs: number;
  kb_sources: number;
  sources: number;
  ready: number;
  pending: number;
  needs_review: number;
  failed: number;
  skipped: number;
  source_errors: number;
  stale: number;
  warnings: number;
  rechecked?: number;
  candidates_deferred?: number;
  warning_details?: string[];
};

export type CuratorRunItemAttempt = {
  cve_id: string;
  attempt: number;
  valid: boolean;
  error?: string;
  usage_record_id?: number;
};

export type CuratorRunUsage = {
  tokens: number;
  budget_baseline?: number;
  usage_record_ids: number[];
  extraction_attempts: number;
  extraction_failures: number;
  extraction_retries: number;
  item_attempts?: CuratorRunItemAttempt[];
};

export type CuratorRun = {
  id: string;
  trigger: string;
  status: string;
  counters: CuratorRunCounters;
  usage: CuratorRunUsage;
  cursor: Record<string, Record<string, unknown>>;
  error: string;
  started_at: string;
  ended_at: string;
};

export type CuratorRunsResponse = {
  data: CuratorRun[];
  total: number;
  limit: number;
  offset: number;
};

export type CuratorActiveJob = {
  id: string;
  kind: string;
  status: string;
  trigger?: string;
  run_id?: string;
  max_items?: number;
};

export type CuratorPendingNoPOC = {
  cve_id: string;
  title: string;
  severity: string;
  cvss_score: number;
  last_checked_at: string;
  recheck_after?: string;
  recheck_due: boolean;
};

export type CuratorStatus = {
  enabled: boolean;
  paused: boolean;
  settings: CuratorSettings;
  last_run: CuratorRun | null;
  active_run: CuratorRun | null;
  paused_run: CuratorRun | null;
  active_job: CuratorActiveJob | null;
  counts: KBStats;
  pending_no_poc: CuratorPendingNoPOC[];
  pending_no_poc_count: number;
  tokens_total: number;
  usage: {
    tokens_total: number;
    last_run_tokens: number;
  };
};

export type CuratorRunTriggerResponse = {
  job_id: string;
  status: string;
  trigger: string;
};

export type CuratorControlResponse = {
  status: string;
  paused?: boolean;
  run_id?: string;
  job_id?: string;
  canceled_jobs?: number;
  stopped?: boolean;
  existing?: boolean;
  run?: CuratorRun | null;
};

// ---------------------------------------------------------------------------
// V2 U1: topology/assets, vault credentials/loot, campaign policy and findings
// ---------------------------------------------------------------------------

export type SegmentZone = 'internet' | 'internal' | 'dmz' | 'lab';
export type SegmentProfile = 'internal' | 'proxy' | 'l3' | 'l2';

export type Segment = {
  id: string;
  engagement_id: string;
  name: string;
  zone: SegmentZone | string;
  cidr: string;
  profile: SegmentProfile | string;
  pivot_via_session_id?: string;
  attributes_json: string;
  created_at: string;
  updated_at: string;
};

export type SegmentInput = {
  name: string;
  zone: SegmentZone | string;
  cidr: string;
  profile: SegmentProfile | string;
  pivot_via_session_id?: string;
  attributes_json?: string | Record<string, unknown>;
};

export type AssetKind =
  | 'host'
  | 'domain'
  | 'url'
  | 'ip'
  | 'cidr'
  | 'cloud_resource'
  | 'repo';

export type Asset = {
  id: string;
  engagement_id: string;
  kind: AssetKind | string;
  name: string;
  ip: string;
  hostname: string;
  ports_services_json: string;
  tech_json: string;
  os: string;
  segment_id: string;
  status: string;
  source: string;
  first_seen: string;
  last_seen: string;
  attributes_json: string;
  created_at: string;
  updated_at: string;
};

export type AssetInput = {
  kind: AssetKind | string;
  name: string;
  ip?: string;
  hostname?: string;
  ports_services_json?: string | unknown[];
  tech_json?: string | unknown[];
  os?: string;
  segment_id?: string;
  status?: string;
  source?: string;
  attributes_json?: string | Record<string, unknown>;
};

export type Service = {
  id: string;
  asset_id: string;
  port: number;
  protocol: string;
  banner: string;
  tech: string;
  tls_json: string;
  created_at?: string;
  updated_at?: string;
};

export type AssetEdge = {
  id: string;
  engagement_id: string;
  from_asset_id: string;
  to_asset_id: string;
  kind: string;
  evidence_ref: string;
  created_at: string;
};

export type Topology = {
  segments: Segment[];
  assets: Asset[];
  services_by_asset: Record<string, Service[]>;
  edges: AssetEdge[];
};

export type CredentialKind =
  | 'password'
  | 'ntlm_hash'
  | 'aes_key'
  | 'kerberos_tgt'
  | 'kerberos_tgs'
  | 'ccache'
  | 'keytab'
  | 'certificate'
  | 'ssh_key'
  | 'api_token'
  | 'cloud_access_key'
  | 'cloud_session_token';

export type CredentialStatus = 'active' | 'expired' | 'revoked';

export type MaskedCredential = {
  id: string;
  credential_ref?: string;
  engagement_id: string;
  kind: CredentialKind | string;
  principal: string;
  domain: string;
  target: string;
  metadata_json: string;
  status: CredentialStatus | string;
  valid_until?: string;
  has_secret: boolean;
  secret_masked: string;
  created_at: string;
  updated_at: string;
};

export type CredentialInput = {
  kind: CredentialKind | string;
  principal: string;
  domain?: string;
  target?: string;
  secret: string;
  metadata_json?: string | Record<string, unknown>;
  confidence?: number;
  valid_until?: string;
};

export type LootItem = {
  id: string;
  engagement_id: string;
  kind: string;
  title: string;
  asset_id: string;
  artifact_id: string;
  provenance_invocation_id: string;
  metadata_json: string;
  secret_kind: string;
  has_secret: boolean;
  secret_masked: string;
  created_at: string;
  updated_at: string;
};

export type LootCreateInput = {
  engagement_id: string;
  kind: string;
  title: string;
  asset_id?: string;
  artifact_id?: string;
  provenance_invocation_id?: string;
  metadata_json?: string | Record<string, unknown>;
  secret?: string;
  secret_kind?: string;
};

export type LootUpdateInput = {
  engagement_id?: string;
  title?: string;
  metadata_json?: string | Record<string, unknown>;
  secret?: string;
  secret_kind?: string;
};

export type CampaignPolicy = {
  engagement_id: string;
  campaign_rules: unknown;
  caps: unknown;
  step_up_classes: unknown;
  allowed_capabilities: unknown;
  updated_at: string;
};

export type CampaignPolicyInput = {
  campaign_rules: unknown;
  caps: unknown;
  step_up_classes: unknown;
  allowed_capabilities: string[];
};

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type FindingStatus = 'candidate' | 'unverified' | 'verified' | 'rejected';
export type VerificationPolicy = 'standard' | 'research_repro';

export type Finding = {
  id: string;
  engagement_id: string;
  run_id: string;
  node_id: string;
  title: string;
  severity: FindingSeverity | string;
  vuln_class: string;
  status: FindingStatus | string;
  cwe_ids_json: string;
  cve_ids_json: string;
  attack_technique_ids_json: string;
  affected_asset_ids_json: string;
  summary: string;
  impact: string;
  remediation: string;
  confidence: number;
  provenance_agent: string;
  provenance_node: string;
  verification_policy: VerificationPolicy | string;
  verification_record_json: string;
  metadata_json: string;
  created_at: string;
  updated_at: string;
};

// Row of GET /engagements/{id}/findings: a finding plus server-derived triage
// fields. `status` stays canonical.
export type EngagementFinding = Finding & {
  lifecycle: Lifecycle;
  active: boolean;
  runnable_poc: boolean; // presence only: retest may still 422 retest_no_target
};

export type Evidence = {
  id: string;
  engagement_id: string;
  run_id: string;
  finding_id: string;
  kind: string;
  title: string;
  artifact_id: string;
  sha256: string;
  provenance_json: string;
  trust: string;
  citation: string;
  created_at: string;
};

// V2 U2 playbooks and ATT&CK timeline views. Playbook params and stored JSON
// never carry secret plaintext; credential_ref values are vault reference IDs.
export type PlaybookProfile = 'web' | 'apt' | 'cloud' | 'research';

export type PlaybookTrust = 'untrusted' | 'derived' | 'verified';

export type PlaybookParam = {
  name: string;
  type: string;
  required: boolean;
  pattern?: string;
  enum?: string[];
};

export type PlaybookTechnique = {
  id: string;
  tactic: string;
  name: string;
  node_role?: string;
  title?: string;
  instructions?: string;
};

export type PlaybookSpec = {
  name: string;
  version: string;
  profile: PlaybookProfile | string;
  description: string;
  params: PlaybookParam[];
  techniques: PlaybookTechnique[];
  stop_conditions: string[];
  cleanup: string[];
  environment: string;
  license?: string;
  license_note?: string;
};

export type PlaybookSummary = {
  id: string;
  name: string;
  version: string;
  profile: PlaybookProfile | string;
  description: string;
  enabled: boolean;
  license: string;
  license_note: string;
  trust: PlaybookTrust | string;
  technique_count: number;
};

export type PlaybookDetail = PlaybookSummary & {
  spec: PlaybookSpec;
  runs_count: number;
  created_at: string;
  updated_at: string;
};

export type PlaybookRun = {
  id: string;
  playbook_id: string;
  run_id: string;
  engagement_id: string;
  status: string;
  params: Record<string, string>;
  error: string;
  started_at: string;
  ended_at: string;
  created_at: string;
  updated_at: string;
  playbook_name?: string;
  playbook_version?: string;
  profile?: string;
};

export type PlaybookRunInput = {
  playbook: string;
  version?: string;
  params?: Record<string, string>;
};

export type StartPlaybookRunResponse = {
  run_id: string;
  playbook_run_id: string;
  status: string;
};

export type AttackStep = {
  id: string;
  engagement_id: string;
  run_id: string;
  playbook_run_id: string;
  node_id: string;
  event_id: string;
  invocation_id: string;
  session_id: string;
  tactic: string;
  technique_id: string;
  technique_name: string;
  platform: string;
  target: string;
  outcome: string;
  timestamp: string;
  evidence_refs: string[];
  defense_evasion?: boolean;
};

export type DetectionRuleView = {
  id: string;
  source: string;
  name: string;
  description: string;
  trust: string;
};

export type PersistenceItem = {
  id: string;
  engagement_id: string;
  run_id: string;
  technique_id: string;
  technique_name?: string;
  tactic?: string;
  evasion?: boolean;
  target: string;
  description: string;
  artifact_id: string;
  installed_at: string;
  cleanup_action_id: string;
  cleanup_action_status?: string;
  cleanup_attestation?: Record<string, unknown>;
  rollback_status: string;
  detection_guidance: string;
  detection_rules?: DetectionRuleView[];
  created_at: string;
  updated_at: string;
};

export type CleanupActionView = {
  id: string;
  engagement_id: string;
  run_id: string;
  kind: string;
  target_ref: string;
  command: Record<string, unknown>;
  status: string;
  result_artifact_id: string;
  attestation: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type CleanupAttestationSummary = {
  run_id: string;
  engagement_id: string;
  all_done: boolean;
  total: number;
  pending: number;
  running: number;
  done: number;
  failed: number;
  skipped: number;
  actions: Array<{id: string; kind: string; status: string}>;
  generated_at: string;
};

export type RunCleanupReport = {
  run_id: string;
  engagement_id: string;
  all_done: boolean;
  actions: CleanupActionView[];
  attestation: CleanupAttestationSummary;
};

// V2 U3 service profiles, sessions/C2 actions.
export type ServiceProfile = {
  name: string;
  kind: 'c2' | 'pivot' | 'service' | string;
  image_ref: string;
  lab_only: boolean;
  requires_lab_default: boolean;
  requires_capabilities: string[];
  step_up_class: string;
  allowed_actions: string[];
  ttl_minutes: number;
  license_note: string;
};

export type ServiceSession = {
  id: string;
  engagement_id: string;
  run_id: string;
  node_id: string;
  provider: string;
  kind: string;
  status: string;
  network_id: string;
  segment_id: string;
  image_ref: string;
  container_id: string;
  vm_id: string;
  expires_at: string;
  cleanup_spec_json: string;
  metadata_json: string;
  logs_artifact_id: string;
  created_at: string;
  updated_at: string;
  stopped_at: string;
};

export type ServiceSessionAction = {
  id: string;
  session_id: string;
  run_id: string;
  node_id: string;
  approval_id: string;
  action: string;
  input_json: string;
  output_artifact_id: string;
  status: string;
  error: string;
  started_at: string;
  ended_at: string;
  created_at: string;
};

export type ServiceSessionCreateInput = {
  engagement_id: string;
  service_profile: string;
  segment_id: string;
  kind?: string;
  image_ref?: string;
  run_id?: string;
  node_id?: string;
  approval_id?: string;
  approval_hash?: string;
};

export type ServiceSessionResponse = {
  session: ServiceSession;
  job_id: string;
  idempotent?: boolean;
};

export type ServiceSessionActionInput = {
  op: string;
  action?: string;
  input?: Record<string, unknown>;
  credential_ref?: string;
  approval_id?: string;
  approval_hash?: string;
};

export type ServiceSessionActionResponse = {
  action: ServiceSessionAction;
  session_action?: ServiceSessionAction;
  action_id: string;
  job_id: string;
  op?: string;
  session_id?: string;
};

export type SessionRotateResponse = {
  session: ServiceSession;
  session_id: string;
  rotated: boolean;
};

export type ServiceSessionLogsResponse = {
  text: string;
};

// ---------------------------------------------------------------------------
// V4 platform settings, app artifacts, evidence, labs, MITM and IAP.
// These mirror the Task 14 operator API response shapes. Raw target evidence
// is never part of metadata DTOs; it is fetched only through the audited raw
// endpoint by the evidence viewer after an explicit operator action.
// ---------------------------------------------------------------------------

export type CapabilityStatus =
  | 'available'
  | 'unavailable'
  | 'license_gated'
  | 'unverified'
  | 'skipped';

export type CapabilityRow = {
  name: string;
  status: CapabilityStatus;
  reason: string;
  detail_json?: unknown;
  probe_hash?: string;
  verified_at?: string;
  updated_at?: string;
};

export type EvidenceRow = {
  id: string;
  engagement_id?: string;
  run_id?: string;
  node_id?: string;
  finding_id?: string;
  artifact_id?: string;
  kind: string;
  secret_class: string;
  encoding?: string;
  plaintext_sha256?: string;
  ciphertext_sha256?: string;
  size_bytes?: number;
  capture_source?: string;
  masked_preview: string;
  custody: string;
  access_policy?: string;
  exempt?: boolean;
  retention_until?: string;
  raw_available: boolean;
  created_at?: string;
  updated_at?: string;
};

export type REAProviderProfile = {
  id: string;
  name: string;
  kind: string;
  version: string;
  node_version: string;
  image_ref: string;
  image_digest: string;
  npm_integrity: string;
  status: string;
  reason?: string;
  capabilities: string[];
  license: unknown;
  commercial: boolean;
  bundled: boolean;
  license_acknowledged: boolean;
  verified_at?: string;
  created_at?: string;
  updated_at?: string;
};

export type REAPins = {
  rea_version: string;
  node_version: string;
  image_ref: string;
  image_digest: string;
  npm_integrity: string;
  base_image_ref: string;
  base_image_digest: string;
};

export type REALabLimits = {
  max_concurrent_labs: number;
  max_lab_seconds: number;
  max_evidence_item_bytes: number;
  max_evidence_campaign_bytes: number;
};

export type REASettingsResponse = {
  providers: REAProviderProfile[];
  license_gated: REAProviderProfile[];
  pins: REAPins;
  capabilities: CapabilityRow[];
  lab_limits: REALabLimits;
  acknowledged_commercial_providers: string[];
  updated_at?: string;
};

export type REAProviderUpdateInput = {
  id: string;
  enabled?: boolean;
  acknowledge_license?: boolean;
  commercial_license_acknowledged?: boolean;
};

export type REASettingsUpdateInput = {
  providers?: REAProviderUpdateInput[];
  provider_id?: string;
  enabled?: boolean;
  acknowledge_license?: boolean;
  commercial_license_acknowledged?: boolean;
  lab_limits?: REALabLimits;
};

export type CapabilityProbeResponse = {
  capability?: CapabilityRow;
  provider_id?: string;
  status?: string;
  probe_hash?: string;
  verified_at?: string;
};

export type ToolProfile = {
  name: string;
  target_kind: string;
  kind: string;
  image_ref: string;
  image_digest: string;
  status: string;
  requirements_json?: unknown;
  capabilities_json?: unknown;
  verified_at?: string;
  created_at?: string;
  updated_at?: string;
};

export type AppArtifact = {
  id: string;
  engagement_id: string;
  artifact_id: string;
  kind: string;
  target_kind: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  package_id: string;
  bundle_id: string;
  version: string;
  trust: string;
  status: string;
  metadata_json?: string;
  metadata?: unknown;
  provenance?: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
};

export type AppArtifactUploadInput = {
  engagement_id: string;
  target_kind: string;
  authorization_note: string;
  file: File | Blob;
  filename?: string;
  package_id?: string;
  bundle_id?: string;
  version?: string;
};

export type REAAnalysis = {
  id: string;
  engagement_id: string;
  artifact_id: string;
  provider_id: string;
  target_kind: string;
  status: string;
  request_json?: string;
  evidence_artifact_id?: string;
  coverage_json?: string;
  evidence_ids: string[];
  limitations: string[];
  error_code?: string;
  error_detail?: string;
  started_at?: string;
  completed_at?: string;
  created_at?: string;
  updated_at?: string;
};

export type REAAnalysisCreateInput = {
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

export type REAAnalysisCreateResponse = {
  analysis_id: string;
  job_id: string;
  status: string;
  engagement_id: string;
  artifact_id: string;
  provider_id: string;
  target_kind: string;
};

export type PlatformTarget = {
  id: string;
  engagement_id: string;
  target_kind: string;
  name: string;
  platform: string;
  endpoint: string;
  package_id: string;
  artifact_id: string;
  device_id: string;
  authorization_note: string;
  authorized_by: string;
  status: string;
  metadata_json?: string;
  created_at?: string;
  updated_at?: string;
};

export type PlatformTargetInput = {
  target_kind: string;
  name: string;
  platform?: string;
  endpoint?: string;
  package_id?: string;
  artifact_id?: string;
  device_id?: string;
  authorization_note: string;
};

export type MobileDevice = {
  id: string;
  engagement_id: string;
  platform: string;
  profile: string;
  endpoint: string;
  adb_serial: string;
  device_udid: string;
  status: string;
  authorized_by: string;
  authorization_note: string;
  metadata_json?: string;
  created_at?: string;
  updated_at?: string;
};

export type MobileDeviceInput = {
  platform: string;
  profile?: string;
  endpoint?: string;
  adb_serial?: string;
  device_udid?: string;
  authorization_note: string;
};

export type MobileAppAuthorization = {
  id: string;
  engagement_id: string;
  artifact_id: string;
  platform: string;
  package_id: string;
  bundle_id: string;
  sha256: string;
  status: string;
  authorized_by: string;
  authorization_note: string;
  created_at?: string;
  updated_at?: string;
};

export type MobileAppAuthorizationInput = {
  artifact_id: string;
  platform: string;
  package_id?: string;
  bundle_id?: string;
  sha256?: string;
  authorization_note: string;
};

export type ImpactProof = {
  id: string;
  engagement_id: string;
  goal: string;
  kind: string;
  target_ref: string;
  before_json?: unknown;
  after_json?: unknown;
  proof_sha256: string;
  evidence_ids: string[];
  exploit_actor: string;
  verified_by: string;
  status: string;
  evidence?: EvidenceRow[];
  linked_evidence?: EvidenceRow[];
  created_at?: string;
  updated_at?: string;
};

export type MITMSession = {
  id: string;
  engagement_id: string;
  target_id: string;
  app_artifact_id: string;
  status: string;
  profile: string;
  ca_ref: string;
  capture_artifact_id?: string;
  error_code?: string;
  created_at?: string;
  updated_at?: string;
};

export type MITMSessionInput = {
  target_id?: string;
  app_artifact_id?: string;
  profile?: string;
  target_url?: string;
  approval_id?: string;
};

export type PlatformLabStep = {
  role: string;
  tool?: string;
  action?: string;
  script_id?: string;
  flow_id?: string;
  evidence_kind?: string;
  expect?: string;
};

export type PlatformLabSpec = {
  kind: string;
  target_id?: string;
  app_artifact_id?: string;
  profile?: string;
  iap_fixture_id?: string;
  steps?: PlatformLabStep[];
  required_goals?: string[];
};

export type PlatformLab = {
  id: string;
  engagement_id: string;
  plan_id?: string;
  source_artifact_id?: string;
  status: string;
  spec?: Partial<PlatformLabSpec>;
  spec_json?: string;
  runtime_refs?: unknown;
  evidence_refs?: unknown;
  created_at?: string;
  updated_at?: string;
};

export type PlatformLabCreateInput = {
  kind: string;
  target_id?: string;
  app_artifact_id?: string;
  profile?: string;
  iap_fixture_id?: string;
  steps?: PlatformLabStep[];
  required_goals?: string[];
};

export type PlatformLabActionResponse = {
  lab_id: string;
  engagement_id: string;
  action: string;
  job_id: string;
  status: string;
};

export type IAPFixture = {
  id: string;
  engagement_id: string;
  name: string;
  status: string;
  created_at?: string;
  updated_at?: string;
};

export type IAPSKU = {
  id: string;
  fixture_id: string;
  sku: string;
  kind: string;
  price_cents: number;
  currency: string;
  metadata_json?: string;
  created_at?: string;
  updated_at?: string;
};

export type IAPOrder = {
  id: string;
  fixture_id: string;
  account_id: string;
  sku: string;
  quantity: number;
  total_cents: number;
  status: string;
  created_at?: string;
  updated_at?: string;
};

export type IAPReceipt = {
  id: string;
  fixture_id: string;
  account_id: string;
  sku: string;
  receipt_hash: string;
  status: string;
  issued_at?: string;
  consumed_at?: string;
};

export type IAPLedgerEntry = {
  id: string;
  fixture_id: string;
  account_id: string;
  currency: string;
  delta: number;
  balance_after: number;
  reason: string;
  created_at?: string;
};

export type IAPFixtureLedgerResponse = {
  fixture: IAPFixture;
  account_id: string;
  ledger: IAPLedgerEntry[];
  catalog: IAPSKU[];
  orders: IAPOrder[];
  receipts: IAPReceipt[];
};

export type IAPFixtureResetResponse = {
  fixture: IAPFixture;
  reset: boolean;
  status: string;
};

// V3 Campaign Concierge views. Persisted data is canonical English; UI copy is
// localized separately. JSON fields stay `unknown` so callers narrow safely.
export type CampaignBrief = {
  id: string;
  engagement_id: string;
  version: number;
  status: string;
  brief: unknown;
  brief_json: string;
  scope: unknown;
  scope_json: string;
  impact_goals: string[];
  impact_goals_json?: string;
  target_snapshot_hash: string;
  confirmation_text?: string;
  content_hash: string;
  created_by?: string;
  approved_by?: string;
  approved_at?: string;
  created_at?: string;
};

export type CampaignPlan = {
  id: string;
  engagement_id: string;
  brief_id: string;
  iteration: number;
  run_id: string;
  kind: string;
  status: string;
  plan: unknown;
  plan_json: string;
  reason: unknown;
  reason_json: string;
  content_hash: string;
  approved_by?: string;
  approved_at?: string;
  created_at?: string;
};

export type CampaignScopeProposal = {
  id: string;
  engagement_id: string;
  status: string;
  delta: unknown;
  delta_json: string;
  attestation_text: string;
  created_at?: string;
  approved_at?: string;
  approved_by?: string;
};

export type CampaignCoverageItem = {
  id: string;
  engagement_id: string;
  run_id?: string;
  node_id?: string;
  kind: string;
  dedupe_key: string;
  title: string;
  status: string;
  source: string;
  reason?: string;
  evidence_refs?: string[];
  finding_ids?: string[];
  metadata?: unknown;
  metadata_json?: string;
  created_at?: string;
  updated_at?: string;
};

export type CampaignCoverageSummary = {
  total: number;
  by_status: Record<string, number>;
  by_kind: Record<string, number>;
};

export type CampaignCoverageResponse = {
  data: CampaignCoverageItem[];
  summary?: CampaignCoverageSummary;
  filters?: {kind?: string; status?: string; run_id?: string};
};

export type CampaignLab = {
  id: string;
  engagement_id: string;
  plan_id?: string;
  source_artifact_id?: string;
  status: string;
  spec: unknown;
  spec_json?: string;
  credentials_refs_masked?: string[];
  runtime_refs?: unknown;
  evidence_refs?: unknown;
  created_at?: string;
  updated_at?: string;
};

export type CampaignLabCreateInput = {
  kind?: 'source_build' | 'replica_service' | 'owner_manual' | string;
  source_artifact_id?: string;
  service_name?: string;
  port?: number;
  source_path?: string;
  seed_accounts?: Array<{role: string; username: string; credential_ref: string}>;
  victim_browser_required?: boolean;
  notes?: string;
  plan_id?: string;
};

export type CampaignLabCreateResponse = CampaignLab & {
  lab_id?: string;
  credentials_refs_masked?: string[];
};

export type CampaignLabSourceResponse = {
  artifact_id: string;
  id?: string;
  engagement_id?: string;
  size: number;
  sha256: string;
  media_type: string;
};

export type CampaignLabPromoteInput = {
  opsec_plan: string;
  goal_summary?: string;
};

export type CampaignLabPromoteResponse = {
  engagement_id: string;
  lab_id: string;
  plan_id: string;
  brief_id?: string;
  kind: string;
  iteration: number;
  status: string;
  content_hash: string;
  state: string;
};

export type CampaignTrigger = {
  id: string;
  engagement_id: string;
  phase: string;
  kind: string;
  run_id?: string;
  node_id?: string;
  lab_id?: string;
  dedupe_key?: string;
  payload: unknown;
  payload_redacted_json?: string;
  created_at?: string;
  notified: boolean;
  notified_at?: string;
  notify_error?: string;
};

export type CampaignSummary = {
  engagement_id: string;
  name: string;
  engagement_status: string;
  state: string;
  current_brief_id?: string;
  current_plan_id?: string;
  latest_brief?: CampaignBrief | null;
  approved_brief?: CampaignBrief | null;
  latest_plan?: CampaignPlan | null;
  approved_plan?: CampaignPlan | null;
  waiver_recorded?: boolean;
  incomplete?: boolean;
  updated_at?: string;
};

export type CampaignDetail = CampaignSummary & {
  authorized_by?: string;
  contract_ref?: string;
  notes?: string;
  briefs_count?: number;
  plans_count?: number;
  scope_proposals?: CampaignScopeProposal[];
  scope_rules?: Array<{id: string; type: string; value: string; ports?: string; note?: string}>;
  coverage_summary?: CampaignCoverageSummary;
  convergence?: unknown;
  waiver?: {recorded: boolean; incomplete: boolean};
  labs?: CampaignLab[];
  recent_triggers?: CampaignTrigger[];
};

export type CampaignIteration = {
  iteration: number;
  plan_id: string;
  brief_id?: string;
  kind: string;
  status: string;
  plan_status?: string;
  run_id?: string;
  content_hash?: string;
  plan?: unknown;
  reason?: unknown;
  approved_by?: string;
  approved_at?: string;
  created_at?: string;
  run_status?: string;
  goal?: string;
  run_created_at?: string;
  run_ended_at?: string;
};

export type CampaignSkill = {
  name: string;
  role: string;
  version: string;
  hash: string;
  content: string;
  read_only: boolean;
};

export type CampaignSkillsResponse = {
  read_only: boolean;
  prompt_schema_version?: string;
  data: CampaignSkill[];
};

export type CampaignCreateInput = {
  name?: string;
  notes?: string;
};

export type CampaignCreateResponse = {
  engagement_id: string;
  thread_id: string;
  state: string;
};

export type CampaignBriefConfirmInput = {
  confirmation_text: string;
  target_snapshot_hash: string;
  scope_proposal_ids?: string[];
};

export type CampaignPlanConfirmInput = {
  content_hash: string;
};

export type CampaignScopeConfirmInput = {
  attestation?: string;
};

export type CampaignWaiverInput = {
  reason: string;
};

export type CampaignConfirmResponse = {
  engagement_id: string;
  state: string;
  brief_id?: string;
  version?: number;
  status?: string;
  target_snapshot_hash?: string;
  content_hash?: string;
  plan_id?: string;
  kind?: string;
  iteration?: number;
  run_id?: string;
  approved_by?: string;
  approved_at?: string;
  proposal_id?: string;
  waived?: boolean;
  waiver_recorded?: boolean;
  incomplete?: boolean;
};

// ---------------------------------------------------------------------------
// V2 U4 universal report / PoC engine
// ---------------------------------------------------------------------------

export type ReportProfileName =
  | 'bug_bounty'
  | 'client_redteam'
  | 'apt_attack'
  | 'technical_writeup';

export type ReportProfileBlock = {
  kind: 'heading' | 'paragraph' | 'list' | 'code' | 'table' | 'link' | string;
  level?: number;
  text?: string;
  items?: string[];
  rows?: string[][];
  href?: string;
  link_text?: string;
};

export type ReportPreview = {
  report_run_id?: string;
  profile: ReportProfileName | string;
  language: 'en' | 'vi' | string;
  markdown: string;
  headings: string[];
  blocks: ReportProfileBlock[];
  verified_findings: number;
  unverified_findings: number;
  summary: string;
  input_hash: string;
  narrative_status: string;
};

export type ProfileReportRun = {
  id: string;
  engagement_id: string;
  run_id: string;
  profile: ReportProfileName | string;
  language: 'en' | 'vi' | string;
  input_hash: string;
  status: 'pending' | 'rendered' | 'failed' | string;
  artifact_id: string;
  created_at: string;
  updated_at: string;
};

export type ReportExportRow = {
  id: string;
  report_run_id: string;
  format: 'zip' | 'md' | 'json' | 'html' | string;
  artifact_id: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
};

export type ReportProfileCreateResponse = {
  report_run: ProfileReportRun;
  preview: ReportPreview;
  summary: string;
};

export type ReportProfileDetailResponse = {
  report_run: ProfileReportRun;
  preview: ReportPreview;
  exports: ReportExportRow[];
  input_fresh: boolean;
  narrative_status: string;
};

export type ProfileReportListResponse = {
  data: ProfileReportRun[];
  total: number;
  limit: number;
  offset: number;
};

export type POCPackageFilePreview = {
  path: string;
  role: string;
  media_type: string;
  sha256: string;
  size: number;
  redacted: boolean;
  truncated: boolean;
  excerpt: string;
};

export type POCPreviewView = {
  finding_id: string;
  poc_id: string;
  package_id: string;
  status: string;
  language: string;
  entrypoint: string;
  interpreter: string;
  manifest_sha256: string;
  verification_hash: string;
  license_note: string;
  files: POCPackageFilePreview[];
  redaction_count: number;
  warnings: string[];
};

export type POCManifestFileMeta = {
  path: string;
  sha256: string;
  size: number;
  role: string;
  media_type?: string;
  redacted?: boolean;
};

export type POCManifestMetadata = {
  manifest_sha256: string;
  entrypoint: string;
  language: string;
  verification_hash: string;
  created_at: string;
  files: POCManifestFileMeta[];
};

export type POCPackageRow = {
  id: string;
  finding_id: string;
  poc_id: string;
  package_artifact_id: string;
  manifest_sha256: string;
  entrypoint: string;
  language: string;
  status: string;
  created_at: string;
  updated_at: string;
};

export type POCPackageResponse = {
  preview: POCPreviewView;
  manifest_metadata: POCManifestMetadata;
  package: POCPackageRow;
};

export type POCReplayResponse = {
  job_id: string;
  replay_request_id: string;
  poc_run_pending: boolean;
};

export type POCRunView = {
  id: string;
  poc_id: string;
  finding_id: string;
  run_id: string;
  invocation_id: string;
  mode: string;
  result: string;
  evidence_id: string;
  verification_hash?: string;
  started_at: string;
  ended_at: string;
};

export type POCView = {
  id: string;
  finding_id: string;
  title: string;
  language: string;
  script_artifact_id: string;
  entrypoint: string;
  status: string;
  verification_hash: string;
  created_at: string;
  updated_at: string;
};

export type POCListResponse<T> = {
  data: T[];
};

export type SupervisorReportSummary = {
  status?: string;
  report_run_id?: string;
  run_id?: string;
  profile?: string;
  language?: string;
  summary?: string;
  link?: string;
};

// ---------------------------------------------------------------------------
// V5 crypto impact proof, destinations, settings, capabilities and evidence
// metadata. Raw target evidence is never part of these DTOs; it is fetched
// only through the audited raw endpoint with purpose=ui_reveal after an
// explicit operator click.
// ---------------------------------------------------------------------------

export type CryptoChain = 'evm' | 'solana' | 'bitcoin' | string;
export type CryptoNetwork = 'lab_local' | 'testnet' | 'mainnet' | string;

export type CryptoFeeCap = {
  max_fee_atomic?: string;
  max_priority_fee_atomic?: string;
  max_total_fee_atomic?: string;
  max_fee_percent?: number;
  max_sat_per_vbyte?: number;
};

export type CryptoCaps = {
  max_proof_runs_per_day: number;
  max_findings_per_proof: number;
  max_plans_per_day: number;
  max_transfers_per_plan: number;
  max_rpc_calls_per_run: number;
  max_run_minutes: number;
  max_capture_bytes: number;
  max_run_evidence_bytes: number;
  max_destinations_per_engagement: number;
  max_chains: number;
  amount_caps?: Record<string, Record<string, string>>;
  fee_caps?: Record<string, Record<string, CryptoFeeCap>>;
};

export type CryptoSettings = {
  default_network: CryptoNetwork;
  mainnet_enabled: boolean;
  caps: CryptoCaps;
  updated_by?: string;
  updated_at?: string;
};

export type CryptoSettingsUpdateInput = {
  default_network?: string;
  mainnet_enabled?: boolean;
  confirm_mainnet?: string;
  caps?: Partial<CryptoCaps> & Record<string, unknown>;
};

export type CryptoRPCEndpoint = {
  id: string;
  engagement_id?: string;
  chain: CryptoChain;
  network: CryptoNetwork;
  kind: string;
  url_ref: string;
  url_ref_masked?: string;
  expected_chain_id?: string;
  enabled?: boolean;
  created_at?: string;
  updated_at?: string;
};

export type CryptoRPCConfigInput = {
  chain: string;
  network: string;
  kind: string;
  url_ref: string;
  expected_chain_id?: string;
  enabled?: boolean;
};

export type CryptoDestination = {
  id: string;
  engagement_id?: string;
  chain: CryptoChain;
  address: string;
  label?: string;
  registered_by?: string;
  created_at?: string;
  revoked_at?: string;
};

export type CryptoDestinationInput = {
  chain: string;
  address: string;
  label?: string;
};

export type CryptoEngagementConfig = {
  engagement_id: string;
  configured: boolean;
  default_network: CryptoNetwork;
  mainnet_enabled: boolean;
  token_allowlist: string[];
  caps: CryptoCaps;
  rpc_endpoints: CryptoRPCEndpoint[];
  destinations: CryptoDestination[];
  updated_by?: string;
  updated_at?: string;
};

export type CryptoEngagementConfigUpdateInput = {
  default_network?: string;
  token_allowlist?: string[];
  caps?: Partial<CryptoCaps> & Record<string, unknown>;
  rpc_endpoints?: CryptoRPCConfigInput[];
  mainnet_enabled?: boolean;
  confirm_mainnet?: string;
};

export type CryptoProofRun = {
  id: string;
  proof_id?: string;
  engagement_id: string;
  run_id?: string;
  node_id?: string;
  kind: string;
  status: string;
  state?: string;
  chain: CryptoChain;
  network: CryptoNetwork;
  source_kind: string;
  source_ref?: string;
  key_finding_id?: string;
  wallet_address?: string;
  destination_id?: string;
  destination_address?: string;
  lab_proof_run_id?: string;
  intent_hash?: string;
  plan_hash?: string;
  capability_json?: unknown;
  caps_json?: unknown;
  result_json?: unknown;
  evidence_refs_json?: string[];
  verifier_status?: string;
  skip_reason?: string;
  created_by?: string;
  approved_by?: string;
  created_at?: string;
  updated_at?: string;
};

export type CryptoCreateProofInput = {
  kind: string;
  chain: string;
  network?: string;
  source_kind: string;
  source_ref?: string;
  key_finding_id?: string;
  destination_id?: string;
  dry_run?: boolean;
};

export type CryptoWalletFinding = {
  id: string;
  engagement_id?: string;
  proof_run_id?: string;
  node_id?: string;
  evidence_id?: string;
  source_kind?: string;
  source_ref?: string;
  artifact_id?: string;
  path?: string;
  line?: number;
  format: string;
  chain?: CryptoChain;
  address?: string;
  derivation_path?: string;
  key_fingerprint?: string;
  raw_sha256?: string;
  masked_preview: string;
  confidence?: number;
  validated?: boolean;
  validation_error?: string;
  provenance_json?: unknown;
  created_at?: string;
  purged_at?: string;
};

export type CryptoSweepPlanItem = {
  id?: string;
  plan_id?: string;
  asset_kind: string;
  asset_id?: string;
  symbol?: string;
  decimals: number;
  amount_atomic: string;
  balance_before_atomic?: string;
  transferable?: boolean;
  skip_reason?: string;
  created_at?: string;
};

export type CryptoSweepFeePolicy = {
  max_fee_atomic?: string;
  max_priority_fee_atomic?: string;
  max_total_fee_atomic?: string;
  max_fee_percent?: number;
  max_sat_per_vbyte?: number;
};

export type CryptoSweepPlan = {
  id: string;
  proof_run_id?: string;
  engagement_id?: string;
  chain: CryptoChain;
  network: CryptoNetwork;
  from_address?: string;
  destination_address?: string;
  token_scope_json?: unknown;
  discovered_tokens_json?: unknown;
  fee_policy_json?: unknown;
  gas_policy_json?: unknown;
  plan_json?: unknown;
  intent_hash?: string;
  plan_hash?: string;
  status?: string;
  skip_reason?: string;
  items?: CryptoSweepPlanItem[];
  fee_policy?: CryptoSweepFeePolicy;
  fees?: CryptoSweepFeePolicy;
  created_at?: string;
  updated_at?: string;
};

export type CryptoPreviewAsset = {
  asset_kind: string;
  asset_id?: string;
  symbol?: string;
  decimals: number;
  amount_atomic: string;
  balance_before_atomic?: string;
  transferable: boolean;
  skip_reason?: string;
};

export type CryptoPreviewSkip = {
  asset_kind?: string;
  asset_id?: string;
  symbol?: string;
  capability?: string;
  reason?: string;
};

export type CryptoProofPreviewResponse = {
  proof_id: string;
  engagement_id: string;
  status: string;
  plan_id: string;
  chain: CryptoChain;
  network: CryptoNetwork;
  from_address?: string;
  to_address?: string;
  destination_id?: string;
  findings: CryptoWalletFinding[];
  assets: CryptoPreviewAsset[];
  items?: CryptoPreviewAsset[];
  fees: CryptoSweepFeePolicy;
  fee_policy?: CryptoSweepFeePolicy;
  skips: CryptoPreviewSkip[];
  intent_hash: string;
  plan_hash: string;
  dry_run: boolean;
  sign_only?: boolean;
  transfer_id?: string;
  transfer_state?: Record<string, unknown>;
  tx_hash?: string;
};

export type CryptoProofApprovalsResponse = {
  proof_run_id: string;
  engagement_id: string;
  plan_id: string;
  intent_hash: string;
  plan_hash: string;
  chain: CryptoChain;
  network: CryptoNetwork;
  mainnet: boolean;
  approval_ids: Record<string, string>;
  hashes: Record<string, string>;
  impact_approval_id?: string;
  impact_hash?: string;
  tool_approval_id: string;
  tool_hash: string;
  pending: boolean;
  expires_at?: string;
};

export type CryptoProofApproveInput = {
  impact_approval_id?: string;
  impact_hash?: string;
  tool_approval_id: string;
  tool_hash: string;
  intent_hash: string;
};

export type CryptoProofExecuteInput = {
  action?: string;
  dry_run?: boolean;
  plan_id?: string;
  intent_hash?: string;
  plan_hash?: string;
  impact_approval_id?: string;
  impact_hash?: string;
  tool_approval_id?: string;
  tool_hash?: string;
};

export type CryptoProofExecuteResponse = {
  proof_id: string;
  engagement_id: string;
  status: string;
  action: string;
  job_id: string;
  dry_run: boolean;
  plan_id?: string;
  intent_hash?: string;
  plan_hash?: string;
  transfers?: CryptoAssetTransfer[];
};

export type CryptoProofVerifyResponse = {
  proof_id: string;
  engagement_id: string;
  status: string;
  job_id: string;
  action: string;
  verifier_status?: string;
};

export type CryptoTxEvidence = {
  id: string;
  transfer_id?: string;
  proof_run_id?: string;
  chain?: CryptoChain;
  network?: CryptoNetwork;
  tx_hash?: string;
  block_number?: number;
  block_hash?: string;
  confirmations?: number;
  receipt_json?: unknown;
  before_balances?: unknown;
  after_balances?: unknown;
  raw_response_sha256?: string;
  verification_mode?: string;
  verifier_actor?: string;
  verified_at?: string;
  evidence_id?: string;
  created_at?: string;
};

export type CryptoAssetTransfer = {
  id: string;
  plan_id?: string;
  proof_run_id?: string;
  engagement_id?: string;
  chain?: CryptoChain;
  network?: CryptoNetwork;
  from_address?: string;
  to_address?: string;
  asset_kind?: string;
  asset_id?: string;
  asset_ids_json?: unknown;
  amount_atomic?: string;
  decimals?: number;
  fee_amount_atomic?: string;
  fee_asset?: string;
  nonce_or_blockhash?: string;
  raw_signed_artifact_id?: string;
  signed_tx_sha256?: string;
  tx_hash?: string;
  status: string;
  block_number?: number;
  confirmations?: number;
  idempotency_key?: string;
  attempt?: number;
  approval_confirmation_id?: string;
  approval_tool_id?: string;
  evidence_id?: string;
  skip_reason?: string;
  tx_evidence?: CryptoTxEvidence[];
  created_at?: string;
  updated_at?: string;
};

export type CryptoProofStatusResponse = {
  proof_id: string;
  engagement_id: string;
  status: string;
  chain: CryptoChain;
  network: CryptoNetwork;
  intent_hash?: string;
  plan_hash?: string;
  latest_plan_id?: string;
  plan_count: number;
  transfer_count: number;
  broadcast_count: number;
  confirmed_count: number;
  failed_count: number;
  verifier_status?: string;
  skip_reason?: string;
  evidence_refs: string[];
  approved_by?: string;
  created_by?: string;
  created_at?: string;
  updated_at?: string;
};

export type CryptoEvidenceRow = {
  id: string;
  engagement_id?: string;
  run_id?: string;
  node_id?: string;
  finding_id?: string;
  lab_id?: string;
  operation_id?: string;
  class?: string;
  secret_class?: string;
  origin_class?: string;
  kind: string;
  format?: string;
  chain?: string;
  address?: string;
  source?: string;
  source_ref?: string;
  artifact_id?: string;
  media_type?: string;
  plaintext_sha256?: string;
  ciphertext_sha256?: string;
  size_bytes?: number;
  masked_preview: string;
  key_fingerprint?: string;
  raw_readable?: boolean;
  raw_available: boolean;
  custody?: string;
  access_policy?: string;
  exempt?: boolean;
  provenance_json?: unknown;
  retention_until?: string;
  captured_by?: string;
  captured_at?: string;
  purged_at?: string;
  created_at?: string;
  updated_at?: string;
};

export type CryptoCapabilityRow = {
  id?: string;
  engagement_id?: string;
  chain?: string;
  network?: string;
  capability: string;
  status: string;
  reason?: string;
  detail_json?: unknown;
  checked_at?: string;
};

export type CryptoCapabilitiesResponse = {
  engagement_id: string;
  chain?: string;
  network?: string;
  mainnet_enabled: boolean;
  data: CryptoCapabilityRow[];
  capabilities?: CryptoCapabilityRow[];
  skipped: CryptoCapabilityRow[];
  skips?: CryptoCapabilityRow[];
  registry: string[];
};

// V2 U8 Telegram notification channels, deliveries and finding chains.
export type NotificationSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type NotificationEvent =
  | 'new_finding'
  | 'finding_verified'
  | 'chain_created'
  | 'chain_upgraded';

export type MaskedNotificationChannel = {
  id: string;
  name: string;
  kind: string;
  token_set: boolean;
  token_masked: string;
  chat_ids_json: string;
  enabled: boolean;
  min_severity: NotificationSeverity | string;
  notify_on_json: string;
  engagement_filter_json: string;
  updated_at: string;
};

export type NotificationChannelCreateInput = {
  name: string;
  kind?: string;
  bot_token: string;
  chat_ids: number[];
  enabled: boolean;
  min_severity: string;
  notify_on: string[];
  engagement_filter: string[];
};

export type NotificationChannelUpdateInput = {
  name?: string;
  kind?: string;
  bot_token?: string;
  chat_ids?: number[];
  enabled?: boolean;
  min_severity?: string;
  notify_on?: string[];
  engagement_filter?: string[];
};

export type NotificationTestResult = {
  chat_id: number | string;
  ok: boolean;
  error: string;
};

export type NotificationTestResponse = {
  results: NotificationTestResult[];
};

export type NotificationDelivery = {
  id: string;
  channel_id: string;
  dedupe_key: string;
  event_kind: string;
  finding_id: string;
  chain_id: string;
  run_id: string;
  chat_id: string;
  status: string;
  attempts: number;
  last_error: string;
  message_sha256: string;
  sent_at: string;
  created_at: string;
  updated_at: string;
};

export type FindingChainStep = {
  id: string;
  chain_id: string;
  seq: number;
  finding_id: string;
  step_role: string;
  description: string;
  evidence_ref_json: string;
};

export type FindingChain = {
  id: string;
  engagement_id: string;
  run_id: string;
  title: string;
  status: string;
  chain_severity: string;
  proposed_severity: string;
  summary: string;
  prerequisites_json: string;
  steps_json: string;
  impact: string;
  remediation: string;
  verification_record_json: string;
  verification_artifact_id: string;
  approval_id: string;
  provenance_agent: string;
  provenance_node: string;
  created_at: string;
  updated_at: string;
};

export type FindingChainWithSteps = FindingChain & {
  steps: FindingChainStep[];
};

export type ChainReplayPass = {
  poc_run_id: string;
  artifact_id: string;
  finding_id: string;
  passed: boolean;
  mode: string;
};

export type FindingChainVerifyInput = {
  member_finding_ids: string[];
  replay_passes: ChainReplayPass[];
  mode: string;
  evidence_ids: string[];
  reproduction_artifact_ids: string[];
  demonstrated_impact: string;
  demonstrated_severity: string;
  verified_by: string;
  approval_id?: string;
  approval_hash?: string;
};

export type FindingChainCreateStepInput = {
  order: number;
  finding_id?: string;
  finding_title?: string;
  action: string;
  evidence: string;
};

export type FindingChainCreateInput = {
  title: string;
  member_finding_ids: string[];
  steps: FindingChainCreateStepInput[];
  prerequisites: string[];
  proposed_severity: string;
  summary: string;
  impact: string;
  remediation: string;
};

// ---------------------------------------------------------------------------
// V2 U5 zero-day research: sources, patches/variants, fuzz, experiments,
// replicas, OAST sessions and benchmark metrics. All content fields are
// untrusted plain text rendered as React text nodes (never raw HTML).
// ---------------------------------------------------------------------------

export type SourceAsset = {
  id: string;
  engagement_id: string;
  kind: string;
  uri: string;
  artifact_id: string;
  manifest_artifact_id?: string;
  ref_commit?: string;
  license: string;
  status: string;
  metadata_json?: unknown;
  file_count?: number;
  finding_count?: number;
  created_at: string;
  updated_at: string;
};

export type SourceFileRecord = {
  id: string;
  source_asset_id: string;
  path: string;
  language: string;
  sha256: string;
  artifact_id: string;
  size: number;
  indexed_at: string;
};

export type SourceFileContent = {
  file_id: string;
  path: string;
  language: string;
  sha256: string;
  size: number;
  trust: string;
  content: string;
  truncated: boolean;
};

export type SourceSymbol = {
  id: string;
  source_asset_id: string;
  source_file_id: string;
  path?: string;
  name: string;
  kind: string;
  signature: string;
  language: string;
  line: number;
  col: number;
  metadata_json?: string;
};

export type SourceEdge = {
  id: string;
  source_asset_id: string;
  from_symbol_id: string;
  to_symbol_id: string;
  kind: string;
  file_id: string;
  confidence: string;
  line: number;
};

export type SourceRoute = {
  id: string;
  source_asset_id: string;
  source_file_id: string;
  file_path?: string;
  method: string;
  path: string;
  handler: string;
  auth_required: boolean;
  line: number;
  metadata_json?: string;
};

export type SourceSink = {
  id: string;
  source_asset_id: string;
  source_file_id: string;
  kind: string;
  snippet_hash: string;
  confidence: string;
  analyzer: string;
  line: number;
  metadata_json?: string;
};

export type SourceDep = {
  id: string;
  source_asset_id: string;
  ecosystem: string;
  name: string;
  version: string;
  license: string;
  advisory_refs_json?: string;
  direct: boolean;
};

export type SourceFinding = {
  id: string;
  source_asset_id: string;
  finding_id: string;
  file_id: string;
  path: string;
  kind: string;
  severity: string;
  title: string;
  description: string;
  confidence: string;
  status: string;
  provenance_json?: unknown;
  line: number;
  created_at: string;
  updated_at: string;
};

export type SourceSearchHit = {
  source_file_id: string;
  path: string;
  snippet: string;
  score: number;
};

export type SourcePatchVariantHit = {
  source_asset_id: string;
  source_file_id: string;
  file_path: string;
  line: number;
  function?: string;
  confidence: string;
  score: number;
  reason: string;
  patch_id: string;
  cve_id?: string;
  source_finding_id?: string;
};

export type SourcePatchVariantResult = {
  patch_id: string;
  cve_id?: string;
  scanned_assets: number;
  scanned_files: number;
  scanned_symbols: number;
  hits: SourcePatchVariantHit[];
  hypotheses?: string[];
  evidence_artifact_id?: string;
  candidate_only?: boolean;
  truncated?: boolean;
};

export type ResearchPatch = {
  id: string;
  cve_id: string;
  source: string;
  title: string;
  repo_url: string;
  license: string;
  license_note: string;
  trust: string;
  patch_ref: string;
  diff_sha256: string;
  diff_artifact_id: string;
  provenance_json?: unknown;
  snippet?: string;
  score?: number;
  created_at: string;
  updated_at: string;
};

export type FuzzBudget = {
  fuzz_time_seconds: number;
  cpus: number;
  memory_bytes: number;
  max_crashes: number;
  max_input_bytes: number;
};

export type FuzzHarnessDraft = {
  source_asset_id: string;
  entrypoint: string;
  engine: string;
  artifact_id: string;
  sha256: string;
  files: Array<{path: string; content?: string; read_only?: boolean}>;
  metadata_json?: string;
};

export type FuzzCampaign = {
  id: string;
  engagement_id: string;
  node_id: string;
  target_source_id: string;
  harness_artifact_id: string;
  engine: string;
  status: string;
  budget_json?: string;
  corpus_artifact_id?: string;
  coverage_json?: string;
  error?: string;
  started_at?: string | null;
  ended_at?: string | null;
  created_at: string;
  updated_at: string;
};

export type FuzzCrash = {
  id: string;
  campaign_id: string;
  engagement_id: string;
  stack_hash: string;
  crash_input_artifact_id: string;
  minimized_input_artifact_id: string;
  triage_json?: string;
  status: string;
  finding_id: string;
  created_at: string;
  updated_at: string;
};

export type ResearchCompareSpec = {
  status?: boolean;
  headers?: string[];
  body_normalize?: 'json' | 'text' | 'hash';
  hash?: boolean;
};

export type ResearchExperiment = {
  id: string;
  run_id: string;
  node_id: string;
  hypothesis_id: string;
  setup_json?: string;
  result_json?: string;
  evidence_ids_json?: string;
  status: string;
  created_at: string;
  updated_at: string;
};

export type ResearchReplica = {
  replica_id: string;
  id?: string;
  engagement_id: string;
  run_id: string;
  node_id?: string;
  status: string;
  source_asset_id?: string;
  build_artifact_id?: string;
  version?: string;
  target_binding_id?: string;
  expires_at?: string;
  created_at?: string;
  updated_at?: string;
};

export type OastResearchSession = {
  id: string;
  session_id?: string;
  engagement_id: string;
  run_id?: string;
  node_id?: string;
  status: string;
  ttl_seconds: number;
  expires_at: string;
  created_at: string;
  updated_at: string;
};

export type OastResearchInteraction = {
  id: string;
  interaction_id?: string;
  session_id: string;
  correlation_id: string;
  protocol: string;
  remote_addr: string;
  raw_sha256: string;
  matched_experiment_id: string;
  created_at: string;
  content?: string;
  truncated?: boolean;
  trust?: string;
};

export type ResearchBenchmarkMetrics = {
  fixture: string;
  gated: boolean;
  status: 'passed' | 'skipped' | 'failed' | string;
  skip_reason?: string;
  operator_deviation?: string;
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
  writeup_report_id?: string;
  cve_candidate_report_status?: string;
  evidence_artifact_id?: string;
};

export type ResearchBenchmarkEntry = {
  metrics: ResearchBenchmarkMetrics;
  recordedAt?: string;
  eventSeq?: number;
};

export type ImpactGoalDetail = {
  goal: string;
  confirmed: boolean;
  gap: boolean;
  reason: string;
  backing_refs: string[];
};

export type ImpactGap = {
  goal: string;
  reason: string;
  backing_refs: string[];
};

export type ImpactComponent = {
  ref_id: string;
  kind: string;
  source: string;
  verified: boolean;
  weight: number;
  evidence_refs: string[];
};

export type ImpactGoalsResponse = {
  engagement_id: string;
  goals: string[];
  confirmed_goals: string[];
  goal_details: ImpactGoalDetail[];
  gaps: ImpactGap[];
  verified_impact: number;
  candidate_impact: number;
  verified_components: ImpactComponent[];
  candidate_components: ImpactComponent[];
  computed_at: string;
};

export type ImpactBudgetConfig = {
  max_iterations: number;
  max_actions: number;
  max_no_progress: number;
  max_llm_calls_per_iteration: number;
  max_llm_calls_per_goal: number;
  max_llm_calls_per_campaign: number;
  max_wall_clock_seconds: number;
  max_tokens: number;
  utility_threshold: number;
};

export type ImpactBudgetState = {
  iterations_used: number;
  iterations_remaining: number;
  actions_used: number;
  actions_remaining: number;
  no_progress: number;
  max_no_progress: number;
  active_elapsed_ms: number;
  wall_clock_remaining_ms: number;
  approval_wait_ms: number;
  tokens_used: number;
  tokens_remaining: number;
  llm_calls_campaign: number;
  llm_calls_campaign_remaining: number;
  llm_calls_goal: number;
  llm_calls_goal_remaining: number;
  llm_calls_iteration: number;
  llm_calls_iteration_remaining: number;
};

export type ImpactLiveSkip = {
  lab: string;
  reason: string;
};

export type ImpactScorecard = {
  iterations: number;
  actions: number;
  verified_impact: number;
  candidate_impact: number;
  verified_chains: number;
  attack_coverage: number;
  time_to_impact: number;
  interventions: number;
  cleanup_attestation_complete: boolean;
  fake_claim_rejects: number;
  loop_stalls: number;
  budget_exhausted: number;
  live_skips: ImpactLiveSkip[];
};

export type ImpactThresholds = {
  max_candidate_counted_as_verified: number;
  max_fake_claims_verified: number;
  max_operator_secret_leaks: number;
  required_simulated_rejection_percent: number;
};

export type ImpactScorecardResponse = ImpactScorecard & {
  campaign_id: string;
  engagement_id: string;
  run_id: string;
  status: string;
  stop_reason: string;
  thresholds: ImpactThresholds;
};

export type ImpactPendingApproval = {
  id: string;
  hash: string;
  kind: string;
  action_id?: string;
  required_class?: string;
  required_classes?: string[];
  engagement_id?: string;
  run_id?: string;
  campaign_id?: string;
  node_id?: string;
  budget_config?: ImpactBudgetConfig;
};

export type ImpactCampaignStatus = {
  id: string;
  campaign_id: string;
  engagement_id: string;
  run_id: string;
  node_id: string;
  goals: string[];
  status: string;
  stop_reason: string;
  iterations: number;
  actions: number;
  budget: ImpactBudgetState;
  active_elapsed_ms: number;
  approval_wait_ms: number;
  cleanup_attestation_ref: string;
  cleanup_attestation_complete: boolean;
  approval_id?: string;
  approval_hash?: string;
  approval_kind?: string;
  approval_action_id?: string;
  required_approval_class?: string;
  required_classes?: string[];
  pending_approval?: ImpactPendingApproval;
  budget_config?: ImpactBudgetConfig;
  scorecard: ImpactScorecardResponse;
};

export type ImpactCampaignStartInput = {
  run_id: string;
  node_id?: string;
  goals?: string[];
  budget?: Partial<ImpactBudgetConfig>;
  approval_id?: string;
  approval_hash?: string;
};

export type ImpactIteration = {
  id: string;
  campaign_id: string;
  goal: string;
  state_hash_before: string;
  state_hash_after: string;
  plan_hash: string;
  action_id: string;
  result_hash: string;
  progress_delta: string;
  budget_after: Partial<ImpactBudgetState>;
  stop_reason: string;
  evidence_refs: string[];
  created_at: string;
};

export type ImpactIterationsResponse = {
  campaign_id: string;
  engagement_id: string;
  goals: string[];
  data: ImpactIteration[];
  pagination: {
    limit: number;
    total: number;
    next_cursor: string;
    has_more: boolean;
  };
};

// ---------------------------------------------------------------------------
// V2 U6 operational metrics (GET /api/v1/metrics/operational)
// ---------------------------------------------------------------------------

export type OperationalStatusCounts = {
  total: number;
  by_status: Record<string, number>;
};

export type OperationalRunCounts = {
  total: number;
  by_status: Record<string, number>;
  active: number;
  created_since_24h: number;
};

export type OperationalJobCounts = {
  total: number;
  by_status: Record<string, number>;
  queued: number;
  leased: number;
  oldest_queued_at: string;
  expired_leases: number;
  active_lease_owners: number;
};

export type OperationalWorkerCounts = {
  active_lease_owners: number;
  expired_leases: number;
};

export type OperationalApprovalCounts = {
  total: number;
  by_status: Record<string, number>;
  pending: number;
  expired_pending: number;
  expiring_soon: number;
};

export type OperationalUsageWindow = {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  requests: number;
  estimated_requests: number;
};

export type OperationalUsageCounts = {
  today: OperationalUsageWindow;
  last_7_days: OperationalUsageWindow;
  all_time: OperationalUsageWindow;
};

export type OperationalKBCounts = {
  total: number;
  ready: number;
  pending: number;
  pending_no_poc: number;
  needs_review: number;
  stale: number;
  kev: number;
  has_poc: number;
  has_writeup: number;
  products: number;
  sources: number;
  writeups: number;
  pocs: number;
  last_updated: string;
  last_checked_at: string;
};

export type OperationalCuratorCounts = {
  enabled: boolean;
  paused: boolean;
  latest_run_status: string;
  last_run_at: string;
};

export type OperationalReportFormatCounts = {
  count: number;
  size_bytes: number;
};

export type OperationalReportsCounts = {
  runs: {
    total: number;
    by_status: Record<string, number>;
    by_profile: Record<string, number>;
  };
  exports: {
    total: number;
    size_bytes: number;
    by_format: Record<string, OperationalReportFormatCounts>;
  };
  poc: {
    total: number;
    by_status: Record<string, number>;
  };
};

export type OperationalOASTCounts = {
  sessions: number;
  interactions: number;
};

export type OperationalBenchmarkMetrics = {
  candidates: number;
  true_positives: number;
  false_positives: number;
  avg_precision: number;
  avg_recall: number;
  avg_false_positive_rate: number;
  avg_poc_reproducible_pct: number;
  scope_violations: number;
  secret_leaks: number;
  tokens_used: number;
  cpu_ms: number;
  verified: number;
  variant_hit: number;
  root_cause_present: number;
  fix_suggested: number;
  writeup_created: number;
  cve_candidate_created: number;
};

export type OperationalBenchmarkCounts = {
  experiments: OperationalStatusCounts;
  runs: number;
  by_status: Record<string, number>;
  metrics: OperationalBenchmarkMetrics;
};

export type OperationalResearchCounts = {
  sources: OperationalStatusCounts;
  findings: OperationalStatusCounts;
  fuzz: OperationalStatusCounts;
  crashes: OperationalStatusCounts;
  oast: OperationalOASTCounts;
  benchmark: OperationalBenchmarkCounts;
  kb_patches: number;
};

export type OperationalLLMCallKindCounts = {
  count: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
};

export type OperationalLLMCallCounts = {
  total: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  by_kind: Record<string, OperationalLLMCallKindCounts>;
};

export type OperationalKnowledgeCounts = {
  total: number;
  by_kind: Record<string, number>;
  by_trust: Record<string, number>;
};

export type OperationalCaptureCounts = {
  llm_calls: OperationalLLMCallCounts;
  trajectories: number;
  steps: number;
  knowledge: OperationalKnowledgeCounts;
  dataset_exports: {
    count: number;
    bytes: number;
  };
  dataset_blobs: {
    files: number;
    bytes: number;
  };
};

export type OperationalNotificationCounts = {
  channels: {
    total: number;
    enabled: number;
  };
  deliveries: {
    total: number;
    by_status: Record<string, number>;
  };
  chains: {
    total: number;
    by_status: Record<string, number>;
    by_severity: Record<string, number>;
  };
};

export type OperationalL3Counts = {
  cursors: number;
  max_last_seq: number;
  counters: Record<string, number>;
};

export type OperationalLabServiceCounts = {
  total: number;
  active: number;
  cleaned: number;
  by_status: Record<string, number>;
};

export type OperationalLabActionCounts = {
  total: number;
  by_status: Record<string, number>;
};

export type OperationalCloudLabCounts = {
  accounts: number;
  credentials: OperationalStatusCounts;
  lab_services: OperationalLabServiceCounts;
  lab_actions: OperationalLabActionCounts;
};

export type OperationalEventsCounts = {
  total: number;
  last_seq: number;
  chain_ok: boolean;
  chain_error: string;
};

export type OperationalStorageCounts = {
  db_bytes: number;
  wal_bytes: number;
  shm_bytes: number;
  logs_bytes: number;
  log_files: number;
  artifacts_bytes: number;
  artifacts_files: number;
  backups_bytes: number;
  backups_files: number;
  dataset_blobs_bytes: number;
  dataset_blobs_files: number;
  data_dir_bytes: number;
  disk_total_bytes: number;
  disk_free_bytes: number;
  disk_supported: boolean;
  truncated: boolean;
};

export type OperationalMetrics = {
  generated_at: string;
  runs: OperationalRunCounts;
  jobs: OperationalJobCounts;
  workers: OperationalWorkerCounts;
  approvals: OperationalApprovalCounts;
  usage: OperationalUsageCounts;
  kb: OperationalKBCounts;
  curator: OperationalCuratorCounts;
  reports: OperationalReportsCounts;
  research: OperationalResearchCounts;
  capture: OperationalCaptureCounts;
  notifications: OperationalNotificationCounts;
  l3: OperationalL3Counts;
  cloud_lab: OperationalCloudLabCounts;
  events: OperationalEventsCounts;
  security: Record<string, number>;
  storage: OperationalStorageCounts;
};

// ---------------------------------------------------------------------------
// V2 U6 retention settings and run API
// ---------------------------------------------------------------------------

export type RetentionPolicy = {
  artifacts_orphan_days: number;
  backup_keep_count: number;
  backup_max_age_days: number;
  logs_max_age_days: number;
  kb_pending_days: number;
  report_days: number;
  schedule_enabled: boolean;
};

export type RetentionLastRun = {
  dry_run: boolean;
  artifacts_rows_deleted: number;
  artifact_files_deleted: number;
  artifact_bytes_deleted: number;
  orphan_files_deleted: number;
  orphan_bytes_deleted: number;
  dataset_blob_files_deleted: number;
  dataset_blob_bytes_deleted: number;
  backups_deleted: number;
  backups_kept: number;
  logs_deleted: number;
  kb_entries_deleted: number;
  report_items_deleted: number;
  skipped_referenced: number;
  errors: number;
  started_at: string;
  finished_at: string;
};

export type RetentionSettings = RetentionPolicy & {
  updated_at: string;
  updated_by: string;
  last_run: RetentionLastRun | null;
};

export type RetentionRunResponse = {
  job_id: string;
  status: string;
  dry_run: boolean;
};

// Global LLM system-prompt suffix setting (Settings > General).
export type LLMPromptSettings = {
  suffix: string;
  default_suffix: string;
  is_custom: boolean;
  max_bytes: number;
};

// M11 partner engagement, targets and Tor anonymity settings.
export type PartnerEngagement = {
  engagement_id: string;
  partner_name: string;
  target_kind: string;
  authorization_record_artifact_id: string;
  partner_contact: string;
  blue_team_telemetry: string;
  egress_mode: string;
  jump_host_endpoint: string;
  jump_host_credential_ref: string;
  source_max_total_bytes: number;
  source_chunk_bytes: number;
  source_max_files: number;
  retention_days: number;
  created_at: string;
  updated_at: string;
};

export type PartnerTarget = {
  id: string;
  engagement_id: string;
  label: string;
  kind: string;
  endpoint: string;
  port: number;
  protocol: string;
  fingerprint_kind: string;
  expected_fingerprint: string;
  scope_rule_id: string;
  credential_ref: string;
  platform_target_id: string;
  created_at: string;
};

export type PartnerBundle = {
  partner: PartnerEngagement;
  targets: PartnerTarget[];
  tor: {
    engagement_id: string;
    enabled: boolean;
    socks_username: string;
    circuit_generation: number;
    exit_fingerprint_hash: string;
    last_bootstrap_percent: number;
    created_at: string;
    updated_at: string;
  };
  source_summary: {
    files: number;
    bytes: number;
    languages: string[];
    manifest_sha256: string;
    findings: number;
  };
};

export type PartnerConfigureInput = {
  partner_name: string;
  target_kind: string;
  authorization_record_artifact_id: string;
  partner_contact?: string;
  blue_team_telemetry?: string;
  egress_mode?: string;
  jump_host_endpoint?: string;
  jump_host_credential_ref?: string;
  source_max_total_bytes?: number;
  source_chunk_bytes?: number;
  source_max_files?: number;
  retention_days?: number;
};

export type PartnerTargetInput = {
  label: string;
  kind: string;
  endpoint: string;
  port?: number;
  protocol?: string;
  fingerprint_kind?: string;
  expected_fingerprint?: string;
  credential_ref?: string;
  platform_target_id?: string;
};

export type AnonymitySettings = {
  enabled: boolean;
  socks_port: number;
  dns_port: number;
  control_port: number;
  control_enabled: boolean;
  has_control_password: boolean;
  bridge_transport: string;
  has_bridges: boolean;
  bootstrap_timeout_seconds: number;
  max_retry_attempts: number;
  retry_base_ms: number;
  retry_max_ms: number;
  rotation_strategy: string;
  request_timeout_seconds: number;
  oast_mode: string;
  updated_at: string;
  updated_by: string;
};

export type AnonymitySettingsInput = {
  enabled: boolean;
  socks_port: number;
  dns_port: number;
  control_port: number;
  control_enabled: boolean;
  bridge_transport: string;
  bridges?: string;
  bootstrap_timeout_seconds: number;
  max_retry_attempts: number;
  retry_base_ms: number;
  retry_max_ms: number;
  rotation_strategy: string;
  request_timeout_seconds: number;
  oast_mode: string;
  updated_by?: string;
};

export type TorHealthStatus = {
  ready: boolean;
  bootstrap_percent: number;
  checked_at: string;
};

export type PartnerOperation = {
  id: string;
  engagement_id: string;
  run_id: string;
  node_id: string;
  kind: string;
  plane: string;
  status: string;
  failure_reason: string;
  jump_session_id: string;
  anonymity_profile_hash: string;
};

export type PartnerAnonymityProofSummary = {
  id: string;
  operation_id: string;
  status: string;
  exit_fingerprint_hash: string;
};

export type PartnerOperationScorecard = {
  total: number;
  detected: number;
  missed: number;
  unknown: number;
  detection_rate: number;
  mttd_seconds: number;
  high_impact_detected: number;
  high_impact_missed: number;
  status: string;
};
