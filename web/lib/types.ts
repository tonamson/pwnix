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

export type ScopeRule = {
  id: string;
  engagement_id: string;
  type: string;
  value: string;
  ports: string;
  note: string;
  created_at: string;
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
  run_id?: string;
  ts: string;
  kind: string;
  actor_type: string;
  actor_id: string;
  node_id: string;
  payload_json: unknown;
  prev_hash: string;
  hash: string;
};
