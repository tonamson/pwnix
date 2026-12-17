-- +goose Up
CREATE TABLE engagements (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  client TEXT NOT NULL DEFAULT '',
  contract_ref TEXT NOT NULL DEFAULT '',
  authorized_by TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  valid_from TEXT NOT NULL DEFAULT '',
  valid_to TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE scope_rules (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  ports TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_scope_rules_engagement_id ON scope_rules(engagement_id);

CREATE TABLE engagement_policies (
  engagement_id TEXT PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE,
  approval_mode TEXT NOT NULL DEFAULT 'risk_based',
  passive_sources_enabled TEXT NOT NULL DEFAULT '[]',
  allowed_packs_tools TEXT NOT NULL DEFAULT '[]',
  max_rate_per_min INTEGER NOT NULL DEFAULT 0,
  auto_web_research INTEGER NOT NULL DEFAULT 0,
  cve_watch_enabled INTEGER NOT NULL DEFAULT 0,
  default_budget_tokens INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  tool_invocation_id TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  risk TEXT NOT NULL DEFAULT '',
  proposed_action_json TEXT NOT NULL DEFAULT '{}',
  invocation_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  reason TEXT NOT NULL DEFAULT '',
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decided_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_approvals_status ON approvals(status);
CREATE INDEX idx_approvals_run_id ON approvals(run_id);

CREATE TABLE tool_invocations (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  tool_name TEXT NOT NULL,
  args_json TEXT NOT NULL DEFAULT '{}',
  normalized_argv_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'queued',
  container_id TEXT NOT NULL DEFAULT '',
  exit_code INTEGER NOT NULL DEFAULT 0,
  stdout_artifact_id TEXT NOT NULL DEFAULT '',
  stderr_artifact_id TEXT NOT NULL DEFAULT '',
  duration_ms INTEGER NOT NULL DEFAULT 0,
  scope_check_json TEXT NOT NULL DEFAULT '{}',
  risk TEXT NOT NULL DEFAULT '',
  approval_id TEXT NOT NULL DEFAULT '',
  rate_limit_snapshot_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_tool_invocations_run_id ON tool_invocations(run_id);

CREATE TABLE artifacts (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL,
  media_type TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '',
  provenance TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_artifacts_run_id ON artifacts(run_id);

CREATE TABLE rate_limit_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  default_requests_per_minute INTEGER NOT NULL DEFAULT 5,
  default_burst INTEGER NOT NULL DEFAULT 2,
  default_max_concurrent INTEGER NOT NULL DEFAULT 1,
  default_dns_queries_per_minute INTEGER NOT NULL DEFAULT 5,
  default_max_requests_per_run_per_domain INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);
INSERT INTO rate_limit_settings (
  id, default_requests_per_minute, default_burst, default_max_concurrent,
  default_dns_queries_per_minute, default_max_requests_per_run_per_domain,
  updated_at, updated_by
) VALUES (1, 5, 2, 1, 5, 0, '2026-12-17T00:00:00.000000000Z', 'system');

CREATE TABLE rate_limit_rules (
  id TEXT PRIMARY KEY,
  pattern TEXT NOT NULL UNIQUE,
  requests_per_minute INTEGER NOT NULL DEFAULT 0,
  burst INTEGER NOT NULL DEFAULT 0,
  max_concurrent INTEGER NOT NULL DEFAULT 0,
  dns_queries_per_minute INTEGER NOT NULL DEFAULT 0,
  max_requests_per_run_per_domain INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

-- +goose Down
DROP TABLE rate_limit_rules;
DROP TABLE rate_limit_settings;
DROP TABLE artifacts;
DROP TABLE tool_invocations;
DROP TABLE approvals;
DROP TABLE engagement_policies;
DROP TABLE scope_rules;
DROP TABLE engagements;
