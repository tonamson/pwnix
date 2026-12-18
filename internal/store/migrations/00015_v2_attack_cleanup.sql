-- +goose Up
-- V2 U1 Task 10: ATT&CK timeline, persistence rollback, cleanup actions,
-- case links and experiments. cleanup_actions is also read dynamically by
-- U7 trajectory assembly/rewards (id, run_id, kind, status), so timestamps
-- default to '' to keep minimal raw inserts forward-compatible. case_links
-- endpoints reference case_items and cascade on case deletion; experiments
-- reference an optional hypothesis case item (ON DELETE SET NULL).

CREATE TABLE attack_steps (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  event_id TEXT NOT NULL DEFAULT '',
  invocation_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  tactic TEXT NOT NULL DEFAULT '',
  technique_id TEXT NOT NULL,
  technique_name TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL DEFAULT '',
  evidence_ref_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_attack_steps_engagement ON attack_steps(engagement_id);
CREATE INDEX idx_attack_steps_run ON attack_steps(run_id);
CREATE INDEX idx_attack_steps_timestamp ON attack_steps(timestamp);
CREATE INDEX idx_attack_steps_technique ON attack_steps(technique_id);

CREATE TABLE cleanup_actions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK (kind IN ('session','persistence','account','cloud_resource','file','dns','other')),
  target_ref TEXT NOT NULL DEFAULT '',
  command_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','done','failed','skipped')),
  result_artifact_id TEXT NOT NULL DEFAULT '',
  attestation_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_cleanup_actions_engagement ON cleanup_actions(engagement_id);
CREATE INDEX idx_cleanup_actions_run ON cleanup_actions(run_id);
CREATE INDEX idx_cleanup_actions_status ON cleanup_actions(status);
CREATE INDEX idx_cleanup_actions_engagement_status ON cleanup_actions(engagement_id, status);

CREATE TABLE persistence_items (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  technique_id TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  installed_at TEXT NOT NULL DEFAULT '',
  cleanup_action_id TEXT REFERENCES cleanup_actions(id) ON DELETE SET NULL,
  rollback_status TEXT NOT NULL DEFAULT 'pending' CHECK (rollback_status IN ('pending','done','failed','not_required')),
  detection_guidance TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_persistence_items_engagement ON persistence_items(engagement_id);
CREATE INDEX idx_persistence_items_run ON persistence_items(run_id);
CREATE INDEX idx_persistence_items_rollback_status ON persistence_items(rollback_status);
CREATE INDEX idx_persistence_items_cleanup_action ON persistence_items(cleanup_action_id);

CREATE TABLE case_links (
  id TEXT PRIMARY KEY,
  from_case_id TEXT NOT NULL REFERENCES case_items(id) ON DELETE CASCADE,
  to_case_id TEXT NOT NULL REFERENCES case_items(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('hypothesis_parent','hypothesis_experiment','evidence_for')),
  created_at TEXT NOT NULL DEFAULT '',
  CHECK (from_case_id <> to_case_id),
  UNIQUE (from_case_id, to_case_id, kind)
);
CREATE INDEX idx_case_links_from ON case_links(from_case_id);
CREATE INDEX idx_case_links_to ON case_links(to_case_id);
CREATE INDEX idx_case_links_kind ON case_links(kind);

CREATE TABLE experiments (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  hypothesis_id TEXT REFERENCES case_items(id) ON DELETE SET NULL,
  setup_json TEXT NOT NULL DEFAULT '{}',
  result_json TEXT NOT NULL DEFAULT '{}',
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','rejected')),
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_experiments_run ON experiments(run_id);
CREATE INDEX idx_experiments_node ON experiments(node_id);
CREATE INDEX idx_experiments_hypothesis ON experiments(hypothesis_id);
CREATE INDEX idx_experiments_status ON experiments(status);

-- +goose Down
DROP TABLE experiments;
DROP TABLE case_links;
DROP TABLE persistence_items;
DROP TABLE cleanup_actions;
DROP TABLE attack_steps;
