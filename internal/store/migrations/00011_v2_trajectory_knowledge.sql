-- +goose Up
-- V2 U7: trajectory capture, knowledge lake and dataset export metadata.
-- Artifact-reference columns (llm_calls.request/response/reasoning_artifact_id,
-- trajectory_steps.content/reasoning_artifact_id, knowledge_items.content_artifact_id,
-- dataset_exports.manifest_artifact_id) point at encrypted blobs stored under
-- PWNIX_DATA_DIR/blobs/objects/<sha256>; U6 retention/backup/security covers them.

ALTER TABLE engagements ADD COLUMN trace_capture_mode TEXT NOT NULL DEFAULT 'off'
  CHECK (trace_capture_mode IN ('off','metadata','full'));

CREATE TABLE trajectories (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  thread_id TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL DEFAULT '',
  teacher_model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  harness_version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  reward_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_trajectories_engagement ON trajectories(engagement_id);
CREATE INDEX idx_trajectories_run ON trajectories(run_id);
CREATE INDEX idx_trajectories_created ON trajectories(created_at);

-- Observational LLM call log. trajectory_id is intentionally not a foreign key:
-- provider probe calls (kind='probe') are recorded without joining a trajectory
-- and are excluded from assembly/export. artifact ids reference encrypted blobs.
CREATE TABLE llm_calls (
  id TEXT PRIMARY KEY,
  trajectory_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  thread_id TEXT NOT NULL DEFAULT '',
  engagement_id TEXT NOT NULL DEFAULT '',
  agent_role TEXT NOT NULL DEFAULT '',
  provider_profile_id TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  harness_version TEXT NOT NULL DEFAULT '',
  attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
  request_hash TEXT NOT NULL DEFAULT '',
  request_artifact_id TEXT NOT NULL DEFAULT '',
  response_artifact_id TEXT NOT NULL DEFAULT '',
  reasoning_artifact_id TEXT NOT NULL DEFAULT '',
  tools_hash TEXT NOT NULL DEFAULT '',
  sampling_params_json TEXT NOT NULL DEFAULT '{}',
  usage_json TEXT NOT NULL DEFAULT '{}',
  stop_reason TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
  reasoning_available INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'chat' CHECK (kind IN ('chat','probe')),
  created_at TEXT NOT NULL
);
CREATE INDEX idx_llm_calls_trajectory ON llm_calls(trajectory_id);
CREATE INDEX idx_llm_calls_run ON llm_calls(run_id);
CREATE INDEX idx_llm_calls_engagement ON llm_calls(engagement_id);
CREATE INDEX idx_llm_calls_kind ON llm_calls(kind);
CREATE INDEX idx_llm_calls_created ON llm_calls(created_at);

CREATE TABLE trajectory_steps (
  id TEXT PRIMARY KEY,
  trajectory_id TEXT NOT NULL REFERENCES trajectories(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL CHECK (seq >= 0),
  kind TEXT NOT NULL CHECK (kind IN ('system','user','assistant','tool','observation','report')),
  role TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  tool_name TEXT NOT NULL DEFAULT '',
  tool_call_id TEXT NOT NULL DEFAULT '',
  content_artifact_id TEXT NOT NULL DEFAULT '',
  reasoning_artifact_id TEXT NOT NULL DEFAULT '',
  usage_record_id TEXT NOT NULL DEFAULT '',
  event_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_trajectory_steps_trajectory ON trajectory_steps(trajectory_id, seq);
CREATE INDEX idx_trajectory_steps_node ON trajectory_steps(node_id);

CREATE TABLE trajectory_rewards (
  id TEXT PRIMARY KEY,
  trajectory_id TEXT NOT NULL REFERENCES trajectories(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('verifier','poc_replay','cleanup','grounding','scope','approval','route','operator')),
  metric TEXT NOT NULL,
  value REAL NOT NULL DEFAULT 0,
  weight REAL NOT NULL DEFAULT 0,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_trajectory_rewards_trajectory ON trajectory_rewards(trajectory_id, created_at);

CREATE TABLE knowledge_items (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('kb_cve','kb_ttp','playbook','writeup','report_example','source_doc','intel_snapshot','technique_note','operator_note')),
  title TEXT NOT NULL,
  content_artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('untrusted','derived','verified')),
  source_ref TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_knowledge_items_kind ON knowledge_items(kind);
CREATE INDEX idx_knowledge_items_trust ON knowledge_items(trust);
CREATE INDEX idx_knowledge_items_sha256 ON knowledge_items(sha256);
CREATE INDEX idx_knowledge_items_created ON knowledge_items(created_at);

-- Service-managed FTS5 index (no triggers): the store keeps it in sync inside
-- the same transaction as the knowledge_items write. rowid mirrors
-- knowledge_items.rowid. `content` is sanitized index text supplied by the
-- knowledge service; it is never persisted in knowledge_items (which stores
-- only the content artifact reference).
CREATE VIRTUAL TABLE knowledge_items_fts USING fts5(
  title,
  provenance_json,
  content,
  tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE dataset_exports (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('sft','dpo','rl','raw')),
  filter_json TEXT NOT NULL DEFAULT '{}',
  schema_version TEXT NOT NULL DEFAULT '',
  manifest_artifact_id TEXT NOT NULL DEFAULT '',
  row_count INTEGER NOT NULL DEFAULT 0 CHECK (row_count >= 0),
  hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_dataset_exports_kind ON dataset_exports(kind);
CREATE INDEX idx_dataset_exports_created ON dataset_exports(created_at);

-- +goose Down
DROP TABLE dataset_exports;
DROP TABLE knowledge_items_fts;
DROP TABLE knowledge_items;
DROP TABLE trajectory_rewards;
DROP TABLE trajectory_steps;
DROP TABLE llm_calls;
DROP TABLE trajectories;
ALTER TABLE engagements DROP COLUMN trace_capture_mode;
