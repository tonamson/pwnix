-- +goose Up
CREATE TABLE runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  goal TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL DEFAULT 'api',
  status TEXT NOT NULL DEFAULT 'queued',
  pause_requested INTEGER NOT NULL DEFAULT 0,
  stop_requested INTEGER NOT NULL DEFAULT 0,
  checkpoint_id TEXT NOT NULL DEFAULT '',
  budget_tokens INTEGER NOT NULL DEFAULT 0,
  model_routing TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_runs_engagement_created ON runs(engagement_id, created_at);

CREATE TABLE nodes (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  agent_role TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  title TEXT NOT NULL DEFAULT '',
  input_json TEXT NOT NULL DEFAULT '{}',
  output_json TEXT NOT NULL DEFAULT '{}',
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_nodes_run_status ON nodes(run_id, status);

CREATE TABLE node_edges (
  from_node TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  to_node TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  PRIMARY KEY (from_node, to_node, kind)
);

CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL
);
CREATE INDEX idx_events_run_seq ON events(run_id, seq);

CREATE TABLE supervisor_threads (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  title TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_supervisor_threads_engagement ON supervisor_threads(engagement_id);

CREATE TABLE supervisor_messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES supervisor_threads(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  content_json TEXT NOT NULL DEFAULT '{}',
  agent_run_id TEXT NOT NULL DEFAULT '',
  usage_record_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_supervisor_messages_thread_created ON supervisor_messages(thread_id, created_at, id);

CREATE TABLE agent_threads (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL,
  taint INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (run_id, node_id)
);

CREATE TABLE agent_messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES agent_threads(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  content_json TEXT NOT NULL DEFAULT '{}',
  usage_record_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_agent_messages_thread_created ON agent_messages(thread_id, created_at, id);

CREATE TABLE case_items (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  trust TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  title TEXT NOT NULL DEFAULT '',
  content_json TEXT NOT NULL DEFAULT '{}',
  provenance_agent TEXT NOT NULL DEFAULT '',
  provenance_node TEXT NOT NULL DEFAULT '',
  provenance_source TEXT NOT NULL DEFAULT '',
  artifact_refs_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_case_items_run ON case_items(run_id);

CREATE TABLE checkpoints (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  state_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_checkpoints_run_seq ON checkpoints(run_id, seq);

CREATE TABLE graph_snapshots (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  label TEXT NOT NULL,
  nodes_json TEXT NOT NULL,
  edges_json TEXT NOT NULL,
  artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_graph_snapshots_run_seq ON graph_snapshots(run_id, seq);

-- +goose Down
DROP TABLE graph_snapshots;
DROP TABLE checkpoints;
DROP TABLE case_items;
DROP TABLE agent_messages;
DROP TABLE agent_threads;
DROP TABLE supervisor_messages;
DROP TABLE supervisor_threads;
DROP TABLE events;
DROP TABLE node_edges;
DROP TABLE nodes;
DROP TABLE runs;
