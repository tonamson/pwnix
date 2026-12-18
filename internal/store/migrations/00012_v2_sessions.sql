-- +goose Up
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL CHECK (provider IN ('dind','qemu','cloud')),
  kind TEXT NOT NULL CHECK (kind IN ('shell','service','c2','pivot','vm','cloud_runner')),
  status TEXT NOT NULL CHECK (status IN ('creating','running','stopped','failed','cleaned')),
  network_id TEXT NOT NULL DEFAULT '',
  segment_id TEXT NOT NULL DEFAULT '',
  image_ref TEXT NOT NULL,
  container_id TEXT NOT NULL DEFAULT '',
  vm_id TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL DEFAULT '',
  cleanup_spec_json TEXT NOT NULL DEFAULT '{}',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  logs_artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  stopped_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_sessions_engagement ON sessions(engagement_id);
CREATE INDEX idx_sessions_run ON sessions(run_id);

CREATE TABLE session_actions (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  approval_id TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  input_json TEXT NOT NULL DEFAULT '{}',
  output_artifact_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK (status IN ('pending','running','done','failed','denied')),
  error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_session_actions_session ON session_actions(session_id);
CREATE INDEX idx_session_actions_run ON session_actions(run_id);

-- +goose Down
DROP TABLE session_actions;
DROP TABLE sessions;
