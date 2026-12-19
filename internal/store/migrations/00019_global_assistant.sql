-- +goose Up
-- GA: global site AI assistant threads, messages and confirmation-gated
-- action proposals. Actions never execute from the engine; status and
-- payload_hash are the operator-confirm boundary.

CREATE TABLE assistant_threads (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL DEFAULT '',
  context_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_assistant_threads_updated ON assistant_threads(updated_at DESC, id DESC);

CREATE TABLE assistant_messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES assistant_threads(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('operator','assistant')),
  content_json TEXT NOT NULL DEFAULT '{}',
  context_json TEXT NOT NULL DEFAULT '{}',
  usage_record_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_assistant_messages_thread_created ON assistant_messages(thread_id, created_at, id);

CREATE TABLE assistant_actions (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES assistant_threads(id) ON DELETE CASCADE,
  request_message_id TEXT NOT NULL,
  reply_message_id TEXT NOT NULL DEFAULT '',
  context_json TEXT NOT NULL DEFAULT '{}',
  action_type TEXT NOT NULL,
  target_key TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','executing','succeeded','failed','rejected','expired','superseded')),
  payload_json TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  result_json TEXT NOT NULL DEFAULT '{}',
  error_code TEXT NOT NULL DEFAULT '',
  error_message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  confirmed_at TEXT NOT NULL DEFAULT '',
  confirmed_by TEXT NOT NULL DEFAULT '',
  executed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_assistant_actions_thread_created ON assistant_actions(thread_id, created_at, id);
CREATE INDEX idx_assistant_actions_pending ON assistant_actions(status, expires_at);
CREATE INDEX idx_assistant_actions_target ON assistant_actions(thread_id, action_type, target_key, status);
CREATE UNIQUE INDEX idx_assistant_actions_pending_unique ON assistant_actions(thread_id, action_type, payload_hash) WHERE status='pending';

-- +goose Down
DROP INDEX IF EXISTS idx_assistant_actions_pending_unique;
DROP INDEX IF EXISTS idx_assistant_actions_target;
DROP INDEX IF EXISTS idx_assistant_actions_pending;
DROP INDEX IF EXISTS idx_assistant_actions_thread_created;
DROP INDEX IF EXISTS idx_assistant_messages_thread_created;
DROP INDEX IF EXISTS idx_assistant_threads_updated;
DROP TABLE IF EXISTS assistant_actions;
DROP TABLE IF EXISTS assistant_messages;
DROP TABLE IF EXISTS assistant_threads;
