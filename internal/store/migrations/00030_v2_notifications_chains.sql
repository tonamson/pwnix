-- +goose Up
-- V2 U8 Task 1: notification channels/deliveries and finding chains/steps.
-- Artifact refs for U6 retention/backup/restore/security scan:
-- notification_channels.bot_token_encrypted,
-- notification_deliveries.message_sha256/last_error,
-- finding_chains.verification_artifact_id/verification_record_json,
-- finding_chain_steps.evidence_ref_json.

CREATE TABLE notification_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'telegram' CHECK (kind IN ('telegram')),
  bot_token_encrypted BLOB NOT NULL,
  chat_ids_json TEXT NOT NULL DEFAULT '[]',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  min_severity TEXT NOT NULL DEFAULT 'low' CHECK (min_severity IN ('info','low','medium','high','critical')),
  notify_on_json TEXT NOT NULL DEFAULT '["new_finding","finding_verified","chain_created","chain_upgraded"]',
  engagement_filter_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_notification_channels_enabled ON notification_channels(enabled);
CREATE INDEX idx_notification_channels_created ON notification_channels(created_at, id);

CREATE TABLE notification_deliveries (
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  dedupe_key TEXT NOT NULL,
  event_kind TEXT NOT NULL DEFAULT '',
  finding_id TEXT NOT NULL DEFAULT '',
  chain_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  chat_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','retrying','sent','failed','skipped')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error TEXT NOT NULL DEFAULT '',
  message_sha256 TEXT NOT NULL DEFAULT '',
  sent_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(channel_id, dedupe_key)
);
CREATE INDEX idx_notification_deliveries_channel_created ON notification_deliveries(channel_id, created_at, id);
CREATE INDEX idx_notification_deliveries_status ON notification_deliveries(status);
CREATE INDEX idx_notification_deliveries_dedupe_key ON notification_deliveries(dedupe_key);

CREATE TABLE finding_chains (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate','verified','rejected')),
  chain_severity TEXT NOT NULL DEFAULT 'low' CHECK (chain_severity IN ('info','low','medium','high','critical')),
  proposed_severity TEXT NOT NULL DEFAULT '' CHECK (proposed_severity IN ('','info','low','medium','high','critical')),
  summary TEXT NOT NULL DEFAULT '',
  prerequisites_json TEXT NOT NULL DEFAULT '[]',
  steps_json TEXT NOT NULL DEFAULT '[]',
  impact TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  verification_record_json TEXT NOT NULL DEFAULT '{}',
  verification_artifact_id TEXT NOT NULL DEFAULT '',
  approval_id TEXT NOT NULL DEFAULT '',
  provenance_agent TEXT NOT NULL DEFAULT '',
  provenance_node TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_finding_chains_engagement_created ON finding_chains(engagement_id, created_at, id);
CREATE INDEX idx_finding_chains_run_created ON finding_chains(run_id, created_at, id);
CREATE INDEX idx_finding_chains_status ON finding_chains(status);
CREATE INDEX idx_finding_chains_engagement_status ON finding_chains(engagement_id, status);

CREATE TABLE finding_chain_steps (
  id TEXT PRIMARY KEY,
  chain_id TEXT NOT NULL REFERENCES finding_chains(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL CHECK (seq > 0),
  finding_id TEXT NOT NULL,
  step_role TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  evidence_ref_json TEXT NOT NULL DEFAULT '[]',
  UNIQUE(chain_id, seq)
);
CREATE INDEX idx_finding_chain_steps_chain_seq ON finding_chain_steps(chain_id, seq);
CREATE INDEX idx_finding_chain_steps_finding ON finding_chain_steps(finding_id);

-- +goose Down
DROP INDEX IF EXISTS idx_finding_chain_steps_finding;
DROP INDEX IF EXISTS idx_finding_chain_steps_chain_seq;
DROP TABLE IF EXISTS finding_chain_steps;
DROP INDEX IF EXISTS idx_finding_chains_engagement_status;
DROP INDEX IF EXISTS idx_finding_chains_status;
DROP INDEX IF EXISTS idx_finding_chains_run_created;
DROP INDEX IF EXISTS idx_finding_chains_engagement_created;
DROP TABLE IF EXISTS finding_chains;
DROP INDEX IF EXISTS idx_notification_deliveries_dedupe_key;
DROP INDEX IF EXISTS idx_notification_deliveries_status;
DROP INDEX IF EXISTS idx_notification_deliveries_channel_created;
DROP TABLE IF EXISTS notification_deliveries;
DROP INDEX IF EXISTS idx_notification_channels_created;
DROP INDEX IF EXISTS idx_notification_channels_enabled;
DROP TABLE IF EXISTS notification_channels;
