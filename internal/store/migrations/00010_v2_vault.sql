-- +goose Up
CREATE TABLE credentials (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('password','ntlm_hash','aes_key','kerberos_tgt','kerberos_tgs','ccache','keytab','certificate','ssh_key','api_token','cloud_access_key','cloud_session_token')),
  principal TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  secret_encrypted BLOB NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  provenance_invocation_id TEXT NOT NULL DEFAULT '',
  provenance_artifact_id TEXT NOT NULL DEFAULT '',
  source_host TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
  valid_until TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired','revoked')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_credentials_engagement ON credentials(engagement_id);
CREATE INDEX idx_credentials_engagement_status ON credentials(engagement_id, status);

CREATE TABLE loot_items (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  title TEXT NOT NULL CHECK (title <> ''),
  asset_id TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  provenance_invocation_id TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  secret_kind TEXT NOT NULL DEFAULT '',
  secret_encrypted BLOB NOT NULL DEFAULT x'',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_loot_items_engagement ON loot_items(engagement_id);

CREATE TABLE secret_uses (
  id TEXT PRIMARY KEY,
  credential_id TEXT NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  invocation_id TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT '',
  used_at TEXT NOT NULL
);
CREATE INDEX idx_secret_uses_credential ON secret_uses(credential_id, used_at);
CREATE INDEX idx_secret_uses_engagement ON secret_uses(engagement_id, used_at);

-- +goose Down
DROP TABLE secret_uses;
DROP TABLE loot_items;
DROP TABLE credentials;
