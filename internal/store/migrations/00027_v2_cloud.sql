-- +goose NO TRANSACTION
-- V2 U3: cloud resources, cloud account scopes, legacy cloud migration marker,
-- per-segment rtnet policies and legacy lab-service migration markers. This
-- migration also extends the credentials kind CHECK with the canonical U3
-- "cloud" credential kind while preserving all existing rows and foreign keys.
-- +goose Up
PRAGMA foreign_keys=OFF;
PRAGMA legacy_alter_table=ON;
BEGIN;
ALTER TABLE credentials RENAME TO credentials_u3_old;
CREATE TABLE credentials (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('password','ntlm_hash','aes_key','kerberos_tgt','kerberos_tgs','ccache','keytab','certificate','ssh_key','api_token','cloud_access_key','cloud_session_token','cloud')),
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
INSERT INTO credentials (id, engagement_id, kind, principal, domain, target, secret_encrypted, metadata_json, provenance_invocation_id, provenance_artifact_id, source_host, confidence, valid_until, status, created_at, updated_at)
SELECT id, engagement_id, kind, principal, domain, target, secret_encrypted, metadata_json, provenance_invocation_id, provenance_artifact_id, source_host, confidence, valid_until, status, created_at, updated_at
FROM credentials_u3_old;
DROP TABLE credentials_u3_old;
CREATE INDEX idx_credentials_engagement ON credentials(engagement_id);
CREATE INDEX idx_credentials_engagement_status ON credentials(engagement_id, status);

CREATE TABLE cloud_resources (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL,
  account TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL,
  arn TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'discovered',
  cleanup_action_id TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(engagement_id, provider, account, resource_id)
);
CREATE INDEX idx_cloud_resources_engagement ON cloud_resources(engagement_id);
CREATE INDEX idx_cloud_resources_run ON cloud_resources(run_id);
CREATE INDEX idx_cloud_resources_status ON cloud_resources(status);

CREATE TABLE cloud_account_scopes (
  credential_ref TEXT PRIMARY KEY REFERENCES credentials(id) ON DELETE CASCADE,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  account_id TEXT NOT NULL,
  regions_json TEXT NOT NULL DEFAULT '[]',
  projects_json TEXT NOT NULL DEFAULT '[]',
  scopes_json TEXT NOT NULL DEFAULT '[]',
  read_only INTEGER NOT NULL DEFAULT 1,
  legacy_cloud_account_id TEXT NOT NULL DEFAULT '',
  legacy_cloud_credential_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(engagement_id, provider, account_id, credential_ref)
);
CREATE INDEX idx_cloud_account_scopes_engagement ON cloud_account_scopes(engagement_id);

CREATE TABLE cloud_legacy_migration (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  migrated_at TEXT NOT NULL,
  migrated_accounts INTEGER NOT NULL DEFAULT 0,
  migrated_credentials INTEGER NOT NULL DEFAULT 0,
  migrated_uses INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE rtnet_segment_policies (
  engagement_id TEXT NOT NULL,
  segment_id TEXT NOT NULL,
  policy_key TEXT NOT NULL,
  policy_json TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (engagement_id, segment_id),
  UNIQUE (policy_key)
);

CREATE TABLE lab_service_migrations (
  legacy_service_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT 'mapped',
  migrated_at TEXT NOT NULL
);
COMMIT;
PRAGMA legacy_alter_table=OFF;
PRAGMA foreign_keys=ON;

-- +goose Down
PRAGMA foreign_keys=OFF;
BEGIN;
DROP TABLE lab_service_migrations;
DROP TABLE rtnet_segment_policies;
DROP TABLE cloud_legacy_migration;
DROP INDEX IF EXISTS idx_cloud_account_scopes_engagement;
DROP TABLE cloud_account_scopes;
DROP INDEX IF EXISTS idx_cloud_resources_status;
DROP INDEX IF EXISTS idx_cloud_resources_run;
DROP INDEX IF EXISTS idx_cloud_resources_engagement;
DROP TABLE cloud_resources;
COMMIT;
PRAGMA foreign_keys=ON;
