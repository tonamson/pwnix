-- +goose Up
ALTER TABLE engagement_policies ADD COLUMN cloud_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN phase3_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN lab_profiles_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE cloud_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  endpoint_allowlist_json TEXT NOT NULL DEFAULT '{}',
  lab_cloud_enabled INTEGER NOT NULL DEFAULT 0 CHECK (lab_cloud_enabled IN (0,1)),
  allow_insecure_lab_endpoints INTEGER NOT NULL DEFAULT 0 CHECK (allow_insecure_lab_endpoints IN (0,1)),
  credential_ttl_seconds INTEGER NOT NULL DEFAULT 300 CHECK (credential_ttl_seconds BETWEEN 30 AND 3600),
  cloud_rate_limit_json TEXT NOT NULL DEFAULT '{"requests_per_minute":60,"burst":10,"max_concurrent":2}',
  updated_at TEXT NOT NULL
);
INSERT INTO cloud_settings (id, endpoint_allowlist_json, lab_cloud_enabled, allow_insecure_lab_endpoints, credential_ttl_seconds, cloud_rate_limit_json, updated_at)
VALUES (1, '{}', 0, 0, 300, '{"requests_per_minute":60,"burst":10,"max_concurrent":2}', '1970-01-01T00:00:00.000000000Z');

CREATE TABLE cloud_accounts (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp')),
  account_id TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  regions_json TEXT NOT NULL DEFAULT '[]',
  labels_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (engagement_id, provider, account_id)
);
CREATE INDEX idx_cloud_accounts_engagement ON cloud_accounts(engagement_id);

CREATE TABLE cloud_credentials (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  cloud_account_id TEXT NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp')),
  label TEXT NOT NULL DEFAULT '',
  credential_type TEXT NOT NULL,
  secret_encrypted BLOB NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revoked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_cloud_credentials_engagement_status ON cloud_credentials(engagement_id, status);
CREATE INDEX idx_cloud_credentials_account ON cloud_credentials(cloud_account_id);

-- +goose StatementBegin
CREATE TRIGGER cloud_credentials_provider_insert
BEFORE INSERT ON cloud_credentials
BEGIN
  SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM cloud_accounts
    WHERE id = NEW.cloud_account_id
      AND engagement_id = NEW.engagement_id
      AND provider = NEW.provider
  ) THEN RAISE(ABORT, 'cloud credential provider/account mismatch') END;
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER cloud_credentials_provider_update
BEFORE UPDATE OF cloud_account_id, engagement_id, provider ON cloud_credentials
BEGIN
  SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM cloud_accounts
    WHERE id = NEW.cloud_account_id
      AND engagement_id = NEW.engagement_id
      AND provider = NEW.provider
  ) THEN RAISE(ABORT, 'cloud credential provider/account mismatch') END;
END;
-- +goose StatementEnd

CREATE TABLE cloud_credential_uses (
  id TEXT PRIMARY KEY,
  credential_id TEXT NOT NULL REFERENCES cloud_credentials(id) ON DELETE CASCADE,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  cloud_account_id TEXT NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  tool_invocation_id TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT '',
  used_at TEXT NOT NULL
);
CREATE INDEX idx_cloud_credential_uses_credential ON cloud_credential_uses(credential_id, used_at);
CREATE INDEX idx_cloud_credential_uses_engagement ON cloud_credential_uses(engagement_id, used_at);

CREATE TABLE lab_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  allowed_lab_profiles_json TEXT NOT NULL DEFAULT '[]',
  enabled_services_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);
INSERT INTO lab_settings (id, allowed_lab_profiles_json, enabled_services_json, updated_at)
VALUES (1, '[]', '[]', '1970-01-01T00:00:00.000000000Z');

CREATE TABLE lab_services (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  service_name TEXT NOT NULL,
  image_ref TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('creating','running','stopping','stopped','failed','cleaned')),
  health TEXT NOT NULL DEFAULT 'unknown' CHECK (health IN ('unknown','healthy','unhealthy')),
  cleanup_state TEXT NOT NULL DEFAULT 'none' CHECK (cleanup_state IN ('none','requested','done','failed')),
  last_error TEXT NOT NULL DEFAULT '',
  lab_profile TEXT NOT NULL DEFAULT '',
  network_name TEXT NOT NULL DEFAULT '',
  container_id TEXT NOT NULL DEFAULT '',
  approval_id TEXT NOT NULL DEFAULT '',
  limits_json TEXT NOT NULL DEFAULT '{}',
  cleanup_spec_json TEXT NOT NULL DEFAULT '{}',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  expires_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  stopped_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_lab_services_engagement_status ON lab_services(engagement_id, status);
CREATE INDEX idx_lab_services_run ON lab_services(run_id);

CREATE TABLE lab_service_actions (
  id TEXT PRIMARY KEY,
  service_id TEXT NOT NULL REFERENCES lab_services(id) ON DELETE CASCADE,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  input_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL CHECK (status IN ('pending','running','done','failed','denied')),
  approval_id TEXT NOT NULL DEFAULT '',
  output_artifact_id TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  ended_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_lab_service_actions_service ON lab_service_actions(service_id);

CREATE TABLE lab_availability (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('runner','image')),
  name TEXT NOT NULL,
  available INTEGER NOT NULL DEFAULT 0 CHECK (available IN (0,1)),
  reason TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  UNIQUE (kind, name)
);

-- +goose Down
DROP TABLE lab_service_actions;
DROP TABLE lab_services;
DROP TABLE lab_availability;
DROP TABLE lab_settings;
DROP TABLE cloud_credential_uses;
DROP TABLE cloud_credentials;
DROP TABLE cloud_accounts;
DROP TABLE cloud_settings;
ALTER TABLE engagement_policies DROP COLUMN lab_profiles_json;
ALTER TABLE engagement_policies DROP COLUMN phase3_enabled;
ALTER TABLE engagement_policies DROP COLUMN cloud_enabled;
