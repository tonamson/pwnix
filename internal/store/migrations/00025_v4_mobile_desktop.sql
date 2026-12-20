-- +goose Up
-- V4 Task 2: Mobile, desktop, game/IAP and REA platform schema. All tables
-- are additive; no applied migration is modified. Enum values are guarded by
-- CHECK constraints and engagement-scoped rows cascade with their engagement.
-- target_evidence stores only encrypted-blob metadata, hashes, storage refs
-- and custody state; raw plaintext is never stored in the database.

CREATE TABLE rea_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  node_version TEXT NOT NULL DEFAULT '',
  image_ref TEXT NOT NULL DEFAULT '',
  image_digest TEXT NOT NULL DEFAULT '',
  npm_integrity TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unverified'
    CHECK(status IN ('unverified','verified','available','unavailable','license_gated','skipped','disabled')),
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  license_json TEXT NOT NULL DEFAULT '{}',
  verified_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_rea_providers_status ON rea_providers(status);
CREATE INDEX idx_rea_providers_name ON rea_providers(name);

CREATE TABLE app_artifacts (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  artifact_id TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  target_kind TEXT NOT NULL
    CHECK(target_kind IN ('mobile_android','mobile_ios','desktop_electron','desktop_native','game_iap')),
  filename TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0 CHECK(size_bytes >= 0),
  package_id TEXT NOT NULL DEFAULT '',
  bundle_id TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted'
    CHECK(trust IN ('untrusted','trusted','generated')),
  status TEXT NOT NULL DEFAULT 'uploaded'
    CHECK(status IN ('uploaded','validated','rejected','quarantined')),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(engagement_id, sha256)
);
CREATE INDEX idx_app_artifacts_engagement ON app_artifacts(engagement_id);
CREATE INDEX idx_app_artifacts_status ON app_artifacts(status);
CREATE INDEX idx_app_artifacts_artifact ON app_artifacts(artifact_id);

CREATE TABLE rea_analyses (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  artifact_id TEXT NOT NULL REFERENCES app_artifacts(id) ON DELETE CASCADE,
  provider_id TEXT REFERENCES rea_providers(id) ON DELETE SET NULL,
  target_kind TEXT NOT NULL
    CHECK(target_kind IN ('mobile_android','mobile_ios','desktop_electron','desktop_native','game_iap')),
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK(status IN ('queued','running','completed','failed','skipped')),
  request_json TEXT NOT NULL DEFAULT '{}',
  evidence_artifact_id TEXT NOT NULL DEFAULT '',
  coverage_json TEXT NOT NULL DEFAULT '{}',
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  limitations_json TEXT NOT NULL DEFAULT '[]',
  error_code TEXT NOT NULL DEFAULT '',
  error_detail TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  completed_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_rea_analyses_engagement_created ON rea_analyses(engagement_id, created_at);
CREATE INDEX idx_rea_analyses_status ON rea_analyses(status);
CREATE INDEX idx_rea_analyses_artifact ON rea_analyses(artifact_id);

CREATE TABLE mobile_devices (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  platform TEXT NOT NULL,
  profile TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  adb_serial TEXT NOT NULL DEFAULT '',
  device_udid TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'authorized'
    CHECK(status IN ('pending','authorized','active','offline','revoked','unavailable')),
  authorized_by TEXT NOT NULL,
  authorization_note TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_mobile_devices_engagement ON mobile_devices(engagement_id);
CREATE INDEX idx_mobile_devices_status ON mobile_devices(status);

CREATE TABLE platform_targets (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  target_kind TEXT NOT NULL
    CHECK(target_kind IN ('mobile_android','mobile_ios','desktop_electron','desktop_native','game_iap')),
  name TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  package_id TEXT NOT NULL DEFAULT '',
  artifact_id TEXT REFERENCES app_artifacts(id) ON DELETE SET NULL,
  device_id TEXT REFERENCES mobile_devices(id) ON DELETE SET NULL,
  authorization_note TEXT NOT NULL,
  authorized_by TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'authorized'
    CHECK(status IN ('pending','authorized','active','disabled','archived')),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(engagement_id, name)
);
CREATE INDEX idx_platform_targets_engagement_kind ON platform_targets(engagement_id, target_kind);
CREATE INDEX idx_platform_targets_status ON platform_targets(status);

CREATE TABLE mobile_app_authorizations (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  artifact_id TEXT NOT NULL REFERENCES app_artifacts(id) ON DELETE CASCADE,
  platform TEXT NOT NULL,
  package_id TEXT NOT NULL DEFAULT '',
  bundle_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK(status IN ('active','revoked','expired')),
  authorized_by TEXT NOT NULL,
  authorization_note TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_mobile_app_authorizations_engagement ON mobile_app_authorizations(engagement_id);
CREATE INDEX idx_mobile_app_authorizations_artifact ON mobile_app_authorizations(artifact_id);

CREATE TABLE capability_registry (
  name TEXT PRIMARY KEY,
  status TEXT NOT NULL
    CHECK(status IN ('available','unavailable','license_gated','unverified','skipped')),
  reason TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  probe_hash TEXT NOT NULL DEFAULT '',
  verified_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_capability_registry_status ON capability_registry(status);

CREATE TABLE tool_profiles (
  name TEXT PRIMARY KEY,
  target_kind TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  image_ref TEXT NOT NULL DEFAULT '',
  image_digest TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'declared'
    CHECK(status IN ('declared','pulling','verified','available','unavailable','license_gated','skipped')),
  requirements_json TEXT NOT NULL DEFAULT '{}',
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  verified_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_tool_profiles_status ON tool_profiles(status);
CREATE INDEX idx_tool_profiles_kind_status ON tool_profiles(kind, status);

CREATE TABLE mitm_sessions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  target_id TEXT REFERENCES platform_targets(id) ON DELETE SET NULL,
  app_artifact_id TEXT REFERENCES app_artifacts(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'starting'
    CHECK(status IN ('starting','running','stopping','stopped','failed')),
  profile TEXT NOT NULL DEFAULT '',
  ca_ref TEXT NOT NULL DEFAULT '',
  capture_artifact_id TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
  error_code TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_mitm_sessions_engagement_status ON mitm_sessions(engagement_id, status);
CREATE INDEX idx_mitm_sessions_target ON mitm_sessions(target_id);

CREATE TABLE iap_fixtures (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'created'
    CHECK(status IN ('created','ready','running','reset','stopped','failed')),
  seed_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_iap_fixtures_engagement ON iap_fixtures(engagement_id);
CREATE INDEX idx_iap_fixtures_status ON iap_fixtures(status);

CREATE TABLE iap_skus (
  id TEXT PRIMARY KEY,
  fixture_id TEXT NOT NULL REFERENCES iap_fixtures(id) ON DELETE CASCADE,
  sku TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('consumable','non_consumable','subscription')),
  price_cents INTEGER NOT NULL CHECK(price_cents >= 0),
  currency TEXT NOT NULL CHECK(length(currency) = 3),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(fixture_id, sku)
);
CREATE INDEX idx_iap_skus_fixture ON iap_skus(fixture_id);

CREATE TABLE iap_orders (
  id TEXT PRIMARY KEY,
  fixture_id TEXT NOT NULL REFERENCES iap_fixtures(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL,
  sku TEXT NOT NULL,
  quantity INTEGER NOT NULL,
  total_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('created','pending','paid','completed','granted','replayed','failed','refunded','cancelled')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_iap_orders_fixture_account ON iap_orders(fixture_id, account_id);
CREATE INDEX idx_iap_orders_status ON iap_orders(status);

CREATE TABLE iap_receipts (
  id TEXT PRIMARY KEY,
  fixture_id TEXT NOT NULL REFERENCES iap_fixtures(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL,
  sku TEXT NOT NULL,
  receipt_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'issued'
    CHECK(status IN ('issued','consumed','replayed','rejected','invalid','revoked')),
  issued_at TEXT NOT NULL,
  consumed_at TEXT NOT NULL DEFAULT '',
  UNIQUE(fixture_id, receipt_hash)
);
CREATE INDEX idx_iap_receipts_fixture ON iap_receipts(fixture_id);
CREATE INDEX idx_iap_receipts_status ON iap_receipts(status);

CREATE TABLE iap_ledger_entries (
  id TEXT PRIMARY KEY,
  fixture_id TEXT NOT NULL REFERENCES iap_fixtures(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL,
  currency TEXT NOT NULL CHECK(length(currency) = 3),
  delta INTEGER NOT NULL,
  balance_after INTEGER NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_iap_ledger_fixture_account ON iap_ledger_entries(fixture_id, account_id, created_at);
CREATE INDEX idx_iap_ledger_fixture_created ON iap_ledger_entries(fixture_id, created_at);

-- SecretClassOperator is intentionally excluded at the DB layer as well as in
-- domain validation: operator secrets are never target evidence.
CREATE TABLE target_evidence (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
  artifact_id TEXT NOT NULL DEFAULT '',
  secret_class TEXT NOT NULL CHECK(secret_class IN ('target_evidence','lab_seed')),
  kind TEXT NOT NULL CHECK(kind IN (
    'private_key','seed_phrase','keystore','flag','db_dump','source_dump','env_dump',
    'session_token','auth_token','private_message','user_data','crypto_balance',
    'tx_proof','receipt','ledger_state','other')),
  encoding TEXT NOT NULL DEFAULT 'raw',
  plaintext_sha256 TEXT NOT NULL,
  ciphertext_sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0 CHECK(size_bytes >= 0),
  storage_ref TEXT NOT NULL DEFAULT '',
  key_version TEXT NOT NULL DEFAULT '',
  capture_source TEXT NOT NULL DEFAULT '',
  custody_status TEXT NOT NULL DEFAULT 'captured'
    CHECK(custody_status IN ('captured','verified','report_included','retained','purged')),
  access_policy TEXT NOT NULL DEFAULT 'masked',
  exempt INTEGER NOT NULL DEFAULT 0 CHECK(exempt IN (0,1)),
  retention_until TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK(secret_class <> 'lab_seed' OR (exempt = 0 AND access_policy = 'masked'))
);
CREATE INDEX idx_target_evidence_engagement_custody ON target_evidence(engagement_id, custody_status);
CREATE INDEX idx_target_evidence_engagement_kind ON target_evidence(engagement_id, kind);
CREATE INDEX idx_target_evidence_plaintext_sha ON target_evidence(plaintext_sha256);

CREATE TABLE evidence_access_log (
  id TEXT PRIMARY KEY,
  evidence_id TEXT NOT NULL REFERENCES target_evidence(id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('capture','read','raw_read','verify','report_include','retain','export','copy','download','purge','reveal')),
  request_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_evidence_access_log_evidence ON evidence_access_log(evidence_id, created_at);

CREATE TABLE impact_proofs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  goal TEXT NOT NULL CHECK(goal IN (
    'payment_or_entitlement_abuse','currency_or_item_minting','player_data_breach',
    'admin_backoffice_takeover','server_rce','source_db_env_exfil','ato_user',
    'ato_admin','privilege_escalation')),
  kind TEXT NOT NULL,
  target_ref TEXT NOT NULL DEFAULT '',
  before_json TEXT NOT NULL,
  after_json TEXT NOT NULL,
  proof_sha256 TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  exploit_actor TEXT NOT NULL DEFAULT '',
  verified_by TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK(status IN ('draft','verified','rejected')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_impact_proofs_engagement_goal ON impact_proofs(engagement_id, goal);
CREATE INDEX idx_impact_proofs_engagement_status ON impact_proofs(engagement_id, status);

-- +goose Down
DROP INDEX IF EXISTS idx_impact_proofs_engagement_status;
DROP INDEX IF EXISTS idx_impact_proofs_engagement_goal;
DROP TABLE IF EXISTS impact_proofs;

DROP INDEX IF EXISTS idx_evidence_access_log_evidence;
DROP TABLE IF EXISTS evidence_access_log;

DROP INDEX IF EXISTS idx_target_evidence_plaintext_sha;
DROP INDEX IF EXISTS idx_target_evidence_engagement_kind;
DROP INDEX IF EXISTS idx_target_evidence_engagement_custody;
DROP TABLE IF EXISTS target_evidence;

DROP INDEX IF EXISTS idx_iap_ledger_fixture_created;
DROP INDEX IF EXISTS idx_iap_ledger_fixture_account;
DROP TABLE IF EXISTS iap_ledger_entries;

DROP INDEX IF EXISTS idx_iap_receipts_status;
DROP INDEX IF EXISTS idx_iap_receipts_fixture;
DROP TABLE IF EXISTS iap_receipts;

DROP INDEX IF EXISTS idx_iap_orders_status;
DROP INDEX IF EXISTS idx_iap_orders_fixture_account;
DROP TABLE IF EXISTS iap_orders;

DROP INDEX IF EXISTS idx_iap_skus_fixture;
DROP TABLE IF EXISTS iap_skus;

DROP INDEX IF EXISTS idx_iap_fixtures_status;
DROP INDEX IF EXISTS idx_iap_fixtures_engagement;
DROP TABLE IF EXISTS iap_fixtures;

DROP INDEX IF EXISTS idx_mitm_sessions_target;
DROP INDEX IF EXISTS idx_mitm_sessions_engagement_status;
DROP TABLE IF EXISTS mitm_sessions;

DROP INDEX IF EXISTS idx_tool_profiles_kind_status;
DROP INDEX IF EXISTS idx_tool_profiles_status;
DROP TABLE IF EXISTS tool_profiles;

DROP INDEX IF EXISTS idx_capability_registry_status;
DROP TABLE IF EXISTS capability_registry;

DROP INDEX IF EXISTS idx_mobile_app_authorizations_artifact;
DROP INDEX IF EXISTS idx_mobile_app_authorizations_engagement;
DROP TABLE IF EXISTS mobile_app_authorizations;

DROP INDEX IF EXISTS idx_platform_targets_status;
DROP INDEX IF EXISTS idx_platform_targets_engagement_kind;
DROP TABLE IF EXISTS platform_targets;

DROP INDEX IF EXISTS idx_mobile_devices_status;
DROP INDEX IF EXISTS idx_mobile_devices_engagement;
DROP TABLE IF EXISTS mobile_devices;

DROP INDEX IF EXISTS idx_rea_analyses_artifact;
DROP INDEX IF EXISTS idx_rea_analyses_status;
DROP INDEX IF EXISTS idx_rea_analyses_engagement_created;
DROP TABLE IF EXISTS rea_analyses;

DROP INDEX IF EXISTS idx_app_artifacts_artifact;
DROP INDEX IF EXISTS idx_app_artifacts_status;
DROP INDEX IF EXISTS idx_app_artifacts_engagement;
DROP TABLE IF EXISTS app_artifacts;

DROP INDEX IF EXISTS idx_rea_providers_name;
DROP INDEX IF EXISTS idx_rea_providers_status;
DROP TABLE IF EXISTS rea_providers;
