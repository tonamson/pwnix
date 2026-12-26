-- +goose Up
CREATE TABLE tor_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0,
  socks_port INTEGER NOT NULL DEFAULT 9050 CHECK (socks_port BETWEEN 1024 AND 65535),
  dns_port INTEGER NOT NULL DEFAULT 5353 CHECK (dns_port BETWEEN 1024 AND 65535),
  control_port INTEGER NOT NULL DEFAULT 9051 CHECK (control_port BETWEEN 1024 AND 65535),
  control_enabled INTEGER NOT NULL DEFAULT 1,
  control_password_encrypted BLOB NOT NULL DEFAULT x'',
  bridge_transport TEXT NOT NULL DEFAULT '' CHECK (bridge_transport IN ('','obfs4')),
  bridges_encrypted BLOB NOT NULL DEFAULT x'',
  bootstrap_timeout_seconds INTEGER NOT NULL DEFAULT 120 CHECK (bootstrap_timeout_seconds BETWEEN 30 AND 600),
  max_retry_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_retry_attempts BETWEEN 1 AND 8),
  retry_base_ms INTEGER NOT NULL DEFAULT 2000 CHECK (retry_base_ms BETWEEN 250 AND 60000),
  retry_max_ms INTEGER NOT NULL DEFAULT 60000 CHECK (retry_max_ms BETWEEN 1000 AND 300000),
  rotation_strategy TEXT NOT NULL DEFAULT 'socks_credentials' CHECK (rotation_strategy IN ('socks_credentials','control_newnym')),
  request_timeout_seconds INTEGER NOT NULL DEFAULT 60 CHECK (request_timeout_seconds BETWEEN 5 AND 300),
  oast_mode TEXT NOT NULL DEFAULT 'disabled' CHECK (oast_mode IN ('disabled','onion_only')),
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);
INSERT INTO tor_settings (id, updated_at) VALUES (1, '1970-01-01T00:00:00.000000000Z');

CREATE TABLE tor_profiles (
  engagement_id TEXT PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 0,
  socks_username TEXT NOT NULL DEFAULT '',
  socks_password_encrypted BLOB NOT NULL DEFAULT x'',
  circuit_generation INTEGER NOT NULL DEFAULT 0,
  exit_fingerprint_hash TEXT NOT NULL DEFAULT '',
  last_bootstrap_percent INTEGER NOT NULL DEFAULT 0,
  last_proof_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE partner_engagements (
  engagement_id TEXT PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE,
  partner_name TEXT NOT NULL CHECK (partner_name <> ''),
  target_kind TEXT NOT NULL CHECK (target_kind IN ('honeypot','web','ad','saas','k8s')),
  authorization_record_artifact_id TEXT NOT NULL DEFAULT '',
  partner_contact TEXT NOT NULL DEFAULT '',
  blue_team_telemetry TEXT NOT NULL DEFAULT 'not_available' CHECK (blue_team_telemetry IN ('available','not_available','on_request')),
  egress_mode TEXT NOT NULL DEFAULT 'tor_only' CHECK (egress_mode IN ('tor_only','tor_or_jump')),
  jump_host_endpoint TEXT NOT NULL DEFAULT '',
  jump_host_credential_ref TEXT NOT NULL DEFAULT '',
  source_max_total_bytes INTEGER NOT NULL DEFAULT 268435456 CHECK (source_max_total_bytes BETWEEN 1048576 AND 2147483648),
  source_chunk_bytes INTEGER NOT NULL DEFAULT 8388608 CHECK (source_chunk_bytes BETWEEN 1048576 AND 33554432),
  source_max_files INTEGER NOT NULL DEFAULT 50000 CHECK (source_max_files BETWEEN 1 AND 200000),
  retention_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 365),
  flag_fingerprint_salt BLOB NOT NULL CHECK (length(flag_fingerprint_salt) = 32),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE partner_targets (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES partner_engagements(engagement_id) ON DELETE CASCADE,
  label TEXT NOT NULL CHECK (label <> ''),
  kind TEXT NOT NULL CHECK (kind IN ('url','host','ip','cidr','k8s_cluster','saas_tenant')),
  endpoint TEXT NOT NULL CHECK (endpoint <> ''),
  port INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
  protocol TEXT NOT NULL DEFAULT 'tcp' CHECK (protocol = 'tcp'),
  fingerprint_kind TEXT NOT NULL DEFAULT '' CHECK (fingerprint_kind IN ('','protocol_banner_sha256')),
  expected_fingerprint TEXT NOT NULL DEFAULT '' CHECK (expected_fingerprint = '' OR (length(expected_fingerprint)=64 AND expected_fingerprint NOT GLOB '*[^0-9a-f]*')),
  scope_rule_id TEXT NOT NULL DEFAULT '',
  credential_ref TEXT NOT NULL DEFAULT '',
  platform_target_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE (engagement_id, label),
  CHECK ((fingerprint_kind = '' AND expected_fingerprint = '') OR (fingerprint_kind = 'protocol_banner_sha256' AND expected_fingerprint <> ''))
);
CREATE INDEX idx_partner_targets_engagement ON partner_targets(engagement_id);

CREATE TABLE partner_operations (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES partner_engagements(engagement_id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK (kind IN ('recon','collection','source_capture','impact','validation')),
  plane TEXT NOT NULL DEFAULT 'tor' CHECK (plane IN ('tor','jump')),
  jump_session_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','preflight','awaiting_approval','running','completed','failed','stopped')),
  failure_reason TEXT NOT NULL DEFAULT '',
  anonymity_proof_id TEXT NOT NULL DEFAULT '',
  impact_dossier_artifact_id TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_partner_operations_engagement ON partner_operations(engagement_id);
CREATE INDEX idx_partner_operations_run ON partner_operations(run_id);

CREATE TABLE anonymity_proofs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  operation_id TEXT NOT NULL DEFAULT '',
  circuit_generation INTEGER NOT NULL DEFAULT 0,
  exit_fingerprint_hash TEXT NOT NULL DEFAULT '',
  socks_credential_hash TEXT NOT NULL DEFAULT '',
  leak_checks_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL CHECK (status IN ('passed','failed','inconclusive')),
  partner_confirmed INTEGER NOT NULL DEFAULT 0,
  partner_confirmation_artifact_id TEXT NOT NULL DEFAULT '',
  partner_confirmed_by TEXT NOT NULL DEFAULT '',
  partner_confirmed_at TEXT NOT NULL DEFAULT '',
  evidence_artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_anonymity_proofs_engagement ON anonymity_proofs(engagement_id);
CREATE INDEX idx_anonymity_proofs_operation ON anonymity_proofs(operation_id);

CREATE TABLE partner_collections (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  operation_id TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL CHECK (category IN ('credentials','tokens','configs','crypto_wallet_files','private_keys','source_code','databases','documents','other')),
  artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
  sample_artifact_id TEXT NOT NULL DEFAULT '',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  custody_json TEXT NOT NULL DEFAULT '[]',
  custody_status TEXT NOT NULL DEFAULT 'collected' CHECK (custody_status IN ('collected','operator_custody','transferred','returned','destroyed','retained')),
  retention_until TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_partner_collections_engagement ON partner_collections(engagement_id);

CREATE TABLE partner_flags (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  operation_id TEXT NOT NULL DEFAULT '',
  collection_id TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL CHECK (label <> ''),
  path TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL CHECK (format IN ('pem_private_key','openssl_private_key','ethereum_keystore','solana_keypair','bitcoin_wallet','bip39_seed','env_secret','jwt','cloud_key','generic_token','ctf_flag','other')),
  size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
  sha256 TEXT NOT NULL,
  wallet_address TEXT NOT NULL DEFAULT '',
  chain TEXT NOT NULL DEFAULT '',
  key_type TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  raw_value TEXT NOT NULL DEFAULT '',
  raw_encoding TEXT NOT NULL DEFAULT 'utf8' CHECK (raw_encoding IN ('utf8','base64','hex')),
  captured INTEGER NOT NULL DEFAULT 0,
  storage_ref TEXT NOT NULL DEFAULT '',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  captured_at TEXT NOT NULL DEFAULT '',
  purged_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_partner_flags_engagement ON partner_flags(engagement_id);
CREATE INDEX idx_partner_flags_operation ON partner_flags(operation_id);

-- V5 owns crypto_asset_transfers and its indexes/custody/evidence links;
-- M11 adds no duplicate partner transfer table. M11 partner_operations store
-- only V5 transfer/evidence IDs in operation/dossier metadata for provenance.

CREATE TABLE partner_notifications (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  operation_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK (kind IN ('tor_outage','incident','source_license')),
  severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','acknowledged')),
  summary TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  acknowledged_at TEXT NOT NULL DEFAULT '',
  acknowledged_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_partner_notifications_engagement ON partner_notifications(engagement_id);

CREATE TABLE blue_team_detections (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  operation_id TEXT NOT NULL DEFAULT '',
  action_ref TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('detected','missed','unknown')),
  time_to_detect_seconds INTEGER NOT NULL DEFAULT 0 CHECK (time_to_detect_seconds >= 0),
  high_impact INTEGER NOT NULL DEFAULT 0,
  alert_ref TEXT NOT NULL DEFAULT '',
  containment_note TEXT NOT NULL DEFAULT '',
  telemetry_source TEXT NOT NULL DEFAULT 'operator_manual' CHECK (telemetry_source IN ('partner_api','operator_manual','artifact_import')),
  evidence_artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_blue_team_detections_engagement ON blue_team_detections(engagement_id);
CREATE INDEX idx_blue_team_detections_operation ON blue_team_detections(operation_id);

CREATE TABLE partner_dev_reports (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  language TEXT NOT NULL CHECK (language IN ('en','vi')),
  artifact_id TEXT NOT NULL,
  input_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_partner_dev_reports_engagement ON partner_dev_reports(engagement_id);

CREATE TABLE partner_source_transfers (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  operation_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL CHECK (session_id <> ''),
  root_path TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL DEFAULT '',
  total_bytes INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
  transferred_bytes INTEGER NOT NULL DEFAULT 0 CHECK (transferred_bytes >= 0),
  next_offset INTEGER NOT NULL DEFAULT 0 CHECK (next_offset >= 0),
  chunk_chain_hash TEXT NOT NULL DEFAULT '',
  chunk_plan_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','transferring','verified','failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  archive_evidence_ref TEXT NOT NULL DEFAULT '',
  manifest_evidence_ref TEXT NOT NULL DEFAULT '',
  archive_artifact_id TEXT NOT NULL DEFAULT '',
  source_asset_id TEXT NOT NULL DEFAULT '',
  license TEXT NOT NULL DEFAULT '',
  authorization_note TEXT NOT NULL DEFAULT '',
  handoff_status TEXT NOT NULL DEFAULT '' CHECK (handoff_status IN ('','uploaded','indexed','failed')),
  handoff_indexed_files INTEGER NOT NULL DEFAULT 0 CHECK (handoff_indexed_files >= 0),
  handoff_skipped_files INTEGER NOT NULL DEFAULT 0 CHECK (handoff_skipped_files >= 0),
  handoff_scanner_findings INTEGER NOT NULL DEFAULT 0 CHECK (handoff_scanner_findings >= 0),
  handoff_error TEXT NOT NULL DEFAULT '',
  handoff_metadata_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_partner_source_transfers_operation ON partner_source_transfers(operation_id);
CREATE INDEX idx_partner_source_transfers_session ON partner_source_transfers(session_id);

CREATE TABLE partner_source_findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  operation_id TEXT NOT NULL DEFAULT '',
  file_path TEXT NOT NULL,
  line INTEGER NOT NULL DEFAULT 0 CHECK (line >= 0),
  scanner TEXT NOT NULL,
  rule_id TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  title TEXT NOT NULL DEFAULT '',
  evidence_sha256 TEXT NOT NULL DEFAULT '',
  attack_ids_json TEXT NOT NULL DEFAULT '[]',
  report_section TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_partner_source_findings_operation ON partner_source_findings(operation_id);

-- +goose Down
DROP TABLE partner_source_findings;
DROP TABLE partner_source_transfers;
DROP TABLE partner_dev_reports;
DROP TABLE blue_team_detections;
DROP TABLE partner_notifications;
DROP TABLE partner_flags;
DROP TABLE partner_collections;
DROP TABLE anonymity_proofs;
DROP TABLE partner_operations;
DROP TABLE partner_targets;
DROP TABLE partner_engagements;
DROP TABLE tor_profiles;
DROP TABLE tor_settings;
