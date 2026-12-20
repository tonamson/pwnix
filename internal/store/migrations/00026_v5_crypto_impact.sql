-- +goose Up
-- V5 Task 2: authorized target evidence extensions, crypto proof configuration
-- and crypto sweep/proof persistence. Additive against the canonical V4
-- target_evidence / evidence_access_log tables created in 00025; no duplicate
-- evidence tables are created and 00025 is not modified.
--
-- The V5 logical evidence_captures entity maps onto target_evidence (extended
-- with V5 metadata columns). Raw evidence bytes and raw key material are never
-- columns: only sealed artifact references, hashes and metadata are stored.

ALTER TABLE target_evidence ADD COLUMN lab_id TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN operation_id TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN origin_class TEXT NOT NULL DEFAULT ''
  CHECK(origin_class IN ('','target_evidence','lab_seed'));
ALTER TABLE target_evidence ADD COLUMN v5_kind TEXT NOT NULL DEFAULT ''
  CHECK(v5_kind IN ('','private_key','mnemonic','keystore','wif','solana_keypair',
    'flag','credential','session_token','db_dump','source_dump','env_dump',
    'message','wallet_balance','tx_proof','other'));
ALTER TABLE target_evidence ADD COLUMN format TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN chain TEXT NOT NULL DEFAULT ''
  CHECK(chain IN ('','evm','solana','bitcoin'));
ALTER TABLE target_evidence ADD COLUMN address TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN source TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN source_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN media_type TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN masked_preview TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN key_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN vault_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN raw_readable INTEGER NOT NULL DEFAULT 0
  CHECK(raw_readable IN (0,1));
ALTER TABLE target_evidence ADD COLUMN provenance_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE target_evidence ADD COLUMN captured_by TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN captured_at TEXT NOT NULL DEFAULT '';
ALTER TABLE target_evidence ADD COLUMN purged_at TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_target_evidence_engagement_v5_kind ON target_evidence(engagement_id, v5_kind);
CREATE INDEX idx_target_evidence_v5_artifact ON target_evidence(artifact_id);
CREATE INDEX idx_target_evidence_v5_fingerprint ON target_evidence(key_fingerprint);
CREATE INDEX idx_target_evidence_v5_captured_at ON target_evidence(captured_at);

ALTER TABLE evidence_access_log ADD COLUMN capture_id TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence_access_log ADD COLUMN purpose TEXT NOT NULL DEFAULT ''
  CHECK(purpose IN ('','ui_reveal','verifier','report','export','prompt'));
ALTER TABLE evidence_access_log ADD COLUMN allowed INTEGER NOT NULL DEFAULT 1
  CHECK(allowed IN (0,1));
ALTER TABLE evidence_access_log ADD COLUMN reason TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence_access_log ADD COLUMN v5_action TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence_access_log ADD COLUMN detail_json TEXT NOT NULL DEFAULT '{}';

CREATE INDEX idx_evidence_access_log_capture ON evidence_access_log(capture_id, created_at);

-- Backfill V4 rows with the additive metadata defaults so legacy V4 rows map
-- cleanly into the V5 vocabulary without rewriting V4 semantics.
UPDATE target_evidence SET origin_class = secret_class WHERE origin_class = '';
UPDATE target_evidence SET v5_kind = CASE kind
  WHEN 'private_key' THEN 'private_key'
  WHEN 'seed_phrase' THEN 'mnemonic'
  WHEN 'keystore' THEN 'keystore'
  WHEN 'flag' THEN 'flag'
  WHEN 'db_dump' THEN 'db_dump'
  WHEN 'source_dump' THEN 'source_dump'
  WHEN 'env_dump' THEN 'env_dump'
  WHEN 'session_token' THEN 'session_token'
  WHEN 'auth_token' THEN 'credential'
  WHEN 'private_message' THEN 'message'
  WHEN 'user_data' THEN 'other'
  WHEN 'crypto_balance' THEN 'wallet_balance'
  WHEN 'tx_proof' THEN 'tx_proof'
  WHEN 'receipt' THEN 'other'
  WHEN 'ledger_state' THEN 'other'
  ELSE 'other'
END WHERE v5_kind = '';
UPDATE target_evidence SET source = capture_source WHERE source = '';
UPDATE target_evidence SET captured_at = created_at WHERE captured_at = '';
UPDATE evidence_access_log SET capture_id = evidence_id WHERE capture_id = '';

CREATE TABLE evidence_exemptions (
  id TEXT PRIMARY KEY,
  capture_id TEXT NOT NULL REFERENCES target_evidence(id) ON DELETE CASCADE,
  artifact_id TEXT NOT NULL DEFAULT '',
  content_sha256 TEXT NOT NULL,
  scope TEXT NOT NULL
    CHECK(scope IN ('evidence_ui','verifier','report','export','prompt')),
  reason TEXT NOT NULL DEFAULT '',
  approved_by TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  expires_at TEXT NOT NULL DEFAULT '',
  revoked_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_evidence_exemptions_active
  ON evidence_exemptions(capture_id, scope, content_sha256) WHERE revoked_at = '';
CREATE INDEX idx_evidence_exemptions_capture ON evidence_exemptions(capture_id, created_at);

CREATE TABLE evidence_custody_entries (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  capture_id TEXT NOT NULL REFERENCES target_evidence(id) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK(action IN (
    'captured','sealed','accessed','exported','signed','broadcast',
    'transferred','returned','retained','destroyed','purged')),
  actor TEXT NOT NULL,
  approval_id TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  artifact_sha256 TEXT NOT NULL DEFAULT '',
  hash_prev TEXT NOT NULL,
  hash TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_evidence_custody_capture_created
  ON evidence_custody_entries(capture_id, created_at);

CREATE TABLE crypto_proof_configs (
  engagement_id TEXT PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE,
  fingerprint_salt BLOB NOT NULL CHECK(length(fingerprint_salt) = 32),
  default_network TEXT NOT NULL DEFAULT 'lab_local'
    CHECK(default_network IN ('lab_local','testnet','mainnet')),
  mainnet_enabled INTEGER NOT NULL DEFAULT 0 CHECK(mainnet_enabled IN (0,1)),
  token_allowlist_json TEXT NOT NULL DEFAULT '[]',
  caps_json TEXT NOT NULL DEFAULT '{}',
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE crypto_rpc_endpoints (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  chain TEXT NOT NULL CHECK(chain IN ('evm','solana','bitcoin')),
  network TEXT NOT NULL CHECK(network IN ('lab_local','testnet','mainnet')),
  kind TEXT NOT NULL CHECK(kind IN ('execution','verifier')),
  url_ref TEXT NOT NULL,
  expected_chain_id TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(engagement_id, chain, network, kind)
);

CREATE TABLE crypto_destinations (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  chain TEXT NOT NULL CHECK(chain IN ('evm','solana','bitcoin')),
  address TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  registered_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX idx_crypto_destinations_active
  ON crypto_destinations(engagement_id, chain, address) WHERE revoked_at = '';
CREATE INDEX idx_crypto_destinations_engagement ON crypto_destinations(engagement_id, chain);

CREATE TABLE crypto_proof_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL
    CHECK(kind IN ('key_discovery','wallet_inspection','lab_sweep','live_sweep')),
  status TEXT NOT NULL DEFAULT 'requested'
    CHECK(status IN ('requested','discovering','planned','previewed',
      'approval_pending','approved','executing','broadcast','verified',
      'failed','blocked','skipped','waived')),
  chain TEXT NOT NULL CHECK(chain IN ('evm','solana','bitcoin')),
  network TEXT NOT NULL DEFAULT 'lab_local'
    CHECK(network IN ('lab_local','testnet','mainnet')),
  source_kind TEXT NOT NULL
    CHECK(source_kind IN ('app_artifact','source_archive','log','config',
      'db_dump','env','memory','partner_flag','lab')),
  source_ref TEXT NOT NULL DEFAULT '',
  key_finding_id TEXT NOT NULL DEFAULT '',
  wallet_address TEXT NOT NULL DEFAULT '',
  destination_id TEXT NOT NULL DEFAULT '',
  destination_address TEXT NOT NULL DEFAULT '',
  lab_proof_run_id TEXT NOT NULL DEFAULT '',
  intent_hash TEXT NOT NULL DEFAULT '',
  plan_hash TEXT NOT NULL DEFAULT '',
  capability_json TEXT NOT NULL DEFAULT '{}',
  caps_json TEXT NOT NULL DEFAULT '{}',
  result_json TEXT NOT NULL DEFAULT '{}',
  evidence_refs_json TEXT NOT NULL DEFAULT '[]',
  verifier_status TEXT NOT NULL DEFAULT '',
  skip_reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  approved_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_crypto_proof_runs_engagement_status
  ON crypto_proof_runs(engagement_id, status);
CREATE INDEX idx_crypto_proof_runs_engagement_chain_network
  ON crypto_proof_runs(engagement_id, chain, network);
CREATE INDEX idx_crypto_proof_runs_key_finding ON crypto_proof_runs(key_finding_id);

CREATE TABLE crypto_wallet_findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  proof_run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  evidence_id TEXT REFERENCES target_evidence(id) ON DELETE SET NULL,
  source_kind TEXT NOT NULL
    CHECK(source_kind IN ('app_artifact','source_archive','log','config',
      'db_dump','env','memory','partner_flag','lab')),
  source_ref TEXT NOT NULL,
  artifact_id TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  line INTEGER NOT NULL DEFAULT 0 CHECK(line >= 0),
  format TEXT NOT NULL
    CHECK(format IN ('evm_private_key','evm_keystore','bip39_mnemonic',
      'bip32_xprv','bitcoin_wif','solana_keypair','bitcoin_wallet_dat',
      'ctf_flag','product_flag','generic_secret')),
  chain TEXT NOT NULL DEFAULT '' CHECK(chain IN ('','evm','solana','bitcoin')),
  address TEXT NOT NULL DEFAULT '',
  derivation_path TEXT NOT NULL DEFAULT '',
  key_fingerprint TEXT NOT NULL,
  raw_sha256 TEXT NOT NULL,
  masked_preview TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0 CHECK(confidence >= 0 AND confidence <= 1),
  validated INTEGER NOT NULL DEFAULT 0 CHECK(validated IN (0,1)),
  validation_error TEXT NOT NULL DEFAULT '',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  purged_at TEXT NOT NULL DEFAULT '',
  UNIQUE(engagement_id, key_fingerprint, source_ref)
);
CREATE INDEX idx_crypto_wallet_findings_engagement_format
  ON crypto_wallet_findings(engagement_id, format);

CREATE TABLE crypto_sweep_plans (
  id TEXT PRIMARY KEY,
  proof_run_id TEXT NOT NULL REFERENCES crypto_proof_runs(id) ON DELETE CASCADE,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  chain TEXT NOT NULL CHECK(chain IN ('evm','solana','bitcoin')),
  network TEXT NOT NULL CHECK(network IN ('lab_local','testnet','mainnet')),
  from_address TEXT NOT NULL,
  destination_address TEXT NOT NULL,
  token_scope_json TEXT NOT NULL DEFAULT '{}',
  discovered_tokens_json TEXT NOT NULL DEFAULT '[]',
  fee_policy_json TEXT NOT NULL DEFAULT '{}',
  gas_policy_json TEXT NOT NULL DEFAULT '{}',
  plan_json TEXT NOT NULL DEFAULT '{}',
  intent_hash TEXT NOT NULL,
  plan_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK(status IN ('draft','previewed','approved','signed','broadcast',
      'confirmed','partial','failed','skipped')),
  skip_reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_crypto_sweep_plans_proof_run ON crypto_sweep_plans(proof_run_id);
CREATE INDEX idx_crypto_sweep_plans_engagement_status
  ON crypto_sweep_plans(engagement_id, status);

CREATE TABLE crypto_sweep_plan_items (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES crypto_sweep_plans(id) ON DELETE CASCADE,
  asset_kind TEXT NOT NULL CHECK(asset_kind IN ('native','erc20','spl','btc_utxo')),
  asset_id TEXT NOT NULL DEFAULT '',
  symbol TEXT NOT NULL DEFAULT '',
  decimals INTEGER NOT NULL DEFAULT 0 CHECK(decimals >= 0),
  amount_atomic TEXT NOT NULL DEFAULT '0',
  balance_before_atomic TEXT NOT NULL DEFAULT '0',
  transferable INTEGER NOT NULL DEFAULT 1 CHECK(transferable IN (0,1)),
  skip_reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(plan_id, asset_kind, asset_id)
);

CREATE TABLE crypto_asset_transfers (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES crypto_sweep_plans(id) ON DELETE CASCADE,
  proof_run_id TEXT NOT NULL DEFAULT '',
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  chain TEXT NOT NULL CHECK(chain IN ('evm','solana','bitcoin')),
  network TEXT NOT NULL CHECK(network IN ('lab_local','testnet','mainnet')),
  from_address TEXT NOT NULL,
  to_address TEXT NOT NULL,
  asset_kind TEXT NOT NULL CHECK(asset_kind IN ('native','erc20','spl','btc_utxo')),
  asset_id TEXT NOT NULL DEFAULT '',
  asset_ids_json TEXT NOT NULL DEFAULT '[]',
  amount_atomic TEXT NOT NULL,
  decimals INTEGER NOT NULL DEFAULT 0 CHECK(decimals >= 0),
  fee_amount_atomic TEXT NOT NULL DEFAULT '0',
  fee_asset TEXT NOT NULL DEFAULT '',
  nonce_or_blockhash TEXT NOT NULL DEFAULT '',
  raw_signed_artifact_id TEXT NOT NULL DEFAULT '',
  signed_tx_sha256 TEXT NOT NULL DEFAULT '',
  tx_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'planned'
    CHECK(status IN ('planned','signed','broadcast','confirmed','failed','skipped','reverted')),
  block_number INTEGER NOT NULL DEFAULT 0 CHECK(block_number >= 0),
  confirmations INTEGER NOT NULL DEFAULT 0 CHECK(confirmations >= 0),
  idempotency_key TEXT NOT NULL UNIQUE,
  attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1),
  approval_confirmation_id TEXT NOT NULL DEFAULT '',
  approval_tool_id TEXT NOT NULL DEFAULT '',
  evidence_id TEXT NOT NULL DEFAULT '',
  skip_reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_crypto_asset_transfers_plan ON crypto_asset_transfers(plan_id);
CREATE UNIQUE INDEX idx_crypto_asset_transfers_tx
  ON crypto_asset_transfers(chain, network, tx_hash) WHERE tx_hash <> '';
CREATE UNIQUE INDEX idx_crypto_asset_transfers_nonce
  ON crypto_asset_transfers(chain, network, from_address, nonce_or_blockhash)
  WHERE nonce_or_blockhash <> '' AND status IN ('signed','broadcast','confirmed');

CREATE TABLE crypto_tx_evidence (
  id TEXT PRIMARY KEY,
  transfer_id TEXT NOT NULL REFERENCES crypto_asset_transfers(id) ON DELETE CASCADE,
  proof_run_id TEXT NOT NULL DEFAULT '',
  chain TEXT NOT NULL CHECK(chain IN ('evm','solana','bitcoin')),
  network TEXT NOT NULL CHECK(network IN ('lab_local','testnet','mainnet')),
  tx_hash TEXT NOT NULL,
  block_number INTEGER NOT NULL DEFAULT 0 CHECK(block_number >= 0),
  block_hash TEXT NOT NULL DEFAULT '',
  confirmations INTEGER NOT NULL DEFAULT 0 CHECK(confirmations >= 0),
  receipt_json TEXT NOT NULL DEFAULT '{}',
  before_balances_json TEXT NOT NULL DEFAULT '[]',
  after_balances_json TEXT NOT NULL DEFAULT '[]',
  raw_response_sha256 TEXT NOT NULL DEFAULT '',
  verification_mode TEXT NOT NULL
    CHECK(verification_mode IN ('independent_rpc','shared_node','decode_only')),
  verifier_actor TEXT NOT NULL,
  verified_at TEXT NOT NULL DEFAULT '',
  evidence_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(chain, network, tx_hash)
);
CREATE INDEX idx_crypto_tx_evidence_transfer ON crypto_tx_evidence(transfer_id);

CREATE TABLE crypto_capabilities (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  chain TEXT NOT NULL CHECK(chain IN ('evm','solana','bitcoin')),
  network TEXT NOT NULL CHECK(network IN ('lab_local','testnet','mainnet')),
  capability TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('available','unavailable','skipped')),
  reason TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  checked_at TEXT NOT NULL,
  UNIQUE(engagement_id, chain, network, capability)
);
CREATE INDEX idx_crypto_capabilities_engagement_chain
  ON crypto_capabilities(engagement_id, chain);

-- +goose Down
DROP INDEX IF EXISTS idx_crypto_capabilities_engagement_chain;
DROP TABLE IF EXISTS crypto_capabilities;

DROP INDEX IF EXISTS idx_crypto_tx_evidence_transfer;
DROP TABLE IF EXISTS crypto_tx_evidence;

DROP INDEX IF EXISTS idx_crypto_asset_transfers_nonce;
DROP INDEX IF EXISTS idx_crypto_asset_transfers_tx;
DROP INDEX IF EXISTS idx_crypto_asset_transfers_plan;
DROP TABLE IF EXISTS crypto_asset_transfers;

DROP TABLE IF EXISTS crypto_sweep_plan_items;

DROP INDEX IF EXISTS idx_crypto_sweep_plans_engagement_status;
DROP INDEX IF EXISTS idx_crypto_sweep_plans_proof_run;
DROP TABLE IF EXISTS crypto_sweep_plans;

DROP INDEX IF EXISTS idx_crypto_wallet_findings_engagement_format;
DROP TABLE IF EXISTS crypto_wallet_findings;

DROP INDEX IF EXISTS idx_crypto_proof_runs_key_finding;
DROP INDEX IF EXISTS idx_crypto_proof_runs_engagement_chain_network;
DROP INDEX IF EXISTS idx_crypto_proof_runs_engagement_status;
DROP TABLE IF EXISTS crypto_proof_runs;

DROP INDEX IF EXISTS idx_crypto_destinations_engagement;
DROP INDEX IF EXISTS idx_crypto_destinations_active;
DROP TABLE IF EXISTS crypto_destinations;

DROP TABLE IF EXISTS crypto_rpc_endpoints;

DROP TABLE IF EXISTS crypto_proof_configs;

DROP INDEX IF EXISTS idx_evidence_custody_capture_created;
DROP TABLE IF EXISTS evidence_custody_entries;

DROP INDEX IF EXISTS idx_evidence_exemptions_capture;
DROP INDEX IF EXISTS idx_evidence_exemptions_active;
DROP TABLE IF EXISTS evidence_exemptions;

DROP INDEX IF EXISTS idx_evidence_access_log_capture;
ALTER TABLE evidence_access_log DROP COLUMN detail_json;
ALTER TABLE evidence_access_log DROP COLUMN v5_action;
ALTER TABLE evidence_access_log DROP COLUMN reason;
ALTER TABLE evidence_access_log DROP COLUMN allowed;
ALTER TABLE evidence_access_log DROP COLUMN purpose;
ALTER TABLE evidence_access_log DROP COLUMN capture_id;

DROP INDEX IF EXISTS idx_target_evidence_v5_captured_at;
DROP INDEX IF EXISTS idx_target_evidence_v5_fingerprint;
DROP INDEX IF EXISTS idx_target_evidence_v5_artifact;
DROP INDEX IF EXISTS idx_target_evidence_engagement_v5_kind;
ALTER TABLE target_evidence DROP COLUMN purged_at;
ALTER TABLE target_evidence DROP COLUMN captured_at;
ALTER TABLE target_evidence DROP COLUMN captured_by;
ALTER TABLE target_evidence DROP COLUMN provenance_json;
ALTER TABLE target_evidence DROP COLUMN raw_readable;
ALTER TABLE target_evidence DROP COLUMN vault_ref;
ALTER TABLE target_evidence DROP COLUMN key_fingerprint;
ALTER TABLE target_evidence DROP COLUMN masked_preview;
ALTER TABLE target_evidence DROP COLUMN media_type;
ALTER TABLE target_evidence DROP COLUMN source_ref;
ALTER TABLE target_evidence DROP COLUMN source;
ALTER TABLE target_evidence DROP COLUMN address;
ALTER TABLE target_evidence DROP COLUMN chain;
ALTER TABLE target_evidence DROP COLUMN format;
ALTER TABLE target_evidence DROP COLUMN v5_kind;
ALTER TABLE target_evidence DROP COLUMN origin_class;
ALTER TABLE target_evidence DROP COLUMN operation_id;
ALTER TABLE target_evidence DROP COLUMN lab_id;
