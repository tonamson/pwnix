-- +goose Up
-- D1b Task 1: Additive CVE auto-research/verification persistence. Settings,
-- evidence metadata, research runs, immutable verification records and
-- per-CVE fair-scheduling states plus additive D1 doc/idea verified-by
-- provenance columns. Legacy verified D1 rows are backfilled to operator.
-- No applied migration is modified; no new FTS virtual tables are added.

CREATE TABLE cve_auto_verify_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0,
  auto_promote INTEGER NOT NULL DEFAULT 1 CHECK (auto_promote IN (0,1)),
  research_provider_profile_id TEXT NOT NULL DEFAULT '',
  research_model TEXT NOT NULL DEFAULT '',
  verifier_provider_profile_id TEXT NOT NULL DEFAULT '',
  verifier_model TEXT NOT NULL DEFAULT '',
  research_prompt_version TEXT NOT NULL DEFAULT 'cve_research_v1',
  verify_prompt_version TEXT NOT NULL DEFAULT 'cve_verify_v1',
  max_output_tokens INTEGER NOT NULL DEFAULT 16384 CHECK (max_output_tokens BETWEEN 1024 AND 32768),
  token_budget_per_run INTEGER NOT NULL DEFAULT 0 CHECK (token_budget_per_run >= 0),
  max_backlog INTEGER NOT NULL DEFAULT 50 CHECK (max_backlog BETWEEN 1 AND 500),
  batch_size INTEGER NOT NULL DEFAULT 10 CHECK (batch_size BETWEEN 1 AND 50),
  max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 5),
  min_verifier_confidence REAL NOT NULL DEFAULT 0.85 CHECK (min_verifier_confidence BETWEEN 0 AND 1),
  min_verifier_score REAL NOT NULL DEFAULT 0.85 CHECK (min_verifier_score BETWEEN 0 AND 1),
  max_unsupported_claims INTEGER NOT NULL DEFAULT 0 CHECK (max_unsupported_claims BETWEEN 0 AND 20),
  max_contradictions INTEGER NOT NULL DEFAULT 0 CHECK (max_contradictions BETWEEN 0 AND 20),
  verifier_independence_required TEXT NOT NULL DEFAULT 'any'
    CHECK (verifier_independence_required IN ('any','distinct_model','distinct_provider')),
  evidence_ttl_hours INTEGER NOT NULL DEFAULT 168 CHECK (evidence_ttl_hours BETWEEN 1 AND 720),
  paused INTEGER NOT NULL DEFAULT 0 CHECK (paused IN (0,1)),
  last_run_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'operator'
);
INSERT INTO cve_auto_verify_settings (id, updated_at) VALUES (1, '');

CREATE TABLE cve_auto_evidence (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  source_key TEXT NOT NULL,
  url TEXT NOT NULL,
  url_hash TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  media_type TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL REFERENCES artifacts(id),
  raw_sha256 TEXT NOT NULL,
  text_sha256 TEXT NOT NULL,
  text_bytes INTEGER NOT NULL DEFAULT 0 CHECK (text_bytes >= 0),
  truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0,1)),
  stale INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0,1)),
  http_status INTEGER NOT NULL DEFAULT 0,
  license_note TEXT NOT NULL DEFAULT '',
  warnings_json TEXT NOT NULL DEFAULT '[]',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  fetched_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (cve_id, url_hash)
);
CREATE INDEX idx_cve_auto_evidence_cve_source ON cve_auto_evidence(cve_id, source_key);
CREATE INDEX idx_cve_auto_evidence_expires ON cve_auto_evidence(expires_at);
CREATE INDEX idx_cve_auto_evidence_raw_sha ON cve_auto_evidence(raw_sha256);

CREATE TABLE cve_research_runs (
  id TEXT PRIMARY KEY,
  batch_id TEXT NOT NULL DEFAULT '',
  cve_id TEXT NOT NULL REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  trigger TEXT NOT NULL CHECK (trigger IN ('auto','manual','batch','recheck')),
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued','running','completed','failed','needs_review')),
  requested_by TEXT NOT NULL DEFAULT '',
  research_provider_profile_id TEXT NOT NULL DEFAULT '',
  research_model TEXT NOT NULL DEFAULT '',
  research_prompt_version TEXT NOT NULL DEFAULT '',
  research_schema_version TEXT NOT NULL DEFAULT '',
  prompt_sha256 TEXT NOT NULL DEFAULT '',
  skill_hashes_json TEXT NOT NULL DEFAULT '[]',
  evidence_manifest_hash TEXT NOT NULL DEFAULT '',
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  doc_id TEXT NOT NULL DEFAULT '',
  doc_version INTEGER NOT NULL DEFAULT 0 CHECK (doc_version >= 0),
  doc_content_hash TEXT NOT NULL DEFAULT '',
  claims_json TEXT NOT NULL DEFAULT '[]',
  warnings_json TEXT NOT NULL DEFAULT '[]',
  usage_record_ids_json TEXT NOT NULL DEFAULT '[]',
  tokens_input INTEGER NOT NULL DEFAULT 0 CHECK (tokens_input >= 0),
  tokens_output INTEGER NOT NULL DEFAULT 0 CHECK (tokens_output >= 0),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  completed_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_cve_research_runs_cve_created ON cve_research_runs(cve_id, created_at);
CREATE INDEX idx_cve_research_runs_batch ON cve_research_runs(batch_id);
CREATE INDEX idx_cve_research_runs_status ON cve_research_runs(status);

CREATE TABLE cve_verifications (
  id TEXT PRIMARY KEY, -- verification ID ver_<uuid>; also verify job correlation/run ID
  cve_id TEXT NOT NULL REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  research_run_id TEXT NOT NULL DEFAULT '',
  doc_id TEXT NOT NULL,
  doc_version INTEGER NOT NULL CHECK (doc_version >= 1),
  doc_content_hash TEXT NOT NULL,
  evidence_manifest_hash TEXT NOT NULL,
  verifier_provider_profile_id TEXT NOT NULL DEFAULT '',
  verifier_model TEXT NOT NULL DEFAULT '',
  verifier_prompt_version TEXT NOT NULL DEFAULT '',
  verifier_schema_version TEXT NOT NULL DEFAULT '',
  prompt_sha256 TEXT NOT NULL DEFAULT '',
  skill_hashes_json TEXT NOT NULL DEFAULT '[]',
  independence TEXT NOT NULL DEFAULT ''
    CHECK (independence IN ('','distinct_provider','distinct_model','same_model_separate_call')),
  verdict TEXT NOT NULL DEFAULT 'inconclusive'
    CHECK (verdict IN ('verified','rejected','inconclusive','error')),
  gate_passed INTEGER NOT NULL DEFAULT 0 CHECK (gate_passed IN (0,1)),
  gate_policy_version TEXT NOT NULL DEFAULT '',
  gate_config_hash TEXT NOT NULL DEFAULT '',
  gate_reasons_json TEXT NOT NULL DEFAULT '[]',
  verifier_confidence REAL NOT NULL DEFAULT 0 CHECK (verifier_confidence BETWEEN 0 AND 1),
  verifier_score REAL NOT NULL DEFAULT 0 CHECK (verifier_score BETWEEN 0 AND 1),
  claims_total INTEGER NOT NULL DEFAULT 0 CHECK (claims_total >= 0),
  claims_supported INTEGER NOT NULL DEFAULT 0 CHECK (claims_supported >= 0),
  claims_unsupported INTEGER NOT NULL DEFAULT 0 CHECK (claims_unsupported >= 0),
  claims_contradicted INTEGER NOT NULL DEFAULT 0 CHECK (claims_contradicted >= 0),
  claims_unclear INTEGER NOT NULL DEFAULT 0 CHECK (claims_unclear >= 0),
  verdict_json TEXT NOT NULL DEFAULT '{}',
  promoted INTEGER NOT NULL DEFAULT 0 CHECK (promoted IN (0,1)),
  promotion_error TEXT NOT NULL DEFAULT '',
  promoted_at TEXT NOT NULL DEFAULT '',
  usage_record_ids_json TEXT NOT NULL DEFAULT '[]',
  tokens_input INTEGER NOT NULL DEFAULT 0 CHECK (tokens_input >= 0),
  tokens_output INTEGER NOT NULL DEFAULT 0 CHECK (tokens_output >= 0),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  warnings_json TEXT NOT NULL DEFAULT '[]',
  error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_cve_verifications_cve_created ON cve_verifications(cve_id, created_at);
CREATE INDEX idx_cve_verifications_doc ON cve_verifications(doc_id, doc_version, doc_content_hash);
CREATE INDEX idx_cve_verifications_gate ON cve_verifications(gate_passed, promoted);

CREATE TABLE cve_auto_states (
  cve_id TEXT PRIMARY KEY REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  stage TEXT NOT NULL DEFAULT 'idle'
    CHECK (stage IN ('idle','research_queued','research_running','research_failed','research_ready',
      'verify_queued','verify_running','promotion_pending','verification_passed','verified_ai',
      'rejected','inconclusive','needs_review','blocked','stale')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_retry_at TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT '',
  last_research_run_id TEXT NOT NULL DEFAULT '',
  last_verification_id TEXT NOT NULL DEFAULT '',
  doc_id TEXT NOT NULL DEFAULT '',
  doc_version INTEGER NOT NULL DEFAULT 0 CHECK (doc_version >= 0),
  doc_content_hash TEXT NOT NULL DEFAULT '',
  evidence_manifest_hash TEXT NOT NULL DEFAULT '',
  warning_codes_json TEXT NOT NULL DEFAULT '[]',
  warning_count INTEGER NOT NULL DEFAULT 0 CHECK (warning_count >= 0),
  last_attempted_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_cve_auto_states_stage_retry ON cve_auto_states(stage, next_retry_at);
CREATE INDEX idx_cve_auto_states_updated ON cve_auto_states(updated_at);
CREATE INDEX idx_cve_auto_states_fair ON cve_auto_states(last_attempted_at, cve_id);

ALTER TABLE cve_distill_docs ADD COLUMN verified_by TEXT NOT NULL DEFAULT ''
  CHECK (verified_by IN ('','operator','ai_verifier'));
ALTER TABLE cve_distill_docs ADD COLUMN verified_at TEXT NOT NULL DEFAULT '';
ALTER TABLE cve_attack_ideas ADD COLUMN verified_by TEXT NOT NULL DEFAULT ''
  CHECK (verified_by IN ('','operator','ai_verifier'));
ALTER TABLE cve_attack_ideas ADD COLUMN verified_at TEXT NOT NULL DEFAULT '';
UPDATE cve_distill_docs SET verified_by='operator', verified_at=updated_at
  WHERE trust='verified' AND verified_by='';
UPDATE cve_attack_ideas SET verified_by='operator', verified_at=updated_at
  WHERE trust='verified' AND verified_by='';
CREATE INDEX idx_cve_distill_docs_verified_by ON cve_distill_docs(verified_by);
CREATE INDEX idx_cve_attack_ideas_verified_by ON cve_attack_ideas(verified_by);

-- +goose Down
DROP INDEX IF EXISTS idx_cve_attack_ideas_verified_by;
DROP INDEX IF EXISTS idx_cve_distill_docs_verified_by;
ALTER TABLE cve_attack_ideas DROP COLUMN verified_at;
ALTER TABLE cve_attack_ideas DROP COLUMN verified_by;
ALTER TABLE cve_distill_docs DROP COLUMN verified_at;
ALTER TABLE cve_distill_docs DROP COLUMN verified_by;
DROP INDEX IF EXISTS idx_cve_auto_states_fair;
DROP INDEX IF EXISTS idx_cve_auto_states_updated;
DROP INDEX IF EXISTS idx_cve_auto_states_stage_retry;
DROP TABLE IF EXISTS cve_auto_states;
DROP INDEX IF EXISTS idx_cve_verifications_gate;
DROP INDEX IF EXISTS idx_cve_verifications_doc;
DROP INDEX IF EXISTS idx_cve_verifications_cve_created;
DROP TABLE IF EXISTS cve_verifications;
DROP INDEX IF EXISTS idx_cve_research_runs_status;
DROP INDEX IF EXISTS idx_cve_research_runs_batch;
DROP INDEX IF EXISTS idx_cve_research_runs_cve_created;
DROP TABLE IF EXISTS cve_research_runs;
DROP INDEX IF EXISTS idx_cve_auto_evidence_raw_sha;
DROP INDEX IF EXISTS idx_cve_auto_evidence_expires;
DROP INDEX IF EXISTS idx_cve_auto_evidence_cve_source;
DROP TABLE IF EXISTS cve_auto_evidence;
DROP TABLE IF EXISTS cve_auto_verify_settings;
