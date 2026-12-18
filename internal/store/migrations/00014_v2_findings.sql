-- +goose Up
-- V2 U1 Task 9: canonical findings, evidence, PoCs and PoC replay runs.
-- findings.engagement_id and evidence.engagement_id cascade with the
-- engagement; evidence.finding_id is nullable and set to NULL when a finding
-- is deleted; pocs and poc_runs cascade when their parent is deleted.

CREATE TABLE findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  vuln_class TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate','unverified','verified','rejected')),
  cwe_ids_json TEXT NOT NULL DEFAULT '[]',
  cve_ids_json TEXT NOT NULL DEFAULT '[]',
  attack_technique_ids_json TEXT NOT NULL DEFAULT '[]',
  affected_asset_ids_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0 CHECK (confidence >= 0 AND confidence <= 1),
  provenance_agent TEXT NOT NULL DEFAULT '',
  provenance_node TEXT NOT NULL DEFAULT '',
  verification_policy TEXT NOT NULL DEFAULT 'standard' CHECK (verification_policy IN ('standard','research_repro')),
  verification_record_json TEXT NOT NULL DEFAULT '{}',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_findings_engagement ON findings(engagement_id);
CREATE INDEX idx_findings_run ON findings(run_id);
CREATE INDEX idx_findings_status ON findings(status);
CREATE INDEX idx_findings_verification_policy ON findings(verification_policy);

CREATE TABLE evidence (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
  kind TEXT NOT NULL CHECK (kind IN ('http_request','http_response','tool_invocation','artifact','transcript','screenshot','crash','poc_run','log')),
  title TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  trust TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('untrusted','derived','verified')),
  citation TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_evidence_engagement ON evidence(engagement_id);
CREATE INDEX idx_evidence_run ON evidence(run_id);
CREATE INDEX idx_evidence_finding ON evidence(finding_id);

CREATE TABLE pocs (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  language TEXT NOT NULL CHECK (language IN ('python','bash','http','other')),
  script_artifact_id TEXT NOT NULL DEFAULT '',
  readme_artifact_id TEXT NOT NULL DEFAULT '',
  entrypoint TEXT NOT NULL DEFAULT '',
  args_json TEXT NOT NULL DEFAULT '[]',
  expected_check_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','verified','failed')),
  verification_hash TEXT NOT NULL DEFAULT '',
  last_run_json TEXT NOT NULL DEFAULT '{}',
  license_note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_pocs_finding ON pocs(finding_id);
CREATE INDEX idx_pocs_status ON pocs(status);

CREATE TABLE poc_runs (
  id TEXT PRIMARY KEY,
  poc_id TEXT NOT NULL REFERENCES pocs(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  invocation_id TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL CHECK (mode IN ('lab_replica','in_scope_target')),
  result TEXT NOT NULL CHECK (result IN ('pass','fail','error')),
  evidence_id TEXT NOT NULL DEFAULT '',
  verification_hash TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '',
  CHECK (ended_at = '' OR started_at = '' OR ended_at >= started_at)
);
CREATE INDEX idx_poc_runs_poc ON poc_runs(poc_id);
CREATE INDEX idx_poc_runs_finding ON poc_runs(finding_id);
CREATE INDEX idx_poc_runs_run ON poc_runs(run_id);
CREATE INDEX idx_poc_runs_verification_hash ON poc_runs(verification_hash);

-- +goose Down
DROP TABLE poc_runs;
DROP TABLE pocs;
DROP TABLE evidence;
DROP TABLE findings;
