-- +goose Up
-- M12 L4/L5 autonomous APT foundation. Task 1 adds bounded state tables for
-- implants, sessions, persistence, exfil, stealth, campaigns, vulnerability
-- research and exploit attempts. Lower-level reuse tables (engagements, runs,
-- artifacts, approvals, findings, evidence, vault) remain canonical owners.

CREATE TABLE apt_implants (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  target_id TEXT NOT NULL CHECK (target_id <> ''),
  platform TEXT NOT NULL CHECK (platform IN ('linux','windows','darwin')),
  architecture TEXT NOT NULL CHECK (architecture IN ('amd64','arm64')),
  builder_image_ref TEXT NOT NULL DEFAULT '',
  binary_sha256 TEXT NOT NULL DEFAULT '' CHECK (binary_sha256 = '' OR (length(binary_sha256)=64 AND binary_sha256 NOT GLOB '*[^0-9a-f]*')),
  config_artifact_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','enrolled','active','disconnected','uninstalled','revoked')),
  enrolled_at TEXT NOT NULL DEFAULT '',
  last_seen_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_implants_engagement ON apt_implants(engagement_id, status);

CREATE TABLE apt_implant_sessions (
  id TEXT PRIMARY KEY,
  implant_id TEXT NOT NULL REFERENCES apt_implants(id) ON DELETE CASCADE,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  session_key_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed','expired')),
  sequence_high INTEGER NOT NULL DEFAULT 0 CHECK (sequence_high >= 0),
  last_seen_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_implant_sessions_implant ON apt_implant_sessions(implant_id, status);

CREATE TABLE apt_persistence_records (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  implant_id TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL CHECK (target_id <> ''),
  technique TEXT NOT NULL CHECK (technique <> ''),
  artifact_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'installed' CHECK (status IN ('installed','verified','removed','failed')),
  installed_at TEXT NOT NULL DEFAULT '',
  removed_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_persistence_engagement ON apt_persistence_records(engagement_id, status);

CREATE TABLE apt_exfil_jobs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL CHECK (target_id <> ''),
  implant_id TEXT NOT NULL DEFAULT '',
  destination_id TEXT NOT NULL CHECK (destination_id <> ''),
  status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','running','paused','completed','failed','aborted')),
  total_bytes INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
  chunk_count INTEGER NOT NULL DEFAULT 0 CHECK (chunk_count >= 0),
  manifest_sha256 TEXT NOT NULL DEFAULT '',
  encryption_key_ref TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_exfil_jobs_engagement ON apt_exfil_jobs(engagement_id, status);

CREATE TABLE apt_exfil_chunks (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES apt_exfil_jobs(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL CHECK (chunk_index >= 0),
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
  sha256 TEXT NOT NULL CHECK (length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  ciphertext_sha256 TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','acked','failed')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (job_id, chunk_index)
);

CREATE TABLE apt_stealth_actions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  implant_id TEXT NOT NULL DEFAULT '',
  class TEXT NOT NULL CHECK (class IN ('persistence','stealth_evasion','real_exfiltration','implant_c2','autonomous_campaign','exploit_research')),
  action TEXT NOT NULL CHECK (action <> ''),
  status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','applied','reverted','failed','skipped')),
  approval_id TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_stealth_actions_engagement ON apt_stealth_actions(engagement_id, status);

CREATE TABLE apt_campaigns (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  goal TEXT NOT NULL CHECK (goal <> ''),
  profile_json TEXT NOT NULL CHECK (profile_json <> ''),
  status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','running','paused','stopped','completed','failed')),
  budget_json TEXT NOT NULL DEFAULT '{}',
  started_at TEXT NOT NULL DEFAULT '',
  stopped_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_campaigns_engagement ON apt_campaigns(engagement_id, status);

CREATE TABLE apt_campaign_steps (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES apt_campaigns(id) ON DELETE CASCADE,
  step_index INTEGER NOT NULL CHECK (step_index >= 0),
  kind TEXT NOT NULL CHECK (kind <> ''),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','waiting_approval','completed','failed','skipped','stopped')),
  input_hash TEXT NOT NULL DEFAULT '',
  output_hash TEXT NOT NULL DEFAULT '',
  approval_id TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (campaign_id, step_index)
);

CREATE TABLE apt_vuln_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  campaign_id TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL CHECK (target_id <> ''),
  status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','running','completed','failed','stopped')),
  findings_artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_vuln_runs_engagement ON apt_vuln_runs(engagement_id, status);

CREATE TABLE apt_exploit_candidates (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  vuln_run_id TEXT NOT NULL REFERENCES apt_vuln_runs(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate','verified','rejected','exploited')),
  confidence REAL NOT NULL DEFAULT 0 CHECK (confidence >= 0 AND confidence <= 1),
  artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_exploit_candidates_run ON apt_exploit_candidates(vuln_run_id, status);

CREATE TABLE apt_exploit_attempts (
  id TEXT PRIMARY KEY,
  candidate_id TEXT NOT NULL REFERENCES apt_exploit_candidates(id) ON DELETE CASCADE,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','succeeded','failed','blocked','skipped')),
  approval_id TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_exploit_attempts_candidate ON apt_exploit_attempts(candidate_id, status);

CREATE TABLE apt_telemetry_sources (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind <> ''),
  endpoint TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  config_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_apt_telemetry_sources_engagement ON apt_telemetry_sources(engagement_id, enabled);

-- +goose Down
DROP TABLE apt_telemetry_sources;
DROP TABLE apt_exploit_attempts;
DROP TABLE apt_exploit_candidates;
DROP TABLE apt_vuln_runs;
DROP TABLE apt_campaign_steps;
DROP TABLE apt_campaigns;
DROP TABLE apt_stealth_actions;
DROP TABLE apt_exfil_chunks;
DROP TABLE apt_exfil_jobs;
DROP TABLE apt_persistence_records;
DROP TABLE apt_implant_sessions;
DROP TABLE apt_implants;
