-- +goose Up
CREATE TABLE report_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL,
  language TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_report_runs_engagement_created ON report_runs(engagement_id, created_at);
CREATE INDEX idx_report_runs_run ON report_runs(run_id);
CREATE TABLE report_exports (
  id TEXT PRIMARY KEY,
  report_run_id TEXT NOT NULL REFERENCES report_runs(id) ON DELETE CASCADE,
  format TEXT NOT NULL,
  artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_report_exports_report_run_created ON report_exports(report_run_id, created_at);
CREATE TABLE poc_packages (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  poc_id TEXT NOT NULL REFERENCES pocs(id) ON DELETE CASCADE,
  package_artifact_id TEXT NOT NULL DEFAULT '',
  manifest_sha256 TEXT NOT NULL DEFAULT '',
  entrypoint TEXT NOT NULL DEFAULT '',
  language TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_poc_packages_finding_created ON poc_packages(finding_id, created_at);
-- +goose Down
DROP INDEX IF EXISTS idx_poc_packages_finding_created;
DROP TABLE IF EXISTS poc_packages;
DROP INDEX IF EXISTS idx_report_exports_report_run_created;
DROP TABLE IF EXISTS report_exports;
DROP INDEX IF EXISTS idx_report_runs_run;
DROP INDEX IF EXISTS idx_report_runs_engagement_created;
DROP TABLE IF EXISTS report_runs;
