-- +goose Up
-- Pentest map Lát 2: append-only recon-observation logs. asset_sightings
-- records which assets recon observed in each run; recon_coverage records
-- which scopes (segment keys) a run actually covered. Together a later
-- derivation marks a finding's asset absent only when missed across runs that
-- truly scanned its scope. Both are engagement-scoped (index on engagement_id,
-- at); no FKs so the logs survive asset/run churn.
-- +goose StatementBegin
CREATE TABLE asset_sightings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL DEFAULT '',
  asset_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  at TEXT NOT NULL
);
-- +goose StatementEnd
-- +goose StatementBegin
CREATE INDEX idx_asset_sightings_engagement_at ON asset_sightings(engagement_id, at);
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TABLE recon_coverage (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '',
  at TEXT NOT NULL
);
-- +goose StatementEnd
-- +goose StatementBegin
CREATE INDEX idx_recon_coverage_engagement_at ON recon_coverage(engagement_id, at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_recon_coverage_engagement_at;
-- +goose StatementEnd
-- +goose StatementBegin
DROP TABLE IF EXISTS recon_coverage;
-- +goose StatementEnd
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_asset_sightings_engagement_at;
-- +goose StatementEnd
-- +goose StatementBegin
DROP TABLE IF EXISTS asset_sightings;
-- +goose StatementEnd
