-- +goose Up
-- Pentest map Lát 2: append-only log of finding retest outcomes. A later pure
-- derivation function reads this tail (ordered by at) to decide when a verified
-- finding becomes fixed. finding_id cascades with the finding; engagement_id is
-- recorded on the row for engagement-scoped queries.
-- +goose StatementBegin
CREATE TABLE finding_retest_outcomes (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  engagement_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL CHECK (outcome IN ('pass','fail','unreachable')),
  at TEXT NOT NULL
);
-- +goose StatementEnd
-- +goose StatementBegin
CREATE INDEX idx_finding_retest_outcomes_finding_at ON finding_retest_outcomes(finding_id, at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_finding_retest_outcomes_finding_at;
-- +goose StatementEnd
-- +goose StatementBegin
DROP TABLE IF EXISTS finding_retest_outcomes;
-- +goose StatementEnd
