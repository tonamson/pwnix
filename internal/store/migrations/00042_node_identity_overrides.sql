-- +goose Up
-- Pentest map: operator-made node merge/split decisions that persist across
-- runs. Rows are only ever inserted or deleted (undo), never updated. node_b is
-- the second node of a merge and NULL for a split. No FKs, as in 00041.
-- +goose StatementBegin
CREATE TABLE node_identity_overrides (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK (kind IN ('merge','split')),
  node_a TEXT NOT NULL,
  node_b TEXT,
  created_at TEXT NOT NULL
);
-- +goose StatementEnd
-- +goose StatementBegin
CREATE INDEX idx_node_identity_overrides_engagement_at ON node_identity_overrides(engagement_id, created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_node_identity_overrides_engagement_at;
-- +goose StatementEnd
-- +goose StatementBegin
DROP TABLE IF EXISTS node_identity_overrides;
-- +goose StatementEnd
