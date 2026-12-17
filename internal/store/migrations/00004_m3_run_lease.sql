-- +goose Up
ALTER TABLE runs ADD COLUMN execution_owner TEXT NOT NULL DEFAULT '';
ALTER TABLE runs ADD COLUMN execution_lease_expires_at TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_usage_run_id ON usage_records(run_id);

-- +goose Down
DROP INDEX idx_usage_run_id;
ALTER TABLE runs DROP COLUMN execution_lease_expires_at;
ALTER TABLE runs DROP COLUMN execution_owner;
