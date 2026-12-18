-- +goose Up
-- V2 U1 Task 11: per-resource execution locks held by a run/node with a
-- lease expiration so crashed workers' locks are reclaimable automatically.
CREATE TABLE node_resource_locks (
  resource_key TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  lease_expires_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_node_resource_locks_run ON node_resource_locks(run_id);
CREATE INDEX idx_node_resource_locks_node ON node_resource_locks(node_id);
CREATE INDEX idx_node_resource_locks_expires ON node_resource_locks(lease_expires_at);

-- +goose Down
DROP INDEX idx_node_resource_locks_expires;
DROP INDEX idx_node_resource_locks_node;
DROP INDEX idx_node_resource_locks_run;
DROP TABLE node_resource_locks;
