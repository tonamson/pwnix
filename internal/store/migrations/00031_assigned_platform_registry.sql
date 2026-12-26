-- +goose Up
-- M10 assigned-sandbox platform target registry (identity, kubernetes, endpoint).
-- V4 migration 00025 owns the canonical platform_targets/mobile_devices/
-- mobile_app_authorizations tables for app/desktop targets; M10 mobile
-- authorization reuses those tables directly. This table is the single
-- registry for assigned sandbox targets (no parallel target table).
CREATE TABLE assigned_platform_registry (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK (platform IN ('identity','kubernetes','endpoint')),
  target_mode TEXT NOT NULL CHECK (target_mode IN ('assigned_sandbox')),
  provider_kind TEXT NOT NULL DEFAULT '',
  tenant_id TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  allowed_hosts_json TEXT NOT NULL DEFAULT '[]',
  cluster_fingerprint TEXT NOT NULL DEFAULT '',
  host_key_fingerprint TEXT NOT NULL DEFAULT '',
  namespace_allowlist_json TEXT NOT NULL DEFAULT '[]',
  label_allowlist_json TEXT NOT NULL DEFAULT '{}',
  credential_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  assigned_by TEXT NOT NULL DEFAULT '',
  authorization_note TEXT NOT NULL DEFAULT '',
  attributes_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_assigned_platform_registry_engagement ON assigned_platform_registry(engagement_id, platform);
CREATE UNIQUE INDEX idx_assigned_platform_registry_active ON assigned_platform_registry(engagement_id, platform) WHERE status = 'active';
-- +goose Down
DROP TABLE assigned_platform_registry;
