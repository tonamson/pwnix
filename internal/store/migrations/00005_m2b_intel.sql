-- +goose Up
CREATE TABLE intel_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled_sources_json TEXT NOT NULL DEFAULT '[]',
  cache_ttl_sec INTEGER NOT NULL DEFAULT 3600,
  fresh_since_days INTEGER NOT NULL DEFAULT 7,
  auto_web_research INTEGER NOT NULL DEFAULT 0,
  watch_interval_hours INTEGER NOT NULL DEFAULT 24,
  research_allowlist_json TEXT NOT NULL DEFAULT '[]',
  default_quota_per_minute INTEGER NOT NULL DEFAULT 30,
  updated_at TEXT NOT NULL
);
INSERT INTO intel_settings (id, updated_at) VALUES (1, '2026-12-17T00:00:00.000000000Z');

CREATE TABLE intel_providers (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  base_url TEXT NOT NULL DEFAULT '',
  api_key_encrypted BLOB,
  enabled INTEGER NOT NULL DEFAULT 1,
  config_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE intel_cache (
  source TEXT NOT NULL,
  cache_key TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  fetched_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (source, cache_key)
);
CREATE INDEX idx_intel_cache_expires_at ON intel_cache(expires_at);

CREATE TABLE intel_quota (
  source TEXT NOT NULL,
  window_start TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (source, window_start)
);

-- +goose Down
DROP TABLE intel_quota;
DROP INDEX idx_intel_cache_expires_at;
DROP TABLE intel_cache;
DROP TABLE intel_providers;
DROP TABLE intel_settings;
