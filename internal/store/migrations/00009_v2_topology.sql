-- +goose Up
ALTER TABLE engagements ADD COLUMN profile TEXT NOT NULL DEFAULT 'web';
ALTER TABLE engagements ADD COLUMN environment TEXT NOT NULL DEFAULT 'production';

CREATE TABLE segments (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  zone TEXT NOT NULL CHECK (zone IN ('internet','internal','dmz','lab')),
  cidr TEXT NOT NULL,
  profile TEXT NOT NULL CHECK (profile IN ('internal','proxy','l3','l2')),
  pivot_via_session_id TEXT NOT NULL DEFAULT '',
  attributes_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_segments_engagement ON segments(engagement_id);

CREATE TABLE assets (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('host','domain','url','ip','cidr','cloud_resource','repo')),
  name TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  ports_services_json TEXT NOT NULL DEFAULT '[]',
  tech_json TEXT NOT NULL DEFAULT '[]',
  os TEXT NOT NULL DEFAULT '',
  segment_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'observed',
  source TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL DEFAULT '',
  last_seen TEXT NOT NULL DEFAULT '',
  attributes_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_assets_engagement ON assets(engagement_id);
CREATE INDEX idx_assets_segment ON assets(segment_id);

CREATE TABLE services (
  id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  protocol TEXT NOT NULL,
  banner TEXT NOT NULL DEFAULT '',
  tech TEXT NOT NULL DEFAULT '',
  tls_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_services_asset ON services(asset_id);

CREATE TABLE asset_edges (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  from_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  to_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  evidence_ref TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_asset_edges_engagement ON asset_edges(engagement_id);
CREATE INDEX idx_asset_edges_from ON asset_edges(from_asset_id);
CREATE INDEX idx_asset_edges_to ON asset_edges(to_asset_id);

-- +goose Down
DROP TABLE asset_edges;
DROP TABLE services;
DROP TABLE assets;
DROP TABLE segments;
ALTER TABLE engagements DROP COLUMN environment;
ALTER TABLE engagements DROP COLUMN profile;
