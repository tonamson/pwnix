-- +goose Up
CREATE TABLE source_assets (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('repo','archive')), uri TEXT NOT NULL DEFAULT '', artifact_id TEXT NOT NULL DEFAULT '', ref_commit TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '', authorization_note TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'uploaded' CHECK (status IN ('uploaded','indexed','build_ok','build_failed')), metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_source_assets_engagement ON source_assets(engagement_id, created_at);
CREATE TABLE source_files (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, path TEXT NOT NULL, language TEXT NOT NULL DEFAULT 'other', sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0, artifact_id TEXT NOT NULL DEFAULT '', indexed_at TEXT NOT NULL, UNIQUE(source_asset_id, path));
CREATE INDEX idx_source_files_asset ON source_files(source_asset_id);
CREATE VIRTUAL TABLE source_fts USING fts5(path, content, source_asset_id UNINDEXED, source_file_id UNINDEXED, tokenize = 'unicode61 remove_diacritics 2');
-- +goose StatementBegin
CREATE TRIGGER source_files_ad AFTER DELETE ON source_files BEGIN
  DELETE FROM source_fts WHERE source_file_id = OLD.id;
END;
-- +goose StatementEnd
CREATE TABLE source_symbols (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, source_file_id TEXT NOT NULL REFERENCES source_files(id) ON DELETE CASCADE, name TEXT NOT NULL, kind TEXT NOT NULL, signature TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', line INTEGER NOT NULL DEFAULT 0, col INTEGER NOT NULL DEFAULT 0, metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_source_symbols_asset ON source_symbols(source_asset_id);
CREATE TABLE source_edges (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, from_symbol_id TEXT NOT NULL DEFAULT '', to_symbol_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', file_id TEXT NOT NULL DEFAULT '', line INTEGER NOT NULL DEFAULT 0, confidence TEXT NOT NULL DEFAULT 'heuristic');
CREATE INDEX idx_source_edges_asset ON source_edges(source_asset_id);
CREATE TABLE source_routes (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, source_file_id TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', handler TEXT NOT NULL DEFAULT '', auth_required INTEGER NOT NULL DEFAULT 0, line INTEGER NOT NULL DEFAULT 0, metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_source_routes_asset ON source_routes(source_asset_id);
CREATE TABLE source_sinks (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, source_file_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, line INTEGER NOT NULL DEFAULT 0, snippet_hash TEXT NOT NULL DEFAULT '', confidence TEXT NOT NULL DEFAULT 'heuristic', analyzer TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_source_sinks_asset ON source_sinks(source_asset_id);
CREATE TABLE source_deps (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, ecosystem TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '', advisory_refs_json TEXT NOT NULL DEFAULT '[]', direct INTEGER NOT NULL DEFAULT 1);
CREATE INDEX idx_source_deps_asset ON source_deps(source_asset_id);
CREATE TABLE source_findings (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, finding_id TEXT NOT NULL DEFAULT '', file_id TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info', title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', confidence TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','triaged','duplicate','converted_finding','rejected')), provenance_json TEXT NOT NULL DEFAULT '{}', line INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_source_findings_asset ON source_findings(source_asset_id);
CREATE TABLE target_bindings (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, source_asset_id TEXT NOT NULL DEFAULT '', asset_id TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE INDEX idx_target_bindings_engagement ON target_bindings(engagement_id);
-- +goose StatementBegin
CREATE TRIGGER source_assets_ad AFTER DELETE ON source_assets BEGIN
  DELETE FROM target_bindings WHERE source_asset_id = OLD.id;
  DELETE FROM source_fts WHERE source_asset_id = OLD.id;
END;
-- +goose StatementEnd
CREATE TABLE fuzz_campaigns (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, node_id TEXT NOT NULL DEFAULT '', target_source_id TEXT NOT NULL DEFAULT '', harness_artifact_id TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', budget_json TEXT NOT NULL DEFAULT '{}', corpus_artifact_id TEXT NOT NULL DEFAULT '', coverage_json TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_fuzz_campaigns_engagement ON fuzz_campaigns(engagement_id, created_at);
CREATE TABLE fuzz_crashes (id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL REFERENCES fuzz_campaigns(id) ON DELETE CASCADE, engagement_id TEXT NOT NULL, stack_hash TEXT NOT NULL, crash_input_artifact_id TEXT NOT NULL DEFAULT '', minimized_input_artifact_id TEXT NOT NULL DEFAULT '', triage_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'new', finding_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(campaign_id, stack_hash));
CREATE INDEX idx_fuzz_crashes_campaign ON fuzz_crashes(campaign_id);
CREATE TABLE kb_patches (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '', repo_url TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '', license_note TEXT NOT NULL DEFAULT '', trust TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('untrusted','curated','verified')), patch_ref TEXT NOT NULL DEFAULT '', diff_sha256 TEXT NOT NULL DEFAULT '', diff_artifact_id TEXT NOT NULL DEFAULT '', provenance_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_kb_patches_cve ON kb_patches(cve_id);
CREATE INDEX idx_kb_patches_diff_sha ON kb_patches(diff_sha256);
CREATE INDEX idx_kb_patches_source_trust ON kb_patches(source, trust);
CREATE INDEX idx_kb_patches_updated ON kb_patches(updated_at);
CREATE VIRTUAL TABLE kb_patches_fts USING fts5(patch_id UNINDEXED, cve_id, title, source, content, tokenize = 'unicode61 remove_diacritics 2');
-- +goose StatementBegin
CREATE TRIGGER kb_patches_ai AFTER INSERT ON kb_patches BEGIN INSERT INTO kb_patches_fts(rowid, patch_id, cve_id, title, source, content) VALUES (NEW.rowid, NEW.id, NEW.cve_id, NEW.title, NEW.source, NEW.title || ' ' || NEW.source || ' ' || NEW.cve_id || ' ' || NEW.license_note || ' ' || NEW.patch_ref); END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_patches_au AFTER UPDATE ON kb_patches BEGIN DELETE FROM kb_patches_fts WHERE rowid = OLD.rowid; INSERT INTO kb_patches_fts(rowid, patch_id, cve_id, title, source, content) VALUES (NEW.rowid, NEW.id, NEW.cve_id, NEW.title, NEW.source, NEW.title || ' ' || NEW.source || ' ' || NEW.cve_id || ' ' || NEW.license_note || ' ' || NEW.patch_ref); END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_patches_ad AFTER DELETE ON kb_patches BEGIN DELETE FROM kb_patches_fts WHERE rowid = OLD.rowid; END;
-- +goose StatementEnd
CREATE TABLE oast_sessions (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, run_id TEXT NOT NULL DEFAULT '', node_id TEXT NOT NULL DEFAULT '', server_url TEXT NOT NULL DEFAULT '', client_id TEXT NOT NULL DEFAULT '', correlation_domain TEXT NOT NULL DEFAULT '', token_encrypted BLOB, status TEXT NOT NULL DEFAULT 'starting' CHECK (status IN ('starting','running','stopped','failed')), artifact_id TEXT NOT NULL DEFAULT '', ttl_seconds INTEGER NOT NULL DEFAULT 3600, expires_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_oast_sessions_engagement ON oast_sessions(engagement_id, created_at);
CREATE TABLE oast_interactions (id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES oast_sessions(id) ON DELETE CASCADE, correlation_id TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL DEFAULT '', remote_addr TEXT NOT NULL DEFAULT '', raw_artifact_id TEXT NOT NULL DEFAULT '', raw_sha256 TEXT NOT NULL DEFAULT '', matched_experiment_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE(session_id, correlation_id, raw_sha256));
CREATE INDEX idx_oast_interactions_session ON oast_interactions(session_id);
CREATE INDEX idx_oast_interactions_correlation ON oast_interactions(correlation_id);
-- +goose Down
DROP INDEX IF EXISTS idx_oast_interactions_correlation;
DROP INDEX IF EXISTS idx_oast_interactions_session;
DROP TABLE IF EXISTS oast_interactions;
DROP INDEX IF EXISTS idx_oast_sessions_engagement;
DROP TABLE IF EXISTS oast_sessions;
DROP TRIGGER IF EXISTS kb_patches_ad;
DROP TRIGGER IF EXISTS kb_patches_au;
DROP TRIGGER IF EXISTS kb_patches_ai;
DROP TABLE IF EXISTS kb_patches_fts;
DROP INDEX IF EXISTS idx_kb_patches_updated;
DROP INDEX IF EXISTS idx_kb_patches_source_trust;
DROP INDEX IF EXISTS idx_kb_patches_diff_sha;
DROP INDEX IF EXISTS idx_kb_patches_cve;
DROP TABLE IF EXISTS kb_patches;
DROP INDEX IF EXISTS idx_fuzz_crashes_campaign;
DROP TABLE IF EXISTS fuzz_crashes;
DROP INDEX IF EXISTS idx_fuzz_campaigns_engagement;
DROP TABLE IF EXISTS fuzz_campaigns;
DROP TRIGGER IF EXISTS source_assets_ad;
DROP INDEX IF EXISTS idx_target_bindings_engagement;
DROP TABLE IF EXISTS target_bindings;
DROP INDEX IF EXISTS idx_source_findings_asset;
DROP TABLE IF EXISTS source_findings;
DROP INDEX IF EXISTS idx_source_deps_asset;
DROP TABLE IF EXISTS source_deps;
DROP INDEX IF EXISTS idx_source_sinks_asset;
DROP TABLE IF EXISTS source_sinks;
DROP INDEX IF EXISTS idx_source_routes_asset;
DROP TABLE IF EXISTS source_routes;
DROP INDEX IF EXISTS idx_source_edges_asset;
DROP TABLE IF EXISTS source_edges;
DROP INDEX IF EXISTS idx_source_symbols_asset;
DROP TABLE IF EXISTS source_symbols;
DROP TRIGGER IF EXISTS source_files_ad;
DROP TABLE IF EXISTS source_fts;
DROP INDEX IF EXISTS idx_source_files_asset;
DROP TABLE IF EXISTS source_files;
DROP INDEX IF EXISTS idx_source_assets_engagement;
DROP TABLE IF EXISTS source_assets;
