-- +goose Up
CREATE TABLE kb_cves (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  cvss_score REAL NOT NULL DEFAULT 0,
  cvss_vector TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  cisa_kev INTEGER NOT NULL DEFAULT 0,
  epss_score REAL NOT NULL DEFAULT 0,
  published_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  confidence REAL NOT NULL DEFAULT 0,
  content_hash TEXT NOT NULL DEFAULT '',
  last_checked_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  vuln_class TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '[]',
  prerequisites_json TEXT NOT NULL DEFAULT '[]',
  exploitation_steps_json TEXT NOT NULL DEFAULT '[]',
  poc_summary TEXT NOT NULL DEFAULT '',
  detection TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  references_json TEXT NOT NULL DEFAULT '[]',
  has_poc INTEGER NOT NULL DEFAULT 0,
  has_writeup INTEGER NOT NULL DEFAULT 0,
  source_primary TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX uq_kb_cves_content_hash ON kb_cves(content_hash) WHERE content_hash <> '';
CREATE INDEX idx_kb_cves_status ON kb_cves(status);
CREATE INDEX idx_kb_cves_updated_at ON kb_cves(updated_at);
CREATE INDEX idx_kb_cves_cvss_score ON kb_cves(cvss_score);
CREATE INDEX idx_kb_cves_epss_score ON kb_cves(epss_score);
CREATE INDEX idx_kb_cves_cisa_kev ON kb_cves(cisa_kev);

CREATE TABLE kb_products (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  vendor TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  versions_json TEXT NOT NULL DEFAULT '[]',
  cpe_entries_json TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_kb_products_cve_id ON kb_products(cve_id);
CREATE INDEX idx_kb_products_vendor_product ON kb_products(vendor, product);
CREATE INDEX idx_kb_products_product ON kb_products(product);

CREATE TABLE kb_sources (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  fetched_at TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted'
);
CREATE INDEX idx_kb_sources_cve_id ON kb_sources(cve_id);
CREATE INDEX idx_kb_sources_url ON kb_sources(url);

CREATE TABLE kb_writeups (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  source_id TEXT REFERENCES kb_sources(id) ON DELETE CASCADE,
  title TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  language TEXT NOT NULL DEFAULT '',
  extracted_steps_json TEXT NOT NULL DEFAULT '[]',
  artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_kb_writeups_cve_id ON kb_writeups(cve_id);
CREATE INDEX idx_kb_writeups_source_id ON kb_writeups(source_id);

CREATE TABLE kb_pocs (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  source_id TEXT REFERENCES kb_sources(id) ON DELETE CASCADE,
  repo_url TEXT NOT NULL DEFAULT '',
  file_url TEXT NOT NULL DEFAULT '',
  language TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_kb_pocs_cve_id ON kb_pocs(cve_id);
CREATE INDEX idx_kb_pocs_source_id ON kb_pocs(source_id);

-- FTS5 index kept in sync with kb_cves/kb_products/kb_writeups via triggers.
-- rowid mirrors kb_cves.rowid. RebuildKBFTS can repopulate it at any time and
-- should be run after VACUUM (which may renumber implicit rowids) or imports.
CREATE VIRTUAL TABLE kb_fts USING fts5(
  cve_id,
  title,
  summary,
  description,
  products,
  tags,
  writeup_text,
  tokenize = 'unicode61 remove_diacritics 2'
);

-- +goose StatementBegin
CREATE TRIGGER kb_cves_ai AFTER INSERT ON kb_cves BEGIN
  INSERT INTO kb_fts(rowid, cve_id, title, summary, description, products, tags, writeup_text)
  VALUES (
    NEW.rowid,
    NEW.cve_id,
    NEW.title,
    NEW.summary,
    NEW.description,
    COALESCE((SELECT group_concat(p.vendor || ' ' || p.product, ' ') FROM kb_products p WHERE p.cve_id = NEW.cve_id), ''),
    NEW.tags_json,
    COALESCE((SELECT group_concat(w.title || ' ' || w.summary || ' ' || w.language || ' ' || w.extracted_steps_json, ' ') FROM kb_writeups w WHERE w.cve_id = NEW.cve_id), '')
  );
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_cves_au AFTER UPDATE ON kb_cves BEGIN
  DELETE FROM kb_fts WHERE rowid = OLD.rowid;
  INSERT INTO kb_fts(rowid, cve_id, title, summary, description, products, tags, writeup_text)
  SELECT
    c.rowid,
    c.cve_id,
    c.title,
    c.summary,
    c.description,
    COALESCE((SELECT group_concat(p.vendor || ' ' || p.product, ' ') FROM kb_products p WHERE p.cve_id = c.cve_id), ''),
    c.tags_json,
    COALESCE((SELECT group_concat(w.title || ' ' || w.summary || ' ' || w.language || ' ' || w.extracted_steps_json, ' ') FROM kb_writeups w WHERE w.cve_id = c.cve_id), '')
  FROM kb_cves c WHERE c.rowid = NEW.rowid;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_cves_ad AFTER DELETE ON kb_cves BEGIN
  DELETE FROM kb_fts WHERE rowid = OLD.rowid;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_products_ai AFTER INSERT ON kb_products BEGIN
  UPDATE kb_cves SET has_poc = has_poc WHERE cve_id = NEW.cve_id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_products_au AFTER UPDATE ON kb_products BEGIN
  UPDATE kb_cves SET has_poc = has_poc WHERE cve_id = OLD.cve_id;
  UPDATE kb_cves SET has_poc = has_poc WHERE cve_id = NEW.cve_id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_products_ad AFTER DELETE ON kb_products BEGIN
  UPDATE kb_cves SET has_poc = has_poc WHERE cve_id = OLD.cve_id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_writeups_ai AFTER INSERT ON kb_writeups BEGIN
  UPDATE kb_cves
    SET has_writeup = CASE WHEN EXISTS (SELECT 1 FROM kb_writeups WHERE cve_id = NEW.cve_id) THEN 1 ELSE 0 END
    WHERE cve_id = NEW.cve_id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_writeups_au AFTER UPDATE ON kb_writeups BEGIN
  UPDATE kb_cves
    SET has_writeup = CASE WHEN EXISTS (SELECT 1 FROM kb_writeups b WHERE b.cve_id = kb_cves.cve_id) THEN 1 ELSE 0 END
    WHERE cve_id IN (OLD.cve_id, NEW.cve_id);
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_writeups_ad AFTER DELETE ON kb_writeups BEGIN
  UPDATE kb_cves
    SET has_writeup = CASE WHEN EXISTS (SELECT 1 FROM kb_writeups WHERE cve_id = OLD.cve_id) THEN 1 ELSE 0 END
    WHERE cve_id = OLD.cve_id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_pocs_ai AFTER INSERT ON kb_pocs BEGIN
  UPDATE kb_cves
    SET has_poc = CASE WHEN EXISTS (SELECT 1 FROM kb_pocs WHERE cve_id = NEW.cve_id) THEN 1 ELSE 0 END
    WHERE cve_id = NEW.cve_id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_pocs_au AFTER UPDATE ON kb_pocs BEGIN
  UPDATE kb_cves
    SET has_poc = CASE WHEN EXISTS (SELECT 1 FROM kb_pocs p WHERE p.cve_id = kb_cves.cve_id) THEN 1 ELSE 0 END
    WHERE cve_id IN (OLD.cve_id, NEW.cve_id);
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER kb_pocs_ad AFTER DELETE ON kb_pocs BEGIN
  UPDATE kb_cves
    SET has_poc = CASE WHEN EXISTS (SELECT 1 FROM kb_pocs WHERE cve_id = OLD.cve_id) THEN 1 ELSE 0 END
    WHERE cve_id = OLD.cve_id;
END;
-- +goose StatementEnd

CREATE TABLE kb_curation_runs (
  id TEXT PRIMARY KEY,
  trigger TEXT NOT NULL,
  status TEXT NOT NULL,
  counters_json TEXT NOT NULL DEFAULT '{}',
  usage_json TEXT NOT NULL DEFAULT '{}',
  cursor_json TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_kb_curation_runs_started_at ON kb_curation_runs(started_at);
CREATE INDEX idx_kb_curation_runs_status ON kb_curation_runs(status);

CREATE TABLE kb_cursors (
  source TEXT PRIMARY KEY,
  cursor_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE curator_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0,
  interval_minutes INTEGER NOT NULL DEFAULT 360,
  initial_backfill_days INTEGER NOT NULL DEFAULT 30,
  pending_recheck_days INTEGER NOT NULL DEFAULT 30,
  max_items_per_run INTEGER NOT NULL DEFAULT 100,
  token_budget_per_run INTEGER NOT NULL DEFAULT 200000,
  model_routing_json TEXT NOT NULL DEFAULT '{}',
  enabled_sources_json TEXT NOT NULL DEFAULT '[]',
  paused INTEGER NOT NULL DEFAULT 0,
  last_run_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL DEFAULT ''
);
INSERT INTO curator_settings (id, updated_at) VALUES (1, '2026-12-17T00:00:00.000000000Z');

-- +goose Down
DROP TRIGGER IF EXISTS kb_pocs_ad;
DROP TRIGGER IF EXISTS kb_pocs_au;
DROP TRIGGER IF EXISTS kb_pocs_ai;
DROP TRIGGER IF EXISTS kb_writeups_ad;
DROP TRIGGER IF EXISTS kb_writeups_au;
DROP TRIGGER IF EXISTS kb_writeups_ai;
DROP TRIGGER IF EXISTS kb_products_ad;
DROP TRIGGER IF EXISTS kb_products_au;
DROP TRIGGER IF EXISTS kb_products_ai;
DROP TRIGGER IF EXISTS kb_cves_ad;
DROP TRIGGER IF EXISTS kb_cves_au;
DROP TRIGGER IF EXISTS kb_cves_ai;
DROP TABLE kb_fts;
DROP TABLE kb_pocs;
DROP TABLE kb_writeups;
DROP TABLE kb_sources;
DROP TABLE kb_products;
DROP TABLE kb_cves;
DROP TABLE kb_curation_runs;
DROP TABLE kb_cursors;
DROP TABLE curator_settings;
