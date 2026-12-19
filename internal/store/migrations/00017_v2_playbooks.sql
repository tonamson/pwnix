-- +goose Up
-- V2 U2 Task 10: ATT&CK playbooks, playbook runs and KB TTP/detection rows
-- with FTS5 indexes and the kb_playbooks read view.
CREATE TABLE playbooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  profile TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  spec_json TEXT NOT NULL,
  license TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'derived',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  content_hash TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(name, version)
);
CREATE TABLE playbook_runs (
  id TEXT PRIMARY KEY,
  playbook_id TEXT NOT NULL REFERENCES playbooks(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  engagement_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  params_json TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_playbook_runs_run ON playbook_runs(run_id);
CREATE INDEX idx_playbook_runs_engagement ON playbook_runs(engagement_id);
CREATE INDEX idx_playbook_runs_playbook ON playbook_runs(playbook_id);
CREATE INDEX idx_playbook_runs_status ON playbook_runs(status);
CREATE TABLE kb_ttps (
  id TEXT PRIMARY KEY,
  technique_id TEXT NOT NULL,
  tactic TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  detection_refs_json TEXT NOT NULL DEFAULT '[]',
  playbook_ids_json TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '',
  source_version TEXT NOT NULL DEFAULT '',
  license TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  content_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(technique_id, platform)
);
CREATE INDEX idx_kb_ttps_technique ON kb_ttps(technique_id);
CREATE INDEX idx_kb_ttps_trust ON kb_ttps(trust);
CREATE INDEX idx_kb_ttps_content_hash ON kb_ttps(content_hash);
CREATE TABLE kb_detection_rules (
  id TEXT PRIMARY KEY,
  technique_id TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '',
  source_version TEXT NOT NULL DEFAULT '',
  license TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  content_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_kb_detection_rules_technique ON kb_detection_rules(technique_id);
CREATE INDEX idx_kb_detection_rules_trust ON kb_detection_rules(trust);
CREATE UNIQUE INDEX uq_kb_detection_rules_identity ON kb_detection_rules(technique_id, source, name);
CREATE VIRTUAL TABLE kb_ttps_fts USING fts5(technique_id, name, description, tactic, content='kb_ttps', content_rowid='rowid');
-- +goose StatementBegin
CREATE TRIGGER kb_ttps_ai AFTER INSERT ON kb_ttps BEGIN
  INSERT INTO kb_ttps_fts(rowid, technique_id, name, description, tactic) VALUES (new.rowid, new.technique_id, new.name, new.description, new.tactic);
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_ttps_ad AFTER DELETE ON kb_ttps BEGIN
  INSERT INTO kb_ttps_fts(kb_ttps_fts, rowid, technique_id, name, description, tactic) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.tactic);
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_ttps_au AFTER UPDATE ON kb_ttps BEGIN
  INSERT INTO kb_ttps_fts(kb_ttps_fts, rowid, technique_id, name, description, tactic) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.tactic);
  INSERT INTO kb_ttps_fts(rowid, technique_id, name, description, tactic) VALUES (new.rowid, new.technique_id, new.name, new.description, new.tactic);
END;
-- +goose StatementEnd
CREATE VIRTUAL TABLE kb_detection_rules_fts USING fts5(technique_id, name, description, content, content='kb_detection_rules', content_rowid='rowid');
-- +goose StatementBegin
CREATE TRIGGER kb_detection_rules_ai AFTER INSERT ON kb_detection_rules BEGIN
  INSERT INTO kb_detection_rules_fts(rowid, technique_id, name, description, content) VALUES (new.rowid, new.technique_id, new.name, new.description, new.content);
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_detection_rules_ad AFTER DELETE ON kb_detection_rules BEGIN
  INSERT INTO kb_detection_rules_fts(kb_detection_rules_fts, rowid, technique_id, name, description, content) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.content);
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_detection_rules_au AFTER UPDATE ON kb_detection_rules BEGIN
  INSERT INTO kb_detection_rules_fts(kb_detection_rules_fts, rowid, technique_id, name, description, content) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.content);
  INSERT INTO kb_detection_rules_fts(rowid, technique_id, name, description, content) VALUES (new.rowid, new.technique_id, new.name, new.description, new.content);
END;
-- +goose StatementEnd
CREATE VIRTUAL TABLE kb_playbooks_fts USING fts5(name, version, profile, description, content='playbooks', content_rowid='rowid');
-- +goose StatementBegin
CREATE TRIGGER playbooks_ai AFTER INSERT ON playbooks BEGIN
  INSERT INTO kb_playbooks_fts(rowid, name, version, profile, description) VALUES (new.rowid, new.name, new.version, new.profile, new.description);
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER playbooks_ad AFTER DELETE ON playbooks BEGIN
  INSERT INTO kb_playbooks_fts(kb_playbooks_fts, rowid, name, version, profile, description) VALUES('delete', old.rowid, old.name, old.version, old.profile, old.description);
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER playbooks_au AFTER UPDATE ON playbooks BEGIN
  INSERT INTO kb_playbooks_fts(kb_playbooks_fts, rowid, name, version, profile, description) VALUES('delete', old.rowid, old.name, old.version, old.profile, old.description);
  INSERT INTO kb_playbooks_fts(rowid, name, version, profile, description) VALUES (new.rowid, new.name, new.version, new.profile, new.description);
END;
-- +goose StatementEnd
CREATE VIEW kb_playbooks AS
  SELECT id, name, version, profile, description, spec_json, license, license_note, trust, provenance_json, content_hash, enabled, created_at, updated_at
  FROM playbooks;

-- +goose Down
DROP VIEW IF EXISTS kb_playbooks;
DROP TRIGGER IF EXISTS playbooks_au;
DROP TRIGGER IF EXISTS playbooks_ad;
DROP TRIGGER IF EXISTS playbooks_ai;
DROP TRIGGER IF EXISTS kb_detection_rules_au;
DROP TRIGGER IF EXISTS kb_detection_rules_ad;
DROP TRIGGER IF EXISTS kb_detection_rules_ai;
DROP TRIGGER IF EXISTS kb_ttps_au;
DROP TRIGGER IF EXISTS kb_ttps_ad;
DROP TRIGGER IF EXISTS kb_ttps_ai;
DROP TABLE IF EXISTS kb_playbooks_fts;
DROP TABLE IF EXISTS kb_detection_rules_fts;
DROP TABLE IF EXISTS kb_ttps_fts;
DROP TABLE IF EXISTS kb_detection_rules;
DROP TABLE IF EXISTS kb_ttps;
DROP TABLE IF EXISTS playbook_runs;
DROP TABLE IF EXISTS playbooks;
