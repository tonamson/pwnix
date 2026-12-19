-- +goose Up
-- V2 D1: CVE knowledge distiller settings, derived documents, transferable
-- attack ideas and compile runs. FTS5 indexes are external-content tables kept
-- in sync by triggers so doc/idea rows and their index text cannot drift.
-- knowledge_items.visibility marks distiller artifacts provisionally until the
-- publish transaction flips them (U7 lake otherwise unchanged).

CREATE TABLE cve_distill_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0,
  provider_profile_id TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT 'distill_v1',
  max_output_tokens INTEGER NOT NULL DEFAULT 16384 CHECK (max_output_tokens BETWEEN 1024 AND 32768),
  token_budget_per_run INTEGER NOT NULL DEFAULT 0 CHECK (token_budget_per_run >= 0),
  max_backlog INTEGER NOT NULL DEFAULT 50 CHECK (max_backlog BETWEEN 1 AND 500),
  batch_size INTEGER NOT NULL DEFAULT 10 CHECK (batch_size BETWEEN 1 AND 50),
  max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 5),
  paused INTEGER NOT NULL DEFAULT 0,
  last_run_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT 'operator'
);

INSERT INTO cve_distill_settings (id, updated_at) VALUES (1, '');

CREATE TABLE cve_distill_docs (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL UNIQUE REFERENCES kb_cves(cve_id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','running','ready','needs_review','failed','stale')),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  source_hash TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  schema_version TEXT NOT NULL DEFAULT '1',
  provider_profile_id TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'derived'
    CHECK (trust IN ('untrusted','derived','verified')),
  license_note TEXT NOT NULL DEFAULT '',
  content_hash TEXT NOT NULL DEFAULT '',
  knowledge_item_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  vuln_class TEXT NOT NULL DEFAULT '',
  cwe_json TEXT NOT NULL DEFAULT '[]',
  capec_json TEXT NOT NULL DEFAULT '[]',
  root_cause TEXT NOT NULL DEFAULT '',
  affected_component TEXT NOT NULL DEFAULT '',
  preconditions_json TEXT NOT NULL DEFAULT '[]',
  attack_primitive TEXT NOT NULL DEFAULT '',
  data_flow TEXT NOT NULL DEFAULT '',
  exploitation_methodology_json TEXT NOT NULL DEFAULT '[]',
  methodology_text TEXT NOT NULL DEFAULT '',
  constraints_json TEXT NOT NULL DEFAULT '[]',
  failure_modes_json TEXT NOT NULL DEFAULT '[]',
  detection TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  references_json TEXT NOT NULL DEFAULT '[]',
  future_target_hypotheses_json TEXT NOT NULL DEFAULT '[]',
  unresolved_gaps_json TEXT NOT NULL DEFAULT '[]',
  sources_json TEXT NOT NULL DEFAULT '[]',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  doc_json TEXT NOT NULL DEFAULT '{}',
  confidence REAL NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error TEXT NOT NULL DEFAULT '',
  last_run_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  completed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_cve_distill_docs_status ON cve_distill_docs(status);
CREATE INDEX idx_cve_distill_docs_updated ON cve_distill_docs(updated_at);
CREATE INDEX idx_cve_distill_docs_trust ON cve_distill_docs(trust);
CREATE INDEX idx_cve_distill_docs_source_hash ON cve_distill_docs(source_hash);
CREATE INDEX idx_cve_distill_docs_model_prompt ON cve_distill_docs(model, prompt_version, schema_version);
CREATE INDEX idx_cve_distill_docs_content_hash ON cve_distill_docs(content_hash);

CREATE TABLE cve_attack_ideas (
  id TEXT PRIMARY KEY,
  doc_id TEXT NOT NULL REFERENCES cve_distill_docs(id) ON DELETE CASCADE,
  cve_id TEXT NOT NULL,
  vuln_class TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  pattern_type TEXT NOT NULL,
  applies_when_json TEXT NOT NULL DEFAULT '[]',
  applies_when_text TEXT NOT NULL DEFAULT '',
  target_clues_json TEXT NOT NULL DEFAULT '[]',
  target_clues_text TEXT NOT NULL DEFAULT '',
  source_code_signals_json TEXT NOT NULL DEFAULT '[]',
  source_code_signals_text TEXT NOT NULL DEFAULT '',
  grep_heuristics_json TEXT NOT NULL DEFAULT '[]',
  grep_heuristics_text TEXT NOT NULL DEFAULT '',
  attack_hypothesis TEXT NOT NULL DEFAULT '',
  suggested_probes_json TEXT NOT NULL DEFAULT '[]',
  citations_json TEXT NOT NULL DEFAULT '[]',
  tools_json TEXT NOT NULL DEFAULT '[]',
  tools_csv TEXT NOT NULL DEFAULT '',
  tools_text TEXT NOT NULL DEFAULT '',
  cwe_json TEXT NOT NULL DEFAULT '[]',
  cwe_csv TEXT NOT NULL DEFAULT '',
  cwe_text TEXT NOT NULL DEFAULT '',
  capec_json TEXT NOT NULL DEFAULT '[]',
  capec_csv TEXT NOT NULL DEFAULT '',
  capec_text TEXT NOT NULL DEFAULT '',
  attack_technique_ids_json TEXT NOT NULL DEFAULT '[]',
  attack_technique_ids_csv TEXT NOT NULL DEFAULT '',
  attack_techniques_text TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
  trust TEXT NOT NULL DEFAULT 'derived'
    CHECK (trust IN ('untrusted','derived','verified')),
  content_hash TEXT NOT NULL DEFAULT '',
  knowledge_item_id TEXT NOT NULL DEFAULT '',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_cve_attack_ideas_doc ON cve_attack_ideas(doc_id);
CREATE INDEX idx_cve_attack_ideas_cve ON cve_attack_ideas(cve_id);
CREATE INDEX idx_cve_attack_ideas_pattern ON cve_attack_ideas(pattern_type);
CREATE INDEX idx_cve_attack_ideas_trust ON cve_attack_ideas(trust);
CREATE INDEX idx_cve_attack_ideas_confidence ON cve_attack_ideas(confidence);
CREATE INDEX idx_cve_attack_ideas_content_hash ON cve_attack_ideas(content_hash);

CREATE TABLE cve_distill_runs (
  id TEXT PRIMARY KEY,
  trigger TEXT NOT NULL CHECK (trigger IN ('auto','manual','batch','recheck')),
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued','running','completed','failed','partial')),
  requested_by TEXT NOT NULL DEFAULT 'operator',
  model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  cve_ids_json TEXT NOT NULL DEFAULT '[]',
  docs_compiled INTEGER NOT NULL DEFAULT 0 CHECK (docs_compiled >= 0),
  docs_skipped INTEGER NOT NULL DEFAULT 0 CHECK (docs_skipped >= 0),
  docs_failed INTEGER NOT NULL DEFAULT 0 CHECK (docs_failed >= 0),
  tokens_input INTEGER NOT NULL DEFAULT 0 CHECK (tokens_input >= 0),
  tokens_output INTEGER NOT NULL DEFAULT 0 CHECK (tokens_output >= 0),
  error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  completed_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_cve_distill_runs_trigger ON cve_distill_runs(trigger);
CREATE INDEX idx_cve_distill_runs_status ON cve_distill_runs(status);
CREATE INDEX idx_cve_distill_runs_created ON cve_distill_runs(created_at);

-- External-content FTS over the real persisted searchable columns.
CREATE VIRTUAL TABLE cve_distill_docs_fts USING fts5(
  cve_id,
  title,
  vuln_class,
  root_cause,
  affected_component,
  attack_primitive,
  methodology_text,
  data_flow,
  detection,
  remediation,
  content='cve_distill_docs',
  content_rowid='rowid',
  tokenize='unicode61 remove_diacritics 2'
);

-- +goose StatementBegin
CREATE TRIGGER cve_distill_docs_ai AFTER INSERT ON cve_distill_docs BEGIN
  INSERT INTO cve_distill_docs_fts(rowid, cve_id, title, vuln_class, root_cause,
    affected_component, attack_primitive, methodology_text, data_flow, detection, remediation)
  VALUES (new.rowid, new.cve_id, new.title, new.vuln_class, new.root_cause,
    new.affected_component, new.attack_primitive, new.methodology_text, new.data_flow,
    new.detection, new.remediation);
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER cve_distill_docs_ad AFTER DELETE ON cve_distill_docs BEGIN
  INSERT INTO cve_distill_docs_fts(cve_distill_docs_fts, rowid, cve_id, title, vuln_class,
    root_cause, affected_component, attack_primitive, methodology_text, data_flow, detection,
    remediation)
  VALUES ('delete', old.rowid, old.cve_id, old.title, old.vuln_class, old.root_cause,
    old.affected_component, old.attack_primitive, old.methodology_text, old.data_flow,
    old.detection, old.remediation);
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER cve_distill_docs_au AFTER UPDATE ON cve_distill_docs BEGIN
  INSERT INTO cve_distill_docs_fts(cve_distill_docs_fts, rowid, cve_id, title, vuln_class,
    root_cause, affected_component, attack_primitive, methodology_text, data_flow, detection,
    remediation)
  VALUES ('delete', old.rowid, old.cve_id, old.title, old.vuln_class, old.root_cause,
    old.affected_component, old.attack_primitive, old.methodology_text, old.data_flow,
    old.detection, old.remediation);
  INSERT INTO cve_distill_docs_fts(rowid, cve_id, title, vuln_class, root_cause,
    affected_component, attack_primitive, methodology_text, data_flow, detection, remediation)
  VALUES (new.rowid, new.cve_id, new.title, new.vuln_class, new.root_cause,
    new.affected_component, new.attack_primitive, new.methodology_text, new.data_flow,
    new.detection, new.remediation);
END;
-- +goose StatementEnd

CREATE VIRTUAL TABLE cve_attack_ideas_fts USING fts5(
  title,
  pattern_type,
  applies_when_text,
  target_clues_text,
  source_code_signals_text,
  grep_heuristics_text,
  attack_hypothesis,
  tools_text,
  cwe_text,
  capec_text,
  attack_techniques_text,
  content='cve_attack_ideas',
  content_rowid='rowid',
  tokenize='unicode61 remove_diacritics 2'
);

-- +goose StatementBegin
CREATE TRIGGER cve_attack_ideas_ai AFTER INSERT ON cve_attack_ideas BEGIN
  INSERT INTO cve_attack_ideas_fts(rowid, title, pattern_type, applies_when_text,
    target_clues_text, source_code_signals_text, grep_heuristics_text, attack_hypothesis,
    tools_text, cwe_text, capec_text, attack_techniques_text)
  VALUES (new.rowid, new.title, new.pattern_type, new.applies_when_text,
    new.target_clues_text, new.source_code_signals_text, new.grep_heuristics_text,
    new.attack_hypothesis, new.tools_text, new.cwe_text, new.capec_text,
    new.attack_techniques_text);
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER cve_attack_ideas_ad AFTER DELETE ON cve_attack_ideas BEGIN
  INSERT INTO cve_attack_ideas_fts(cve_attack_ideas_fts, rowid, title, pattern_type,
    applies_when_text, target_clues_text, source_code_signals_text, grep_heuristics_text,
    attack_hypothesis, tools_text, cwe_text, capec_text, attack_techniques_text)
  VALUES ('delete', old.rowid, old.title, old.pattern_type, old.applies_when_text,
    old.target_clues_text, old.source_code_signals_text, old.grep_heuristics_text,
    old.attack_hypothesis, old.tools_text, old.cwe_text, old.capec_text,
    old.attack_techniques_text);
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER cve_attack_ideas_au AFTER UPDATE ON cve_attack_ideas BEGIN
  INSERT INTO cve_attack_ideas_fts(cve_attack_ideas_fts, rowid, title, pattern_type,
    applies_when_text, target_clues_text, source_code_signals_text, grep_heuristics_text,
    attack_hypothesis, tools_text, cwe_text, capec_text, attack_techniques_text)
  VALUES ('delete', old.rowid, old.title, old.pattern_type, old.applies_when_text,
    old.target_clues_text, old.source_code_signals_text, old.grep_heuristics_text,
    old.attack_hypothesis, old.tools_text, old.cwe_text, old.capec_text,
    old.attack_techniques_text);
  INSERT INTO cve_attack_ideas_fts(rowid, title, pattern_type, applies_when_text,
    target_clues_text, source_code_signals_text, grep_heuristics_text, attack_hypothesis,
    tools_text, cwe_text, capec_text, attack_techniques_text)
  VALUES (new.rowid, new.title, new.pattern_type, new.applies_when_text,
    new.target_clues_text, new.source_code_signals_text, new.grep_heuristics_text,
    new.attack_hypothesis, new.tools_text, new.cwe_text, new.capec_text,
    new.attack_techniques_text);
END;
-- +goose StatementEnd

ALTER TABLE knowledge_items ADD COLUMN visibility TEXT NOT NULL DEFAULT 'published'
  CHECK (visibility IN ('published','provisional'));
CREATE INDEX idx_knowledge_items_visibility ON knowledge_items(visibility);

-- +goose Down
DROP TRIGGER IF EXISTS cve_attack_ideas_au;
DROP TRIGGER IF EXISTS cve_attack_ideas_ad;
DROP TRIGGER IF EXISTS cve_attack_ideas_ai;
DROP TRIGGER IF EXISTS cve_distill_docs_au;
DROP TRIGGER IF EXISTS cve_distill_docs_ad;
DROP TRIGGER IF EXISTS cve_distill_docs_ai;
DROP TABLE IF EXISTS cve_attack_ideas_fts;
DROP TABLE IF EXISTS cve_distill_docs_fts;
DROP TABLE IF EXISTS cve_attack_ideas;
DROP TABLE IF EXISTS cve_distill_docs;
DROP TABLE IF EXISTS cve_distill_runs;
DROP TABLE IF EXISTS cve_distill_settings;
DROP INDEX IF EXISTS idx_knowledge_items_visibility;
ALTER TABLE knowledge_items DROP COLUMN visibility;
