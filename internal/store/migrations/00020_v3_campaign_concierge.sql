-- +goose Up
-- V3 Task 1: Campaign Concierge persistence. Campaign lifecycle lives in
-- campaign_states keyed by engagement so legacy engagements without a row
-- keep existing behavior. Briefs, plans, coverage items, labs, triggers and
-- scope proposals all cascade with their engagement. Enum values are guarded
-- by CHECK constraints; unique indexes enforce version/dedupe invariants.

CREATE TABLE campaign_states (
  engagement_id TEXT PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE,
  state TEXT NOT NULL CHECK(state IN ('draft','planned','iterating','converged','reporting','completed','paused','blocked','stopped')),
  current_brief_id TEXT NOT NULL DEFAULT '',
  current_plan_id TEXT NOT NULL DEFAULT '',
  convergence_json TEXT NOT NULL DEFAULT '{}',
  waiver_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_campaign_states_engagement_state ON campaign_states(engagement_id, state);

CREATE TABLE campaign_briefs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('proposed','approved','superseded')),
  brief_json TEXT NOT NULL,
  scope_json TEXT NOT NULL DEFAULT '[]',
  impact_goals_json TEXT NOT NULL DEFAULT '[]',
  target_snapshot_hash TEXT NOT NULL,
  confirmation_text TEXT NOT NULL DEFAULT '',
  content_hash TEXT NOT NULL,
  created_by TEXT NOT NULL,
  approved_by TEXT NOT NULL DEFAULT '',
  approved_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(engagement_id, version)
);
CREATE INDEX idx_campaign_briefs_engagement_status ON campaign_briefs(engagement_id, status);
CREATE INDEX idx_campaign_briefs_engagement_created ON campaign_briefs(engagement_id, created_at);

CREATE TABLE campaign_plans (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  brief_id TEXT NOT NULL DEFAULT '',
  iteration INTEGER NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK(kind IN ('initial','update','followup')),
  status TEXT NOT NULL CHECK(status IN ('proposed','approved','running','completed','superseded','failed')),
  plan_json TEXT NOT NULL,
  reason_json TEXT NOT NULL DEFAULT '{}',
  content_hash TEXT NOT NULL,
  approved_by TEXT NOT NULL DEFAULT '',
  approved_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_campaign_plans_engagement_status ON campaign_plans(engagement_id, status);
CREATE INDEX idx_campaign_plans_engagement_created ON campaign_plans(engagement_id, created_at);
CREATE INDEX idx_campaign_plans_engagement_run ON campaign_plans(engagement_id, run_id);

CREATE TABLE campaign_coverage_items (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK(kind IN ('asset','endpoint','input','param','auth_state','hypothesis','recon_lead','chain_candidate','impact_goal')),
  dedupe_key TEXT NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('untested','in_progress','verified','not_vulnerable','blocked','skipped')),
  source TEXT NOT NULL,
  evidence_refs_json TEXT NOT NULL DEFAULT '[]',
  finding_ids_json TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(engagement_id, kind, dedupe_key)
);
CREATE INDEX idx_campaign_coverage_items_engagement_kind_status ON campaign_coverage_items(engagement_id, kind, status);
CREATE INDEX idx_campaign_coverage_items_engagement_status ON campaign_coverage_items(engagement_id, status);
CREATE INDEX idx_campaign_coverage_items_engagement_created ON campaign_coverage_items(engagement_id, created_at);
CREATE INDEX idx_campaign_coverage_items_engagement_run ON campaign_coverage_items(engagement_id, run_id);

CREATE TABLE campaign_labs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  plan_id TEXT NOT NULL DEFAULT '',
  source_artifact_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK(status IN ('planned','building','ready','running','verified','failed','stopped')),
  spec_json TEXT NOT NULL,
  credentials_refs_json TEXT NOT NULL DEFAULT '[]',
  runtime_refs_json TEXT NOT NULL DEFAULT '{}',
  evidence_refs_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_campaign_labs_engagement_status ON campaign_labs(engagement_id, status);
CREATE INDEX idx_campaign_labs_engagement_created ON campaign_labs(engagement_id, created_at);

CREATE TABLE campaign_triggers (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  phase TEXT NOT NULL CHECK(phase IN ('lab','live')),
  kind TEXT NOT NULL CHECK(kind IN ('victim_trigger','chain_milestone','lab_interaction')),
  run_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  lab_id TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL,
  payload_redacted_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  notified_at TEXT NOT NULL DEFAULT '',
  notify_error TEXT NOT NULL DEFAULT '',
  UNIQUE(engagement_id, dedupe_key)
);
CREATE INDEX idx_campaign_triggers_engagement_created ON campaign_triggers(engagement_id, created_at);
CREATE INDEX idx_campaign_triggers_engagement_run ON campaign_triggers(engagement_id, run_id);

CREATE TABLE campaign_scope_proposals (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK(status IN ('proposed','approved','rejected','superseded')),
  delta_json TEXT NOT NULL,
  attestation_text TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  approved_at TEXT NOT NULL DEFAULT '',
  approved_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_campaign_scope_proposals_engagement_status ON campaign_scope_proposals(engagement_id, status);
CREATE INDEX idx_campaign_scope_proposals_engagement_created ON campaign_scope_proposals(engagement_id, created_at);

-- +goose Down
DROP INDEX IF EXISTS idx_campaign_scope_proposals_engagement_created;
DROP INDEX IF EXISTS idx_campaign_scope_proposals_engagement_status;
DROP TABLE IF EXISTS campaign_scope_proposals;

DROP INDEX IF EXISTS idx_campaign_triggers_engagement_run;
DROP INDEX IF EXISTS idx_campaign_triggers_engagement_created;
DROP TABLE IF EXISTS campaign_triggers;

DROP INDEX IF EXISTS idx_campaign_labs_engagement_created;
DROP INDEX IF EXISTS idx_campaign_labs_engagement_status;
DROP TABLE IF EXISTS campaign_labs;

DROP INDEX IF EXISTS idx_campaign_coverage_items_engagement_run;
DROP INDEX IF EXISTS idx_campaign_coverage_items_engagement_created;
DROP INDEX IF EXISTS idx_campaign_coverage_items_engagement_status;
DROP INDEX IF EXISTS idx_campaign_coverage_items_engagement_kind_status;
DROP TABLE IF EXISTS campaign_coverage_items;

DROP INDEX IF EXISTS idx_campaign_plans_engagement_run;
DROP INDEX IF EXISTS idx_campaign_plans_engagement_created;
DROP INDEX IF EXISTS idx_campaign_plans_engagement_status;
DROP TABLE IF EXISTS campaign_plans;

DROP INDEX IF EXISTS idx_campaign_briefs_engagement_created;
DROP INDEX IF EXISTS idx_campaign_briefs_engagement_status;
DROP TABLE IF EXISTS campaign_briefs;

DROP INDEX IF EXISTS idx_campaign_states_engagement_state;
DROP TABLE IF EXISTS campaign_states;
