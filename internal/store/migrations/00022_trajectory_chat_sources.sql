-- +goose Up
-- Chat-sourced trajectories: campaign Supervisor chat ('supervisor') and the
-- site-wide assistant ('assistant') are captured alongside run trajectories
-- ('run'). Contract: one trajectory per (source, thread_id) for chat sources;
-- thread_id = supervisor_threads.id / assistant_threads.id. Assistant rows have
-- no engagement, so engagement_id becomes nullable.
--
-- SQLite cannot relax NOT NULL in place. The parent is rebuilt together with
-- its ON DELETE CASCADE children: the new children reference trajectories_new
-- so dropping the old parent (an implicit DELETE with foreign_keys=ON) cascades
-- into nothing, and the final RENAMEs rewrite the child references back to
-- "trajectories". Every column, index, FK and row is preserved.

CREATE TABLE trajectories_new (
  id TEXT PRIMARY KEY,
  engagement_id TEXT REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  thread_id TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL DEFAULT '',
  teacher_model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  harness_version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  reward_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'run' CHECK (source IN ('run','supervisor','assistant'))
);
INSERT INTO trajectories_new (id, engagement_id, run_id, thread_id, profile, environment, teacher_model,
  prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, source)
SELECT id, engagement_id, run_id, thread_id, profile, environment, teacher_model,
  prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, 'run'
FROM trajectories;

CREATE TABLE trajectory_steps_new (
  id TEXT PRIMARY KEY,
  trajectory_id TEXT NOT NULL REFERENCES trajectories_new(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL CHECK (seq >= 0),
  kind TEXT NOT NULL CHECK (kind IN ('system','user','assistant','tool','observation','report')),
  role TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  tool_name TEXT NOT NULL DEFAULT '',
  tool_call_id TEXT NOT NULL DEFAULT '',
  content_artifact_id TEXT NOT NULL DEFAULT '',
  reasoning_artifact_id TEXT NOT NULL DEFAULT '',
  usage_record_id TEXT NOT NULL DEFAULT '',
  event_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
INSERT INTO trajectory_steps_new SELECT id, trajectory_id, seq, kind, role, node_id, tool_name, tool_call_id,
  content_artifact_id, reasoning_artifact_id, usage_record_id, event_id, created_at FROM trajectory_steps;

CREATE TABLE trajectory_rewards_new (
  id TEXT PRIMARY KEY,
  trajectory_id TEXT NOT NULL REFERENCES trajectories_new(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('verifier','poc_replay','cleanup','grounding','scope','approval','route','operator')),
  metric TEXT NOT NULL,
  value REAL NOT NULL DEFAULT 0,
  weight REAL NOT NULL DEFAULT 0,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
INSERT INTO trajectory_rewards_new SELECT id, trajectory_id, source, metric, value, weight, details_json, created_at
FROM trajectory_rewards;

DROP TABLE trajectory_steps;
DROP TABLE trajectory_rewards;
DROP TABLE trajectories;
ALTER TABLE trajectories_new RENAME TO trajectories;
ALTER TABLE trajectory_steps_new RENAME TO trajectory_steps;
ALTER TABLE trajectory_rewards_new RENAME TO trajectory_rewards;

CREATE INDEX idx_trajectories_engagement ON trajectories(engagement_id);
CREATE INDEX idx_trajectories_run ON trajectories(run_id);
CREATE INDEX idx_trajectories_created ON trajectories(created_at);
CREATE INDEX idx_trajectories_source_thread ON trajectories(source, thread_id);
CREATE INDEX idx_trajectory_steps_trajectory ON trajectory_steps(trajectory_id, seq);
CREATE INDEX idx_trajectory_steps_node ON trajectory_steps(node_id);
CREATE INDEX idx_trajectory_rewards_trajectory ON trajectory_rewards(trajectory_id, created_at);

-- +goose Down
-- Chat trajectories cannot survive the restored schema (assistant rows have no
-- engagement; the source column disappears), so only run trajectories and
-- their children are kept.
CREATE TABLE trajectories_old (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  thread_id TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL DEFAULT '',
  teacher_model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  harness_version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  reward_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
INSERT INTO trajectories_old SELECT id, engagement_id, run_id, thread_id, profile, environment, teacher_model,
  prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at
FROM trajectories WHERE source = 'run' AND engagement_id IS NOT NULL;

CREATE TABLE trajectory_steps_old (
  id TEXT PRIMARY KEY,
  trajectory_id TEXT NOT NULL REFERENCES trajectories_old(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL CHECK (seq >= 0),
  kind TEXT NOT NULL CHECK (kind IN ('system','user','assistant','tool','observation','report')),
  role TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  tool_name TEXT NOT NULL DEFAULT '',
  tool_call_id TEXT NOT NULL DEFAULT '',
  content_artifact_id TEXT NOT NULL DEFAULT '',
  reasoning_artifact_id TEXT NOT NULL DEFAULT '',
  usage_record_id TEXT NOT NULL DEFAULT '',
  event_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
INSERT INTO trajectory_steps_old SELECT id, trajectory_id, seq, kind, role, node_id, tool_name, tool_call_id,
  content_artifact_id, reasoning_artifact_id, usage_record_id, event_id, created_at
FROM trajectory_steps WHERE trajectory_id IN (SELECT id FROM trajectories_old);

CREATE TABLE trajectory_rewards_old (
  id TEXT PRIMARY KEY,
  trajectory_id TEXT NOT NULL REFERENCES trajectories_old(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('verifier','poc_replay','cleanup','grounding','scope','approval','route','operator')),
  metric TEXT NOT NULL,
  value REAL NOT NULL DEFAULT 0,
  weight REAL NOT NULL DEFAULT 0,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
INSERT INTO trajectory_rewards_old SELECT id, trajectory_id, source, metric, value, weight, details_json, created_at
FROM trajectory_rewards WHERE trajectory_id IN (SELECT id FROM trajectories_old);

DROP TABLE trajectory_steps;
DROP TABLE trajectory_rewards;
DROP TABLE trajectories;
ALTER TABLE trajectories_old RENAME TO trajectories;
ALTER TABLE trajectory_steps_old RENAME TO trajectory_steps;
ALTER TABLE trajectory_rewards_old RENAME TO trajectory_rewards;

CREATE INDEX idx_trajectories_engagement ON trajectories(engagement_id);
CREATE INDEX idx_trajectories_run ON trajectories(run_id);
CREATE INDEX idx_trajectories_created ON trajectories(created_at);
CREATE INDEX idx_trajectory_steps_trajectory ON trajectory_steps(trajectory_id, seq);
CREATE INDEX idx_trajectory_steps_node ON trajectory_steps(node_id);
CREATE INDEX idx_trajectory_rewards_trajectory ON trajectory_rewards(trajectory_id, created_at);
