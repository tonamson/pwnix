-- +goose Up
ALTER TABLE engagement_policies ADD COLUMN campaign_rules_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE engagement_policies ADD COLUMN caps_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE engagement_policies ADD COLUMN step_up_classes_json TEXT NOT NULL DEFAULT '["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]';
ALTER TABLE engagement_policies ADD COLUMN allowed_capabilities_json TEXT NOT NULL DEFAULT '[]';

ALTER TABLE approvals ADD COLUMN engagement_id TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN approval_kind TEXT NOT NULL DEFAULT 'tool_invocation';
ALTER TABLE approvals ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN session_action_id TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN plan_node_ids_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE approvals ADD COLUMN blast_radius_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE approvals ADD COLUMN cleanup_plan_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE approvals ADD COLUMN consumed_at TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN consumed_ref TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_approvals_engagement_id ON approvals(engagement_id);
CREATE INDEX idx_approvals_session_id ON approvals(session_id);

CREATE TABLE cap_counters (
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  metric TEXT NOT NULL CHECK (metric IN ('actions','hosts','accounts','sessions','vms','cloud_resources','time_box_minutes','max_tokens')),
  value INTEGER NOT NULL DEFAULT 0 CHECK (value >= 0),
  updated_at TEXT NOT NULL,
  PRIMARY KEY (engagement_id, run_id, metric)
);

-- +goose Down
DROP TABLE cap_counters;
DROP INDEX idx_approvals_session_id;
DROP INDEX idx_approvals_engagement_id;
ALTER TABLE approvals DROP COLUMN consumed_ref;
ALTER TABLE approvals DROP COLUMN consumed_at;
ALTER TABLE approvals DROP COLUMN cleanup_plan_json;
ALTER TABLE approvals DROP COLUMN blast_radius_json;
ALTER TABLE approvals DROP COLUMN plan_node_ids_json;
ALTER TABLE approvals DROP COLUMN session_action_id;
ALTER TABLE approvals DROP COLUMN session_id;
ALTER TABLE approvals DROP COLUMN approval_kind;
ALTER TABLE approvals DROP COLUMN engagement_id;
ALTER TABLE engagement_policies DROP COLUMN allowed_capabilities_json;
ALTER TABLE engagement_policies DROP COLUMN step_up_classes_json;
ALTER TABLE engagement_policies DROP COLUMN caps_json;
ALTER TABLE engagement_policies DROP COLUMN campaign_rules_json;
