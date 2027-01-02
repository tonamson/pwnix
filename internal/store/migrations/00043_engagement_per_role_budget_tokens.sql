-- +goose Up
-- Per-role LLM token budget cap: a single integer applied uniformly to every
-- agent role (planner, recon, exploit, analyst, verifier, lab_replay, ...).
-- When the summed total_tokens of a role's usage_records for a run reaches
-- this cap, the scheduler pauses the run with reason role_cap_reached:<role>
-- so one runaway role cannot starve the rest of the run. Default 50_000_000
-- (50M tokens) matches the roadmap's planner/recon/exploit headroom. A stored
-- zero disables the guard (backwards compatible for engagements that predate
-- the column and for operators who explicitly opt out).
-- +goose StatementBegin
ALTER TABLE engagement_policies ADD COLUMN per_role_budget_tokens INTEGER NOT NULL DEFAULT 50000000;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE engagement_policies DROP COLUMN per_role_budget_tokens;
-- +goose StatementEnd
