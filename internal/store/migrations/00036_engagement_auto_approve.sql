-- +goose Up
-- Auto-approve policy flag (U? supervisor auto-approve). When enabled, the
-- engine auto-approves tool invocations that would otherwise require owner
-- approval but are low-risk and carry no dangerous approval class. Default 0
-- (off): behavior is unchanged for every existing engagement until an owner
-- opts in. Medium/high/critical risk and all dangerous approval classes always
-- require explicit owner approval regardless of this flag.
-- +goose StatementBegin
ALTER TABLE engagement_policies ADD COLUMN auto_approve_low_risk INTEGER NOT NULL DEFAULT 0;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE engagement_policies DROP COLUMN auto_approve_low_risk;
-- +goose StatementEnd
