-- +goose Up
-- Simple-campaign create flow: capture the operator's intent at creation —
-- what to test (target scope is added separately) and the testing style.
-- test_type: 'blackbox' (external target only) or 'whitebox' (source handed over).
-- source_ref: for whitebox, the git repo URL / source path that was handed over.
ALTER TABLE engagements ADD COLUMN test_type TEXT NOT NULL DEFAULT 'blackbox';
ALTER TABLE engagements ADD COLUMN source_ref TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE engagements DROP COLUMN source_ref;
ALTER TABLE engagements DROP COLUMN test_type;
