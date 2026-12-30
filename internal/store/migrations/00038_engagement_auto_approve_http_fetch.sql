-- +goose Up
-- Opt-in "trusted lab" flag: when enabled, the engine auto-approves http_fetch
-- (a read-only, in-scope HTTP GET/HEAD via the sandboxed rt-fetch wrapper) even
-- though it carries medium risk, so weak-model lab runs that fetch many
-- endpoints do not stall on an owner approval per request. Default 0 (off):
-- behavior is unchanged for every existing engagement until an owner opts in.
-- Scope is intentionally narrow: ONLY http_fetch is auto-approved here; every
-- other tool, and all dangerous/write/destructive approval classes, still
-- require explicit owner approval, and each auto-approval is still recorded as
-- an approval for audit.
-- +goose StatementBegin
ALTER TABLE engagement_policies ADD COLUMN auto_approve_http_fetch INTEGER NOT NULL DEFAULT 0;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE engagement_policies DROP COLUMN auto_approve_http_fetch;
-- +goose StatementEnd
