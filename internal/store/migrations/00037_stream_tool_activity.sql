-- +goose Up
-- Live tool-call activity for the streaming chat row. Holds a JSON array of the
-- tool-call names dispatched during the current (or most recent) turn, in order,
-- so the UI can show what the assistant/supervisor is doing live instead of the
-- turn running silently. Transient UI transport, overwritten per turn.
-- +goose StatementBegin
ALTER TABLE assistant_stream_progress ADD COLUMN tool_activity TEXT NOT NULL DEFAULT '[]';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE assistant_stream_progress DROP COLUMN tool_activity;
-- +goose StatementEnd
