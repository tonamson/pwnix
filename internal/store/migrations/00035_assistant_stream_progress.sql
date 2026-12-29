-- +goose Up
-- Progressive streaming scratch state for assistant/supervisor chat turns. The
-- worker process executes turns and upserts the accumulating answer/thinking
-- here (throttled); the API process polls it to stream tokens to the client.
-- One row per (source, thread_id); the latest turn overwrites the prior one.
-- This is transient UI transport, not durable chat history (which lives in
-- assistant_messages / supervisor_messages).
-- +goose StatementBegin
CREATE TABLE IF NOT EXISTS assistant_stream_progress (
    source             TEXT NOT NULL,
    thread_id          TEXT NOT NULL,
    status             TEXT NOT NULL,
    answer             TEXT NOT NULL DEFAULT '',
    thinking           TEXT NOT NULL DEFAULT '',
    request_message_id TEXT NOT NULL DEFAULT '',
    version            INTEGER NOT NULL DEFAULT 1,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (source, thread_id)
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS assistant_stream_progress;
-- +goose StatementEnd
