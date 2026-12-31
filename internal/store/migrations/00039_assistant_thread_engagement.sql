-- +goose Up
-- Bind a global assistant thread to the engagement it created. Previously the
-- global "Pwnix AI" assistant thread and an engagement's supervisor thread were
-- separate stores: the assistant created the engagement but the conversation
-- stayed in the assistant thread, so the engagement's Supervisor Chat was empty.
-- This nullable column lets Supervisor Chat surface the originating conversation.
-- Nullable: existing threads, and assistant threads that never create an
-- engagement, stay NULL; behavior is unchanged until a new engagement is created.
-- +goose StatementBegin
ALTER TABLE assistant_threads ADD COLUMN engagement_id TEXT;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE INDEX idx_assistant_threads_engagement ON assistant_threads(engagement_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_assistant_threads_engagement;
-- +goose StatementEnd
-- +goose StatementBegin
ALTER TABLE assistant_threads DROP COLUMN engagement_id;
-- +goose StatementEnd
