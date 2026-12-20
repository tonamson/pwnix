-- +goose Up
-- Operator thumbs up/down on assistant-role chat replies (supervisor threads
-- and the global assistant). One row per rated message; clearing a rating
-- deletes the row. Ratings feed chat trajectory rewards for preference (DPO)
-- export. thread_id/message_id are not foreign keys because they reference
-- two parent tables selected by source.

CREATE TABLE chat_feedback (
  message_id TEXT PRIMARY KEY,
  source TEXT NOT NULL CHECK (source IN ('supervisor','assistant')),
  thread_id TEXT NOT NULL,
  rating INTEGER NOT NULL CHECK (rating IN (-1, 1)),
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_chat_feedback_thread ON chat_feedback(source, thread_id);

-- +goose Down
DROP INDEX IF EXISTS idx_chat_feedback_thread;
DROP TABLE IF EXISTS chat_feedback;
