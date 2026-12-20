-- +goose Up
-- PLACEHOLDER (feedback branch only): keeps the migration sequence contiguous
-- so 00023_chat_feedback applies while the real 00022 lives on a parallel
-- branch. On merge, take the other branch's 00022_trajectory_chat_sources.sql
-- and drop this file.
SELECT 1;

-- +goose Down
SELECT 1;
