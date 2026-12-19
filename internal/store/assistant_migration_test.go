package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func assistantMigrationVersion(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var version int64
	require.NoError(t, db.QueryRow(`SELECT COALESCE(MAX(version_id),0) FROM goose_db_version WHERE is_applied=1`).Scan(&version))
	return version
}

func assistantMigrationRecorded(t *testing.T, db *sql.DB, version int64) bool {
	t.Helper()
	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM goose_db_version WHERE version_id=? AND is_applied=1`, version).Scan(&count))
	return count > 0
}

func TestAssistantMigrationUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)

	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 19))
	require.Equal(t, int64(19), assistantMigrationVersion(t, db))
	for _, table := range []string{"assistant_threads", "assistant_messages", "assistant_actions"} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	for _, index := range []string{
		"idx_assistant_threads_updated",
		"idx_assistant_messages_thread_created",
		"idx_assistant_actions_thread_created",
		"idx_assistant_actions_pending",
		"idx_assistant_actions_target",
		"idx_assistant_actions_pending_unique",
	} {
		var name string
		require.NoError(t, db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&name), index)
	}

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 18))
	require.Equal(t, int64(18), assistantMigrationVersion(t, db))
	for _, table := range []string{"assistant_threads", "assistant_messages", "assistant_actions"} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	for _, index := range []string{
		"idx_assistant_threads_updated",
		"idx_assistant_messages_thread_created",
		"idx_assistant_actions_pending_unique",
	} {
		var count int
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&count))
		require.Zero(t, count, "index %s should be dropped", index)
	}

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, int64(19), assistantMigrationVersion(t, db))
	require.True(t, tableExists(t, db, "assistant_actions"))
}

func TestAssistantMigrationSchemaConstraintsAndCascade(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 19))

	threadCols := tableColumns(t, db, "assistant_threads")
	for _, col := range []string{"id", "title", "context_json", "created_at", "updated_at"} {
		require.True(t, threadCols[col], "assistant_threads missing %s", col)
	}
	messageCols := tableColumns(t, db, "assistant_messages")
	for _, col := range []string{"id", "thread_id", "role", "content_json", "context_json", "usage_record_id", "created_at"} {
		require.True(t, messageCols[col], "assistant_messages missing %s", col)
	}
	actionCols := tableColumns(t, db, "assistant_actions")
	for _, col := range []string{
		"id", "thread_id", "request_message_id", "reply_message_id", "context_json",
		"action_type", "target_key", "status", "payload_json", "payload_hash",
		"summary_json", "result_json", "error_code", "error_message", "created_at",
		"updated_at", "expires_at", "confirmed_at", "confirmed_by", "executed_at",
	} {
		require.True(t, actionCols[col], "assistant_actions missing %s", col)
	}

	ts := formatTime(mustAssistantTime())
	_, err := db.ExecContext(ctx,
		`INSERT INTO assistant_threads (id, title, context_json, created_at, updated_at) VALUES ('th-1','', '{}', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx,
		`INSERT INTO assistant_messages (id, thread_id, role, content_json, context_json, usage_record_id, created_at)
		 VALUES ('msg-1','th-1','system','{}','{}','',?)`, ts)
	require.Error(t, err, "role CHECK must reject system")

	_, err = db.ExecContext(ctx,
		`INSERT INTO assistant_messages (id, thread_id, role, content_json, context_json, usage_record_id, created_at)
		 VALUES ('msg-1','th-1','operator','{}','{}','',?)`, ts)
	require.NoError(t, err)

	insertAction := func(id, hash, status string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO assistant_actions
			(id, thread_id, request_message_id, context_json, action_type, target_key, status,
			 payload_json, payload_hash, summary_json, created_at, updated_at, expires_at)
			VALUES (?, 'th-1', 'msg-1', '{}', 'run.start', 'run:new:eng-1', ?, '{}', ?, '{}', ?, ?, ?)`,
			id, status, hash, ts, ts, ts)
		return err
	}
	require.Error(t, insertAction("act-bad", "h0", "confirmed"), "status CHECK must reject confirmed")
	require.NoError(t, insertAction("act-1", "h1", "pending"))
	require.Error(t, insertAction("act-2", "h1", "pending"), "partial unique pending dedupe index")

	_, err = db.ExecContext(ctx, `DELETE FROM assistant_threads WHERE id='th-1'`)
	require.NoError(t, err)
	for _, table := range []string{"assistant_messages", "assistant_actions"} {
		var count int
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Zero(t, count, "%s should cascade", table)
	}
}

func TestMigrationPredecessorRecorded(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 17))
	require.True(t, assistantMigrationRecorded(t, db, 17))
	require.False(t, assistantMigrationRecorded(t, db, 18))
	require.False(t, assistantMigrationRecorded(t, db, 19))
	require.NoError(t, verifyRequiredMigrationPredecessor(ctx, db, 19, 18))

	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 19))
	require.True(t, assistantMigrationRecorded(t, db, 18))
	require.True(t, assistantMigrationRecorded(t, db, 19))
	require.True(t, tableExists(t, db, "cve_distill_docs"), "D1 schema must be present")
	require.NoError(t, verifyRequiredMigrationPredecessor(ctx, db, 19, 18))
}

func TestAssistantOpenUsesCurrentMigrationTree(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.Equal(t, int64(19), assistantMigrationVersion(t, st.DB()))
	require.NoError(t, verifyRequiredMigrationPredecessor(ctx, st.DB(), 19, 18))
}

func mustAssistantTime() (t time.Time) {
	return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
}
