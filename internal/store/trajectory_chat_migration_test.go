package store

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

func requireNoFKViolations(t *testing.T, db *sql.DB) {
	t.Helper()
	rows, err := db.Query(`PRAGMA foreign_key_check`)
	require.NoError(t, err)
	defer rows.Close()
	require.False(t, rows.Next(), "foreign key violations after migration")
}

func TestTrajectoryChatSourcesMigrationUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 21))

	now := formatTime(time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, created_at, updated_at) VALUES ('eng-traj', 'Traj', ?, ?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, run_id, thread_id, profile, environment, teacher_model, status, reward_json, created_at, updated_at)
		VALUES ('traj-legacy', 'eng-traj', 'run-legacy', '', 'web', 'lab', 'model-x', 'completed', '{"total":1}', ?, ?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, role, content_artifact_id, created_at)
		VALUES ('step-legacy', 'traj-legacy', 0, 'user', 'user', 'blob-1', ?)`, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_rewards (id, trajectory_id, source, metric, value, weight, created_at)
		VALUES ('reward-legacy', 'traj-legacy', 'verifier', 'verified_finding', 1, 2, ?)`, now)
	require.NoError(t, err)

	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 22))
	requireNoFKViolations(t, db)
	cols := tableColumns(t, db, "trajectories")
	require.True(t, cols["source"])
	var source, model, rewardJSON string
	require.NoError(t, db.QueryRow(`SELECT source, teacher_model, reward_json FROM trajectories WHERE id='traj-legacy'`).Scan(&source, &model, &rewardJSON))
	require.Equal(t, "run", source)
	require.Equal(t, "model-x", model)
	require.Equal(t, `{"total":1}`, rewardJSON)
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM trajectory_steps WHERE trajectory_id='traj-legacy' AND content_artifact_id='blob-1'`))
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM trajectory_rewards WHERE trajectory_id='traj-legacy' AND weight=2`))
	for _, idx := range []string{
		"idx_trajectories_engagement", "idx_trajectories_run", "idx_trajectories_created",
		"idx_trajectories_source_thread", "idx_trajectory_steps_trajectory", "idx_trajectory_steps_node",
		"idx_trajectory_rewards_trajectory",
	} {
		require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx), idx)
	}

	// Assistant rows have no engagement; bad sources are rejected.
	_, err = db.ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, thread_id, source, created_at, updated_at)
		VALUES ('traj-assistant', NULL, 'thread-a', 'assistant', ?, ?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, created_at) VALUES ('step-assistant', 'traj-assistant', 0, 'user', ?)`, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, source, created_at, updated_at) VALUES ('traj-bad', 'eng-traj', 'bogus', ?, ?)`, now, now)
	require.Error(t, err)
	// FKs still enforced and cascading against the rebuilt parent.
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, created_at) VALUES ('step-orphan', 'missing', 0, 'user', ?)`, now)
	require.Error(t, err)

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 21))
	requireNoFKViolations(t, db)
	require.False(t, tableColumns(t, db, "trajectories")["source"])
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM trajectories`))
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM trajectory_steps`))
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM trajectory_rewards`))

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	requireNoFKViolations(t, db)
	_, err = db.ExecContext(ctx, `DELETE FROM trajectories WHERE id='traj-legacy'`)
	require.NoError(t, err)
	require.Equal(t, 0, countRows(t, db, `SELECT COUNT(*) FROM trajectory_steps`))
	require.Equal(t, 0, countRows(t, db, `SELECT COUNT(*) FROM trajectory_rewards`))
}

func TestChatTrajectoryStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir()+"/rt.db")
	require.NoError(t, err)
	defer st.Close()

	_, err = st.GetChatTrajectory(ctx, domain.TrajectorySourceAssistant, "thread-1")
	require.ErrorIs(t, err, ErrNotFound)
	tr := domain.Trajectory{ID: "traj-a", Source: domain.TrajectorySourceAssistant, ThreadID: "thread-1", Status: "active"}
	require.NoError(t, st.CreateTrajectory(ctx, tr))
	got, err := st.GetChatTrajectory(ctx, domain.TrajectorySourceAssistant, "thread-1")
	require.NoError(t, err)
	require.Equal(t, "", got.EngagementID)
	require.Equal(t, domain.TrajectorySourceAssistant, got.Source)
	_, err = st.GetChatTrajectory(ctx, domain.TrajectorySourceSupervisor, "thread-1")
	require.ErrorIs(t, err, ErrNotFound)

	// Run trajectories still require an engagement; assistant ones forbid it.
	require.Error(t, st.CreateTrajectory(ctx, domain.Trajectory{ID: "traj-r", RunID: "run-1"}))
	require.Error(t, st.CreateTrajectory(ctx, domain.Trajectory{ID: "traj-b", Source: domain.TrajectorySourceAssistant, EngagementID: "eng", ThreadID: "t"}))
	require.Error(t, st.CreateTrajectory(ctx, domain.Trajectory{ID: "traj-c", Source: domain.TrajectorySourceAssistant}))

	mode, err := st.TraceCaptureModeSetting(ctx, domain.AssistantTraceCaptureModeSetting)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureFull, mode) // missing setting defaults to full (always-on)
	require.NoError(t, st.PutSetting(ctx, domain.AssistantTraceCaptureModeSetting, "full", time.Now()))
	mode, err = st.TraceCaptureModeSetting(ctx, domain.AssistantTraceCaptureModeSetting)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureFull, mode)
	require.NoError(t, st.PutSetting(ctx, domain.AssistantTraceCaptureModeSetting, "everything", time.Now()))
	_, err = st.TraceCaptureModeSetting(ctx, domain.AssistantTraceCaptureModeSetting)
	require.Error(t, err)
}
