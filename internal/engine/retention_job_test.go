package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/queue"
	"pwnix/internal/retention"
	"pwnix/internal/store"
)

type retentionJobFixture struct {
	t   *testing.T
	ctx context.Context
	dir string
	now time.Time
	st  *store.Store
	q   *queue.SQLiteQueue
	art *artifacts.Store
	svc *retention.Service
	eng *Engine
}

func newRetentionJobFixture(t *testing.T) *retentionJobFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "artifacts"), 0o700))
	st, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	q := queue.NewSQLite(st.DB(), queue.WithClock(nowFn))
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dataDir, "artifacts"), Now: nowFn}
	svc := &retention.Service{
		Store: st, Artifacts: art, DataDir: dataDir,
		LogDir: filepath.Join(dataDir, "logs"), BackupDir: filepath.Join(dataDir, "backups"),
		DatasetDir: filepath.Join(dataDir, "datasets"), Now: nowFn,
	}
	eng := New(Config{
		Store: st, Queue: q, WorkerID: "retention-test", Now: nowFn,
		Artifacts: art, Retention: svc,
	})
	return &retentionJobFixture{t: t, ctx: ctx, dir: dir, now: now, st: st, q: q, art: art, svc: svc, eng: eng}
}

func (fx *retentionJobFixture) seedOldArtifact(t *testing.T, id string) string {
	t.Helper()
	data := []byte("old-artifact-" + id)
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	path := filepath.Join(fx.art.Dir, sha)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	old := fx.now.AddDate(0, 0, -60)
	require.NoError(t, fx.st.CreateArtifact(fx.ctx, domain.Artifact{
		ID: id, RunID: "run", Path: path, MediaType: "text/plain", Size: int64(len(data)),
		SHA256: sha, Provenance: "test", Trust: domain.ArtifactUntrusted, CreatedAt: old,
	}))
	return path
}

func TestEnqueueRetentionCoalescesActiveJobsPerDryRun(t *testing.T) {
	fx := newRetentionJobFixture(t)
	id1, err := fx.eng.EnqueueRetention(fx.ctx, true)
	require.NoError(t, err)
	require.NotEmpty(t, id1)
	id2, err := fx.eng.EnqueueRetention(fx.ctx, true)
	require.NoError(t, err)
	require.Equal(t, id1, id2)
	require.Equal(t, 1, fx.st.JobCountByKind(fx.ctx, JobKindRetention))

	idFalse, err := fx.eng.EnqueueRetention(fx.ctx, false)
	require.NoError(t, err)
	require.NotEqual(t, id1, idFalse)
	require.Equal(t, 2, fx.st.JobCountByKind(fx.ctx, JobKindRetention))
	idFalse2, err := fx.eng.EnqueueRetention(fx.ctx, false)
	require.NoError(t, err)
	require.Equal(t, idFalse, idFalse2)
	idTrue2, err := fx.eng.EnqueueRetention(fx.ctx, true)
	require.NoError(t, err)
	require.Equal(t, id1, idTrue2)

	var raw string
	require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, `SELECT run_at FROM jobs WHERE id=?`, id1).Scan(&raw))
	require.Equal(t, "2026-12-24T12:00:00.000000000Z", raw)

	// Completing the active job allows a new one to be queued.
	_, err = fx.st.DB().ExecContext(fx.ctx, `UPDATE jobs SET status='completed' WHERE id=?`, id1)
	require.NoError(t, err)
	id3, err := fx.eng.EnqueueRetention(fx.ctx, true)
	require.NoError(t, err)
	require.NotEqual(t, id1, id3)
	require.Equal(t, 3, fx.st.JobCountByKind(fx.ctx, JobKindRetention))
}

func TestRetentionJobDryRunAndApplyRecordSummaryEventAndLastRun(t *testing.T) {
	fx := newRetentionJobFixture(t)
	oldPath := fx.seedOldArtifact(t, "art-job-old")

	// Dry-run job: retained data untouched, last_run + chained event stored.
	dryPayload := []byte(`{"dry_run":true}`)
	require.NoError(t, fx.eng.HandleJob(fx.ctx, queue.Job{Kind: JobKindRetention, Payload: dryPayload}))
	_, err := fx.st.GetArtifact(fx.ctx, "art-job-old")
	require.NoError(t, err)
	_, statErr := os.Stat(oldPath)
	require.NoError(t, statErr)
	raw, err := fx.st.GetRetentionLastRun(fx.ctx)
	require.NoError(t, err)
	var dryReport retention.Report
	require.NoError(t, json.Unmarshal([]byte(raw), &dryReport))
	require.True(t, dryReport.DryRun)
	require.Equal(t, 1, dryReport.ArtifactsRowsDeleted)
	require.Equal(t, 1, dryReport.ArtifactFilesDeleted)
	events, err := fx.st.ListEventsFiltered(fx.ctx, store.EventFilter{Kind: retention.EventRetentionCompleted, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"dry_run":true`)
	require.NotContains(t, events[0].PayloadJSON, fx.dir)
	require.NotContains(t, events[0].PayloadJSON, "old-artifact")
	require.NoError(t, fx.st.VerifyEventChain(fx.ctx))

	// Apply job: deletes retained data, updates last_run and appends exactly
	// one new chained completion event (via the service apply path).
	applyPayload := []byte(`{"dry_run":false}`)
	require.NoError(t, fx.eng.HandleJob(fx.ctx, queue.Job{Kind: JobKindRetention, Payload: applyPayload}))
	_, err = fx.st.GetArtifact(fx.ctx, "art-job-old")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr = os.Stat(oldPath)
	require.True(t, os.IsNotExist(statErr))
	raw, err = fx.st.GetRetentionLastRun(fx.ctx)
	require.NoError(t, err)
	var applyReport retention.Report
	require.NoError(t, json.Unmarshal([]byte(raw), &applyReport))
	require.False(t, applyReport.DryRun)
	require.Equal(t, 1, applyReport.ArtifactsRowsDeleted)
	events, err = fx.st.ListEventsFiltered(fx.ctx, store.EventFilter{Kind: retention.EventRetentionCompleted, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Contains(t, events[1].PayloadJSON, `"dry_run":false`)
	require.NotContains(t, events[1].PayloadJSON, fx.dir)
	require.NoError(t, fx.st.VerifyEventChain(fx.ctx))

	// Strict payload validation and unconfigured service errors.
	for _, bad := range [][]byte{nil, []byte(`{}`), []byte(`{"dry_run":"yes"}`), []byte(`{"dry_run":true,"x":1}`), []byte(`{"dry_run":true}{}`)} {
		err := fx.eng.HandleJob(fx.ctx, queue.Job{Kind: JobKindRetention, Payload: bad})
		require.Error(t, err, "payload %s", string(bad))
	}
	engNoService := New(Config{Store: fx.st, Queue: fx.q, Now: fx.eng.Now, WorkerID: "no-retention"})
	err = engNoService.HandleJob(fx.ctx, queue.Job{Kind: JobKindRetention, Payload: []byte(`{"dry_run":false}`)})
	require.Error(t, err)
	require.Contains(t, err.Error(), "retention service is not configured")
}

func TestRetentionSchedulerFakeClockCoalescesAndRespectsScheduleEnabled(t *testing.T) {
	fx := newRetentionJobFixture(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	ctx1, cancel1 := context.WithTimeout(fx.ctx, 60*time.Millisecond)
	defer cancel1()
	fx.eng.RunRetentionScheduler(ctx1, time.Hour, logger)
	require.Equal(t, 1, fx.st.JobCountByKind(fx.ctx, JobKindRetention))
	var payload string
	var runAt string
	require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, `SELECT payload, run_at FROM jobs WHERE kind=?`, JobKindRetention).Scan(&payload, &runAt))
	require.JSONEq(t, `{"dry_run":false}`, payload)
	require.Equal(t, "2026-12-24T12:00:00.000000000Z", runAt)

	// A second scheduler pass coalesces into the same active job.
	ctx2, cancel2 := context.WithTimeout(fx.ctx, 60*time.Millisecond)
	defer cancel2()
	fx.eng.RunRetentionScheduler(ctx2, time.Hour, logger)
	require.Equal(t, 1, fx.st.JobCountByKind(fx.ctx, JobKindRetention))

	// schedule_enabled=false suppresses enqueueing on a fresh store.
	fx2 := newRetentionJobFixture(t)
	policy := domain.DefaultRetentionPolicy()
	policy.ScheduleEnabled = false
	require.NoError(t, fx2.st.PutRetentionPolicy(fx2.ctx, policy, fx2.now, "operator"))
	ctx3, cancel3 := context.WithTimeout(fx2.ctx, 60*time.Millisecond)
	defer cancel3()
	fx2.eng.RunRetentionScheduler(ctx3, time.Hour, logger)
	require.Equal(t, 0, fx2.st.JobCountByKind(fx2.ctx, JobKindRetention))

	// Non-positive interval disables scheduling entirely.
	ctx4, cancel4 := context.WithTimeout(fx2.ctx, 30*time.Millisecond)
	defer cancel4()
	fx2.eng.RunRetentionScheduler(ctx4, 0, logger)
	require.Equal(t, 0, fx2.st.JobCountByKind(fx2.ctx, JobKindRetention))
}

func TestRetentionJobDecodeStrictPayload(t *testing.T) {
	p, err := decodeRetentionJobPayload([]byte(`{"dry_run":true}`))
	require.NoError(t, err)
	require.True(t, p.DryRun)
	_, err = decodeRetentionJobPayload([]byte(`{"dry_run":false,"extra":1}`))
	require.Error(t, err)
	require.NotContains(t, strings.ToLower(err.Error()), "secret")
}
