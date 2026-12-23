package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/impactplanner"
	"pwnix/internal/store"
)

type impactPlannerCleanupExecutor struct {
	fn func(context.Context, domain.CleanupAction) (string, string, error)
}

func (e impactPlannerCleanupExecutor) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	return e.fn(ctx, action)
}

func newImpactPlannerCleanupEnv(t *testing.T) (*store.Store, domain.Engagement, domain.Run, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "impact-planner-cleanup.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-cleanup-adapter", Name: "Cleanup Adapter", Client: "owner",
		ContractRef: "C-cleanup", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	run := domain.Run{
		ID: "run-cleanup-adapter", EngagementID: eng.ID, Goal: "cleanup",
		Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: now, StartedAt: now,
	}
	require.NoError(t, st.CreateRun(ctx, run))
	return st, eng, run, now
}

func TestImpactPlannerCleanupRunnerAdapterStates(t *testing.T) {
	ctx := context.Background()

	t.Run("empty run completes", func(t *testing.T) {
		st, eng, run, now := newImpactPlannerCleanupEnv(t)
		runner := ImpactPlannerCleanupRunner{Orchestrator: &CleanupOrchestrator{Store: st, Now: func() time.Time { return now }}}
		att, err := runner.RunCleanup(ctx, eng.ID, run.ID)
		require.NoError(t, err)
		require.True(t, att.Complete)
		require.Zero(t, att.Pending)
		require.True(t, strings.HasPrefix(att.AttestationRef, "cleanup_attestation:sha256:"))
	})

	t.Run("done action completes", func(t *testing.T) {
		st, eng, run, now := newImpactPlannerCleanupEnv(t)
		require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
			ID: "ca-done", EngagementID: eng.ID, RunID: run.ID,
			Kind: domain.CleanupKindOther, TargetRef: "target-done",
			Status: domain.CleanupStatusPending, CommandJSON: "{}", AttestationJSON: "{}",
			CreatedAt: now, UpdatedAt: now,
		}))
		orch := &CleanupOrchestrator{
			Store: st, Now: func() time.Time { return now },
			Executors: map[domain.CleanupKind]CleanupExecutor{
				domain.CleanupKindOther: impactPlannerCleanupExecutor{fn: func(context.Context, domain.CleanupAction) (string, string, error) {
					return "artifact-done", `{"cleaned":true}`, nil
				}},
			},
		}
		att, err := ImpactPlannerCleanupRunner{Orchestrator: orch}.RunCleanup(ctx, eng.ID, run.ID)
		require.NoError(t, err)
		require.True(t, att.Complete)
		require.Zero(t, att.Pending)
		require.NotEmpty(t, att.AttestationRef)
		action, err := st.GetCleanupAction(ctx, "ca-done")
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, action.Status)
	})

	t.Run("skipped action completes", func(t *testing.T) {
		st, eng, run, now := newImpactPlannerCleanupEnv(t)
		require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
			ID: "ca-skip", EngagementID: eng.ID, RunID: run.ID,
			Kind: domain.CleanupKindOther, TargetRef: "target-skip",
			Status: domain.CleanupStatusPending, CommandJSON: "{}", AttestationJSON: "{}",
			CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, st.UpdateCleanupAction(ctx, "ca-skip", domain.CleanupStatusSkipped, "", "{}"))
		orch := &CleanupOrchestrator{Store: st, Now: func() time.Time { return now }}
		att, err := ImpactPlannerCleanupRunner{Orchestrator: orch}.RunCleanup(ctx, eng.ID, run.ID)
		require.NoError(t, err)
		require.True(t, att.Complete)
		require.Zero(t, att.Pending)
		require.NotEmpty(t, att.AttestationRef)
	})

	t.Run("failed action refuses completion", func(t *testing.T) {
		st, eng, run, now := newImpactPlannerCleanupEnv(t)
		require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
			ID: "ca-fail", EngagementID: eng.ID, RunID: run.ID,
			Kind: domain.CleanupKindOther, TargetRef: "target-fail",
			Status: domain.CleanupStatusPending, CommandJSON: "{}", AttestationJSON: "{}",
			CreatedAt: now, UpdatedAt: now,
		}))
		orch := &CleanupOrchestrator{
			Store: st, Now: func() time.Time { return now },
			Executors: map[domain.CleanupKind]CleanupExecutor{
				domain.CleanupKindOther: impactPlannerCleanupExecutor{fn: func(context.Context, domain.CleanupAction) (string, string, error) {
					return "", "", errors.New("cleanup failed")
				}},
			},
		}
		att, err := ImpactPlannerCleanupRunner{Orchestrator: orch}.RunCleanup(ctx, eng.ID, run.ID)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCleanupFailed)
		require.False(t, att.Complete)
		require.Equal(t, 1, att.Pending)
		require.NotEmpty(t, att.AttestationRef)
	})

	t.Run("pending and running states refuse completion", func(t *testing.T) {
		report := CleanupReport{
			RunID: "run-pending",
			Actions: []domain.CleanupAction{
				{ID: "a1", Status: domain.CleanupStatusPending},
				{ID: "a2", Status: domain.CleanupStatusRunning},
			},
			AttestationJSON: `{"run_id":"run-pending","all_done":false,"actions":[]}`,
		}
		att := impactPlannerCleanupAttestation(report, nil)
		require.False(t, att.Complete)
		require.Equal(t, 2, att.Pending)
		require.NotEmpty(t, att.AttestationRef)
	})

	t.Run("nil orchestrator fails closed", func(t *testing.T) {
		_, err := (ImpactPlannerCleanupRunner{}).RunCleanup(ctx, "eng", "run")
		require.Error(t, err)
	})
}

var _ impactplanner.CleanupRunner = ImpactPlannerCleanupRunner{}
