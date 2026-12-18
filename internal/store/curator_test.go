package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestCuratorSettingsColumnSpecificUpdatesPreserveUnrelatedFields(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	base := domain.CuratorSettings{
		Enabled:             true,
		IntervalMinutes:     60,
		InitialBackfillDays: 14,
		PendingRecheckDays:  7,
		MaxItemsPerRun:      25,
		TokenBudgetPerRun:   5000,
		ModelRoutingJSON:    `{"curator":{"model":"m"}}`,
		EnabledSourcesJSON:  `["nvd"]`,
		UpdatedAt:           now,
		UpdatedBy:           "seed",
	}
	require.NoError(t, st.UpsertCuratorSettings(ctx, base))

	lastRun := now.Add(time.Hour)
	require.NoError(t, st.UpdateCuratorSettingsLastRun(ctx, lastRun))
	pausedAt := now.Add(2 * time.Hour)
	require.NoError(t, st.SetCuratorSettingsPaused(ctx, true, pausedAt, "operator"))

	// Simulate a settings edit based on a stale snapshot: paused=false and
	// last_run_at zero must not clobber the persisted control/last-run values.
	stale := base
	stale.IntervalMinutes = 120
	stale.MaxItemsPerRun = 50
	stale.Paused = false
	stale.LastRunAt = time.Time{}
	stale.UpdatedAt = now.Add(3 * time.Hour)
	stale.UpdatedBy = "operator"
	require.NoError(t, st.UpdateCuratorSettingsEditable(ctx, stale))

	got, err := st.GetCuratorSettings(ctx)
	require.NoError(t, err)
	assert.Equal(t, 120, got.IntervalMinutes)
	assert.Equal(t, 50, got.MaxItemsPerRun)
	assert.Equal(t, `{"curator":{"model":"m"}}`, got.ModelRoutingJSON)
	assert.Equal(t, `["nvd"]`, got.EnabledSourcesJSON)
	assert.True(t, got.Paused, "editable settings update must preserve paused")
	assert.True(t, lastRun.Equal(got.LastRunAt), "editable settings update must preserve last_run_at")
	assert.Equal(t, "operator", got.UpdatedBy)
	assert.True(t, stale.UpdatedAt.Equal(got.UpdatedAt))

	// Resume clears only paused, preserving editable settings and last_run_at.
	require.NoError(t, st.SetCuratorSettingsPaused(ctx, false, now.Add(4*time.Hour), "operator"))
	got, err = st.GetCuratorSettings(ctx)
	require.NoError(t, err)
	assert.False(t, got.Paused)
	assert.Equal(t, 120, got.IntervalMinutes)
	assert.Equal(t, 50, got.MaxItemsPerRun)
	assert.Equal(t, `{"curator":{"model":"m"}}`, got.ModelRoutingJSON)
	assert.True(t, lastRun.Equal(got.LastRunAt))

	// Engine LastRunAt update never clobbers paused or editable settings.
	later := now.Add(5 * time.Hour)
	require.NoError(t, st.UpdateCuratorSettingsLastRun(ctx, later))
	got, err = st.GetCuratorSettings(ctx)
	require.NoError(t, err)
	assert.False(t, got.Paused)
	assert.Equal(t, 120, got.IntervalMinutes)
	assert.True(t, later.Equal(got.LastRunAt))
}

func TestKBCurationRunConditionalTransitionsNeverClobberControlStates(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	run, err := st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		ID: "run-cas", Trigger: domain.KBCurationTriggerManual,
		Status: domain.KBCurationStatusPaused, Error: "paused by operator",
		StartedAt: now, CountersJSON: `{"processed":1}`, UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)

	// A running checkpoint must not clobber an operator-paused run.
	stale := *run
	stale.Status = domain.KBCurationStatusRunning
	stale.Error = ""
	stale.CountersJSON = `{"processed":999}`
	ok, err := st.UpdateKBCurationRunIfStatus(ctx, stale, domain.KBCurationStatusRunning)
	require.NoError(t, err)
	assert.False(t, ok)
	stored, err := st.GetKBCurationRun(ctx, "run-cas")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusPaused, stored.Status)
	assert.Equal(t, "paused by operator", stored.Error)
	assert.Equal(t, `{"processed":1}`, stored.CountersJSON)

	// Paused -> running resume transition succeeds while still paused/running.
	resumed := *run
	resumed.Status = domain.KBCurationStatusRunning
	resumed.Error = ""
	resumed.EndedAt = time.Time{}
	ok, err = st.UpdateKBCurationRunIfStatus(ctx, resumed,
		domain.KBCurationStatusPaused, domain.KBCurationStatusRunning)
	require.NoError(t, err)
	require.True(t, ok)
	stored, err = st.GetKBCurationRun(ctx, "run-cas")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusRunning, stored.Status)
	assert.Empty(t, stored.Error)

	// Stop wins; subsequent checkpoints cannot overwrite stopped state.
	stoppedAt := now.Add(time.Minute)
	ok, err = st.StopKBCurationRunIfActive(ctx, "run-cas", "stopped by operator", stoppedAt)
	require.NoError(t, err)
	require.True(t, ok)
	clobber := *run
	clobber.Status = domain.KBCurationStatusRunning
	clobber.Error = "running again"
	clobber.CountersJSON = `{"processed":999}`
	ok, err = st.UpdateKBCurationRunIfStatus(ctx, clobber, domain.KBCurationStatusRunning)
	require.NoError(t, err)
	assert.False(t, ok)
	stored, err = st.GetKBCurationRun(ctx, "run-cas")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusStopped, stored.Status)
	assert.Equal(t, "stopped by operator", stored.Error)
	assert.True(t, stoppedAt.Equal(stored.EndedAt))
	assert.Equal(t, `{"processed":1}`, stored.CountersJSON)

	// Terminal states (stopped/completed/failed) are never clobbered by an
	// unrestricted running transition attempt.
	for _, tc := range []struct {
		id     string
		status domain.KBCurationStatus
	}{
		{"run-term-stopped", domain.KBCurationStatusStopped},
		{"run-term-completed", domain.KBCurationStatusCompleted},
		{"run-term-failed", domain.KBCurationStatusFailed},
	} {
		ended := now.Add(-time.Minute)
		_, cerr := st.CreateKBCurationRun(ctx, domain.KBCurationRun{
			ID: tc.id, Trigger: domain.KBCurationTriggerManual, Status: tc.status,
			Error: "terminal-" + string(tc.status), StartedAt: now.Add(-time.Hour), EndedAt: ended,
			CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
		})
		require.NoError(t, cerr)
		attempt := domain.KBCurationRun{
			ID: tc.id, Trigger: domain.KBCurationTriggerManual, Status: domain.KBCurationStatusRunning,
			StartedAt: now, CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
		}
		ok, uerr := st.UpdateKBCurationRunIfStatus(ctx, attempt,
			domain.KBCurationStatusPaused, domain.KBCurationStatusRunning)
		require.NoError(t, uerr)
		assert.False(t, ok, tc.id)
		got, gerr := st.GetKBCurationRun(ctx, tc.id)
		require.NoError(t, gerr)
		assert.Equal(t, tc.status, got.Status, tc.id)
		assert.Equal(t, "terminal-"+string(tc.status), got.Error, tc.id)
		assert.Equal(t, ended, got.EndedAt, tc.id)
	}
}
