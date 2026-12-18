package curator

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/intel"
	"rtresearch/internal/store"
)

func TestPipelineHonorsOperatorPauseAndResume(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-6001", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-6002", []string{srv.URL + "/writeup"})
	recB.Description = "Second distinct CVE description."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	calls := 0
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		calls++
		if calls == 1 {
			ok, err := env.st.PauseKBCurationRunIfRunning(ctx, req.RunID, "paused by operator", env.clock.Now())
			require.NoError(t, err)
			require.True(t, ok)
		}
		return gateway.CallResult{Text: validExtractionText()}, nil
	}

	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, run.Status)
	assert.Equal(t, "paused by operator", run.Error)
	assert.True(t, run.EndedAt.IsZero())
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.Ready)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6001")
	require.NoError(t, err)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6002")
	assert.ErrorIs(t, err, store.ErrNotFound)

	// Resume the paused run: remaining entry is processed and run completes.
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		return gateway.CallResult{Text: validExtractionText()}, nil
	}
	resumed, err := env.p.Run(ctx, run.ID, "")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, resumed.Status)
	require.Empty(t, resumed.Error)
	counters = parseCounters(t, resumed)
	assert.Equal(t, 2, counters.Processed)
	assert.Equal(t, 2, counters.Ready)
	entryB, err := env.st.GetKBEntry(ctx, "CVE-2026-6002")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, entryB.CVE.Status)
}

func TestPipelineHonorsOperatorStop(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-6101", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-6102", []string{srv.URL + "/writeup"})
	recB.Description = "Second distinct CVE description."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	calls := 0
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		calls++
		if calls == 1 {
			ok, err := env.st.StopKBCurationRunIfActive(ctx, req.RunID, "stopped by operator", env.clock.Now())
			require.NoError(t, err)
			require.True(t, ok)
		}
		return gateway.CallResult{Text: validExtractionText()}, nil
	}

	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusStopped, run.Status)
	assert.Equal(t, "stopped by operator", run.Error)
	assert.False(t, run.EndedAt.IsZero())
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Processed)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6101")
	require.NoError(t, err)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6102")
	assert.ErrorIs(t, err, store.ErrNotFound)

	// Stop never clobbers a completed run; conditional helpers report false.
	ok, err := env.st.StopKBCurationRunIfActive(ctx, run.ID, "again", env.clock.Now())
	require.NoError(t, err)
	assert.False(t, ok)
	completed, err := env.st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		ID: "run-complete-control", Trigger: domain.KBCurationTriggerManual,
		Status: domain.KBCurationStatusCompleted, StartedAt: now,
	})
	require.NoError(t, err)
	ok, err = env.st.StopKBCurationRunIfActive(ctx, completed.ID, "again", env.clock.Now())
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = env.st.PauseKBCurationRunIfRunning(ctx, completed.ID, "again", env.clock.Now())
	require.NoError(t, err)
	assert.False(t, ok)
	stored, err := env.st.GetKBCurationRun(ctx, completed.ID)
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusCompleted, stored.Status)
}
