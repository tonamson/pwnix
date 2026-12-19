package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/curator"
	"rtresearch/internal/queue"
	"rtresearch/internal/store"
)

func TestKBPackRefreshJobRegistrationAndHandler(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	data, err := os.ReadFile(filepath.Join("..", "curator", "testdata", "packs", "apt-ttp-v1.json"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pack.json"), data, 0o600))
	h.eng.KBPacks = &curator.OfflinePackStore{
		Store: h.st,
		Dir:   dir,
		Now:   func() time.Time { return *h.now },
	}

	jobID, err := h.eng.EnqueueKBPackRefresh(h.ctx)
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	duplicateID, err := h.eng.EnqueueKBPackRefresh(h.ctx)
	require.NoError(t, err)
	require.Equal(t, jobID, duplicateID, "active kb_pack_refresh jobs are deduplicated")
	activeJobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindKBPackRefresh)
	require.NoError(t, err)
	require.Len(t, activeJobs, 1)

	job := h.claimJob("pack-worker")
	require.Equal(t, JobKindKBPackRefresh, job.Kind)
	var payload KBPackRefreshJobPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, dir, payload.PackDir)

	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	events, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventKBPackRefresh, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	var eventPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &eventPayload))
	require.Equal(t, "completed", eventPayload["status"])
	require.Equal(t, float64(1), eventPayload["files"])
	require.Equal(t, float64(1), eventPayload["ttps_created"])

	ttp, err := h.st.GetTTPByTechniquePlatform(h.ctx, "T1046", "linux")
	require.NoError(t, err)
	require.Equal(t, "Network Service Discovery", ttp.Name)

	// Arbitrary paths and additional fields are rejected.
	err = h.eng.HandleJob(h.ctx, queue.Job{
		Kind: JobKindKBPackRefresh, Payload: []byte(`{"pack_dir":"/tmp/other"}`), LeaseOwner: "w",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match")
	err = h.eng.HandleJob(h.ctx, queue.Job{
		Kind: JobKindKBPackRefresh, Payload: []byte(`{"pack_dir":"` + dir + `","bogus":1}`), LeaseOwner: "w",
	})
	require.Error(t, err)

	// A configured-empty directory fails closed and records a failed event.
	h.eng.KBPacks.Dir = ""
	err = h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindKBPackRefresh, Payload: []byte(`{}`), LeaseOwner: "w"})
	require.ErrorIs(t, err, curator.ErrNoPackDir)
	events, err = h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventKBPackRefresh, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Contains(t, events[1].PayloadJSON, `"status":"failed"`)

	// Missing dependencies fail closed rather than silently succeeding.
	noPack := New(Config{Store: h.st, Queue: h.q, Now: func() time.Time { return *h.now }})
	_, err = noPack.EnqueueKBPackRefresh(context.Background())
	require.Error(t, err)
}
