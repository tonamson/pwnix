package curator

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/intel"
)

func TestPipelineRecheckPendingBecomesReadyAfterDue(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.settings.PendingRecheckDays = 7
	cveID := "CVE-2026-3001"
	var refs []string
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		rec := testRecord(env.clock.Now(), cveID, refs)
		if q.CVEID != "" {
			return []intel.CVERecord{rec}, 1, nil
		}
		// Discovery window queries return the original pending record.
		rec = testRecord(now, cveID, nil)
		return []intel.CVERecord{rec}, 1, nil
	}
	run1, err := env.p.Run(ctx, "", "scheduled")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	entry, err := env.st.GetKBEntry(ctx, cveID)
	require.NoError(t, err)
	require.Equal(t, domain.KBStatusPending, entry.CVE.Status)
	require.Equal(t, now, entry.CVE.LastCheckedAt)

	cursorBefore, err := env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	backlogBefore := domain.KBCursor{
		Source:     sourceBacklog,
		CursorJSON: `{"sources":{"nvd_published":{"pending":["CVE-2026-9999"]}}}`,
		UpdatedAt:  now.Add(-time.Hour),
	}
	require.NoError(t, env.st.UpsertKBCursor(ctx, backlogBefore))

	// A ready entry older than the recheck window must never be reprocessed.
	readyID := "CVE-2026-3002"
	readyEntry := entry.CVE
	readyEntry.ID = ""
	readyEntry.CVEID = readyID
	readyEntry.Status = domain.KBStatusReady
	readyEntry.ContentHash = "ready-hash"
	readyEntry.Title = "Ready entry"
	readyEntry.Description = "Already ready CVE description."
	readyEntry.Summary = "Already ready summary."
	readyEntry.LastCheckedAt = now.Add(-60 * 24 * time.Hour)
	readyEntry.UpdatedAt = now.Add(-60 * 24 * time.Hour)
	_, err = env.st.UpsertKBCVE(ctx, readyEntry)
	require.NoError(t, err)

	env.clock.Advance(8 * 24 * time.Hour)
	recheckNow := env.clock.Now()
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>New writeup</title></head><body><p>Fresh analysis of the issue.</p></body></html>"),
	})
	writeupURL := srv.URL + "/writeup"
	refs = []string{writeupURL}
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		return gateway.CallResult{Text: validExtractionText()}, nil
	}

	run2, err := env.p.Run(ctx, "", "recheck")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	counters := parseCounters(t, run2)
	assert.Equal(t, 1, counters.Rechecked)
	assert.Equal(t, 1, counters.Discovered)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.Ready)
	assert.Equal(t, 0, counters.Pending)

	updated, err := env.st.GetKBEntry(ctx, cveID)
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, updated.CVE.Status)
	assert.True(t, updated.CVE.HasWriteup)
	assert.False(t, updated.CVE.HasPOC)
	assert.Equal(t, recheckNow, updated.CVE.LastCheckedAt)
	require.Len(t, updated.Writeups, 1)
	require.Len(t, updated.Sources, 1)
	assert.Equal(t, writeupURL, updated.Sources[0].URL)
	sources, err := env.st.ListKBSources(ctx, cveID)
	require.NoError(t, err)
	require.Len(t, sources, 1)
	assert.Equal(t, domain.ArtifactUntrusted, sources[0].Trust)
	assert.NotEmpty(t, sources[0].ArtifactID)
	assert.NotEmpty(t, sources[0].SHA256)

	// The ready entry was not reprocessed or modified.
	readyAfter, err := env.st.GetKBCVE(ctx, readyID)
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, readyAfter.Status)
	assert.Equal(t, now.Add(-60*24*time.Hour), readyAfter.LastCheckedAt)

	// Source discovery cursors are untouched by recheck.
	cursorAfter, err := env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	assert.Equal(t, cursorBefore.CursorJSON, cursorAfter.CursorJSON)
	assert.Equal(t, cursorBefore.UpdatedAt, cursorAfter.UpdatedAt)

	// The internal discovery backlog row is untouched by recheck.
	backlogAfter, err := env.st.GetKBCursor(ctx, sourceBacklog)
	require.NoError(t, err)
	assert.Equal(t, backlogBefore.CursorJSON, backlogAfter.CursorJSON)
	assert.Equal(t, backlogBefore.UpdatedAt, backlogAfter.UpdatedAt)

	evs := eventsByKind(t, env, "kb_entry_updated")
	require.NotEmpty(t, evs)
	last := decodeEventPayload(t, evs[len(evs)-1])
	assert.Equal(t, cveID, last["cve_id"])
	assert.Equal(t, "ready", last["status"])
	assert.Nil(t, last["recheck_after"])
}

func TestPipelineRecheckPendingStaysPendingWhenNoNewSources(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.settings.PendingRecheckDays = 5
	cveID := "CVE-2026-3101"
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, cveID, nil)}, 1, nil
	}
	run1, err := env.p.Run(ctx, "", "scheduled")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)

	env.clock.Advance(6 * 24 * time.Hour)
	recheckNow := env.clock.Now()
	// CVEEnrich returns the same record without references and no PoC sources exist.
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		t.Fatalf("extraction must not be called when no writeup/PoC is found")
		return gateway.CallResult{}, nil
	}
	run2, err := env.p.Run(ctx, "", "recheck")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	counters := parseCounters(t, run2)
	assert.Equal(t, 1, counters.Rechecked)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.Pending)
	assert.Equal(t, 0, counters.Ready)
	assert.Zero(t, env.gateway.callCount())

	entry, err := env.st.GetKBEntry(ctx, cveID)
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusPending, entry.CVE.Status)
	assert.Equal(t, recheckNow, entry.CVE.LastCheckedAt)
	assert.Empty(t, entry.Sources)

	evs := eventsByKind(t, env, "kb_entry_updated")
	require.Len(t, evs, 2)
	payload := decodeEventPayload(t, evs[len(evs)-1])
	assert.Equal(t, "pending", payload["status"])
	assert.Equal(t, recheckNow.Add(5*24*time.Hour).UTC().Format(time.RFC3339), payload["recheck_after"])
}

func TestPipelineRecheckNotDueSkipped(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.settings.PendingRecheckDays = 10
	cveID := "CVE-2026-3201"
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, cveID, nil)}, 1, nil
	}
	_, err := env.p.Run(ctx, "", "scheduled")
	require.NoError(t, err)
	env.clock.Advance(24 * time.Hour)

	run, err := env.p.Run(ctx, "", "recheck")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 0, counters.Rechecked)
	assert.Equal(t, 0, counters.Processed)

	entry, err := env.st.GetKBCVE(ctx, cveID)
	require.NoError(t, err)
	assert.Equal(t, now, entry.LastCheckedAt, "not-due pending entry must not be touched")
}

func TestPipelineRunWithOptionsMaxItemsOverride(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	recA := testRecord(now, "CVE-2026-3301", nil)
	recB := testRecord(now, "CVE-2026-3302", nil)
	recB.Description = "Second distinct CVE description."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	run, err := env.p.RunWithOptions(ctx, "", "manual", 1)
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.CandidatesDeferred)
	assert.Zero(t, env.p.MaxItemsOverride, "per-run override must not mutate shared Pipeline")
}

func TestPipelineResolvesCuratorProviderProfileAndSealer(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	secret := "sk-curator-secret-do-not-log"
	enc, err := env.sealer.Seal([]byte(secret))
	require.NoError(t, err)
	require.NoError(t, env.st.CreateProviderProfile(ctx, domain.ProviderProfile{
		ID:              "profile-curator",
		Name:            "Curator profile",
		Protocol:        domain.ProtocolOpenAIChat,
		BaseURL:         "http://provider.local/v1",
		APIKeyEncrypted: enc,
		AuthStyle:       domain.AuthBearer,
		DefaultModel:    "default-model",
		Models:          []string{"default-model", "curator-model"},
		Status:          "active",
		CreatedAt:       now,
		UpdatedAt:       now,
	}))
	env.settings.ModelRoutingJSON = `{"curator":{"provider_profile_id":"profile-curator","model":"curator-model"}}`
	// Production behavior: no ResolveCall override; pipeline resolves from
	// settings.ModelRoutingJSON + provider profiles + Sealer.
	env.p.ResolveCall = nil
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><body><p>Writeup content</p></body></html>"),
	})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-3401", []string{srv.URL + "/writeup"})}, 1, nil
	}
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		return gateway.CallResult{Text: validExtractionText()}, nil
	}
	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	reqs := env.gateway.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "profile-curator", reqs[0].Profile.ID)
	assert.Equal(t, "curator-model", reqs[0].Req.Model)
	assert.Equal(t, "curator", reqs[0].AgentRole)
	assert.Equal(t, secret, reqs[0].Creds.APIKey)
	entry, err := env.st.GetKBEntry(ctx, "CVE-2026-3401")
	require.NoError(t, err)
	assert.NotContains(t, entry.CVE.Summary, secret)
}
