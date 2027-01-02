package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// --- Test doubles for lifecycle/dispatch tests ---

type failingQueue struct {
	err error
}

func (f *failingQueue) Enqueue(ctx context.Context, kind string, payload []byte, runAt time.Time) (string, error) {
	return "", f.err
}
func (f *failingQueue) Claim(ctx context.Context, owner string, leaseTTL time.Duration) (*queue.Job, error) {
	return nil, nil
}
func (f *failingQueue) Heartbeat(ctx context.Context, id, owner string, leaseTTL time.Duration) error {
	return f.err
}
func (f *failingQueue) Complete(ctx context.Context, id, owner string) error { return nil }
func (f *failingQueue) Fail(ctx context.Context, id, owner, reason string) error {
	return nil
}
func (f *failingQueue) Release(ctx context.Context, id, owner string) error { return nil }
func (f *failingQueue) ReclaimExpired(ctx context.Context) (int64, error)   { return 0, nil }

type heartbeatRecordingQueue struct {
	mu        sync.Mutex
	hbCalls   int
	hbIDs     []string
	hbTTLs    []time.Duration
	hbOwners  []string
	hbSuccess chan struct{}
}

func (q *heartbeatRecordingQueue) Enqueue(ctx context.Context, kind string, payload []byte, runAt time.Time) (string, error) {
	return "", nil
}
func (q *heartbeatRecordingQueue) Claim(ctx context.Context, owner string, leaseTTL time.Duration) (*queue.Job, error) {
	return nil, nil
}
func (q *heartbeatRecordingQueue) Heartbeat(ctx context.Context, id, owner string, leaseTTL time.Duration) error {
	q.mu.Lock()
	q.hbCalls++
	q.hbIDs = append(q.hbIDs, id)
	q.hbOwners = append(q.hbOwners, owner)
	q.hbTTLs = append(q.hbTTLs, leaseTTL)
	q.mu.Unlock()
	select {
	case q.hbSuccess <- struct{}{}:
	default:
	}
	return nil
}
func (q *heartbeatRecordingQueue) Complete(ctx context.Context, id, owner string) error { return nil }
func (q *heartbeatRecordingQueue) Fail(ctx context.Context, id, owner, reason string) error {
	return nil
}
func (q *heartbeatRecordingQueue) Release(ctx context.Context, id, owner string) error { return nil }
func (q *heartbeatRecordingQueue) ReclaimExpired(ctx context.Context) (int64, error)   { return 0, nil }

// --- StoreRouter tests ---

func newTestSealer(t *testing.T) *secrets.Sealer {
	t.Helper()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	return sealer
}

func sealBytes(t *testing.T, sealer *secrets.Sealer, plaintext string) []byte {
	t.Helper()
	b, err := sealer.Seal([]byte(plaintext))
	require.NoError(t, err)
	return b
}

func TestStoreRouterRoutingAndFallback(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/router.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer := newTestSealer(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	mkProfile := func(id, status, defaultModel string, created time.Time) domain.ProviderProfile {
		return domain.ProviderProfile{
			ID: id, Name: "Profile " + id, Protocol: domain.ProtocolOpenAIChat,
			BaseURL:               "http://provider.local/v1",
			APIKeyEncrypted:       sealBytes(t, sealer, "sk-secret-key"),
			AuthStyle:             domain.AuthBearer,
			ExtraHeadersEncrypted: sealBytes(t, sealer, `{"X-Tenant":"acme"}`),
			DefaultModel:          defaultModel, Status: status, CreatedAt: created, UpdatedAt: created,
		}
	}
	require.NoError(t, st.CreateProviderProfile(ctx, mkProfile("p1", "active", "default-m1", now)))
	require.NoError(t, st.CreateProviderProfile(ctx, mkProfile("p2", "active", "default-m2", now.Add(time.Minute))))
	require.NoError(t, st.CreateProviderProfile(ctx, mkProfile("p-off", "disabled", "off-model", now.Add(2*time.Minute))))

	router := &StoreRouter{Store: st, Sealer: sealer}

	t.Run("role routing and default routing", func(t *testing.T) {
		run := domain.Run{ID: "run-1", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p2","model":"planner-model"},"default":{"provider_profile_id":"p1"}}`}
		res, err := router.Route(ctx, run, "planner")
		require.NoError(t, err)
		require.Equal(t, "p2", res.Profile.ID)
		require.Equal(t, "planner-model", res.Model)
		require.Equal(t, "sk-secret-key", res.Creds.APIKey)
		require.Equal(t, map[string]string{"X-Tenant": "acme"}, res.Creds.ExtraHeaders)

		res, err = router.Route(ctx, run, "recon")
		require.NoError(t, err)
		require.Equal(t, "p1", res.Profile.ID)
		require.Equal(t, "default-m1", res.Model)
	})

	t.Run("no routing falls back to first active", func(t *testing.T) {
		res, err := router.Route(ctx, domain.Run{ID: "run-2", ModelRoutingJSON: "{}"}, "recon")
		require.NoError(t, err)
		require.Equal(t, "p1", res.Profile.ID)
		require.Equal(t, "default-m1", res.Model)
		res, err = router.Route(ctx, domain.Run{ID: "run-2b", ModelRoutingJSON: ""}, "recon")
		require.NoError(t, err)
		require.Equal(t, "p1", res.Profile.ID)
	})

	t.Run("model-only entry uses active profile", func(t *testing.T) {
		res, err := router.Route(ctx, domain.Run{ID: "run-3", ModelRoutingJSON: `{"planner":{"model":"override-model"}}`}, "planner")
		require.NoError(t, err)
		require.Equal(t, "p1", res.Profile.ID)
		require.Equal(t, "override-model", res.Model)
	})

	t.Run("explicit profile falls back to its default model", func(t *testing.T) {
		res, err := router.Route(ctx, domain.Run{ID: "run-4", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p2"}}`}, "planner")
		require.NoError(t, err)
		require.Equal(t, "p2", res.Profile.ID)
		require.Equal(t, "default-m2", res.Model)
	})

	t.Run("strict routing decode rejects unknown fields and trailing data", func(t *testing.T) {
		_, err := router.Route(ctx, domain.Run{ID: "run-5", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p1","temperature":0.2}}`}, "planner")
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sk-secret-key")
		_, err = router.Route(ctx, domain.Run{ID: "run-5b", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p1"}} trailing`}, "planner")
		require.Error(t, err)
		_, err = router.Route(ctx, domain.Run{ID: "run-5c", ModelRoutingJSON: `not-json`}, "planner")
		require.Error(t, err)
	})

	t.Run("missing profile and missing model errors", func(t *testing.T) {
		_, err := router.Route(ctx, domain.Run{ID: "run-6", ModelRoutingJSON: `{"planner":{"provider_profile_id":"missing-profile"}}`}, "planner")
		require.Error(t, err)
		require.Contains(t, err.Error(), "missing-profile")

		require.NoError(t, st.CreateProviderProfile(ctx, domain.ProviderProfile{
			ID: "p-nomodel", Name: "No Model", Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://provider.local/v1", Status: "active", CreatedAt: now.Add(3 * time.Minute), UpdatedAt: now,
		}))
		_, err = router.Route(ctx, domain.Run{ID: "run-7", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p-nomodel"}}`}, "planner")
		require.Error(t, err)
		require.Contains(t, err.Error(), "no model")
	})

	t.Run("no active provider profile errors", func(t *testing.T) {
		emptyStore, err := store.Open(ctx, t.TempDir()+"/empty.db")
		require.NoError(t, err)
		t.Cleanup(func() { _ = emptyStore.Close() })
		emptyRouter := &StoreRouter{Store: emptyStore, Sealer: sealer}
		_, err = emptyRouter.Route(ctx, domain.Run{ID: "run-8", ModelRoutingJSON: "{}"}, "planner")
		require.Error(t, err)
		require.Contains(t, err.Error(), "no active provider profile")
	})

	t.Run("decrypt failures do not leak secrets", func(t *testing.T) {
		require.NoError(t, st.CreateProviderProfile(ctx, domain.ProviderProfile{
			ID: "p-bad", Name: "Bad", Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://provider.local/v1", APIKeyEncrypted: []byte("not-valid-ciphertext"),
			DefaultModel: "m", Status: "active", CreatedAt: now.Add(4 * time.Minute), UpdatedAt: now,
		}))
		_, err := router.Route(ctx, domain.Run{ID: "run-9", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p-bad"}}`}, "planner")
		require.Error(t, err)
		require.Contains(t, err.Error(), "decrypt")
		require.NotContains(t, err.Error(), "sk-secret-key")

		nilSealerRouter := &StoreRouter{Store: st, Sealer: nil}
		_, err = nilSealerRouter.Route(ctx, domain.Run{ID: "run-10", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p1"}}`}, "planner")
		require.Error(t, err)
		require.Contains(t, err.Error(), "sealer")
	})

	// Store now holds: p1/p2 active+model, p-off disabled, p-nomodel active no
	// model, p-bad active undecryptable. FallbackRoutes must return only the
	// other usable active profiles (one per failover target).
	t.Run("fallback routes exclude self, inactive, model-less and broken profiles", func(t *testing.T) {
		routes, err := router.FallbackRoutes(ctx, domain.Run{ID: "run-f1", ModelRoutingJSON: "{}"}, "planner", "p1")
		require.NoError(t, err)
		require.Len(t, routes, 1)
		require.Equal(t, "p2", routes[0].Profile.ID)
		require.Equal(t, "default-m2", routes[0].Model)
		require.Equal(t, "sk-secret-key", routes[0].Creds.APIKey)

		routes, err = router.FallbackRoutes(ctx, domain.Run{ID: "run-f2", ModelRoutingJSON: "{}"}, "planner", "p2")
		require.NoError(t, err)
		require.Len(t, routes, 1)
		require.Equal(t, "p1", routes[0].Profile.ID)

		// One provider configured means no failover target.
		single, err := store.Open(ctx, t.TempDir()+"/single.db")
		require.NoError(t, err)
		t.Cleanup(func() { _ = single.Close() })
		require.NoError(t, single.CreateProviderProfile(ctx, mkProfile("only", "active", "m", now)))
		singleRouter := &StoreRouter{Store: single, Sealer: sealer}
		routes, err = singleRouter.FallbackRoutes(ctx, domain.Run{ID: "run-f3", ModelRoutingJSON: "{}"}, "planner", "only")
		require.NoError(t, err)
		require.Empty(t, routes)
	})
}

func TestGuardedGatewayShouldFailover(t *testing.T) {
	ctx := context.Background()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	g := &guardedGateway{engine: &Engine{}, runID: "r1"}
	badJSON := gateway.CallResult{Text: "sorry, the server is busy"}
	goodJSON := gateway.CallResult{Text: "```json\n{\"nodes\":[]}\n```"}

	require.True(t, g.shouldFailover(ctx, gateway.CallRequest{}, gateway.CallResult{}, errors.New("provider down")))
	require.True(t, g.shouldFailover(ctx, gateway.CallRequest{ExpectJSON: true}, badJSON, nil))
	require.False(t, g.shouldFailover(ctx, gateway.CallRequest{ExpectJSON: true}, goodJSON, nil))
	require.False(t, g.shouldFailover(ctx, gateway.CallRequest{}, badJSON, nil))
	require.False(t, g.shouldFailover(cancelled, gateway.CallRequest{}, gateway.CallResult{}, errors.New("provider down")))

	noRun := &guardedGateway{engine: &Engine{}}
	require.False(t, noRun.shouldFailover(ctx, gateway.CallRequest{}, gateway.CallResult{}, errors.New("provider down")))
}

func TestStallWatchdogPausesNoProgressRun(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "honeypot loop", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	nodeID := nodes[0].ID
	// Retire the starter so the scenario is a genuine probe-only tail
	// with no live work left; the watchdog's new live-work exemption
	// would otherwise exempt a ready starter (see
	// TestStallBoundaryDoesNotPauseWhileReadyNodeExists in
	// watchdog_approved_nodes_test.go).
	require.NoError(t, h.st.UpdateNodeStatus(h.ctx, nodeID, domain.NodeDone, "{}", "{}", 1))

	mkInv := func(prefix string, runID, node string, i int) {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: fmt.Sprintf("%s-%d", prefix, i), RunID: runID, NodeID: node,
			ToolName: "http_fetch", Status: domain.InvocationDone,
			ArgsJSON: "{}", NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: h.now.Add(time.Duration(i) * time.Second), UpdatedAt: *h.now,
		}))
	}

	// Below the threshold with no findings: the run is not yet stalled.
	for i := 0; i < stallNoProgressToolCalls-1; i++ {
		mkInv("inv", run.ID, nodeID, i)
	}
	require.NoError(t, h.eng.checkStallBoundary(h.ctx, run, false))

	// One more crosses the threshold: pause the run (keeping its findings).
	mkInv("inv", run.ID, nodeID, stallNoProgressToolCalls-1)
	require.ErrorIs(t, h.eng.checkStallBoundary(h.ctx, run, false), errPaused)
	h.requireRunStatus(run.ID, domain.RunPaused)

	// A finding created after a long burst of calls resets the no-progress
	// window: a productive run is never flagged as stalled.
	run2, err := h.eng.StartRun(h.ctx, testEngagementID, "productive", "", "")
	require.NoError(t, err)
	n2, err := h.st.ListNodesByRun(h.ctx, run2.ID)
	require.NoError(t, err)
	for i := 0; i < stallNoProgressToolCalls+5; i++ {
		mkInv("inv2", run2.ID, n2[0].ID, i)
	}
	require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
		ID: "f-progress", EngagementID: testEngagementID, RunID: run2.ID,
		Title: "real bug", Severity: domain.SeverityHigh, VulnClass: "sqli",
		Status: domain.FindingStatusVerified, CWEIDsJSON: "[]", CVEIDsJSON: "[]",
		AttackTechniqueIDsJSON: "[]", AffectedAssetIDsJSON: "[]", Summary: "s",
		Confidence: 0.9, VerificationPolicy: domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: h.now.Add(time.Duration(stallNoProgressToolCalls+10) * time.Second), UpdatedAt: *h.now,
	}))
	require.NoError(t, h.eng.checkStallBoundary(h.ctx, run2, false))

	// Verification progress: a candidate created early but UPDATED (promoted to
	// verified) after a long burst must reset the window — counting only
	// CreatedAt would pause the run mid-verification. Regression guard for the
	// benchmark bug where 7 candidates never reached verified.
	run3, err := h.eng.StartRun(h.ctx, testEngagementID, "verifying", "", "")
	require.NoError(t, err)
	n3, err := h.st.ListNodesByRun(h.ctx, run3.ID)
	require.NoError(t, err)
	require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
		ID: "f-verify", EngagementID: testEngagementID, RunID: run3.ID,
		Title: "candidate", Severity: domain.SeverityCritical, VulnClass: "sqli",
		Status: domain.FindingStatusCandidate, CWEIDsJSON: "[]", CVEIDsJSON: "[]",
		AttackTechniqueIDsJSON: "[]", AffectedAssetIDsJSON: "[]", Summary: "s",
		Confidence: 0.9, VerificationPolicy: domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: *h.now, // created early
	}))
	for i := 0; i < stallNoProgressToolCalls+5; i++ {
		mkInv("inv3", run3.ID, n3[0].ID, i)
	}
	// Promote: UpdatedAt moves past the burst, CreatedAt stays early.
	require.NoError(t, h.st.UpdateFindingStatus(h.ctx, "f-verify", domain.FindingStatusVerified))
	require.NoError(t, h.eng.checkStallBoundary(h.ctx, run3, false))
}

// --- StartRun / lifecycle control tests ---

func TestStartRunValidationAndDefaults(t *testing.T) {
	ctx := context.Background()

	t.Run("missing engagement propagates ErrNotFound", func(t *testing.T) {
		h := newHarness(t)
		_, err := h.eng.StartRun(ctx, "missing-eng", "goal", "", "")
		require.ErrorIs(t, err, store.ErrNotFound)
	})

	t.Run("unauthorized and expired engagements are rejected", func(t *testing.T) {
		h := newHarness(t)
		now := *h.now
		require.NoError(t, h.st.CreateEngagement(ctx, domain.Engagement{
			ID: "draft-eng", Name: "Draft", Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now,
		}))
		_, err := h.eng.StartRun(ctx, "draft-eng", "goal", "", "")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrEngagementNotAuthorized)
		require.Contains(t, err.Error(), "not active")
		require.NoError(t, h.st.CreateEngagement(ctx, domain.Engagement{
			ID: "expired-eng", Name: "Expired", Status: domain.EngagementActive,
			ValidFrom: now.Add(-2 * time.Hour), ValidTo: now.Add(-time.Hour), CreatedAt: now, UpdatedAt: now,
		}))
		_, err = h.eng.StartRun(ctx, "expired-eng", "goal", "", "")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrEngagementNotAuthorized)
		require.Contains(t, err.Error(), "not active")
		runs, err := h.st.ListRunsByEngagement(ctx, "draft-eng")
		require.NoError(t, err)
		require.Empty(t, runs)
		job, err := h.q.Claim(ctx, "test-worker", 30*time.Second)
		require.NoError(t, err)
		require.Nil(t, job)
	})

	t.Run("empty goal rejected and defaults applied", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		_, err := h.eng.StartRun(ctx, testEngagementID, "   ", "", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "goal")

		h.seedPolicy(4321)
		run, err := h.eng.StartRun(ctx, testEngagementID, "  assess example.com  ", "", `{"planner":{"model":"m"}}`)
		require.NoError(t, err)
		require.Equal(t, "assess example.com", run.Goal)
		require.Equal(t, domain.OriginAPI, run.Origin)
		require.Equal(t, "{\"planner\":{\"model\":\"m\"}}", run.ModelRoutingJSON)
		require.Equal(t, 4321, run.BudgetTokens)
		require.Equal(t, domain.RunQueued, run.Status)

		run2, err := h.eng.StartRun(ctx, testEngagementID, "supervisor goal", domain.OriginSupervisor, "")
		require.NoError(t, err)
		require.Equal(t, domain.OriginSupervisor, run2.Origin)
		require.Equal(t, "{}", run2.ModelRoutingJSON)
		require.Equal(t, 4321, run2.BudgetTokens)
	})

	t.Run("no policy uses default risk_based and zero budget", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run, err := h.eng.StartRun(ctx, testEngagementID, "goal", "", "")
		require.NoError(t, err)
		require.Equal(t, 0, run.BudgetTokens)

		nodes, err := h.st.ListNodesByRun(ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, nodes, 1)
		require.Equal(t, domain.NodePlan, nodes[0].Type)
		require.Equal(t, domain.NodeReady, nodes[0].Status)
		require.Equal(t, "Plan", nodes[0].Title)
		require.Equal(t, agents.RolePlanner, nodes[0].AgentRole)
		require.Contains(t, nodes[0].InputJSON, "goal")

		evs, err := h.st.ListEvents(ctx, &run.ID, 0, 100)
		require.NoError(t, err)
		require.True(t, hasEventKind(evs, "run_created"))
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(evs[0].PayloadJSON), &payload))
		require.Equal(t, "goal", payload["goal"])
		require.Equal(t, domain.OriginAPI, payload["origin"])

		job, err := h.q.Claim(ctx, "worker-1", 30*time.Second)
		require.NoError(t, err)
		require.NotNil(t, job)
		require.Equal(t, JobKindRun, job.Kind)
		var jp RunJobPayload
		require.NoError(t, json.Unmarshal(job.Payload, &jp))
		require.Equal(t, run.ID, jp.RunID)
		require.Equal(t, testEngagementID, jp.EngagementID)
	})
}

func TestStartRunEnqueueFailureMarksRunFailed(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	h.eng.Queue = &failingQueue{err: errors.New("queue unavailable")}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "goal", "", "")
	require.Error(t, err)
	require.Nil(t, run)
	require.Contains(t, err.Error(), "queue unavailable")

	runs, err := h.st.ListRunsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	require.Equal(t, domain.RunFailed, runs[0].Status)
	require.Contains(t, runs[0].Error, "queue unavailable")
	require.False(t, runs[0].EndedAt.IsZero())

	evs, err := h.st.ListEvents(h.ctx, &runs[0].ID, 0, 100)
	require.NoError(t, err)
	require.True(t, hasEventKind(evs, "run_created"))
	require.True(t, hasEventKind(evs, "run_failed"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func jobKindCounts(t *testing.T, h *harness) map[string]int {
	t.Helper()
	rows, err := h.st.DB().QueryContext(h.ctx, `SELECT kind, COUNT(*) FROM jobs GROUP BY kind`)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var count int
		require.NoError(t, rows.Scan(&kind, &count))
		out[kind] = count
	}
	require.NoError(t, rows.Err())
	return out
}

func TestPauseResumeStopQueuedAndTerminalConflicts(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "control test", "", "")
	require.NoError(t, err)

	// Pause a queued run: pauses immediately.
	require.NoError(t, h.eng.PauseRun(h.ctx, run.ID))
	paused := h.requireRunStatus(run.ID, domain.RunPaused)
	require.True(t, paused.PauseRequested)
	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "pause_requested"))
	require.True(t, hasEventKind(evs, "run_paused"))
	require.NotEmpty(t, h.checkpoints(run.ID))
	// Pausing again conflicts.
	require.ErrorIs(t, h.eng.PauseRun(h.ctx, run.ID), store.ErrConflict)

	// Resume: clears flag, re-queues, enqueues resume job.
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	resumed := h.requireRunStatus(run.ID, domain.RunQueued)
	require.False(t, resumed.PauseRequested)
	require.True(t, hasEventKind(h.events(run.ID), "run_resume_requested"))
	counts := jobKindCounts(t, h)
	require.Equal(t, 1, counts[JobKindRun])
	require.Equal(t, 1, counts[JobKindResume])

	// Stop a queued run: stops immediately.
	require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
	stopped := h.requireRunStatus(run.ID, domain.RunStopped)
	require.True(t, stopped.StopRequested)
	require.False(t, stopped.EndedAt.IsZero())
	evs = h.events(run.ID)
	require.True(t, hasEventKind(evs, "stop_requested"))
	require.True(t, hasEventKind(evs, "run_stopped"))

	// Idempotent stop; conflict on pause/resume after terminal.
	require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
	require.ErrorIs(t, h.eng.PauseRun(h.ctx, run.ID), store.ErrConflict)
	require.ErrorIs(t, h.eng.ResumeRun(h.ctx, run.ID), store.ErrConflict)

	// Missing run errors.
	require.ErrorIs(t, h.eng.PauseRun(h.ctx, "missing"), store.ErrNotFound)
	require.ErrorIs(t, h.eng.ResumeRun(h.ctx, "missing"), store.ErrNotFound)
	require.ErrorIs(t, h.eng.StopRun(h.ctx, "missing"), store.ErrNotFound)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestStopQueuedRunDirectly(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "stop now", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
	stopped := h.requireRunStatus(run.ID, domain.RunStopped)
	require.True(t, stopped.StopRequested)
	require.True(t, hasEventKind(h.events(run.ID), "run_stopped"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestExecuteRunTerminalNoOp(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "terminal", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
	eventsBefore := len(h.events(run.ID))
	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	require.Equal(t, eventsBefore, len(h.events(run.ID)))
	require.ErrorIs(t, h.eng.ExecuteRun(h.ctx, "missing-run"), store.ErrNotFound)
}

func TestBudgetExceededPausesBeforePlannerCall(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "budget test", "", "")
	require.NoError(t, err)
	run.BudgetTokens = 10
	require.NoError(t, h.st.UpdateRun(h.ctx, *run))
	_, err = h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RolePlanner, ProviderProfileID: "profile-1",
		Protocol: domain.ProtocolOpenAIChat, Model: "fake-model",
		InputTokens: 10, OutputTokens: 5, TotalTokens: 15, CreatedAt: *h.now,
	})
	require.NoError(t, err)

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("gateway must not be called when budget is exceeded")
	}

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunPaused)
	require.Empty(t, h.gw.snapshot(), "planner must not be called when budget exceeded")

	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "budget_exceeded"))
	var payload map[string]any
	for _, ev := range evs {
		if ev.Kind == "budget_exceeded" {
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		}
	}
	require.EqualValues(t, 10, payload["budget_tokens"])
	require.EqualValues(t, 15, payload["used_tokens"])

	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	require.Equal(t, domain.NodeReady, planNode.Status)
	cps := h.checkpoints(run.ID)
	require.NotEmpty(t, cps)
	require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"budget_exceeded"`)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestBudgetPauseEventNotDuplicated(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "budget dup", "", "")
	require.NoError(t, err)
	run.BudgetTokens = 5
	require.NoError(t, h.st.UpdateRun(h.ctx, *run))
	_, err = h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RolePlanner, ProviderProfileID: "profile-1",
		Protocol: domain.ProtocolOpenAIChat, Model: "fake-model", TotalTokens: 10, CreatedAt: *h.now,
	})
	require.NoError(t, err)

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	// A second ExecuteRun on the budget-paused run must not emit another
	// budget_exceeded event (it returns paused immediately).
	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	require.Equal(t, 1, eventCount(h.events(run.ID), "budget_exceeded"))
}

// --- HandleJob & heartbeat tests ---

func TestHandleJobDispatchValidation(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: "bogus", Payload: []byte(`{}`)}))
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindRun, Payload: []byte(`{bad`)}))
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindRun, Payload: []byte(`{}`)}))
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindResume, Payload: []byte(`{}`)}))
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindSupervisorTurn, Payload: []byte(`{}`)}))
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindReport, Payload: []byte(`{}`)}))
	require.ErrorIs(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindReport, Payload: []byte(`{"run_id":"missing"}`)}), store.ErrNotFound)
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindCVEDistill, Payload: []byte(`{}`)}))
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindCVEResearch, Payload: []byte(`{}`)}))
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindCVEVerify, Payload: []byte(`{}`)}))
}

func TestHandleJobHeartbeat(t *testing.T) {
	q := &heartbeatRecordingQueue{hbSuccess: make(chan struct{}, 4)}
	eng := &Engine{Queue: q, HeartbeatInterval: 5 * time.Millisecond, LeaseTTL: 123 * time.Millisecond}
	job := queue.Job{ID: "job-1", Kind: JobKindReport, Payload: []byte(`{"run_id":"r1"}`), LeaseOwner: "worker-7"}
	hbCtx, stop := eng.startJobHeartbeat(context.Background(), job)
	require.NotNil(t, hbCtx)
	select {
	case <-q.hbSuccess:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat was not called")
	}
	require.NoError(t, stop())
	q.mu.Lock()
	require.GreaterOrEqual(t, q.hbCalls, 1)
	require.Equal(t, "job-1", q.hbIDs[0])
	require.Equal(t, "worker-7", q.hbOwners[0])
	require.Equal(t, 123*time.Millisecond, q.hbTTLs[0])
	q.mu.Unlock()
	// stop is idempotent and does not block.
	require.NoError(t, stop())
}

// --- Supervisor turn tests ---

func createThreadWithOperatorMessage(t *testing.T, h *harness, threadID, messageID, text string) {
	t.Helper()
	now := *h.now
	require.NoError(t, h.st.CreateSupervisorThread(h.ctx, domain.SupervisorThread{
		ID: threadID, EngagementID: testEngagementID, Title: "Chat", CreatedAt: now, UpdatedAt: now,
	}))
	content, err := json.Marshal(map[string]string{"text": text})
	require.NoError(t, err)
	require.NoError(t, h.st.AppendSupervisorMessage(h.ctx, domain.SupervisorMessage{
		ID: messageID, ThreadID: threadID, Role: domain.SupervisorRoleOperator,
		ContentJSON: string(content), CreatedAt: now,
	}))
}

func TestExecuteSupervisorTurnCreatesRun(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	createThreadWithOperatorMessage(t, h, "thread-1", "msg-1", "please assess http://example.com")

	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		switch idx {
		case 0:
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-1", Name: agents.ToolStartRunPlan,
				Arguments: `{"engagement_id":"eng-1","goal":"assess example.com"}`,
			}}}, nil
		case 1:
			return gateway.CallResult{Text: "I started a run for you."}, nil
		default:
			return gateway.CallResult{}, errors.New("unexpected extra supervisor call")
		}
	}

	jobID, err := h.eng.EnqueueSupervisorTurn(h.ctx, "thread-1", "msg-1")
	require.NoError(t, err)
	require.NotEmpty(t, jobID)

	job := h.claimJob("test-worker")
	require.Equal(t, JobKindSupervisorTurn, job.Kind)
	var payload SupervisorTurnPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, "thread-1", payload.ThreadID)
	require.Equal(t, "msg-1", payload.MessageID)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	gwCalls := h.gw.snapshot()
	require.Len(t, gwCalls, 2)
	for _, call := range gwCalls {
		require.Equal(t, agents.RoleSupervisor, call.AgentRole)
		require.Equal(t, "profile-1", call.Profile.ID)
		require.Equal(t, "fake-model", call.Req.Model)
		// Run-less Supervisor chat is attributed for trajectory capture.
		require.Empty(t, call.RunID)
		require.Equal(t, domain.TrajectorySourceSupervisor, call.ThreadSource)
		require.Equal(t, "thread-1", call.ThreadID)
		require.NotEmpty(t, call.EngagementID)
	}
	first := gwCalls[0]
	var toolNames []string
	for _, spec := range first.Req.Tools {
		toolNames = append(toolNames, spec.Name)
	}
	require.Contains(t, toolNames, agents.ToolStartRunPlan)
	require.Contains(t, toolNames, agents.ToolGetRunStatus)
	require.Contains(t, toolNames, agents.ToolGetGraphSummary)
	require.Contains(t, toolNames, agents.ToolListCaseItems)
	require.Contains(t, toolNames, agents.ToolRequestReport)
	require.Contains(t, toolNames, agents.ToolProposeRunControl)
	require.NotEmpty(t, first.Req.Messages)
	var promptText strings.Builder
	for _, m := range first.Req.Messages {
		for _, part := range m.Content {
			promptText.WriteString(part.Text)
			promptText.WriteString("\n")
		}
	}
	require.Contains(t, promptText.String(), testEngagementID)
	require.Contains(t, promptText.String(), "example.com")
	require.Contains(t, promptText.String(), "please assess http://example.com")

	runs, err := h.st.ListRunsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	createdRun := runs[0]
	require.Equal(t, domain.OriginSupervisor, createdRun.Origin)
	require.Equal(t, "assess example.com", createdRun.Goal)
	require.Equal(t, domain.RunQueued, createdRun.Status)
	nodes, err := h.st.ListNodesByRun(h.ctx, createdRun.ID)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, domain.NodePlan, nodes[0].Type)

	require.Equal(t, []string{"supervisor"}, h.router.roleList())

	msgs, err := h.st.ListSupervisorMessages(h.ctx, "thread-1", 50)
	require.NoError(t, err)
	require.Len(t, msgs, 2)
	require.Equal(t, domain.SupervisorRoleSupervisor, msgs[1].Role)
	require.Equal(t, "msg-1", payload.MessageID)
	var replyContent struct {
		Text string `json:"text"`
	}
	require.NoError(t, json.Unmarshal([]byte(msgs[1].ContentJSON), &replyContent))
	require.Equal(t, "I started a run for you.", replyContent.Text)

	allEvents, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	var supervisorReply *domain.Event
	var runCreated *domain.Event
	for i := range allEvents {
		ev := allEvents[i]
		if ev.Kind == "supervisor_reply" {
			supervisorReply = &allEvents[i]
		}
		if ev.Kind == "run_created" {
			runCreated = &allEvents[i]
		}
	}
	require.NotNil(t, supervisorReply)
	require.Nil(t, supervisorReply.RunID)
	require.Equal(t, domain.EventActorSupervisor, supervisorReply.ActorType)
	require.Contains(t, supervisorReply.PayloadJSON, "thread-1")
	require.Contains(t, supervisorReply.PayloadJSON, "msg-1")
	require.NotNil(t, runCreated)
	require.NotNil(t, runCreated.RunID)
	require.Equal(t, createdRun.ID, *runCreated.RunID)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	// The supervisor's start_run_plan tool enqueued a run job.
	runJob := h.claimJob("test-worker")
	require.Equal(t, JobKindRun, runJob.Kind)
	var rp RunJobPayload
	require.NoError(t, json.Unmarshal(runJob.Payload, &rp))
	require.Equal(t, createdRun.ID, rp.RunID)
	require.Equal(t, testEngagementID, rp.EngagementID)
}

func TestExecuteSupervisorTurnRefusesUnauthorizedWithoutGatewayCall(t *testing.T) {
	h := newHarness(t)
	now := *h.now
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: testEngagementID, Name: "Inactive", Status: domain.EngagementArchived,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	createThreadWithOperatorMessage(t, h, "thread-unauth", "msg-1", "assess example.com")
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("gateway must not be called for unauthorized engagement")
	}

	require.NoError(t, h.eng.ExecuteSupervisorTurn(h.ctx, "thread-unauth", "msg-1"))
	require.Empty(t, h.gw.snapshot())
	require.Empty(t, h.router.roleList())
	runs, err := h.st.ListRunsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, runs)
	msgs, err := h.st.ListSupervisorMessages(h.ctx, "thread-unauth", 50)
	require.NoError(t, err)
	require.Len(t, msgs, 2)
	require.Equal(t, domain.SupervisorRoleSupervisor, msgs[1].Role)
	require.Contains(t, msgs[1].ContentJSON, "can't proceed")

	allEvents, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.True(t, hasEventKind(allEvents, "supervisor_reply"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestExecuteSupervisorTurnMissingThread(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	err := h.eng.ExecuteSupervisorTurn(h.ctx, "missing-thread", "msg")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestBudgetResumeAfterRaisingBudget(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "budget resume", "", "")
	require.NoError(t, err)
	run.BudgetTokens = 10
	require.NoError(t, h.st.UpdateRun(h.ctx, *run))
	_, err = h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RolePlanner, ProviderProfileID: "profile-1",
		Protocol: domain.ProtocolOpenAIChat, Model: "fake-model", TotalTokens: 15, CreatedAt: *h.now,
	})
	require.NoError(t, err)

	job := h.claimJob("test-worker")
	require.Equal(t, JobKindRun, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	h.requireRunStatus(run.ID, domain.RunPaused)
	require.Equal(t, 1, eventCount(h.events(run.ID), "budget_exceeded"))

	// Operator raises the budget and resumes.
	current, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	current.BudgetTokens = 100
	require.NoError(t, h.st.UpdateRun(h.ctx, *current))

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "recon", SuccessCriteria: "done"},
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			return gateway.CallResult{Text: reportJSON(t, "recon done", []string{"obs"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, errors.New("unexpected role")
		}
	}
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunQueued)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))
	final := h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, 100, final.BudgetTokens)
	require.Equal(t, 1, eventCount(h.events(run.ID), "budget_exceeded"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestEnqueueApprovalResume(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "approval helper", "", "")
	require.NoError(t, err)
	require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
		ID: "approval-helper", RunID: run.ID, NodeID: "node-x", Status: domain.ApprovalPending,
		RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute),
	}))
	// Consume the initial run job so the only queued job is the resume job.
	initial := h.claimJob("test-worker")
	require.Equal(t, JobKindRun, initial.Kind)
	_, err = h.eng.EnqueueApprovalResume(h.ctx, "approval-helper")
	require.NoError(t, err)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	var p ResumeJobPayload
	require.NoError(t, json.Unmarshal(resumeJob.Payload, &p))
	require.Equal(t, run.ID, p.RunID)
	_, err = h.eng.EnqueueApprovalResume(h.ctx, "missing-approval")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestSupervisorOrchestrationTools(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	// Create a run first so read/report/propose tools have a target.
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "existing run", "", "")
	require.NoError(t, err)
	initialRunJob := h.claimJob("test-worker")
	require.Equal(t, JobKindRun, initialRunJob.Kind)

	createThreadWithOperatorMessage(t, h, "thread-tools", "msg-1", "what is the run status?")
	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		if idx == 0 {
			return gateway.CallResult{ToolCalls: []providers.ToolCall{
				{ID: "c1", Name: agents.ToolGetRunStatus, Arguments: `{"run_id":"` + run.ID + `"}`},
				{ID: "c2", Name: agents.ToolGetGraphSummary, Arguments: `{"run_id":"` + run.ID + `"}`},
				{ID: "c3", Name: agents.ToolListCaseItems, Arguments: `{"run_id":"` + run.ID + `"}`},
				{ID: "c4", Name: agents.ToolRequestReport, Arguments: `{"run_id":"` + run.ID + `"}`},
				{ID: "c5", Name: agents.ToolProposeRunControl, Arguments: `{"run_id":"` + run.ID + `","action":"pause"}`},
			}}, nil
		}
		return gateway.CallResult{Text: "Here is the run status summary."}, nil
	}
	require.NoError(t, h.eng.ExecuteSupervisorTurn(h.ctx, "thread-tools", "msg-1"))
	require.Len(t, h.gw.snapshot(), 2)

	// Run status unchanged by propose_run_control, proposal event recorded.
	unchanged := h.requireRunStatus(run.ID, domain.RunQueued)
	require.False(t, unchanged.PauseRequested)
	allEvents, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	proposalFound := false
	for _, ev := range allEvents {
		if ev.Kind == "run_control_proposed" {
			proposalFound = true
			require.Equal(t, domain.EventActorSupervisor, ev.ActorType)
			require.Contains(t, ev.PayloadJSON, `"action":"pause"`)
			require.Contains(t, ev.PayloadJSON, run.ID)
		}
	}
	require.True(t, proposalFound)

	// request_report without a configured Reports service fails closed and
	// does not enqueue the legacy M5 report job.
	reportJob, claimErr := h.q.Claim(h.ctx, "test-worker", 30*time.Second)
	require.NoError(t, claimErr)
	require.Nil(t, reportJob)

	// The tool results fed back to the model included the run status/nodes/case items.
	secondCall := h.gw.snapshot()[1]
	var combined strings.Builder
	for _, m := range secondCall.Req.Messages {
		for _, part := range m.Content {
			combined.WriteString(part.Output)
			combined.WriteString(part.Text)
		}
	}
	require.Contains(t, combined.String(), "existing run")
	require.Contains(t, combined.String(), "plan")
	require.Contains(t, combined.String(), "requested")
	require.Contains(t, combined.String(), `"proposed":true`)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
