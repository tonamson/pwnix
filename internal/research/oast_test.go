package research

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func oastTestImageRef(name string) string {
	sum := sha256.Sum256([]byte("u5-oast-test-" + name))
	return name + "@sha256:" + fmt.Sprintf("%x", sum[:])
}

type oastTestServiceRunner struct {
	mu         sync.Mutex
	starts     []SandboxServiceRequest
	stops      []SandboxServiceRef
	probeCalls []string
	probeErr   error
	startErr   error
	stopErr    error
}

func (r *oastTestServiceRunner) Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
	return SandboxRunResult{}, errors.New("oast test runner: unexpected one-shot sandbox Run")
}

func (r *oastTestServiceRunner) ProbeImage(ctx context.Context, image string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probeCalls = append(r.probeCalls, image)
	return r.probeErr
}

func (r *oastTestServiceRunner) StartService(ctx context.Context, req SandboxServiceRequest) (SandboxServiceRef, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts = append(r.starts, req)
	if r.startErr != nil {
		return SandboxServiceRef{}, r.startErr
	}
	return SandboxServiceRef{
		ContainerID:   "cid-" + req.SessionID,
		ContainerName: oastContainerName(req.SessionID),
		NetworkName:   req.NetworkName,
		SessionID:     req.SessionID,
	}, nil
}

func (r *oastTestServiceRunner) StopService(ctx context.Context, ref SandboxServiceRef) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stops = append(r.stops, ref)
	return r.stopErr
}

func (r *oastTestServiceRunner) startRequests() []SandboxServiceRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]SandboxServiceRequest(nil), r.starts...)
}

func (r *oastTestServiceRunner) stopRequests() []SandboxServiceRef {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]SandboxServiceRef(nil), r.stops...)
}

type fakeOASTProvider struct {
	mu         sync.Mutex
	startCalls int
	pollCalls  int
	stopCalls  int
	lastStart  StartRequest
	endpoint   Endpoint
	startErr   error
	stopErr    error
	pollResult []Interaction
	pollErr    error
	startFn    func(StartRequest) (Endpoint, error)
}

func (f *fakeOASTProvider) Start(ctx context.Context, req StartRequest) (Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls++
	f.lastStart = req
	if f.startFn != nil {
		return f.startFn(req)
	}
	if f.startErr != nil {
		return Endpoint{}, f.startErr
	}
	return f.endpoint, nil
}

func (f *fakeOASTProvider) Poll(ctx context.Context, sessionID string) ([]Interaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pollCalls++
	if f.pollErr != nil {
		return nil, f.pollErr
	}
	return append([]Interaction(nil), f.pollResult...), nil
}

func (f *fakeOASTProvider) Stop(ctx context.Context, sessionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	return f.stopErr
}

func (f *fakeOASTProvider) counts() (start, poll, stop int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startCalls, f.pollCalls, f.stopCalls
}

type oastTestEnv struct {
	t           *testing.T
	ctx         context.Context
	root        string
	dbPath      string
	st          *store.Store
	arts        *artifacts.Store
	sealer      *secrets.Sealer
	engID       string
	runID       string
	nodeID      string
	now         time.Time
	runner      *oastTestServiceRunner
	avail       *ToolAvailability
	approvalSvc *approval.Service
	approvals   *ResearchApprovals
	caps        *Caps
	adapter     *OASTAdapter
}

func newOASTTestEnv(t *testing.T, cfg OASTConfig) *oastTestEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	engID := "eng-u5-oast"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "research oast", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: `{"max_actions":50,"max_sessions":10}`, UpdatedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	runner := &oastTestServiceRunner{}
	env := &oastTestEnv{
		t: t, ctx: ctx, root: root, dbPath: dbPath, st: st, sealer: sealer,
		engID: engID, runID: "run-u5-oast", nodeID: "node-u5-oast",
		now: now, runner: runner,
	}
	clock := func() time.Time { return env.now }
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(root, "artifacts"), Now: clock}
	env.arts = arts
	env.avail = &ToolAvailability{Probe: runner.ProbeImage, Now: clock, CacheTTL: time.Second}
	env.approvalSvc = &approval.Service{Store: st, Now: clock}
	env.approvals = &ResearchApprovals{Store: st, Service: env.approvalSvc, Now: clock}
	env.caps = &Caps{Tracker: &policy.CapTracker{Store: st, Now: clock}, Store: st, Now: clock}
	if cfg.ImageRef == "" {
		cfg.ImageRef = oastTestImageRef("interactsh")
	}
	if cfg.Domain == "" {
		cfg.Domain = "oast.lab.test"
	}
	if cfg.CallbackMode == "" {
		cfg.CallbackMode = DefaultOASTCallbackMode
	}
	if cfg.DefaultTTL == 0 {
		cfg.DefaultTTL = DefaultOASTTTL
	}
	if cfg.MaxTTL == 0 {
		cfg.MaxTTL = MaxOASTTTL
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 20 * time.Millisecond
	}
	env.adapter = &OASTAdapter{
		Store: st, Artifacts: arts, Redactor: vault.NewRedactor(), Runner: runner,
		Availability: env.avail, Sealer: sealer, Approvals: env.approvals, Caps: env.caps,
		Config: cfg, Now: clock,
	}
	return env
}

func (e *oastTestEnv) rowCount(table string) int {
	e.t.Helper()
	var n int
	require.NoError(e.t, e.st.DB().QueryRowContext(e.ctx, `SELECT COUNT(*) FROM `+table).Scan(&n))
	return n
}

func (e *oastTestEnv) events(kind string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsByKindAndActor(e.ctx, kind, e.engID)
	require.NoError(e.t, err)
	return evs
}

func (e *oastTestEnv) capValue(runID, metric string) int {
	e.t.Helper()
	v, err := e.st.GetCapCounter(e.ctx, e.engID, runID, metric)
	require.NoError(e.t, err)
	return v
}

func (e *oastTestEnv) rawToken(session *domain.OASTSession) string {
	e.t.Helper()
	plain, err := e.sealer.Open(session.TokenEncrypted)
	require.NoError(e.t, err)
	require.NotEmpty(e.t, string(plain))
	return string(plain)
}

func (e *oastTestEnv) assertSecretAbsentDBAndFiles(rawToken string) {
	e.t.Helper()
	if rawToken == "" {
		return
	}
	matches, _ := filepath.Glob(e.dbPath + "*")
	for _, p := range matches {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		require.NotContains(e.t, string(data), rawToken, "raw token must never be persisted in %s", p)
	}
	artMatches, _ := filepath.Glob(filepath.Join(e.root, "artifacts", "*"))
	for _, p := range artMatches {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		require.NotContains(e.t, string(data), rawToken, "raw token must never be persisted in artifact %s", p)
	}
	rows, err := e.st.DB().QueryContext(e.ctx, `SELECT payload_json FROM events`)
	require.NoError(e.t, err)
	defer rows.Close()
	for rows.Next() {
		var payload string
		require.NoError(e.t, rows.Scan(&payload))
		require.NotContains(e.t, payload, rawToken)
	}
}

func (e *oastTestEnv) approveAndStart(req OASTRequest, status domain.ApprovalStatus) (*domain.OASTSession, *Endpoint) {
	e.t.Helper()
	_, _, err := e.adapter.CreateSession(e.ctx, req)
	var step *StepUpRequiredError
	require.ErrorAs(e.t, err, &step)
	require.NotEmpty(e.t, step.ApprovalID)
	require.NotEmpty(e.t, step.ApprovalHash)
	require.Equal(e.t, []string{"oast_listener"}, step.RequiredClasses)
	pending, err := e.st.GetApproval(e.ctx, step.ApprovalID)
	require.NoError(e.t, err)
	require.Equal(e.t, domain.ApprovalPending, pending.Status)
	require.Equal(e.t, domain.ApprovalKindResearchAction, pending.ApprovalKind)
	_, err = e.approvalSvc.Decide(e.ctx, step.ApprovalID, status, "test decision")
	require.NoError(e.t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	session, ep, err := e.adapter.CreateSession(e.ctx, req)
	if status == domain.ApprovalDenied {
		require.Error(e.t, err)
		return nil, nil
	}
	require.NoError(e.t, err)
	require.NotNil(e.t, session)
	require.NotNil(e.t, ep)
	return session, ep
}

func TestOASTSessionApprovalDomainAvailabilityLifecycle(t *testing.T) {
	baseReq := func() OASTRequest {
		return OASTRequest{EngagementID: "eng-u5-oast", RunID: "run-u5-oast", NodeID: "node-u5-oast", TTL: 10 * time.Minute}
	}

	t.Run("disabled_unavailable_and_invalid_config_fail_closed_without_container", func(t *testing.T) {
		t.Run("disabled", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: false})
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrOASTNotConfigured)
			require.ErrorIs(t, err, ErrToolUnavailable)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			evs := env.events("research_tool_unavailable")
			require.NotEmpty(t, evs)
			payload := decodeEventPayload(t, evs[0])
			require.Equal(t, "oast_listener", payload["tool"])
			require.Equal(t, "oast_disabled", payload["reason"])
		})
		t.Run("missing_domain", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			env.adapter.Config.Domain = ""
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrOASTNotConfigured)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.Equal(t, "oast_domain_missing", decodeEventPayload(t, env.events("research_tool_unavailable")[0])["reason"])
		})
		t.Run("invalid_domain", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			env.adapter.Config.Domain = "oast.local"
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrOASTNotConfigured)
			require.ErrorIs(t, err, ErrToolUnavailable)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.Equal(t, "oast_domain_invalid", decodeEventPayload(t, env.events("research_tool_unavailable")[0])["reason"])
		})
		t.Run("invalid_callback_mode", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			env.adapter.Config.CallbackMode = "host_port"
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrOASTNotConfigured)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.Equal(t, "oast_callback_mode_invalid", decodeEventPayload(t, env.events("research_tool_unavailable")[0])["reason"])
		})
		t.Run("missing_image", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			env.adapter.Config.ImageRef = ""
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrToolUnavailable)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.Equal(t, "oast_image_unset", decodeEventPayload(t, env.events("research_tool_unavailable")[0])["reason"])
		})
		t.Run("invalid_image_ref", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			env.adapter.Config.ImageRef = "interactsh:latest"
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrToolUnavailable)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.Equal(t, "oast_image_invalid", decodeEventPayload(t, env.events("research_tool_unavailable")[0])["reason"])
		})
		t.Run("image_probe_unavailable", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			env.runner.probeErr = errors.New("missing image secret=PROBESECRET123")
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrToolUnavailable)
			require.NotContains(t, err.Error(), "PROBESECRET123")
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			evs := env.events("research_tool_unavailable")
			require.NotEmpty(t, evs)
			require.Equal(t, "oast_image_unavailable", decodeEventPayload(t, evs[0])["reason"])
		})
	})

	t.Run("policy_step_up_approval_consume_and_rejections", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		req := baseReq()
		_, _, err := env.adapter.CreateSession(env.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.NotEmpty(t, step.ApprovalID)
		require.NotEmpty(t, step.ApprovalHash)
		require.Equal(t, []string{"oast_listener"}, step.RequiredClasses)
		require.Contains(t, step.Error(), "step-up")
		require.Zero(t, env.rowCount("oast_sessions"))
		require.Empty(t, env.runner.startRequests())
		require.Zero(t, env.capValue(req.RunID, domain.CapMetricActions))
		require.Zero(t, env.capValue(req.RunID, domain.CapMetricSessions))
		pending, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalKindResearchAction, pending.ApprovalKind)
		require.Equal(t, domain.ApprovalPending, pending.Status)
		require.True(t, pending.ExpiresAt.Equal(env.now.Add(15*time.Minute)))
		require.Contains(t, pending.ProposedActionJSON, `"action_class":"oast_listener"`)
		require.Contains(t, pending.ProposedActionJSON, "oast.lab.test")
		require.Contains(t, pending.ProposedActionJSON, "ttl_seconds")
		require.True(t, pending.ConsumedAt.IsZero())

		// Tampering with the TTL changes the canonical binding and never consumes.
		tampered := req
		tampered.TTL = 20 * time.Minute
		_, _, err = env.adapter.CreateSession(env.ctx, OASTRequest{
			EngagementID: tampered.EngagementID, RunID: tampered.RunID, NodeID: tampered.NodeID,
			TTL: tampered.TTL, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
		})
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		require.Zero(t, env.rowCount("oast_sessions"))
		require.Empty(t, env.runner.startRequests())
		still, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.True(t, still.ConsumedAt.IsZero())

		// Partial credentials fail closed.
		_, _, err = env.adapter.CreateSession(env.ctx, OASTRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID, TTL: req.TTL,
			ApprovalID: step.ApprovalID,
		})
		require.ErrorIs(t, err, store.ErrApprovalInvalid)
		require.Zero(t, env.rowCount("oast_sessions"))

		_, err = env.approvalSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, err)
		req.ApprovalID = step.ApprovalID
		req.ApprovalHash = step.ApprovalHash
		session, ep, err := env.adapter.CreateSession(env.ctx, req)
		require.NoError(t, err)
		require.NotNil(t, session)
		require.NotNil(t, ep)
		require.Equal(t, domain.OASTStatusRunning, session.Status)
		require.Equal(t, env.engID, session.EngagementID)
		require.Equal(t, req.RunID, session.RunID)
		require.Equal(t, req.NodeID, session.NodeID)
		require.Equal(t, 600, session.TTLSeconds)
		require.True(t, session.ExpiresAt.Equal(env.now.Add(10*time.Minute)))
		require.True(t, session.CreatedAt.Equal(env.now))
		require.Equal(t, ep.SessionID, session.ID)
		require.Equal(t, ep.CorrelationDomain, session.CorrelationDomain)
		require.Regexp(t, `^https://[a-z0-9]+\.oast\.lab\.test$`, ep.CorrelationDomain)
		require.NotEmpty(t, ep.URL)
		require.Contains(t, ep.URL, "pwnix-oast-")
		require.NotContains(t, fmt.Sprint(*ep), "token")
		encodedEp, err := json.Marshal(ep)
		require.NoError(t, err)
		encodedSess, err := json.Marshal(session)
		require.NoError(t, err)
		require.NotContains(t, string(encodedEp), "token")
		require.NotContains(t, string(encodedSess), "token_encrypted")
		rawToken := env.rawToken(session)
		require.NotEmpty(t, rawToken)
		require.NotEqual(t, rawToken, string(session.TokenEncrypted))
		require.True(t, bytes.Contains(session.TokenEncrypted, []byte{}) && len(session.TokenEncrypted) > len(rawToken))
		require.NotContains(t, string(encodedEp), rawToken)
		require.NotContains(t, string(encodedSess), rawToken)
		require.Equal(t, 1, env.rowCount("oast_sessions"))
		require.Equal(t, 1, env.capValue(req.RunID, domain.CapMetricActions))
		require.Equal(t, 1, env.capValue(req.RunID, domain.CapMetricSessions))
		starts := env.runner.startRequests()
		require.Len(t, starts, 1)
		startReq := starts[0]
		require.Equal(t, oastTestImageRef("interactsh"), startReq.ImageRef)
		require.Equal(t, OASTNetworkName, startReq.NetworkName)
		require.Equal(t, "oast-net", startReq.NetworkName)
		require.Equal(t, "oast_listener", startReq.Kind)
		require.Equal(t, req.EngagementID, startReq.EngagementID)
		require.Equal(t, req.RunID, startReq.RunID)
		require.Equal(t, req.NodeID, startReq.NodeID)
		require.Equal(t, session.ID, startReq.SessionID)
		require.Equal(t, 10*time.Minute, startReq.TTL)
		require.Equal(t, "oast_listener", startReq.Labels["research.kind"])
		require.Equal(t, session.ID, startReq.Labels["research.session_id"])
		require.NotContains(t, fmt.Sprintf("%+v", startReq), rawToken)
		require.NotContains(t, string(mustJSON(t, startReq)), rawToken)

		// Cleanup action is registered pending with no token.
		cleanups, err := env.st.ListCleanupActionsByRun(env.ctx, req.RunID)
		require.NoError(t, err)
		require.Len(t, cleanups, 1)
		require.Equal(t, domain.CleanupStatusPending, cleanups[0].Status)
		require.Equal(t, session.ID, cleanups[0].TargetRef)
		require.NotContains(t, cleanups[0].CommandJSON, rawToken)
		require.Contains(t, cleanups[0].CommandJSON, "oast-net")

		// Only an IDs-only oast_session_created event; no token/ciphertext.
		created := env.events("oast_session_created")
		require.Len(t, created, 1)
		createdPayload := decodeEventPayload(t, created[0])
		allowedCreated := map[string]bool{
			"engagement_id": true, "run_id": true, "node_id": true, "session_id": true,
		}
		for key := range createdPayload {
			require.True(t, allowedCreated[key], "unexpected oast_session_created key %q", key)
		}
		require.Equal(t, session.ID, createdPayload["session_id"])
		require.NotContains(t, created[0].PayloadJSON, rawToken)
		require.NotContains(t, created[0].PayloadJSON, ep.CorrelationDomain)
		env.assertSecretAbsentDBAndFiles(rawToken)

		// Approval replay is rejected with no additional side effect.
		_, _, err = env.adapter.CreateSession(env.ctx, req)
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
		require.Equal(t, 1, env.rowCount("oast_sessions"))
		require.Len(t, env.runner.startRequests(), 1)
		require.Equal(t, 1, env.capValue(req.RunID, domain.CapMetricActions))
		require.Equal(t, 1, env.capValue(req.RunID, domain.CapMetricSessions))

		// Stop stops the listener, verifies cleanup and is idempotent.
		require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
		stopped, err := env.st.GetOASTSession(env.ctx, session.ID)
		require.NoError(t, err)
		require.Equal(t, domain.OASTStatusStopped, stopped.Status)
		stops := env.runner.stopRequests()
		require.Len(t, stops, 1)
		require.Equal(t, session.ID, stops[0].SessionID)
		require.Equal(t, OASTNetworkName, stops[0].NetworkName)
		cleanups, err = env.st.ListCleanupActionsByRun(env.ctx, req.RunID)
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, cleanups[0].Status)
		var attestation map[string]any
		require.NoError(t, json.Unmarshal([]byte(cleanups[0].AttestationJSON), &attestation))
		require.Equal(t, true, attestation["stopped"])
		require.Equal(t, true, attestation["container_removed"])
		require.Equal(t, true, attestation["network_attachment_removed"])
		require.Equal(t, true, attestation["verified"])
		require.NotContains(t, cleanups[0].AttestationJSON, rawToken)
		stoppedEvents := env.events("oast_session_stopped")
		require.Len(t, stoppedEvents, 1)
		stoppedPayload := decodeEventPayload(t, stoppedEvents[0])
		allowedStopped := map[string]bool{
			"engagement_id": true, "run_id": true, "node_id": true, "session_id": true,
			"cleanup_action_id": true,
		}
		for key := range stoppedPayload {
			require.True(t, allowedStopped[key], "unexpected oast_session_stopped key %q", key)
		}
		require.Equal(t, session.ID, stoppedPayload["session_id"])
		require.Equal(t, cleanups[0].ID, stoppedPayload["cleanup_action_id"])
		require.NotContains(t, stoppedEvents[0].PayloadJSON, rawToken)
		// Second Stop is idempotent with no duplicate event/runner call.
		require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
		require.Len(t, env.runner.stopRequests(), 1)
		require.Len(t, env.events("oast_session_stopped"), 1)
		env.assertSecretAbsentDBAndFiles(rawToken)
	})

	t.Run("expired_tampered_and_denied_approvals_rejected", func(t *testing.T) {
		t.Run("expired", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			req := baseReq()
			_, _, err := env.adapter.CreateSession(env.ctx, req)
			var step *StepUpRequiredError
			require.ErrorAs(t, err, &step)
			env.now = env.now.Add(16 * time.Minute)
			req.ApprovalID = step.ApprovalID
			req.ApprovalHash = step.ApprovalHash
			_, _, err = env.adapter.CreateSession(env.ctx, req)
			require.ErrorIs(t, err, store.ErrApprovalExpired)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
		})
		t.Run("denied", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			req := baseReq()
			_, _, err := env.adapter.CreateSession(env.ctx, req)
			var step *StepUpRequiredError
			require.ErrorAs(t, err, &step)
			_, err = env.approvalSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalDenied, "no")
			require.NoError(t, err)
			req.ApprovalID = step.ApprovalID
			req.ApprovalHash = step.ApprovalHash
			_, _, err = env.adapter.CreateSession(env.ctx, req)
			require.ErrorIs(t, err, store.ErrApprovalInvalid)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
		})
		t.Run("tampered_domain_binding", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			req := baseReq()
			_, _, err := env.adapter.CreateSession(env.ctx, req)
			var step *StepUpRequiredError
			require.ErrorAs(t, err, &step)
			_, err = env.approvalSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
			require.NoError(t, err)
			env.adapter.Config.Domain = "other.lab.test"
			req.ApprovalID = step.ApprovalID
			req.ApprovalHash = step.ApprovalHash
			_, _, err = env.adapter.CreateSession(env.ctx, req)
			require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
		})
	})

	t.Run("lab_campaign_auto_allow_and_deny", func(t *testing.T) {
		t.Run("auto_allow_lab_rule", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
				EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
				CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
				CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
			}))
			session, ep, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.NoError(t, err)
			require.NotNil(t, ep)
			require.Equal(t, domain.OASTStatusRunning, session.Status)
			require.Equal(t, 1, env.capValue("run-u5-oast", domain.CapMetricActions))
			require.Equal(t, 1, env.capValue("run-u5-oast", domain.CapMetricSessions))
			require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
		})
		t.Run("deny_rule_wins", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
				EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
				CampaignRulesJSON: `[{"id":"deny-oast","action_class":"oast_listener","decision":"deny"}]`,
				CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
			}))
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrScopeOrPolicyDenied)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricActions))
		})
	})

	t.Run("caps_enforced_before_container", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":10,"max_sessions":1}`, UpdatedAt: env.now,
		}))
		_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
		require.NoError(t, err)
		_, _, err = env.adapter.CreateSession(env.ctx, baseReq())
		require.ErrorIs(t, err, ErrCapReached)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		require.Equal(t, 1, env.rowCount("oast_sessions"))
		require.Len(t, env.runner.startRequests(), 1)
		require.Equal(t, 1, env.capValue("run-u5-oast", domain.CapMetricSessions))
		require.Equal(t, 1, env.capValue("run-u5-oast", domain.CapMetricActions), "failed sessions consume must release actions reservation")
		reached := env.events("cap_reached")
		require.NotEmpty(t, reached)
		require.Equal(t, domain.CapMetricSessions, decodeEventPayload(t, reached[len(reached)-1])["metric"])
		for _, ev := range env.events("oast_session_created") {
			require.NotContains(t, ev.PayloadJSON, "token")
		}
	})

	t.Run("ttl_default_and_max_clamped", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
		}))
		req := baseReq()
		req.TTL = 0
		defaultSession, _, err := env.adapter.CreateSession(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, 3600, defaultSession.TTLSeconds)
		require.True(t, defaultSession.ExpiresAt.Equal(env.now.Add(time.Hour)))
		req.TTL = 6 * time.Hour
		maxSession, _, err := env.adapter.CreateSession(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, 14400, maxSession.TTLSeconds)
		require.True(t, maxSession.ExpiresAt.Equal(env.now.Add(4*time.Hour)))
		require.NoError(t, env.adapter.Stop(env.ctx, defaultSession.ID))
		require.NoError(t, env.adapter.Stop(env.ctx, maxSession.ID))
	})

	t.Run("fake_provider_start_failure_no_row_and_released_caps", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
		}))
		provider := &fakeOASTProvider{startErr: errors.New("runtime boom token=FAKESECRET123")}
		env.adapter.Provider = provider
		_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.NotContains(t, err.Error(), "FAKESECRET123")
		require.Zero(t, env.rowCount("oast_sessions"))
		require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricActions))
		require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricSessions))
	})

	t.Run("fake_provider_invalid_endpoint_stops_and_no_row", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
		}))
		provider := &fakeOASTProvider{endpoint: Endpoint{
			SessionID: "sess-bad", CorrelationDomain: "http://oast.lab.test", URL: "http://oast:8080",
		}}
		env.adapter.Provider = provider
		_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
		require.Error(t, err)
		require.Zero(t, env.rowCount("oast_sessions"))
		startCalls, _, stopCalls := provider.counts()
		require.Equal(t, 1, startCalls)
		require.Equal(t, 1, stopCalls)
		require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricActions))
	})

	t.Run("fake_provider_success_and_poll_stop_hooks", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
		}))
		provider := &fakeOASTProvider{}
		provider.startFn = func(req StartRequest) (Endpoint, error) {
			return Endpoint{
				SessionID:         "sess-fake-1",
				CorrelationDomain: "https://" + GenerateCorrelationID("fake-exp") + "." + env.adapter.Config.Domain,
				URL:               "http://pwnix-oast-fake:8080",
			}, nil
		}
		env.adapter.Provider = provider
		session, ep, err := env.adapter.CreateSession(env.ctx, baseReq())
		require.NoError(t, err)
		require.Equal(t, "sess-fake-1", session.ID)
		require.NotEmpty(t, ep.CorrelationDomain)
		startCalls, _, stopCalls := provider.counts()
		require.Equal(t, 1, startCalls)
		require.Zero(t, stopCalls)
		require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
		_, _, stopCalls = provider.counts()
		require.Equal(t, 1, stopCalls)
		require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
		_, _, stopCalls = provider.counts()
		require.Equal(t, 1, stopCalls)
	})
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

type oastPollServerState struct {
	mu           sync.Mutex
	authHeaders  []string
	registerAuth []string
	registerBody []map[string]any
	pollBody     []byte
	pollStatus   int
	requests     int
}

func newOASTFakeInteractshServer(t *testing.T) (*httptest.Server, *oastPollServerState) {
	t.Helper()
	st := &oastPollServerState{pollStatus: http.StatusOK}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/register":
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			var body map[string]any
			if json.Unmarshal(raw, &body) == nil {
				st.registerBody = append(st.registerBody, body)
			}
			st.registerAuth = append(st.registerAuth, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"registered"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/poll":
			st.requests++
			st.authHeaders = append(st.authHeaders, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st.pollStatus)
			_, _ = w.Write(st.pollBody)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, st
}

func (s *oastPollServerState) setPoll(status int, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pollStatus = status
	s.pollBody = append([]byte(nil), body...)
}

func (s *oastPollServerState) authSeen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.authHeaders...)
}

func (s *oastPollServerState) registerSeen() ([]string, []map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.registerAuth...), append([]map[string]any(nil), s.registerBody...)
}

func TestOASTPollCorrelationDedupeAndRedaction(t *testing.T) {
	env := newOASTTestEnv(t, OASTConfig{Enabled: true})
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
		CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
	}))
	srv, state := newOASTFakeInteractshServer(t)
	env.adapter.Config.ServerBaseURL = srv.URL

	session, ep, err := env.adapter.CreateSession(env.ctx, OASTRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID, TTL: 10 * time.Minute,
	})
	require.NoError(t, err)
	require.NotNil(t, ep)
	rawToken := env.rawToken(session)
	registerAuth, registerBody := state.registerSeen()
	require.Len(t, registerAuth, 1)
	require.Equal(t, rawToken, registerAuth[0], "callback registration must use transient raw token")
	require.Len(t, registerBody, 1)
	require.Equal(t, session.ID, registerBody[0]["session_id"])
	require.Equal(t, ep.CorrelationDomain, registerBody[0]["correlation_domain"])
	require.Regexp(t, `^https://[a-z0-9]+\.oast\.lab\.test$`, registerBody[0]["correlation_domain"])

	correlationID := strings.TrimPrefix(strings.TrimSuffix(ep.CorrelationDomain, "."+env.adapter.Config.Domain), "https://")
	require.NotEmpty(t, correlationID)
	// Seed the hypothesis case item first (experiments.hypothesis_id references
	// case_items), then the experiment this correlation is bound to.
	require.NoError(t, env.st.CreateCaseItem(env.ctx, domain.CaseItem{
		ID: "hyp-oast-1", RunID: env.runID, Kind: domain.CaseHypothesis, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "OAST hypothesis",
		ContentJSON:     `{"correlation_id":"` + correlationID + `","title":"OAST callback evidence"}`,
		ProvenanceAgent: "research:test", ProvenanceNode: env.nodeID, ProvenanceSource: "test",
		ArtifactRefsJSON: "[]", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateExperiment(env.ctx, domain.Experiment{
		ID: "exp-oast-1", RunID: env.runID, NodeID: env.nodeID, HypothesisID: "hyp-oast-1",
		SetupJSON: `{"kind":"oast","correlation_id":"` + correlationID + `"}`, ResultJSON: "{}",
		EvidenceIDsJSON: "[]", Status: domain.ExperimentStatusPending,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))

	secretAuth := "OASTAUTHSECRET987654321"
	secretCookie := "COOKIESECRET123456789"
	interactionOne := map[string]any{
		"correlation_id": correlationID,
		"protocol":       "http",
		"remote_addr":    "203.0.113.5:44444",
		"raw_request":    "GET /cb?x=1 HTTP/1.1\r\nHost: cb.oast\r\n\r\n",
		"raw_response":   "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"received_at":    "2026-12-22T15:01:02Z",
	}
	interactionTwo := map[string]any{
		"correlation_id": correlationID,
		"protocol":       "dns",
		"remote_addr":    "198.51.100.9:5353",
		"raw_request":    "GET /cb HTTP/1.1\r\nAuthorization: Bearer " + secretAuth + "\r\n\r\n",
		"raw_response":   "HTTP/1.1 200 OK\r\nSet-Cookie: session=" + secretCookie + "\r\n\r\n",
		"received_at":    "2026-12-22T15:01:03Z",
	}
	dupBody, err := json.Marshal(map[string]any{
		"interactions": []any{interactionOne, interactionOne, interactionTwo},
	})
	require.NoError(t, err)
	state.setPoll(http.StatusOK, dupBody)

	got, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got, 2)
	authSeen := state.authSeen()
	require.Len(t, authSeen, 1)
	require.Equal(t, rawToken, authSeen[0], "poll must send transient bearer/auth token")

	// Dedupe: duplicate in response persisted once; dedupe by raw sha.
	stored, err := env.st.ListOASTInteractionsBySession(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, stored, 2)
	artifactRows := env.rowCount("artifacts")
	require.Equal(t, 2, artifactRows)
	require.Equal(t, 2, env.rowCount("evidence"))
	events := env.events("oast_interaction")
	require.Len(t, events, 2)
	allowedEventKeys := map[string]bool{
		"engagement_id": true, "run_id": true, "node_id": true, "session_id": true,
		"interaction_id": true, "correlation_id": true, "protocol": true,
		"artifact_id": true, "matched_experiment_id": true,
	}
	foundRedacted := false
	for _, in := range stored {
		require.Equal(t, session.ID, in.SessionID)
		require.Equal(t, correlationID, in.CorrelationID)
		require.Equal(t, "exp-oast-1", in.MatchedExperimentID, "correlation id must link to experiment")
		require.Len(t, in.RawSHA256, 64)
		require.NotEmpty(t, in.RawArtifactID)
		art, err := env.st.GetArtifact(env.ctx, in.RawArtifactID)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, art.Trust)
		require.Equal(t, in.RawSHA256, art.SHA256)
		data, artRec, err := env.arts.Read(env.ctx, art.ID, 0)
		require.NoError(t, err)
		require.NotNil(t, artRec)
		require.Equal(t, domain.ArtifactUntrusted, artRec.Trust)
		require.NotContains(t, string(data), secretAuth)
		require.NotContains(t, string(data), secretCookie)
		require.NotContains(t, string(data), rawToken)
		if strings.Contains(string(data), "[REDACTED]") {
			foundRedacted = true
		}
		require.Contains(t, string(data), `"untrusted":true`)
		require.Contains(t, string(data), correlationID)
		require.LessOrEqual(t, len(data), 2*MaxOASTRawFieldBytes+1024)
	}
	require.True(t, foundRedacted, "interaction with Authorization/Set-Cookie secrets must be redacted")
	// Evidence rows and evidence_for case links are untrusted/redacted.
	evs, err := env.st.ListEvidenceByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, evs, 2)
	for _, ev := range evs {
		require.Equal(t, domain.EvidenceKindArtifact, ev.Kind)
		require.Equal(t, domain.EvidenceTrustUntrusted, ev.Trust)
		require.Equal(t, env.engID, ev.EngagementID)
		require.NotContains(t, ev.Title, secretAuth)
		require.NotContains(t, ev.ProvenanceJSON, secretAuth)
		require.NotContains(t, ev.ProvenanceJSON, secretCookie)
		require.NotContains(t, ev.ProvenanceJSON, rawToken)
	}
	links, err := env.st.ListCaseLinks(env.ctx, "hyp-oast-1")
	require.NoError(t, err)
	evidenceLinkCount := 0
	linkedCaseIDs := map[string]bool{}
	for _, link := range links {
		if link.Kind == domain.CaseLinkEvidenceFor && link.ToCaseID == "hyp-oast-1" {
			evidenceLinkCount++
			linkedCaseIDs[link.FromCaseID] = true
		}
	}
	require.Equal(t, 2, evidenceLinkCount)
	require.Len(t, linkedCaseIDs, 2)
	items, err := env.st.ListCaseItemsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	observationCount := 0
	for _, item := range items {
		if item.Kind == domain.CaseObservation {
			observationCount++
			require.True(t, linkedCaseIDs[item.ID])
			require.Equal(t, domain.CaseTrustUntrusted, item.Trust)
			require.NotContains(t, item.ContentJSON, secretAuth)
			require.NotContains(t, item.ContentJSON, secretCookie)
			require.NotContains(t, item.ContentJSON, rawToken)
		}
	}
	require.Equal(t, 2, observationCount)
	for _, ev := range events {
		payload := decodeEventPayload(t, ev)
		for key := range payload {
			require.True(t, allowedEventKeys[key], "unexpected oast_interaction key %q", key)
		}
		require.Equal(t, "exp-oast-1", payload["matched_experiment_id"])
		require.NotContains(t, ev.PayloadJSON, secretAuth)
		require.NotContains(t, ev.PayloadJSON, secretCookie)
		require.NotContains(t, ev.PayloadJSON, rawToken)
		require.NotContains(t, ev.PayloadJSON, "raw_request")
		require.NotContains(t, ev.PayloadJSON, "remote_addr")
	}

	// Second poll with the same response is fully deduped.
	got2, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got2, 2)
	require.Len(t, state.authSeen(), 2)
	require.Equal(t, 2, env.rowCount("oast_interactions"))
	require.Equal(t, 2, env.rowCount("artifacts"))
	require.Equal(t, 2, env.rowCount("evidence"))
	require.Len(t, env.events("oast_interaction"), 2)
	linksAfter, err := env.st.ListCaseLinks(env.ctx, "hyp-oast-1")
	require.NoError(t, err)
	require.Len(t, linksAfter, len(links))

	// Auth failure is sanitized: no token/secret/body leak in the error.
	state.setPoll(http.StatusUnauthorized, []byte(`{"error":"bad token `+rawToken+` auth=`+secretAuth+`"}`))
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.ErrorIs(t, err, ErrOASTAuthFailed)
	require.NotContains(t, err.Error(), rawToken)
	require.NotContains(t, err.Error(), secretAuth)
	require.Equal(t, 2, env.rowCount("oast_interactions"))
	require.Equal(t, 2, env.rowCount("artifacts"))
	require.NotContains(t, env.events("research_tool_unavailable"), rawToken)
	env.assertSecretAbsentDBAndFiles(rawToken)

	// Secret-shaped raw fields in artifacts/events never persisted raw anywhere.
	rows, err := env.st.DB().QueryContext(env.ctx, `SELECT payload_json FROM events`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var payload string
		require.NoError(t, rows.Scan(&payload))
		require.NotContains(t, payload, secretAuth)
		require.NotContains(t, payload, secretCookie)
	}
	require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
}

func TestOASTPollBoundsServerURLAndErrorSanitization(t *testing.T) {
	env := newOASTTestEnv(t, OASTConfig{Enabled: true})
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
		CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
	}))
	var handlerMode string
	var handlerMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerMu.Lock()
		mode := handlerMode
		handlerMu.Unlock()
		switch mode {
		case "register":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "oversize":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), int(MaxOASTResponseBytes)+1))
		case "redirect":
			w.Header().Set("Location", "http://169.254.169.254/latest/meta-data")
			w.WriteHeader(http.StatusFound)
		case "poll":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"interactions":[{"correlation_id":"corr-bounds","protocol":"http","remote_addr":"203.0.113.66","raw_request":"` +
				strings.Repeat("A", MaxOASTRawFieldBytes+2048) + ` Authorization: Bearer BOUNDSECRET123456","raw_response":"ok","received_at":"2026-12-22T15:02:00Z"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	env.adapter.Config.ServerBaseURL = srv.URL
	handlerMu.Lock()
	handlerMode = "register"
	handlerMu.Unlock()
	session, ep, err := env.adapter.CreateSession(env.ctx, OASTRequest{
		EngagementID: env.engID, RunID: "run-bounds", NodeID: "node-bounds", TTL: 10 * time.Minute,
	})
	require.NoError(t, err)
	require.NotNil(t, ep)

	// Invalid poll base URLs fail closed before HTTP.
	for _, bad := range []string{
		"", "ftp://oast.lab.test", "http://169.254.169.254", "http://metadata.google.internal",
		"https://oast.lab.test/path", "https://user:pass@oast.lab.test", "https://oast.lab.test?x=1",
		"http://oast.example.com",
	} {
		env.adapter.Config.ServerBaseURL = bad
		_, err := env.adapter.Poll(env.ctx, session.ID)
		require.Error(t, err, bad)
		require.NotContains(t, err.Error(), "user:pass")
	}
	env.adapter.Config.ServerBaseURL = srv.URL

	handlerMu.Lock()
	handlerMode = "oversize"
	handlerMu.Unlock()
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.ErrorIs(t, err, ErrOASTResponseTooLarge)
	require.NotContains(t, err.Error(), "AAAA")

	handlerMu.Lock()
	handlerMode = "redirect"
	handlerMu.Unlock()
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "169.254.169.254")

	// Oversized raw fields are bounded and secret-shaped trailing text redacted.
	handlerMu.Lock()
	handlerMode = "poll"
	handlerMu.Unlock()
	got, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	art, err := env.st.GetArtifact(env.ctx, got[0].RawArtifactID)
	require.NoError(t, err)
	data, _, err := env.arts.Read(env.ctx, art.ID, 0)
	require.NoError(t, err)
	require.LessOrEqual(t, len(data), 2*MaxOASTRawFieldBytes+2048)
	require.NotContains(t, string(data), "BOUNDSECRET123456")
	require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
}

func TestOASTDomainCallbackPolicyAndConfigValidation(t *testing.T) {
	valid := []string{"oast.example.com", "lab.oast.example.test", "a-b.c-d.io"}
	for _, d := range valid {
		require.NoError(t, ValidateOASTDomain(d), d)
		require.NoError(t, domain.ValidateOASTDomain(d), d)
	}
	invalid := []string{
		"", " ", "oast", "oast.", ".oast.com", "oast..com", "https://oast.com",
		"oast.com/path", "oast.com:443", "*.oast.com", "*", "Oast.COM", "oast_local.com",
		"-oast.com", "oast-.com", "localhost", "oast.local", "oast.internal",
		"localhost.localdomain", "metadata", "metadata.google.internal", "instance-data",
		"127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.169.254", "::1", "[::1]",
		"1.2.3.999", strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 127) + "com", "oast .example.com", "oast.example.com\n",
	}
	for _, d := range invalid {
		require.Error(t, ValidateOASTDomain(d), d)
	}
	id1 := GenerateCorrelationID("exp-1")
	id2 := GenerateCorrelationID("exp-2")
	require.Equal(t, id1, GenerateCorrelationID(" exp-1 "))
	require.NotEqual(t, id1, id2)
	require.Regexp(t, regexp.MustCompile(`^[a-z0-9]{8,32}$`), id1)
	require.LessOrEqual(t, len(id1), 32)

	// Adapter config validation: missing/invalid domain/mode/image fail closed
	// before approvals/caps/containers.
	for _, tc := range []struct {
		name string
		mut  func(*OASTConfig)
	}{
		{"disabled", func(c *OASTConfig) { c.Enabled = false }},
		{"missing domain", func(c *OASTConfig) { c.Domain = "" }},
		{"invalid domain", func(c *OASTConfig) { c.Domain = "oast.local" }},
		{"invalid callback mode", func(c *OASTConfig) { c.CallbackMode = "host_port" }},
		{"empty image", func(c *OASTConfig) { c.ImageRef = "" }},
		{"invalid image", func(c *OASTConfig) { c.ImageRef = "interactsh:latest" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			tc.mut(&env.adapter.Config)
			_, _, err := env.adapter.CreateSession(env.ctx, OASTRequest{
				EngagementID: env.engID, RunID: "run-cfg", NodeID: "node-cfg",
			})
			require.Error(t, err)
			require.True(t, errors.Is(err, ErrOASTNotConfigured) || errors.Is(err, ErrToolUnavailable))
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.NotEmpty(t, env.events("research_tool_unavailable"))
		})
	}

	// Fixed server base URL validation.
	good := []string{"http://127.0.0.1:8080", "http://oast:8080", "https://oast.example.com"}
	for _, raw := range good {
		_, err := validateOASTServerBaseURL(raw)
		require.NoError(t, err, raw)
	}
	bad := []string{
		"", "ftp://oast.example.com", "http://oast.example.com", "http://169.254.169.254",
		"http://metadata.google.internal", "https://oast.example.com/path", "https://oast.example.com?x=1",
		"https://user:pass@oast.example.com", "http://[fe80::1]", "http://oast.example.com:99999",
	}
	for _, raw := range bad {
		_, err := validateOASTServerBaseURL(raw)
		require.Error(t, err, raw)
	}
}

func TestOASTDindServiceNoHostPortsAndCleanupVerification(t *testing.T) {
	ctx := context.Background()
	type fakeDindState struct {
		mu            sync.Mutex
		containerBody []byte
		networkBody   []byte
		containerName string
		removed       bool
		started       bool
		networkFound  bool
		removeCalls   int
	}
	state := &fakeDindState{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/networks/oast-net":
			if !state.networkFound {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"network not found"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"net-oast","Name":"oast-net","Driver":"bridge","Internal":true,"Labels":{"rt.oast_network":"true"}}`))
		case r.Method == http.MethodPost && p == "/networks/create":
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			state.networkBody = raw
			state.networkFound = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"net-oast"}`))
		case r.Method == http.MethodPost && p == "/containers/create":
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
			state.containerBody = raw
			state.containerName = r.URL.Query().Get("name")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"cid-oast-1"}`))
		case strings.HasPrefix(p, "/containers/cid-oast-1/start"):
			state.started = true
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/containers/cid-oast-1/json"):
			if state.removed {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"no such container"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"cid-oast-1","Name":"/` + state.containerName + `","Image":"` + oastTestImageRef("interactsh") + `","State":{"Status":"running","Running":true},"Config":{"Image":"` + oastTestImageRef("interactsh") + `","Labels":{"rt.engagement":"eng-dind"}}}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			state.removeCalls++
			state.removed = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	defer srv.Close()
	client, err := dind.New(srv.URL, srv.Client())
	require.NoError(t, err)
	runner := &DindSandboxRunner{Engine: client, Redactor: vault.NewRedactor()}
	ref, err := runner.StartService(ctx, SandboxServiceRequest{
		EngagementID: "eng-dind", RunID: "run-dind", NodeID: "node-dind",
		SessionID: "sess-dind-1", Kind: "oast_listener", ImageRef: oastTestImageRef("interactsh"),
		NetworkName: OASTNetworkName, Args: []string{"interactsh-server", "-listen", "0.0.0.0:8080"},
		TTL: 10 * time.Minute, Labels: map[string]string{"research.kind": "oast_listener"},
	})
	require.NoError(t, err)
	require.Equal(t, "cid-oast-1", ref.ContainerID)
	require.Equal(t, OASTNetworkName, ref.NetworkName)
	state.mu.Lock()
	require.Equal(t, true, state.started)
	require.True(t, state.networkFound)
	var netBody map[string]any
	require.NoError(t, json.Unmarshal(state.networkBody, &netBody))
	require.Equal(t, true, netBody["Internal"])
	require.Equal(t, "oast-net", netBody["Name"])
	var createBody map[string]any
	require.NoError(t, json.Unmarshal(state.containerBody, &createBody))
	require.NotContains(t, createBody, "ExposedPorts")
	hostCfg, ok := createBody["HostConfig"].(map[string]any)
	require.True(t, ok)
	require.NotContains(t, hostCfg, "PortBindings", "U5 OAST container spec must have zero host port bindings")
	require.Equal(t, "oast-net", hostCfg["NetworkMode"])
	require.Equal(t, true, hostCfg["ReadonlyRootfs"])
	require.Equal(t, "65532:65532", createBody["User"])
	require.Equal(t, []any{"ALL"}, hostCfg["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hostCfg["SecurityOpt"])
	labels, ok := createBody["Labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "eng-dind", labels["rt.engagement"])
	require.Equal(t, "run-dind", labels["rt.run"])
	require.Equal(t, "node-dind", labels["rt.node"])
	require.Equal(t, "sess-dind-1", labels["rt.session"])
	require.Equal(t, "oast_listener", labels["research.kind"])
	require.NotContains(t, string(state.containerBody), "token")
	state.mu.Unlock()

	require.NoError(t, runner.StopService(ctx, ref))
	state.mu.Lock()
	require.Equal(t, 1, state.removeCalls)
	require.True(t, state.removed)
	state.mu.Unlock()
	// Idempotent stop of an already removed container verifies absence.
	require.NoError(t, runner.StopService(ctx, ref))

	// Non-internal pre-existing network fails closed before container create.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/networks/oast-net":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"net-bad","Name":"oast-net","Driver":"bridge","Internal":false,"Labels":{}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			t.Error("container must not be created on non-internal oast-net")
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv2.Close()
	client2, err := dind.New(srv2.URL, srv2.Client())
	require.NoError(t, err)
	_, err = (&DindSandboxRunner{Engine: client2}).StartService(ctx, SandboxServiceRequest{
		EngagementID: "eng-dind", SessionID: "sess-bad-net", Kind: "oast_listener",
		ImageRef: oastTestImageRef("interactsh"), NetworkName: OASTNetworkName,
		Args: []string{"interactsh-server"},
	})
	require.ErrorIs(t, err, ErrToolUnavailable)
}

func TestOASTLabSmokeGated(t *testing.T) {
	if strings.TrimSpace(os.Getenv("PWNIX_LAB_RESEARCH")) != "1" {
		t.Skip("PWNIX_LAB_RESEARCH != 1: gated live self-hosted OAST smoke skipped (no fake success)")
	}
	imageRef := strings.TrimSpace(os.Getenv("PWNIX_INTERACTSH_IMAGE"))
	if imageRef == "" {
		t.Skip("PWNIX_INTERACTSH_IMAGE is not configured: live OAST smoke skipped")
	}
	if err := validateSandboxImageRef(imageRef); err != nil {
		t.Skipf("PWNIX_INTERACTSH_IMAGE is not a valid pinned ref: %v", err)
	}
	domainName := strings.TrimSpace(os.Getenv("PWNIX_OAST_DOMAIN"))
	if err := domain.ValidateOASTDomain(domainName); err != nil {
		t.Skipf("PWNIX_OAST_DOMAIN is not configured/valid: %v", err)
	}
	if strings.TrimSpace(os.Getenv("PWNIX_OAST_SERVER_BASE_URL")) == "" {
		t.Skip("PWNIX_OAST_SERVER_BASE_URL/operator tunnel endpoint is not configured: live OAST smoke skipped")
	}
	engine, err := dind.NewFromEnv()
	if err != nil {
		t.Skipf("dind client unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := engine.Ping(ctx); err != nil {
		t.Skipf("dind engine unavailable: %v", err)
	}
	runner := &DindSandboxRunner{Engine: engine, Redactor: vault.NewRedactor()}
	if err := runner.ProbeImage(ctx, imageRef); err != nil {
		t.Skipf("pinned interactsh image %q unavailable in dind: %v", imageRef, err)
	}
	t.Skip("live OAST listener smoke requires operator tunnel and wildcard DNS; use exported adapter with configured live server endpoint")
}
