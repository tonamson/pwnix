package research

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	oastclient "pwnix/internal/oast"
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
	fake        *oastFakeInteractsh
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
	runID := "run-u5-oast"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "research oast", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "oast research", Origin: domain.OriginAPI,
		Status: domain.RunQueued, CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: `{"max_actions":50,"max_sessions":10}`, UpdatedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	runner := &oastTestServiceRunner{}
	fake := newOASTFakeInteractsh(t)
	env := &oastTestEnv{
		t: t, ctx: ctx, root: root, dbPath: dbPath, st: st, sealer: sealer,
		engID: engID, runID: runID, nodeID: "node-u5-oast",
		now: now, runner: runner, fake: fake,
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
	if cfg.ServerBaseURL == "" {
		cfg.ServerBaseURL = fake.server.URL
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
	require.Contains(e.t, step.RequiredClasses, "oast_listener")
	require.Contains(e.t, step.RequiredClasses, "c2_listener")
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
		t.Run("missing_server_url", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			env.adapter.Config.ServerBaseURL = ""
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrOASTNotConfigured)
			require.ErrorIs(t, err, ErrToolUnavailable)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Zero(t, env.rowCount("approvals"))
			require.Empty(t, env.runner.startRequests())
			require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricActions))
			evs := env.events("research_tool_unavailable")
			require.NotEmpty(t, evs)
			require.Equal(t, "oast_server_url_missing", decodeEventPayload(t, evs[len(evs)-1])["reason"])
		})
		t.Run("invalid_server_url", func(t *testing.T) {
			for _, bad := range []string{
				"ftp://oast.lab.test", "http://oast.example.com", "http://10.0.0.5",
				"https://oast.internal", "http://169.254.169.254", "http://metadata.google.internal",
				"https://user:pass@oast.lab.test", "https://oast.lab.test/../admin",
				"https://oast.lab.test/path", "https://oast.lab.test?x=1",
			} {
				env := newOASTTestEnv(t, OASTConfig{Enabled: true})
				env.adapter.Config.ServerBaseURL = bad
				_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
				require.ErrorIs(t, err, ErrOASTNotConfigured, bad)
				require.Zero(t, env.rowCount("oast_sessions"), bad)
				require.Empty(t, env.runner.startRequests(), bad)
				evs := env.events("research_tool_unavailable")
				require.NotEmpty(t, evs, bad)
				require.Equal(t, "oast_server_url_invalid", decodeEventPayload(t, evs[len(evs)-1])["reason"], bad)
				require.NotContains(t, err.Error(), "user:pass", bad)
			}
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
		require.Contains(t, step.RequiredClasses, "oast_listener")
		require.Contains(t, step.RequiredClasses, "c2_listener")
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
		require.Equal(t, env.adapter.Config.ServerBaseURL, ep.URL)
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

	t.Run("c2_listener_policy_mapping_deny_and_step_up", func(t *testing.T) {
		t.Run("deny_c2_listener_rule_wins", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
				EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
				CampaignRulesJSON: `[{"id":"deny-c2","action_class":"c2_listener","decision":"deny"},{"id":"allow-oast","action_class":"oast_listener","decision":"auto_allow"}]`,
				CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
			}))
			_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
			require.ErrorIs(t, err, ErrScopeOrPolicyDenied)
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricActions))
		})
		t.Run("step_up_c2_listener_rule_requires_consumed_approval", func(t *testing.T) {
			env := newOASTTestEnv(t, OASTConfig{Enabled: true})
			require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
				EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
				CampaignRulesJSON: `[{"id":"allow-oast","action_class":"oast_listener","decision":"auto_allow"},{"id":"step-c2","action_class":"c2_listener","decision":"step_up"}]`,
				CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
			}))
			req := baseReq()
			_, _, err := env.adapter.CreateSession(env.ctx, req)
			var step *StepUpRequiredError
			require.ErrorAs(t, err, &step)
			require.Contains(t, step.RequiredClasses, "oast_listener")
			require.Contains(t, step.RequiredClasses, "c2_listener")
			require.Zero(t, env.rowCount("oast_sessions"))
			require.Empty(t, env.runner.startRequests())
			_, err = env.approvalSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
			require.NoError(t, err)
			req.ApprovalID = step.ApprovalID
			req.ApprovalHash = step.ApprovalHash
			session, _, err := env.adapter.CreateSession(env.ctx, req)
			require.NoError(t, err)
			require.NotNil(t, session)
			require.Equal(t, 1, env.rowCount("oast_sessions"))
			require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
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

	t.Run("registration_failure_stops_container_and_keeps_caps_released", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
		}))
		env.fake.mu.Lock()
		env.fake.registerBody = []byte(`{"message":"registration rejected"}`)
		env.fake.mu.Unlock()
		_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
		require.Error(t, err)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Zero(t, env.rowCount("oast_sessions"))
		require.Len(t, env.runner.startRequests(), 1)
		require.Len(t, env.runner.stopRequests(), 1)
		require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricActions))
		require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricSessions))
		// Captured register token and secret-key never leak into errors/events.
		env.fake.mu.Lock()
		authHeaders := append([]string(nil), env.fake.registerHeader...)
		secrets := map[string]string{}
		for k, v := range env.fake.secrets {
			secrets[k] = v
		}
		env.fake.mu.Unlock()
		for _, h := range authHeaders {
			require.NotContains(t, err.Error(), h)
		}
		for _, sec := range secrets {
			require.NotContains(t, err.Error(), sec)
		}
		for _, ev := range env.events("research_tool_unavailable") {
			require.NotContains(t, ev.PayloadJSON, authHeaders[0])
		}
	})

	t.Run("registration_transport_failure_cleans_up_and_sanitizes", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
		}))
		env.fake.mu.Lock()
		env.fake.registerStatus = http.StatusInternalServerError
		env.fake.mu.Unlock()
		_, _, err := env.adapter.CreateSession(env.ctx, baseReq())
		require.Error(t, err)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Zero(t, env.rowCount("oast_sessions"))
		require.Len(t, env.runner.startRequests(), 1)
		require.Len(t, env.runner.stopRequests(), 1)
		require.Zero(t, env.capValue("run-u5-oast", domain.CapMetricActions))
	})

	t.Run("cross_engagement_run_rejected_and_correlation_scoped", func(t *testing.T) {
		env := newOASTTestEnv(t, OASTConfig{Enabled: true})
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
			CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
		}))
		otherEng := "eng-u5-oast-other"
		otherRun := "run-u5-oast-other"
		require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
			ID: otherEng, Name: "other", Client: "lab", AuthorizedBy: "operator",
			Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
			Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
			ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
		require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
			ID: otherRun, EngagementID: otherEng, Goal: "other", Origin: domain.OriginAPI,
			Status: domain.RunQueued, CreatedAt: env.now,
		}))
		req := baseReq()
		req.RunID = otherRun
		_, _, err := env.adapter.CreateSession(env.ctx, req)
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Zero(t, env.rowCount("oast_sessions"))
		require.Empty(t, env.runner.startRequests())
		require.Zero(t, env.capValue(otherRun, domain.CapMetricActions))

		require.NoError(t, env.st.CreateCaseItem(env.ctx, domain.CaseItem{
			ID: "hyp-other", RunID: otherRun, Kind: domain.CaseHypothesis, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "other", ContentJSON: `{"correlation_id":"corr-other"}`,
			ArtifactRefsJSON: "[]", CreatedAt: env.now, UpdatedAt: env.now,
		}))
		require.NoError(t, env.st.CreateExperiment(env.ctx, domain.Experiment{
			ID: "exp-other", RunID: otherRun, NodeID: "node-other", HypothesisID: "hyp-other",
			SetupJSON: `{"correlation_id":"corr-other"}`, ResultJSON: "{}", EvidenceIDsJSON: "[]",
			Status: domain.ExperimentStatusPending, CreatedAt: env.now, UpdatedAt: env.now,
		}))
		matched, target := env.adapter.matchOASTCorrelation(env.ctx, &domain.OASTSession{
			ID: "sess-cross", EngagementID: env.engID, RunID: otherRun,
		}, "corr-other")
		require.Empty(t, matched)
		require.Empty(t, target)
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

type oastFakeInteractsh struct {
	t      *testing.T
	server *httptest.Server

	mu                  sync.Mutex
	token               string
	failAuth            bool
	redirect            bool
	registerCalls       int
	pollCalls           int
	registerHeader      []string
	pollHeader          []string
	pollAuthHeader      []string
	registerBodies      []map[string]any
	secrets             map[string]string
	publicKeys          map[string]*rsa.PublicKey
	interactions        []string
	extraInteractions   []string
	tldDataInteractions []string
	persistItems        bool
	registerStatus      int
	registerBody        []byte
	pollStatus          int
	pollBody            []byte
	pollIDs             []string
	pollSecrets         []string
}

func newOASTFakeInteractsh(t *testing.T) *oastFakeInteractsh {
	t.Helper()
	f := &oastFakeInteractsh{
		t: t, secrets: map[string]string{}, publicKeys: map[string]*rsa.PublicKey{},
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *oastFakeInteractsh) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAuth {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	auth := r.Header.Get("Authorization")
	if auth == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	// Per-session listener tokens may differ; tests verify the captured header
	// equals the sealed session token. Auth rejection is exercised via failAuth.
	f.token = auth
	switch r.URL.Path {
	case "/register":
		f.registerCalls++
		f.registerHeader = append(f.registerHeader, auth)
		if f.redirect {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		if f.registerStatus != 0 {
			w.WriteHeader(f.registerStatus)
			return
		}
		if f.registerBody != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(f.registerBody)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var req struct {
			PublicKey     string `json:"public-key"`
			SecretKey     string `json:"secret-key"`
			CorrelationID string `json:"correlation-id"`
		}
		if err := dec.Decode(&req); err != nil || req.PublicKey == "" || req.SecretKey == "" || req.CorrelationID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(req.PublicKey)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode(decoded)
		if block == nil || block.Type != "RSA PUBLIC KEY" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var captured map[string]any
		if err := json.Unmarshal(raw, &captured); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.registerBodies = append(f.registerBodies, captured)
		f.secrets[req.CorrelationID] = req.SecretKey
		f.publicKeys[req.CorrelationID] = pub
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"registration successful","capabilities":{}}`))
	case "/poll":
		f.pollCalls++
		f.pollHeader = append(f.pollHeader, auth)
		if f.redirect {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		if f.pollStatus != 0 {
			w.WriteHeader(f.pollStatus)
			return
		}
		if f.pollBody != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(f.pollBody)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		id := r.URL.Query().Get("id")
		secret := r.URL.Query().Get("secret")
		f.pollIDs = append(f.pollIDs, id)
		f.pollSecrets = append(f.pollSecrets, secret)
		if id == "" || secret == "" || f.secrets[id] == "" || f.secrets[id] != secret {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pub := f.publicKeys[id]
		if pub == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		aesKey := make([]byte, 32)
		if _, err := rand.Read(aesKey); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		data := make([]string, 0, len(f.interactions))
		for _, item := range f.interactions {
			encrypted, err := fakeOASTAESEncrypt(aesKey, []byte(item))
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			data = append(data, encrypted)
		}
		extra := append([]string{}, f.extraInteractions...)
		tldData := append([]string{}, f.tldDataInteractions...)
		if !f.persistItems {
			f.interactions = nil
			f.extraInteractions = nil
			f.tldDataInteractions = nil
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": data, "extra": extra, "aes_key": base64.StdEncoding.EncodeToString(encryptedKey), "tlddata": tldData,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func fakeOASTAESEncrypt(key, message []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	cipherText := make([]byte, aes.BlockSize+len(message))
	iv := cipherText[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(cipherText[aes.BlockSize:], message)
	return base64.StdEncoding.EncodeToString(cipherText), nil
}

func (f *oastFakeInteractsh) setPersistInteractions(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.persistItems = v
}

func oastFakeInteractionJSON(protocol, rawRequest, rawResponse, remoteAddr string, receivedAt time.Time) string {
	item := map[string]any{
		"protocol":       protocol,
		"unique-id":      "0123456789abcdefghij" + "ybndrfg8ejkmc",
		"full-id":        "0123456789abcdefghijybndrfg8ejkmc.oast.lab.test",
		"raw-request":    rawRequest,
		"raw-response":   rawResponse,
		"remote-address": remoteAddr,
	}
	if !receivedAt.IsZero() {
		item["timestamp"] = receivedAt.UTC().Format(time.RFC3339Nano)
	}
	raw, _ := json.Marshal(item)
	return string(raw)
}

func (f *oastFakeInteractsh) addInteraction(protocol, rawRequest, rawResponse, remoteAddr string, receivedAt time.Time) {
	raw := oastFakeInteractionJSON(protocol, rawRequest, rawResponse, remoteAddr, receivedAt)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.interactions = append(f.interactions, raw)
}

func (f *oastFakeInteractsh) addExtraInteraction(protocol, rawRequest, rawResponse, remoteAddr string, receivedAt time.Time) {
	raw := oastFakeInteractionJSON(protocol, rawRequest, rawResponse, remoteAddr, receivedAt)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extraInteractions = append(f.extraInteractions, raw)
}

func (f *oastFakeInteractsh) addTLDDataInteraction(protocol, rawRequest, rawResponse, remoteAddr string, receivedAt time.Time) {
	raw := oastFakeInteractionJSON(protocol, rawRequest, rawResponse, remoteAddr, receivedAt)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tldDataInteractions = append(f.tldDataInteractions, raw)
}

func (f *oastFakeInteractsh) addRawInteraction(raw string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.interactions = append(f.interactions, raw)
}

func (f *oastFakeInteractsh) clearInteractions() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.interactions = nil
	f.extraInteractions = nil
	f.tldDataInteractions = nil
}

func (f *oastFakeInteractsh) snapshotRegister() (int, []string, []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.registerCalls, append([]string(nil), f.registerHeader...), append([]map[string]any(nil), f.registerBodies...)
}

func (f *oastFakeInteractsh) snapshotPoll() (int, []string, []string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pollCalls, append([]string(nil), f.pollHeader...), append([]string(nil), f.pollIDs...), append([]string(nil), f.pollSecrets...)
}

func (f *oastFakeInteractsh) secretFor(correlationID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.secrets[correlationID]
}

func TestOASTPollCorrelationDedupeAndRedaction(t *testing.T) {
	env := newOASTTestEnv(t, OASTConfig{Enabled: true})
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
		CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
	}))

	session, ep, err := env.adapter.CreateSession(env.ctx, OASTRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID, TTL: 10 * time.Minute,
	})
	require.NoError(t, err)
	require.NotNil(t, ep)
	rawToken := env.rawToken(session)

	// Pinned interactsh v1.4.1 registration contract: exactly
	// {public-key, secret-key, correlation-id}, RSA-2048 PKIX PEM base64 public
	// key, raw Authorization token, and a "registration successful" response.
	regCalls, regHeaders, regBodies := env.fake.snapshotRegister()
	require.Equal(t, 1, regCalls)
	require.Len(t, regHeaders, 1)
	require.Equal(t, rawToken, regHeaders[0], "registration must authenticate with transient token")
	require.Len(t, regBodies, 1)
	regBody := regBodies[0]
	require.Len(t, regBody, 3)
	pubEncoded, _ := regBody["public-key"].(string)
	secretKey, _ := regBody["secret-key"].(string)
	correlationID, _ := regBody["correlation-id"].(string)
	require.NotEmpty(t, pubEncoded)
	require.NotEmpty(t, secretKey)
	require.True(t, oastclient.ValidProtocolCorrelationID(correlationID), "correlation-id must be v1.4.1 xid 20-char handle")
	require.Equal(t, correlationID, session.ClientID)
	decodedPub, err := base64.StdEncoding.DecodeString(pubEncoded)
	require.NoError(t, err)
	pubBlock, _ := pem.Decode(decodedPub)
	require.NotNil(t, pubBlock)
	require.Equal(t, "RSA PUBLIC KEY", pubBlock.Type)
	parsedPub, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	require.NoError(t, err)
	rsaPub, ok := parsedPub.(*rsa.PublicKey)
	require.True(t, ok)
	require.GreaterOrEqual(t, rsaPub.N.BitLen(), 2048)

	label := strings.TrimSuffix(strings.TrimPrefix(ep.CorrelationDomain, "https://"), "."+env.adapter.Config.Domain)
	require.Len(t, label, oastclient.ProtocolCorrelationLength+oastclient.ProtocolNonceLength)
	require.True(t, strings.HasPrefix(label, correlationID))
	require.Regexp(t, `^[a-z0-9]+$`, label)
	require.Regexp(t, `^https://[a-z0-9.-]+$`, ep.CorrelationDomain)
	require.Equal(t, secretKey, env.fake.secretFor(correlationID))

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
	env.fake.setPersistInteractions(true)
	env.fake.addInteraction("http",
		"GET /cb?x=1 HTTP/1.1\r\nHost: cb.oast\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"203.0.113.5:44444", env.now.Add(time.Minute))
	// Exact duplicate interaction in the encrypted data array.
	env.fake.addInteraction("http",
		"GET /cb?x=1 HTTP/1.1\r\nHost: cb.oast\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"203.0.113.5:44444", env.now.Add(time.Minute))
	env.fake.addInteraction("dns",
		"GET /cb HTTP/1.1\r\nAuthorization: Bearer "+secretAuth+"\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSet-Cookie: session="+secretCookie+"\r\n\r\n",
		"198.51.100.9:5353", env.now.Add(time.Minute+time.Second))
	env.fake.addInteraction("dns",
		"GET /cb HTTP/1.1\r\nAuthorization: Bearer "+secretAuth+"\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSet-Cookie: session="+secretCookie+"\r\n\r\n",
		"198.51.100.9:5353", env.now.Add(time.Minute+time.Second))

	got, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got, 2)
	pollCalls, pollHeaders, pollIDs, pollSecrets := env.fake.snapshotPoll()
	require.Equal(t, 1, pollCalls)
	require.Len(t, pollHeaders, 1)
	require.Equal(t, rawToken, pollHeaders[0], "poll must authenticate with transient token")
	require.Equal(t, []string{correlationID}, pollIDs)
	require.Equal(t, []string{secretKey}, pollSecrets, "poll must use id+secret query")

	// Dedupe: duplicate encrypted entries persisted once; dedupe by raw sha.
	stored, err := env.st.ListOASTInteractionsBySession(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, stored, 2)
	require.Equal(t, 2, env.rowCount("artifacts"))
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
		require.NotContains(t, string(data), secretKey)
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
		require.NotContains(t, ev.ProvenanceJSON, secretKey)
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
			require.NotContains(t, item.ContentJSON, secretKey)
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
		require.NotContains(t, ev.PayloadJSON, secretKey)
		require.NotContains(t, ev.PayloadJSON, "raw_request")
		require.NotContains(t, ev.PayloadJSON, "remote_addr")
	}

	// Second encrypted poll with the same interactions is fully deduped.
	got2, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got2, 2)
	pollCalls, _, _, _ = env.fake.snapshotPoll()
	require.Equal(t, 2, pollCalls)
	require.Equal(t, 2, env.rowCount("oast_interactions"))
	require.Equal(t, 2, env.rowCount("artifacts"))
	require.Equal(t, 2, env.rowCount("evidence"))
	require.Len(t, env.events("oast_interaction"), 2)
	linksAfter, err := env.st.ListCaseLinks(env.ctx, "hyp-oast-1")
	require.NoError(t, err)
	require.Len(t, linksAfter, len(links))

	// Auth failure is sanitized: no token/secret/body leak in the error.
	env.fake.mu.Lock()
	env.fake.failAuth = true
	env.fake.mu.Unlock()
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.ErrorIs(t, err, ErrOASTAuthFailed)
	require.NotContains(t, err.Error(), rawToken)
	require.NotContains(t, err.Error(), secretKey)
	require.NotContains(t, err.Error(), secretAuth)
	require.Equal(t, 2, env.rowCount("oast_interactions"))
	require.Equal(t, 2, env.rowCount("artifacts"))
	env.fake.mu.Lock()
	env.fake.failAuth = false
	env.fake.mu.Unlock()
	env.assertSecretAbsentDBAndFiles(rawToken)
	env.assertSecretAbsentDBAndFiles(secretKey)

	rows, err := env.st.DB().QueryContext(env.ctx, `SELECT payload_json FROM events`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var payload string
		require.NoError(t, rows.Scan(&payload))
		require.NotContains(t, payload, secretAuth)
		require.NotContains(t, payload, secretCookie)
		require.NotContains(t, payload, secretKey)
	}
	require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
}

func TestOASTPollRedactsProtocolSecretKeyAndTokenInRawExtraAndTLDData(t *testing.T) {
	env := newOASTTestEnv(t, OASTConfig{Enabled: true})
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
		CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
	}))
	session, _, err := env.adapter.CreateSession(env.ctx, OASTRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID, TTL: 10 * time.Minute,
	})
	require.NoError(t, err)
	rawToken := env.rawToken(session)
	_, _, regBodies := env.fake.snapshotRegister()
	require.Len(t, regBodies, 1)
	secretKey, _ := regBodies[0]["secret-key"].(string)
	require.NotEmpty(t, secretKey)
	require.NotEqual(t, rawToken, secretKey)

	// Bare secret-key/token values in request/response path/body (no
	// secret=/token= assignment or Authorization header that the default
	// redaction patterns would catch on their own). This reproduces the poll
	// secret-key leak and exercises encrypted data plus plaintext extra and
	// tlddata entries.
	env.fake.addInteraction("http",
		"GET /"+secretKey+"/"+rawToken+"?data=1 HTTP/1.1\r\nX-Marker: DATA-MARKER\r\n\r\n",
		"HTTP/1.1 200 OK\r\nX-Echo: "+secretKey+"/"+rawToken+"\r\n\r\n",
		"203.0.113.77:12345", env.now.Add(time.Minute))
	env.fake.addExtraInteraction("dns",
		"GET /"+secretKey+"/extra/"+rawToken+" HTTP/1.1\r\nX-Marker: EXTRA-MARKER\r\n\r\n",
		"HTTP/1.1 200 OK\r\nX-Echo: "+secretKey+"/"+rawToken+"\r\n\r\n",
		"203.0.113.78:5353", env.now.Add(time.Minute+time.Second))
	env.fake.addTLDDataInteraction("dns",
		"GET /"+secretKey+"/tld/"+rawToken+" HTTP/1.1\r\nX-Marker: TLD-MARKER\r\n\r\n",
		"HTTP/1.1 200 OK\r\nX-Echo: "+secretKey+"/"+rawToken+"\r\n\r\n",
		"203.0.113.79:5353", env.now.Add(time.Minute+2*time.Second))

	got, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, 3, env.rowCount("oast_interactions"))
	require.Equal(t, 3, env.rowCount("artifacts"))
	require.Equal(t, 3, env.rowCount("evidence"))
	markers := map[string]bool{"DATA-MARKER": false, "EXTRA-MARKER": false, "TLD-MARKER": false}
	for _, interaction := range got {
		art, err := env.st.GetArtifact(env.ctx, interaction.RawArtifactID)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, art.Trust)
		data, rec, err := env.arts.Read(env.ctx, art.ID, 0)
		require.NoError(t, err)
		require.NotNil(t, rec)
		text := string(data)
		require.NotContains(t, text, secretKey, "poll secret-key must be redacted from %s", art.ID)
		require.NotContains(t, text, rawToken, "session token must be redacted from %s", art.ID)
		require.Contains(t, text, vault.RedactionMarker, "redacted placeholder must be present in %s", art.ID)
		require.Contains(t, text, `"untrusted":true`)
		for marker := range markers {
			if strings.Contains(text, marker) {
				markers[marker] = true
			}
		}
	}
	for marker, seen := range markers {
		require.True(t, seen, "expected %s interaction to be stored as a redacted artifact", marker)
	}
	events := env.events("oast_interaction")
	require.Len(t, events, 3)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secretKey)
		require.NotContains(t, ev.PayloadJSON, rawToken)
		require.NotContains(t, ev.PayloadJSON, "DATA-MARKER")
		require.NotContains(t, ev.PayloadJSON, "EXTRA-MARKER")
		require.NotContains(t, ev.PayloadJSON, "TLD-MARKER")
		require.NotContains(t, ev.PayloadJSON, "raw_request")
	}
	evs, err := env.st.ListEvidenceByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, evs, 3)
	for _, ev := range evs {
		require.NotContains(t, ev.Title, secretKey)
		require.NotContains(t, ev.ProvenanceJSON, secretKey)
		require.NotContains(t, ev.ProvenanceJSON, rawToken)
	}
	rows, err := env.st.DB().QueryContext(env.ctx, `SELECT content_json FROM case_items`)
	require.NoError(t, err)
	for rows.Next() {
		var content string
		require.NoError(t, rows.Scan(&content))
		require.NotContains(t, content, secretKey)
		require.NotContains(t, content, rawToken)
	}
	require.NoError(t, rows.Close())
	env.assertSecretAbsentDBAndFiles(rawToken)
	env.assertSecretAbsentDBAndFiles(secretKey)

	// Provider error text is redacted while preserving sentinel identity.
	env.adapter.Provider = &fakeOASTProvider{pollErr: fmt.Errorf("%w: leaked %s and %s", ErrOASTAuthFailed, rawToken, secretKey)}
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.ErrorIs(t, err, ErrOASTAuthFailed)
	require.NotContains(t, err.Error(), rawToken)
	require.NotContains(t, err.Error(), secretKey)
	require.Contains(t, err.Error(), vault.RedactionMarker)
	env.adapter.Provider = nil

	// Built-in auth failure responses remain sanitized too.
	env.fake.mu.Lock()
	env.fake.failAuth = true
	env.fake.mu.Unlock()
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.ErrorIs(t, err, ErrOASTAuthFailed)
	require.NotContains(t, err.Error(), rawToken)
	require.NotContains(t, err.Error(), secretKey)
	env.fake.mu.Lock()
	env.fake.failAuth = false
	env.fake.mu.Unlock()
	require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
}

func TestOASTPollTimestamplessDedupe(t *testing.T) {
	env := newOASTTestEnv(t, OASTConfig{Enabled: true})
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
		CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
	}))
	session, _, err := env.adapter.CreateSession(env.ctx, OASTRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID, TTL: 10 * time.Minute,
	})
	require.NoError(t, err)
	env.fake.setPersistInteractions(true)
	// No timestamp field in the interaction JSON: dedupe must use a stable
	// deterministic fallback hash, not wall-clock time.
	env.fake.addInteraction("http", "GET /no-ts HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n", "203.0.113.8:1234", time.Time{})
	got, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, 1, env.rowCount("artifacts"))
	require.Equal(t, 1, env.rowCount("oast_interactions"))
	got2, err := env.adapter.Poll(env.ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got2, 1)
	require.Equal(t, 1, env.rowCount("artifacts"), "timestamp-less duplicate poll must not mint another artifact")
	require.Equal(t, 1, env.rowCount("oast_interactions"))
	require.Len(t, env.events("oast_interaction"), 1)
	require.NoError(t, env.adapter.Stop(env.ctx, session.ID))
}

func TestOASTPollBoundsServerURLAndErrorSanitization(t *testing.T) {
	env := newOASTTestEnv(t, OASTConfig{Enabled: true})
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
		CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
	}))
	session, ep, err := env.adapter.CreateSession(env.ctx, OASTRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID, TTL: 10 * time.Minute,
	})
	require.NoError(t, err)
	require.NotNil(t, ep)
	rawToken := env.rawToken(session)
	_, _, regBodies := env.fake.snapshotRegister()
	require.Len(t, regBodies, 1)
	secretKey, _ := regBodies[0]["secret-key"].(string)
	require.NotEmpty(t, secretKey)

	// Invalid poll base URLs fail closed before HTTP.
	goodURL := env.adapter.Config.ServerBaseURL
	for _, bad := range []string{
		"", "ftp://oast.lab.test", "http://169.254.169.254", "http://metadata.google.internal",
		"http://10.0.0.5", "https://oast.internal", "https://oast.lab.test/../x",
		"https://oast.lab.test/path", "https://user:pass@oast.lab.test", "https://oast.lab.test?x=1",
		"http://oast.example.com",
	} {
		env.adapter.Config.ServerBaseURL = bad
		_, err := env.adapter.Poll(env.ctx, session.ID)
		require.Error(t, err, bad)
		require.NotContains(t, err.Error(), "user:pass")
		require.NotContains(t, err.Error(), rawToken)
		require.NotContains(t, err.Error(), secretKey)
	}
	env.adapter.Config.ServerBaseURL = goodURL
	pollCalls, _, _, _ := env.fake.snapshotPoll()
	require.Zero(t, pollCalls, "invalid base urls must not issue HTTP polls")

	// Oversized response body is rejected and sanitized.
	env.fake.mu.Lock()
	env.fake.pollBody = bytes.Repeat([]byte("a"), int(MaxOASTResponseBytes)+1)
	env.fake.mu.Unlock()
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.ErrorIs(t, err, ErrOASTResponseTooLarge)
	require.NotContains(t, err.Error(), "AAAA")

	// Redirects are never followed.
	env.fake.mu.Lock()
	env.fake.pollBody = nil
	env.fake.redirect = true
	env.fake.mu.Unlock()
	_, err = env.adapter.Poll(env.ctx, session.ID)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "169.254.169.254")
	env.fake.mu.Lock()
	env.fake.redirect = false
	env.fake.mu.Unlock()

	// Oversized raw fields are bounded and secret-shaped trailing text redacted.
	env.fake.addInteraction("http",
		strings.Repeat("A", MaxOASTRawFieldBytes+2048)+" Authorization: Bearer BOUNDSECRET123456",
		"ok", "203.0.113.66", env.now.Add(2*time.Minute))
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

	// Fixed server base URL validation policy: internal/lab hosts may use
	// http; public hosts require https; private/loopback literals only explicit
	// loopback; metadata/link-local/unspecified/reserved/traversal rejected.
	good := []string{
		"http://127.0.0.1:8080", "http://oast:8080", "http://pwnix-oast-deadbeef:8080",
		"https://oast.example.com", "https://oast.lab.test",
	}
	for _, raw := range good {
		_, err := validateOASTServerBaseURL(raw)
		require.NoError(t, err, raw)
	}
	bad := []string{
		"", "ftp://oast.example.com", "http://oast.example.com", "http://169.254.169.254",
		"http://metadata.google.internal", "https://metadata.google.internal",
		"https://oast.example.com/path", "https://oast.example.com?x=1",
		"https://user:pass@oast.example.com", "http://[fe80::1]", "http://oast.example.com:99999",
		"http://10.0.0.5", "https://10.0.0.5", "http://192.168.1.5", "https://oast.internal",
		"https://oast.example.com/../admin", "https://oast.example.com\\..\\admin",
	}
	for _, raw := range bad {
		_, err := validateOASTServerBaseURL(raw)
		require.Error(t, err, raw)
	}
	// DNS resolution policy: public hostnames must not resolve to
	// private/loopback/metadata addresses; explicit internal hosts may resolve
	// to private/loopback but never metadata/link-local/unspecified.
	require.Error(t, validateOASTResolvedIP("oast.example.com", "https", netip.MustParseAddr("10.0.0.5")))
	require.Error(t, validateOASTResolvedIP("oast.example.com", "https", netip.MustParseAddr("127.0.0.1")))
	require.Error(t, validateOASTResolvedIP("oast.example.com", "https", netip.MustParseAddr("169.254.169.254")))
	require.Error(t, validateOASTResolvedIP("oast", "http", netip.MustParseAddr("169.254.169.254")))
	require.Error(t, validateOASTResolvedIP("oast", "http", netip.MustParseAddr("fd00:ec2::254")))
	require.NoError(t, validateOASTResolvedIP("oast", "http", netip.MustParseAddr("10.0.0.5")))
	require.NoError(t, validateOASTResolvedIP("oast.example.com", "https", netip.MustParseAddr("203.0.113.10")))

	// PollInterval normalization is bounded and used as the engine poll-job
	// scheduling cadence (documented; Poll itself never sleeps/loops).
	require.Equal(t, DefaultOASTPollInterval, normalizeOASTConfig(OASTConfig{}).PollInterval)
	require.Equal(t, MinOASTPollInterval, normalizeOASTConfig(OASTConfig{PollInterval: 50 * time.Millisecond}).PollInterval)
	require.Equal(t, MaxOASTPollInterval, normalizeOASTConfig(OASTConfig{PollInterval: time.Hour}).PollInterval)
	require.Equal(t, 2*time.Second, normalizeOASTConfig(OASTConfig{PollInterval: 2 * time.Second}).PollInterval)

	// Correlation ID helper is the 20-char xid alphabet and safe lowercase DNS.
	for _, r := range id1 {
		require.Contains(t, "0123456789abcdefghijklmnopqrstuv", string(r))
	}
	require.Len(t, id1, 20)
}

func TestOASTDocsContainerNameMatchesImplementation(t *testing.T) {
	docs, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "zero-day-research.md"))
	require.NoError(t, err)
	text := string(docs)
	require.NotContains(t, text, "pwnix-oast-<session-id>")
	require.Contains(t, text, "pwnix-oast-container:v1:")
	require.Contains(t, text, "sha256sum | cut -c1-16")
	// Documented formula must match the helper's exact first-16-hex name.
	sessionID := "sess-doc-check"
	sum := sha256.Sum256([]byte("pwnix-oast-container:v1:" + sessionID))
	require.Equal(t, "pwnix-oast-"+fmt.Sprintf("%x", sum[:8]), oastContainerName(sessionID))
}

func TestOASTDindServiceNoHostPortsAndCleanupVerification(t *testing.T) {
	ctx := context.Background()
	type fakeDindState struct {
		mu            sync.Mutex
		containerBody []byte
		networkBody   []byte
		containerName string
		archivePath   string
		archiveBody   []byte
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
		case r.Method == http.MethodPut && strings.HasPrefix(p, "/containers/cid-oast-1/archive"):
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			state.archivePath = r.URL.Query().Get("path")
			state.archiveBody = raw
			w.WriteHeader(http.StatusOK)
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
	const configSecret = "CONTAINERCONFIGSECRET123"
	ref, err := runner.StartService(ctx, SandboxServiceRequest{
		EngagementID: "eng-dind", RunID: "run-dind", NodeID: "node-dind",
		SessionID: "sess-dind-1", Kind: "oast_listener", ImageRef: oastTestImageRef("interactsh"),
		NetworkName: OASTNetworkName, Args: oastInteractshServerArgs("oast.lab.test"),
		TTL: 10 * time.Minute, Labels: map[string]string{"research.kind": "oast_listener"},
		SecretFiles: []SandboxServiceFile{{
			Path: "interactsh.yaml", Content: []byte("token: \"" + configSecret + "\"\n"), Mode: 0o400,
		}},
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
	require.Equal(t, "600", labels["research.ttl_seconds"])
	mounts, ok := hostCfg["Mounts"].([]any)
	require.True(t, ok)
	require.Len(t, mounts, 1)
	mount, ok := mounts[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "volume", mount["Type"])
	require.Equal(t, OASTSecretDir, mount["Target"])
	require.NotContains(t, string(state.containerBody), "token")
	require.NotContains(t, string(state.containerBody), configSecret)
	require.Equal(t, OASTSecretDir, state.archivePath)
	require.NotEmpty(t, state.archiveBody)
	entries := buildTestTarEntries(t, state.archiveBody)
	secretEntry, ok := entries["interactsh.yaml"]
	require.True(t, ok)
	require.Equal(t, int64(0o400), secretEntry.Mode)
	require.Equal(t, 65532, secretEntry.UID)
	require.Equal(t, 65532, secretEntry.GID)
	require.Contains(t, string(secretEntry.Body), configSecret)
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
	// Real dind listener container + protocol-accurate fake interactsh API
	// contract (register/poll encryption/decryption) and cleanup verification.
	env := newOASTTestEnv(t, OASTConfig{Enabled: true, ImageRef: imageRef, Domain: domainName})
	env.adapter.Runner = runner
	env.adapter.Availability = &ToolAvailability{Probe: runner.ProbeImage}
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-oast-lab","action_class":"oast_listener","decision":"auto_allow"}]`,
		CapsJSON:          `{"max_actions":50,"max_sessions":10}`, UpdatedAt: env.now,
	}))
	env.fake.addInteraction("http", "GET /live-smoke HTTP/1.1\r\nHost: smoke\r\n\r\n",
		"HTTP/1.1 200 OK\r\n\r\nok", "203.0.113.99", env.now.Add(time.Second))
	session, ep, err := env.adapter.CreateSession(ctx, OASTRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID, TTL: 5 * time.Minute,
	})
	require.NoError(t, err)
	require.NotNil(t, ep)
	info, err := engine.ContainerInspect(ctx, oastContainerName(session.ID))
	require.NoError(t, err)
	require.True(t, info.Running)
	got, err := env.adapter.Poll(ctx, session.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NoError(t, env.adapter.Stop(ctx, session.ID))
	_, err = engine.ContainerInspect(ctx, oastContainerName(session.ID))
	require.ErrorIs(t, err, dind.ErrNotFound)
}
