package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/reaadapter"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const v4TestOperatorSecret = "OPERATOR_SECRET_SENTINEL_7d4c9f1e"

type fakeCapabilityProber struct {
	mu     sync.Mutex
	calls  int
	result platform.Capability
	err    error
}

func (f *fakeCapabilityProber) ProbeCapability(_ context.Context, name platform.CapabilityName, _ string) (platform.Capability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return platform.Capability{}, f.err
	}
	res := f.result
	if res.Name == "" {
		res.Name = name
	}
	return res, nil
}

type fakeToolProfileVerifier struct {
	mu     sync.Mutex
	calls  int
	digest string
	status domain.ToolProfileStatus
	reason string
	err    error
}

func (f *fakeToolProfileVerifier) VerifyToolProfile(_ context.Context, profile domain.ToolProfile) (string, domain.ToolProfileStatus, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return "", "", "", f.err
	}
	status := f.status
	if status == "" {
		status = domain.ToolProfileAvailable
	}
	digest := f.digest
	if digest == "" && (status == domain.ToolProfileAvailable || status == domain.ToolProfileVerified) {
		digest = "sha256:" + strings.Repeat("b", 64)
	}
	return digest, status, f.reason, nil
}

type fakeMITMSessionManager struct {
	mu         sync.Mutex
	enabled    bool
	startCalls []MITMSessionRequest
	stopCalls  []string
	nextID     string
	startErr   error
	stopErr    error
}

func (f *fakeMITMSessionManager) StartSession(_ context.Context, req MITMSessionRequest) (domain.MITMSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls = append(f.startCalls, req)
	if !f.enabled {
		return domain.MITMSession{}, platform.NewError(platform.CodeMITMProxyUnavailable, "MITM manager disabled")
	}
	if f.startErr != nil {
		return domain.MITMSession{}, f.startErr
	}
	id := f.nextID
	if id == "" {
		id = "mitm_test_session"
	}
	return domain.MITMSession{
		ID: id, EngagementID: req.EngagementID, TargetID: req.TargetID,
		AppArtifactID: req.AppArtifactID, Profile: req.Profile,
		CARef: "ca-ref-test", Status: domain.MITMSessionRunning,
	}, nil
}

func (f *fakeMITMSessionManager) StopSession(_ context.Context, engagementID, sessionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enabled {
		return platform.NewError(platform.CodeMITMProxyUnavailable, "MITM manager disabled")
	}
	if f.stopErr != nil {
		return f.stopErr
	}
	f.stopCalls = append(f.stopCalls, engagementID+":"+sessionID)
	return nil
}

type fakeREAAdapter struct {
	mu          sync.Mutex
	doctorCalls int
	report      reaadapter.DoctorReport
	err         error
}

func validFakeDoctorReport() reaadapter.DoctorReport {
	return reaadapter.DoctorReport{
		Version: reaadapter.PinnedREAVersion, NodeVersion: reaadapter.PinnedNodeVersion,
		SupportedRuntime: true,
		Providers: []reaadapter.ProviderStatus{{
			Name: "rea", Kind: "cli/mcp", Version: reaadapter.PinnedREAVersion,
			License: "MIT", Status: string(platform.CapabilityAvailable), Bundled: true,
		}},
	}
}

func (f *fakeREAAdapter) Doctor(context.Context) (reaadapter.DoctorReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doctorCalls++
	if f.err != nil {
		return reaadapter.DoctorReport{}, f.err
	}
	return f.report, nil
}

func (f *fakeREAAdapter) Analyze(context.Context, reaadapter.Request) (reaadapter.Result, error) {
	return reaadapter.Result{}, platform.NewError(platform.CodeREAProviderUnavailable, "fake adapter does not analyze")
}

func (f *fakeREAAdapter) Capabilities(context.Context) ([]platform.Capability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return nil, f.err
}

type v4TestEnv struct {
	t                 *testing.T
	ctx               context.Context
	dir               string
	ts                *httptest.Server
	st                *store.Store
	art               *artifacts.Store
	sealer            *secrets.Sealer
	auth              *Auth
	token             string
	noRawToken        string
	rawToken          string
	verifyToken       string
	settingsReadToken string
	reaAdapter        *fakeREAAdapter
	redactor          *vault.Redactor
	evStore           *evidence.Store
	artSvc            *platformapp.ArtifactService
	eng               *engine.Engine
	now               time.Time
	nowFn             func() time.Time
	capProber         *fakeCapabilityProber
	profVerify        *fakeToolProfileVerifier
	mitm              *fakeMITMSessionManager
}

func newV4TestEnv(t *testing.T) *v4TestEnv {
	t.Helper()
	return newV4TestEnvWithMutate(t, nil)
}

func newV4TestEnvWithMutate(t *testing.T, mutate func(*Deps)) *v4TestEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x44}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	redactor.AddSecret(v4TestOperatorSecret)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	evStore := &evidence.Store{
		Records: st, Sealer: sealer, Dir: filepath.Join(dir, "evidence"),
		OperatorSecrets: redactor, Base: redactor,
		Binder: evidence.NewScopeCaptureBinder(st), Exempt: evidence.NewExemptor(redactor), Now: nowFn,
	}
	artSvc := &platformapp.ArtifactService{Store: st, Artifacts: art}
	q := queue.NewSQLite(st.DB(), queue.WithClock(nowFn))
	eng := engine.New(engine.Config{
		Store: st, Queue: q, Now: nowFn, WorkerID: "v4-api-test",
		Artifacts: art, Redactor: redactor, EvidenceStore: evStore,
	})
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}
	token := "v4-api-primary-token-0123456789abcdef"
	auth := NewAuth(token)
	noRawToken := "v4-api-token-no-evidence-raw-permission-0001"
	require.NoError(t, auth.AddScopedTokenFor(noRawToken, "operator-no-raw"))
	rawToken := "v4-api-token-evidence-raw-only-permission-0001"
	require.NoError(t, auth.AddScopedTokenFor(rawToken, "scoped-raw", PermissionEvidenceRawRead))
	verifyToken := "v4-api-token-evidence-verify-permission-0001"
	require.NoError(t, auth.AddScopedTokenFor(verifyToken, "scoped-verifier", PermissionEvidenceVerify))
	settingsReadToken := "v4-api-token-settings-read-permission-0001"
	require.NoError(t, auth.AddScopedTokenFor(settingsReadToken, "scoped-settings", "settings:read"))
	capProber := &fakeCapabilityProber{}
	profVerify := &fakeToolProfileVerifier{}
	mitmMgr := &fakeMITMSessionManager{enabled: true, nextID: "mitm_sess_1"}
	reaAdapter := &fakeREAAdapter{report: validFakeDoctorReport()}
	deps := Deps{
		Store: st, Sealer: sealer, Auth: auth, Artifacts: art, Engine: eng, Now: nowFn,
		Vault: vaultSvc, Verify: &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1},
		Approvals:         &approval.Service{Store: st, Now: nowFn},
		Caps:              &policy.CapTracker{Store: st, Now: nowFn},
		PlatformArtifacts: artSvc, PlatformTargets: &platformapp.TargetService{Store: st},
		Profiles: &platformapp.ProfileRegistry{}, EvidenceStore: evStore,
		REAAdapter:       reaAdapter,
		CapabilityProber: capProber, ToolProfileVerifier: profVerify, MITMSessionManager: mitmMgr,
	}
	if mutate != nil {
		mutate(&deps)
	}
	srv := New(deps)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &v4TestEnv{
		t: t, ctx: ctx, dir: dir, ts: ts, st: st, art: art, sealer: sealer, auth: auth,
		token: token, noRawToken: noRawToken, rawToken: rawToken, verifyToken: verifyToken,
		settingsReadToken: settingsReadToken, reaAdapter: reaAdapter,
		redactor: redactor, evStore: evStore, artSvc: artSvc, eng: eng,
		now: now, nowFn: nowFn, capProber: capProber, profVerify: profVerify, mitm: mitmMgr,
	}
}

func (e *v4TestEnv) seedEngagement(name string) string {
	e.t.Helper()
	id := uuid.NewString()
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: id, Name: name, Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   e.now.Add(-time.Hour), ValidTo: e.now.Add(24 * time.Hour),
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
	return id
}

func (e *v4TestEnv) seedProvider(id, name string, status domain.REAProviderStatus, commercial bool) domain.REAProvider {
	e.t.Helper()
	p := domain.REAProvider{
		ID: id, Name: name, Kind: "cli/mcp", Version: reaadapter.PinnedREAVersion,
		NodeVersion: reaadapter.PinnedNodeVersion, ImageRef: reaadapter.PinnedImageRef,
		ImageDigest: reaadapter.PinnedImageDigest, NPMIntegrity: reaadapter.PinnedNPMIntegrity,
		Status: status, CapabilitiesJSON: "[]", LicenseJSON: "{}",
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	if status == domain.REAProviderVerified || status == domain.REAProviderAvailable {
		p.VerifiedAt = e.now
	}
	if commercial {
		p.LicenseJSON = `{"commercial":true}`
	}
	require.NoError(e.t, e.st.UpsertREAProvider(e.ctx, p))
	return p
}

func (e *v4TestEnv) seedCapability(name platform.CapabilityName, status platform.CapabilityStatus, reason string) {
	e.t.Helper()
	c := domain.Capability{
		Name: string(name), Status: domain.CapabilityStatus(status), Reason: reason,
		DetailJSON: "{}", UpdatedAt: e.now,
	}
	if status == platform.CapabilityAvailable {
		c.ProbeHash = "sha256:" + strings.Repeat("a", 64)
		c.VerifiedAt = e.now
	}
	require.NoError(e.t, e.st.UpsertCapability(e.ctx, c))
}

func (e *v4TestEnv) seedAppArtifact(engagementID string) domain.AppArtifact {
	e.t.Helper()
	data := append([]byte("PK\x03\x04"), []byte("v4-test-apk-"+engagementID+"-"+uuid.NewString())...)
	app, err := e.artSvc.Ingest(e.ctx, engagementID, "fixture.apk", "mobile_android", bytes.NewReader(data), "owner authorized")
	require.NoError(e.t, err)
	return app
}

func (e *v4TestEnv) seedEvidence(engagementID, raw string, kind domain.EvidenceKind) domain.TargetEvidence {
	e.t.Helper()
	seedStore := &evidence.Store{
		Records: e.st, Sealer: e.sealer, Dir: e.evStore.Dir,
		OperatorSecrets: e.redactor, Base: e.redactor, Exempt: e.evStore.Exempt, Now: e.nowFn,
	}
	ev, err := seedStore.Capture(e.ctx, evidence.Capture{
		EngagementID: engagementID, CaptureSource: "rea_static",
		ScopeRef: "scope-test", ApprovalID: "approval-test",
		Class: domain.SecretClassTargetEvidence, Kind: kind, Raw: []byte(raw),
	})
	require.NoError(e.t, err)
	return ev
}

func (e *v4TestEnv) seedApproval(id, engagementID string, status domain.ApprovalStatus, proposal string, expires time.Time) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateApproval(e.ctx, domain.Approval{
		ID: id, EngagementID: engagementID, ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "medium", Description: "v4 api test approval", ProposedActionJSON: proposal,
		Status: status, RequestedAt: e.now, ExpiresAt: expires, DecidedAt: e.now,
	}))
}

func (e *v4TestEnv) uploadAppArtifact(token, engagementID, targetKind, note, filename string, content []byte, extra map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	require.NoError(e.t, mw.WriteField("engagement_id", engagementID))
	require.NoError(e.t, mw.WriteField("target_kind", targetKind))
	require.NoError(e.t, mw.WriteField("authorization_note", note))
	for k, v := range extra {
		require.NoError(e.t, mw.WriteField(k, v))
	}
	fw, err := mw.CreateFormFile("file", filename)
	require.NoError(e.t, err)
	_, err = fw.Write(content)
	require.NoError(e.t, err)
	require.NoError(e.t, mw.Close())
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/api/v1/app-artifacts", &buf)
	require.NoError(e.t, err)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp, data
}

func (e *v4TestEnv) auditEvents(kind string) []domain.Event {
	e.t.Helper()
	events, err := e.st.ListEventsFiltered(e.ctx, store.EventFilter{Kind: kind, Limit: 1000})
	require.NoError(e.t, err)
	return events
}

func (e *v4TestEnv) auditHas(kind, needle string) bool {
	e.t.Helper()
	for _, ev := range e.auditEvents(kind) {
		if strings.Contains(ev.PayloadJSON, needle) {
			return true
		}
	}
	return false
}

func (e *v4TestEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.token, body)
}

func (e *v4TestEnv) doToken(token, method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, token, body)
}

func mustJSONBody(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var obj map[string]any
	require.NoError(t, json.Unmarshal(data, &obj), string(data))
	return obj
}
