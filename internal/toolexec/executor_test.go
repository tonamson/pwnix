package toolexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

var (
	_ SandboxRunner = (*sandbox.Manager)(nil)
	_ GuardPusher   = (*rtguard.AdminClient)(nil)
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type networkCall struct {
	EngagementID string
	ProxySecret  string
}

type fakeSandbox struct {
	mu                   sync.Mutex
	imageID              string
	imageErr             error
	imageRefs            []string
	ensureImageErr       error
	ensureImageRefs      []string
	networkInfo          sandbox.NetworkInfo
	networkErr           error
	networkCalls         []networkCall
	researchNetworkCalls []networkCall
	offlineNetworkCalls  []string
	ensureNetCalls       []string
	ensureNetErr         error
	ensureL3Calls        []string
	ensureL3Err          error
	l3Info               sandbox.L3NetworkInfo
	l3ByEng              map[string]sandbox.L3NetworkInfo
	listL3               []sandbox.L3NetworkInfo
	listL3Err            error
	runResult            sandbox.ToolRunResult
	runErr               error
	runSpecs             []sandbox.ToolRunSpec
	runHook              func(sandbox.ToolRunSpec)
}

func (f *fakeSandbox) ImageID(_ context.Context, imageRef string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imageRefs = append(f.imageRefs, imageRef)
	if f.imageErr != nil {
		return "", f.imageErr
	}
	if f.imageID != "" {
		return f.imageID, nil
	}
	return "sha256:default-image", nil
}

func (f *fakeSandbox) EnsureToolImage(_ context.Context, imageRef string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureImageRefs = append(f.ensureImageRefs, imageRef)
	return f.ensureImageErr
}

func (f *fakeSandbox) EnsureEngagementNetwork(_ context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networkCalls = append(f.networkCalls, networkCall{EngagementID: engagementID, ProxySecret: proxySecret})
	if f.networkErr != nil {
		return sandbox.NetworkInfo{}, f.networkErr
	}
	if f.networkInfo.Name != "" {
		return f.networkInfo, nil
	}
	return sandbox.NetworkInfo{
		Name:     "rt-eng-" + engagementID,
		ProxyURL: "http://" + engagementID + ":" + proxySecret + "@rtguard:8080",
	}, nil
}

func (f *fakeSandbox) EnsureResearchNetwork(_ context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.researchNetworkCalls = append(f.researchNetworkCalls, networkCall{EngagementID: engagementID, ProxySecret: proxySecret})
	if f.networkErr != nil {
		return sandbox.NetworkInfo{}, f.networkErr
	}
	return sandbox.NetworkInfo{
		Name:     "pwnix-" + engagementID,
		ProxyURL: "http://research_" + engagementID + ":" + proxySecret + "@rtguard:8080",
	}, nil
}

func (f *fakeSandbox) EnsureOfflineNetwork(_ context.Context, engagementID string) (sandbox.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offlineNetworkCalls = append(f.offlineNetworkCalls, engagementID)
	if f.networkErr != nil {
		return sandbox.NetworkInfo{}, f.networkErr
	}
	return sandbox.NetworkInfo{Name: "rt-offline-" + engagementID}, nil
}

func (f *fakeSandbox) EnsureNet(_ context.Context, adminToken string) (sandbox.GuardEndpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureNetCalls = append(f.ensureNetCalls, adminToken)
	if f.ensureNetErr != nil {
		return sandbox.GuardEndpoint{}, f.ensureNetErr
	}
	return sandbox.GuardEndpoint{AdminURL: "http://dind:18081", ContainerID: "rtnet-cid"}, nil
}

func (f *fakeSandbox) EnsureL3Network(_ context.Context, _ *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	record := engagementID
	if segmentID != "" {
		record += "/" + segmentID
	}
	f.ensureL3Calls = append(f.ensureL3Calls, record)
	if f.ensureL3Err != nil {
		return sandbox.L3NetworkInfo{}, f.ensureL3Err
	}
	if info, ok := f.l3ByEng[engagementID]; ok {
		return info, nil
	}
	info := f.l3Info
	if info.EngagementID == "" {
		info.EngagementID = engagementID
	}
	return info, nil
}

func (f *fakeSandbox) EnsureEngagementL3Network(_ context.Context, engagementID string) (sandbox.L3NetworkInfo, error) {
	return f.EnsureL3Network(context.Background(), nil, engagementID, "")
}

func (f *fakeSandbox) ListL3Networks(_ context.Context) ([]sandbox.L3NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listL3Err != nil {
		return nil, f.listL3Err
	}
	seen := map[string]bool{}
	var out []sandbox.L3NetworkInfo
	add := func(info sandbox.L3NetworkInfo) {
		if info.EngagementID == "" || seen[info.EngagementID] {
			return
		}
		seen[info.EngagementID] = true
		out = append(out, info)
	}
	for _, info := range f.listL3 {
		add(info)
	}
	for _, info := range f.l3ByEng {
		add(info)
	}
	if len(out) == 0 && f.l3Info.EngagementID != "" {
		add(f.l3Info)
	}
	return out, nil
}

func (f *fakeSandbox) RunTool(_ context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	f.mu.Lock()
	hook := f.runHook
	f.runSpecs = append(f.runSpecs, spec)
	f.mu.Unlock()
	if hook != nil {
		hook(spec)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runResult, f.runErr
}

func (f *fakeSandbox) setRunResult(res sandbox.ToolRunResult) {
	f.mu.Lock()
	f.runResult = res
	f.mu.Unlock()
}

func (f *fakeSandbox) setRunError(err error) {
	f.mu.Lock()
	f.runErr = err
	f.mu.Unlock()
}

func (f *fakeSandbox) setNetworkError(err error) {
	f.mu.Lock()
	f.networkErr = err
	f.mu.Unlock()
}

func (f *fakeSandbox) setImageError(err error) {
	f.mu.Lock()
	f.imageErr = err
	f.mu.Unlock()
}

func (f *fakeSandbox) setEnsureImageError(err error) {
	f.mu.Lock()
	f.ensureImageErr = err
	f.mu.Unlock()
}

func (f *fakeSandbox) getEnsureImageRefs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ensureImageRefs...)
}

func (f *fakeSandbox) getOfflineNetworkCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.offlineNetworkCalls...)
}

func (f *fakeSandbox) getResearchNetworkCalls() []networkCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]networkCall(nil), f.researchNetworkCalls...)
}

func (f *fakeSandbox) getImageRefs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.imageRefs...)
}

func (f *fakeSandbox) getNetworkCalls() []networkCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]networkCall(nil), f.networkCalls...)
}

func (f *fakeSandbox) getEnsureNetCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ensureNetCalls...)
}

func (f *fakeSandbox) getEnsureL3Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ensureL3Calls...)
}

func (f *fakeSandbox) getRunSpecs() []sandbox.ToolRunSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sandbox.ToolRunSpec, len(f.runSpecs))
	copy(out, f.runSpecs)
	return out
}

type fakeGuard struct {
	mu                sync.Mutex
	snapshots         []rtguard.PolicySnapshot
	anonymity         map[string]rtguard.AnonymityProfile
	anonymityRequired map[string]bool
	err               error
}

func (f *fakeGuard) PushPolicy(_ context.Context, snapshot rtguard.PolicySnapshot) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	copied := rtguard.PolicySnapshot{
		Version:     snapshot.Version,
		Engagements: make(map[string]rtguard.EngagementGuard, len(snapshot.Engagements)),
		Research:    make(map[string]rtguard.EngagementGuard, len(snapshot.Research)),
		Cloud:       make(map[string]rtguard.EngagementGuard, len(snapshot.Cloud)),
		CloudOSINT:  make(map[string]rtguard.EngagementGuard, len(snapshot.CloudOSINT)),
	}
	for id, guard := range snapshot.Engagements {
		copied.Engagements[id] = guard
	}
	for id, guard := range snapshot.Research {
		copied.Research[id] = guard
	}
	for id, guard := range snapshot.Cloud {
		copied.Cloud[id] = guard
	}
	for id, guard := range snapshot.CloudOSINT {
		copied.CloudOSINT[id] = guard
	}
	f.snapshots = append(f.snapshots, copied)
	return snapshot.Version, nil
}

func (f *fakeGuard) PushAnonymity(_ context.Context, engagementID string, profile rtguard.AnonymityProfile, require bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	if err := profile.Validate(); err != nil {
		return err
	}
	if f.anonymity == nil {
		f.anonymity = map[string]rtguard.AnonymityProfile{}
	}
	if f.anonymityRequired == nil {
		f.anonymityRequired = map[string]bool{}
	}
	f.anonymity[engagementID] = profile
	f.anonymityRequired[engagementID] = require
	return nil
}

func (f *fakeGuard) getAnonymity(engagementID string) (rtguard.AnonymityProfile, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.anonymity[engagementID]
	return p, ok && f.anonymityRequired[engagementID]
}

func (f *fakeGuard) setError(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *fakeGuard) getSnapshots() []rtguard.PolicySnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]rtguard.PolicySnapshot, len(f.snapshots))
	copy(out, f.snapshots)
	return out
}

const (
	testEngagementID = "eng-1"
	testRunID        = "run-1"
	testNodeID       = "node-1"
)

type harness struct {
	t            *testing.T
	ctx          context.Context
	clock        *testClock
	records      *store.Store
	artifactsDir string
	art          *artifacts.Store
	sb           *fakeSandbox
	guard        *fakeGuard
	ex           *Executor

	engagement   domain.Engagement
	policy       domain.EngagementPolicy
	scopeRules   []domain.ScopeRule
	rateRules    []domain.RateLimitRule
	rateSettings domain.RateLimitSettings
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })

	start := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := &testClock{t: start}
	art := &artifacts.Store{
		Records: st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     clock.Now,
	}
	sb := &fakeSandbox{imageID: "sha256:runtime-image"}
	guard := &fakeGuard{}
	ex := &Executor{
		Store:     st,
		Artifacts: art,
		Sandbox:   sb,
		Guard:     guard,
		Now:       clock.Now,
		ProxySecret: func(engagementID string) string {
			return "proxy-secret-" + engagementID
		},
	}
	h := &harness{
		t: t, ctx: ctx, clock: clock, records: st, artifactsDir: art.Dir, art: art,
		sb: sb, guard: guard, ex: ex,
	}
	h.engagement = domain.Engagement{
		ID: testEngagementID, Name: "Test engagement", Client: "Test client",
		Status:    domain.EngagementActive,
		ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ValidTo:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		CreatedAt: start, UpdatedAt: start,
	}
	require.NoError(t, st.CreateEngagement(ctx, h.engagement))
	h.policy = domain.EngagementPolicy{
		EngagementID: testEngagementID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		UpdatedAt:    start,
	}
	h.scopeRules = []domain.ScopeRule{{
		ID: "rule-1", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "example.com", CreatedAt: start,
	}}
	h.rateRules = []domain.RateLimitRule{
		{
			ID: "rl-1", Pattern: "example.com", RequestsPerMinute: 30, Burst: 5,
			MaxConcurrent: 2, DNSQueriesPerMinute: 15, MaxRequestsPerRunPerDomain: 4,
			Enabled: true, Note: "lab", UpdatedAt: start,
		},
		{
			ID: "rl-2", Pattern: "disabled.test", RequestsPerMinute: 1, Burst: 1,
			MaxConcurrent: 1, DNSQueriesPerMinute: 1, MaxRequestsPerRunPerDomain: 0,
			Enabled: false, Note: "off", UpdatedAt: start,
		},
	}
	h.rateSettings = domain.RateLimitSettings{
		DefaultRequestsPerMinute: 7, DefaultBurst: 3, DefaultMaxConcurrent: 2,
		DefaultDNSQueriesPerMinute: 9, DefaultMaxRequestsPerRunPerDomain: 5,
		UpdatedAt: start, UpdatedBy: "tester",
	}
	return h
}

func (h *harness) httpRequest(approvalID string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     "http_fetch",
		Args:         json.RawMessage(`{"url":"https://example.com/path","max_bytes":512}`),
		ApprovalID:   approvalID,
	}
}

func (h *harness) pocRequest(approvalID, scriptID, interpreter string, extraArgs []string, timeoutS int) ExecuteRequest {
	if extraArgs == nil {
		extraArgs = []string{}
	}
	args := map[string]any{
		"script_artifact_id": scriptID,
		"interpreter":        interpreter,
		"args":               extraArgs,
	}
	if timeoutS > 0 {
		args["timeout_s"] = timeoutS
	}
	raw, err := json.Marshal(args)
	require.NoError(h.t, err)
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     "poc_runner",
		Args:         raw,
		ApprovalID:   approvalID,
	}
}

func (h *harness) approve(approvalID string) {
	h.t.Helper()
	err := h.records.DecideApproval(h.ctx, approvalID, domain.ApprovalApproved, "approved in test", h.clock.Now())
	require.NoError(h.t, err)
}

// configureTestTor wires a sealed per-engagement Tor profile and fake Tor
// endpoint provider so production internet-facing tools can pass the
// fail-closed anonymity gate in tests.
func configureTestTor(t *testing.T, h *harness) *tor.ProfileService {
	t.Helper()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	profiles := &tor.ProfileService{Store: h.records, Sealer: sealer, Now: h.clock.Now}
	_, err = profiles.Ensure(h.ctx, testEngagementID)
	require.NoError(t, err)
	h.ex.Profiles = profiles
	h.ex.TorProvider = &fakeTorProvider{}
	return profiles
}

func (h *harness) requireApproval(req ExecuteRequest) *ApprovalRequiredError {
	h.t.Helper()
	_, err := h.ex.Execute(h.ctx, req)
	require.Error(h.t, err)
	var are *ApprovalRequiredError
	require.ErrorAs(h.t, err, &are)
	require.NotNil(h.t, are)
	require.Equal(h.t, are.ApprovalID, are.Approval.ID)
	require.Equal(h.t, domain.ApprovalPending, are.Approval.Status)
	return are
}

func httpFetchResult(body string, truncated bool, exitCode int) sandbox.ToolRunResult {
	payload, err := json.Marshal(map[string]any{
		"status": 200, "content_type": "text/html", "body": body, "truncated": truncated,
	})
	if err != nil {
		panic(err)
	}
	return sandbox.ToolRunResult{
		ContainerID: "cid-1", ExitCode: exitCode,
		Stdout: payload, Stderr: nil, Duration: 150 * time.Millisecond,
	}
}

func findArtifact(arts []domain.Artifact, provenance string) *domain.Artifact {
	for i := range arts {
		if arts[i].Provenance == provenance {
			return &arts[i]
		}
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestExecuteApprovalThenHTTPFetchSuccess(t *testing.T) {
	h := newHarness(t)
	// Add a second scope rule so we can verify the hash ignores rule order.
	h.scopeRules = append(h.scopeRules, domain.ScopeRule{
		ID: "rule-2", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "other.test", CreatedAt: h.clock.Now(),
	})

	req := h.httpRequest("")
	are := h.requireApproval(req)
	approval := are.Approval

	require.NotEmpty(t, approval.ID)
	require.Equal(t, testEngagementID, approval.EngagementID)
	require.Equal(t, testRunID, approval.RunID)
	require.Equal(t, testNodeID, approval.NodeID)
	require.NotEmpty(t, approval.ToolInvocationID)
	require.Equal(t, "medium", approval.Risk)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.True(t, approval.RequestedAt.Equal(h.clock.Now()))
	require.True(t, approval.ExpiresAt.Equal(h.clock.Now().Add(15*time.Minute)))
	require.Len(t, approval.InvocationHash, 64)
	_, err := hex.DecodeString(approval.InvocationHash)
	require.NoError(t, err)
	require.Contains(t, approval.Description, "http_fetch")
	require.NotContains(t, approval.Description, "proxy-secret")
	require.NotContains(t, approval.ProposedActionJSON, "proxy-secret")

	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
	require.Equal(t, "http_fetch", proposed["tool"])
	require.Equal(t, "pwnix-sandbox-web:local", proposed["image"])
	require.Equal(t, "sha256:runtime-image", proposed["image_id"])
	require.Equal(t, float64(2), proposed["scope_rule_count"])
	argsMap, ok := proposed["args"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "https://example.com/path", argsMap["url"])
	require.Equal(t, float64(512), argsMap["max_bytes"])

	storedApproval, err := h.records.GetApproval(h.ctx, approval.ID)
	require.NoError(t, err)
	require.Equal(t, approval.ID, storedApproval.ID)
	require.Equal(t, approval.ToolInvocationID, storedApproval.ToolInvocationID)
	require.Equal(t, approval.InvocationHash, storedApproval.InvocationHash)
	require.Equal(t, domain.ApprovalPending, storedApproval.Status)
	require.True(t, storedApproval.ExpiresAt.Equal(approval.ExpiresAt))

	invocation, err := h.records.GetToolInvocation(h.ctx, approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, approval.ToolInvocationID, invocation.ID)
	require.Equal(t, testRunID, invocation.RunID)
	require.Equal(t, testNodeID, invocation.NodeID)
	require.Equal(t, "http_fetch", invocation.ToolName)
	require.Equal(t, `{"max_bytes":512,"url":"https://example.com/path"}`, invocation.ArgsJSON)
	require.Equal(t, `["/usr/local/bin/rt-fetch","-X","GET","-url","https://example.com/path","-max-bytes","512"]`, invocation.NormalizedArgvJSON)
	require.Equal(t, domain.InvocationNeedsApproval, invocation.Status)
	require.Equal(t, "medium", invocation.Risk)
	require.Equal(t, approval.ID, invocation.ApprovalID)
	require.Contains(t, invocation.ScopeCheckJSON, `"allowed":true`)
	require.Contains(t, invocation.ScopeCheckJSON, `"target_url":"https://example.com/path"`)
	require.True(t, invocation.CreatedAt.Equal(h.clock.Now()))
	require.True(t, invocation.UpdatedAt.Equal(h.clock.Now()))
	require.Empty(t, invocation.ContainerID)
	require.Empty(t, invocation.StdoutArtifactID)
	require.Empty(t, invocation.StderrArtifactID)
	require.Zero(t, invocation.ExitCode)

	require.Equal(t, []string{"pwnix-sandbox-web:local"}, h.sb.getImageRefs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.guard.getSnapshots())

	// Approve and execute with reordered args whitespace and reversed scope
	// rules: canonicalisation must keep the approval hash stable.
	h.approve(approval.ID)
	wantBody := "<html>Hello \x00 world</html>"
	runResult := httpFetchResult(wantBody, false, 0)
	h.sb.setRunResult(runResult)

	second := h.httpRequest(approval.ID)
	second.Args = json.RawMessage("{\n  \"max_bytes\": 512,\n  \"url\": \"https://example.com/path\"\n}")
	second.ScopeRules = []domain.ScopeRule{req.ScopeRules[1], req.ScopeRules[0]}

	res, err := h.ex.Execute(h.ctx, second)
	require.NoError(t, err)

	gotInv := res.Invocation
	require.Equal(t, approval.ToolInvocationID, gotInv.ID)
	require.Equal(t, testRunID, gotInv.RunID)
	require.Equal(t, testNodeID, gotInv.NodeID)
	require.Equal(t, domain.InvocationDone, gotInv.Status)
	require.Equal(t, 0, gotInv.ExitCode)
	require.Equal(t, "cid-1", gotInv.ContainerID)
	require.Equal(t, 150, gotInv.DurationMS)
	require.Equal(t, approval.ID, gotInv.ApprovalID)
	require.Equal(t, "http_fetch", gotInv.ToolName)
	require.Equal(t, `{"max_bytes":512,"url":"https://example.com/path"}`, gotInv.ArgsJSON)
	require.NotEmpty(t, gotInv.StdoutArtifactID)
	require.Empty(t, gotInv.StderrArtifactID)

	storedInv, err := h.records.GetToolInvocation(h.ctx, gotInv.ID)
	require.NoError(t, err)
	require.Equal(t, gotInv.Status, storedInv.Status)
	require.Equal(t, gotInv.ExitCode, storedInv.ExitCode)
	require.Equal(t, gotInv.ContainerID, storedInv.ContainerID)
	require.Equal(t, gotInv.StdoutArtifactID, storedInv.StdoutArtifactID)
	require.Equal(t, gotInv.StderrArtifactID, storedInv.StderrArtifactID)
	require.Equal(t, gotInv.DurationMS, storedInv.DurationMS)
	require.Equal(t, gotInv.ArgsJSON, storedInv.ArgsJSON)
	require.True(t, storedInv.CreatedAt.Equal(invocation.CreatedAt))
	require.True(t, storedInv.UpdatedAt.Equal(h.clock.Now()))

	bodySHA := sha256Hex([]byte(wantBody))
	require.Contains(t, res.Output, "status: 200\n")
	require.Contains(t, res.Output, "content_type: text/html\n")
	require.Contains(t, res.Output, "sha256: "+bodySHA+"\n")
	require.Contains(t, res.Output, "truncated: false\n")
	require.Contains(t, res.Output, "<html>Hello  world</html>")
	require.NotContains(t, res.Output, "\x00")
	require.NotContains(t, res.Output, "proxy-secret")

	rawOutArt := findArtifact(res.Artifacts, "tool:http_fetch")
	require.NotNil(t, rawOutArt)
	require.Equal(t, testRunID, rawOutArt.RunID)
	require.Equal(t, domain.ArtifactUntrusted, rawOutArt.Trust)
	require.Equal(t, "text/plain", rawOutArt.MediaType)
	require.Equal(t, sha256Hex(runResult.Stdout), rawOutArt.SHA256)
	require.Equal(t, int64(len(runResult.Stdout)), rawOutArt.Size)
	rawStdoutData, _, err := h.art.Read(h.ctx, rawOutArt.ID, 0)
	require.NoError(t, err)
	require.Equal(t, runResult.Stdout, rawStdoutData)

	bodyArt := findArtifact(res.Artifacts, "http_fetch:https://example.com/path")
	require.NotNil(t, bodyArt)
	require.Equal(t, testRunID, bodyArt.RunID)
	require.Equal(t, domain.ArtifactUntrusted, bodyArt.Trust)
	require.Equal(t, "text/html", bodyArt.MediaType)
	require.Equal(t, bodySHA, bodyArt.SHA256)
	require.Equal(t, int64(len(wantBody)), bodyArt.Size)
	require.Equal(t, bodyArt.ID, gotInv.StdoutArtifactID)
	require.Len(t, res.Artifacts, 2)

	bodyData, bodyRec, err := h.art.Read(h.ctx, bodyArt.ID, 0)
	require.NoError(t, err)
	require.Equal(t, []byte(wantBody), bodyData)
	require.Equal(t, bodyArt.ID, bodyRec.ID)

	recorded, err := h.records.GetArtifact(h.ctx, bodyArt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, recorded.Trust)
	require.Equal(t, bodySHA, recorded.SHA256)

	netCalls := h.sb.getNetworkCalls()
	require.Len(t, netCalls, 1)
	require.Equal(t, testEngagementID, netCalls[0].EngagementID)
	require.Equal(t, "proxy-secret-eng-1", netCalls[0].ProxySecret)

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, testEngagementID, spec.EngagementID)
	require.Equal(t, testRunID, spec.RunID)
	require.True(t, strings.HasPrefix(spec.ContainerName, "rt-tool-"))
	require.Len(t, spec.ContainerName, len("rt-tool-")+12)
	require.Equal(t, "pwnix-sandbox-web:local", spec.Image)
	require.Equal(t, "rt-eng-eng-1", spec.NetworkName)
	require.Equal(t, "http://eng-1:proxy-secret-eng-1@rtguard:8080", spec.ProxyURL)
	require.Equal(t, []string{"/usr/local/bin/rt-fetch", "-X", "GET", "-url", "https://example.com/path", "-max-bytes", "512"}, spec.Cmd)
	require.Nil(t, spec.Env)
	require.Equal(t, int64(262144), spec.MaxOutputBytes)
	require.Equal(t, 30*time.Second, spec.Timeout)
	require.Nil(t, spec.Files)

	require.Equal(t, []string{"pwnix-sandbox-web:local", "pwnix-sandbox-web:local"}, h.sb.getImageRefs())

	snapshots := h.guard.getSnapshots()
	require.Len(t, snapshots, 1)
	snap := snapshots[0]
	require.Equal(t, int64(1), snap.Version)
	require.Len(t, snap.Engagements, 1)
	guard, ok := snap.Engagements[testEngagementID]
	require.True(t, ok)
	require.Equal(t, "proxy-secret-eng-1", guard.ProxySecret)
	require.Equal(t, []rtguard.ScopeRule{
		{Type: "domain", Value: "other.test"},
		{Type: "domain", Value: "example.com"},
	}, guard.ScopeRules)
	require.Equal(t, 7, guard.RateSettings.DefaultRequestsPerMinute)
	require.Equal(t, 3, guard.RateSettings.DefaultBurst)
	require.Equal(t, 2, guard.RateSettings.DefaultMaxConcurrent)
	require.Equal(t, 9, guard.RateSettings.DefaultDNSQueriesPerMinute)
	require.Equal(t, 5, guard.RateSettings.DefaultMaxRequestsPerRunPerDomain)
	require.Len(t, guard.RateRules, 2)
	require.Equal(t, "example.com", guard.RateRules[0].Pattern)
	require.Equal(t, 30, guard.RateRules[0].RequestsPerMinute)
	require.Equal(t, 5, guard.RateRules[0].Burst)
	require.Equal(t, 2, guard.RateRules[0].MaxConcurrent)
	require.Equal(t, 15, guard.RateRules[0].DNSQueriesPerMinute)
	require.Equal(t, 4, guard.RateRules[0].MaxRequestsPerRunPerDomain)
	require.True(t, guard.RateRules[0].Enabled)
	require.Equal(t, "disabled.test", guard.RateRules[1].Pattern)
	require.False(t, guard.RateRules[1].Enabled)

	// Single-use: once the invocation is done, the same approval cannot be
	// used again and no new invocation is created.
	_, err = h.ex.Execute(h.ctx, second)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Len(t, h.sb.getRunSpecs(), 1)
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Len(t, invs, 1)
}

func TestExecuteApprovalValidationFailures(t *testing.T) {
	t.Run("missing approval", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("does-not-exist")
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
	})

	t.Run("pending approval", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		_, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("denied approval", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		require.NoError(t, h.records.DecideApproval(h.ctx, are.ApprovalID, domain.ApprovalDenied, "nope", h.clock.Now()))
		_, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("expired approval at expiry boundary", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		h.clock.Set(are.Approval.ExpiresAt)
		_, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "expired")
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("args hash mismatch", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		changed := h.httpRequest(are.ApprovalID)
		changed.Args = json.RawMessage(`{"url":"https://example.com/other","max_bytes":512}`)
		_, err := h.ex.Execute(h.ctx, changed)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("scope snapshot hash mismatch", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		changed := h.httpRequest(are.ApprovalID)
		changed.ScopeRules = append(changed.ScopeRules, domain.ScopeRule{
			ID: "rule-extra", EngagementID: testEngagementID,
			Type: domain.ScopeDomain, Value: "example.com", CreatedAt: h.clock.Now(),
		})
		_, err := h.ex.Execute(h.ctx, changed)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("invocation already running", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		inv.Status = domain.InvocationRunning
		require.NoError(t, h.records.UpdateToolInvocation(h.ctx, *inv))
		_, err = h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("wrong tool for approval", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		script, err := h.art.Put(h.ctx, testRunID, "agent", domain.ArtifactGenerated, "text/plain", []byte("print(1)"))
		require.NoError(t, err)
		pocReq := h.pocRequest(are.ApprovalID, script.ID, "python3", nil, 10)
		_, err = h.ex.Execute(h.ctx, pocReq)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("mismatched approval run id", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.RunID = "run-other"
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "run")
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("mismatched approval node id", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.NodeID = "node-other"
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "node")
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("mismatched linked invocation run id", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.RunID = "run-other"
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		_, err := h.records.DB().ExecContext(h.ctx,
			`UPDATE approvals SET run_id=?, node_id=? WHERE id=?`, testRunID, testNodeID, are.ApprovalID)
		require.NoError(t, err)
		_, err = h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "invocation")
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("mismatched linked invocation node id", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.NodeID = "node-other"
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		_, err := h.records.DB().ExecContext(h.ctx,
			`UPDATE approvals SET node_id=? WHERE id=?`, testNodeID, are.ApprovalID)
		require.NoError(t, err)
		_, err = h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "invocation")
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("different engagement with same scope rules", func(t *testing.T) {
		h := newHarness(t)
		other := h.httpRequest("")
		other.Engagement.ID = "eng-2"
		are := h.requireApproval(other)
		h.approve(are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "does not match invocation")
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
	})
}

func TestExecuteApprovalSingleUseConcurrent(t *testing.T) {
	h := newHarness(t)
	are := h.requireApproval(h.httpRequest(""))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(httpFetchResult("concurrent-body", false, 0))

	type outcome struct {
		res ExecuteResult
		err error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			res, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
			outcomes <- outcome{res: res, err: err}
		}()
	}
	close(start)

	var successes []ExecuteResult
	invalidCount := 0
	for i := 0; i < 2; i++ {
		out := <-outcomes
		if out.err == nil {
			successes = append(successes, out.res)
			continue
		}
		require.ErrorIs(t, out.err, ErrApprovalInvalid)
		invalidCount++
	}
	require.Len(t, successes, 1)
	require.Equal(t, 1, invalidCount)
	require.Equal(t, domain.InvocationDone, successes[0].Invocation.Status)

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Equal(t, testRunID, specs[0].RunID)

	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Len(t, invs, 1)
	require.Equal(t, domain.InvocationDone, invs[0].Status)
	approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
}

func TestExecuteScopeAndPolicyDenials(t *testing.T) {
	t.Run("http_fetch out of scope", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.Args = json.RawMessage(`{"url":"https://evil.example.net/path"}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrScopeDenied)
		require.NotContains(t, err.Error(), "proxy-secret")
		require.Empty(t, h.sb.getImageRefs())
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
		approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, approvals)
	})

	t.Run("http_fetch excluded", func(t *testing.T) {
		h := newHarness(t)
		h.scopeRules = append(h.scopeRules, domain.ScopeRule{
			ID: "exclude-1", EngagementID: testEngagementID,
			Type: domain.ScopeExclude, Value: "example.com", CreatedAt: h.clock.Now(),
		})
		_, err := h.ex.Execute(h.ctx, h.httpRequest(""))
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("inactive engagement", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.Engagement.Status = domain.EngagementDraft
		_, err := h.ex.Execute(h.ctx, req)
		require.ErrorIs(t, err, ErrDenied)
		require.NotErrorIs(t, err, ErrScopeDenied)
		require.Contains(t, err.Error(), "active")
		require.Empty(t, h.sb.getImageRefs())
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
	})

	t.Run("engagement outside validity window", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.Engagement.ValidTo = h.clock.Now().Add(-time.Second)
		_, err := h.ex.Execute(h.ctx, req)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("tool not in allowed list", func(t *testing.T) {
		h := newHarness(t)
		h.policy.AllowedPacksTools = []string{"some-other-pack"}
		_, err := h.ex.Execute(h.ctx, h.httpRequest(""))
		require.ErrorIs(t, err, ErrDenied)
		require.Contains(t, err.Error(), "not in allowed")
		require.Empty(t, h.sb.getRunSpecs())
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
	})

	t.Run("unknown approval mode", func(t *testing.T) {
		h := newHarness(t)
		h.policy.ApprovalMode = domain.ApprovalMode("bogus")
		_, err := h.ex.Execute(h.ctx, h.httpRequest(""))
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("unknown tool", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.ToolName = "no_such_tool"
		_, err := h.ex.Execute(h.ctx, req)
		require.ErrorIs(t, err, ErrDenied)
		require.Contains(t, err.Error(), "no_such_tool")
		require.Empty(t, h.sb.getImageRefs())
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("invalid args schema", func(t *testing.T) {
		h := newHarness(t)
		req := h.httpRequest("")
		req.Args = json.RawMessage(`{"url":"ftp://example.com/x","unknown":1}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getImageRefs())
		require.Empty(t, h.sb.getRunSpecs())
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
	})

	t.Run("invalid scope rules", func(t *testing.T) {
		h := newHarness(t)
		h.scopeRules = []domain.ScopeRule{{
			ID: "bad", EngagementID: testEngagementID,
			Type: domain.ScopeRuleType("bogus"), Value: "example.com", CreatedAt: h.clock.Now(),
		}}
		_, err := h.ex.Execute(h.ctx, h.httpRequest(""))
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getRunSpecs())
	})
}

func TestExecutePocRunnerApprovalAndFileUpload(t *testing.T) {
	h := newHarness(t)
	script := []byte("print('poc')\n")
	scriptArt, err := h.art.Put(h.ctx, testRunID, "agent:generated", domain.ArtifactGenerated, "text/plain", script)
	require.NoError(t, err)

	req := h.pocRequest("", scriptArt.ID, "python3", []string{"--flag", "value"}, 45)
	are := h.requireApproval(req)
	approval := are.Approval
	require.Equal(t, "high", approval.Risk)
	require.Contains(t, approval.Description, "poc_runner")

	inv, err := h.records.GetToolInvocation(h.ctx, approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
	require.Equal(t, `["python3","/work/poc","--flag","value"]`, inv.NormalizedArgvJSON)
	require.Contains(t, inv.ScopeCheckJSON, `"allowed":true`)
	require.Contains(t, inv.ScopeCheckJSON, `"delegated_to_guard":true`)
	require.Contains(t, inv.ArgsJSON, scriptArt.ID)

	h.approve(approval.ID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-poc",
		ExitCode:    3,
		Stdout:      []byte("out\x00put\n"),
		Stderr:      []byte("err\ttext\r\n"),
		Duration:    2 * time.Second,
	})

	res, err := h.ex.Execute(h.ctx, h.pocRequest(approval.ID, scriptArt.ID, "python3", []string{"--flag", "value"}, 45))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.Equal(t, 3, res.Invocation.ExitCode)
	require.Equal(t, "cid-poc", res.Invocation.ContainerID)
	require.Equal(t, 2000, res.Invocation.DurationMS)
	require.Contains(t, res.Output, "exit_code: 3")
	require.Contains(t, res.Output, "output\n")
	require.Contains(t, res.Output, "err\ttext\n")
	require.NotContains(t, res.Output, "\x00")
	require.NotContains(t, res.Output, "proxy-secret")

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, []string{"python3", "/work/poc", "--flag", "value"}, spec.Cmd)
	require.Equal(t, 45*time.Second, spec.Timeout)
	require.Equal(t, int64(262144), spec.MaxOutputBytes)
	require.True(t, strings.HasPrefix(spec.ContainerName, "rt-tool-"))
	require.Nil(t, spec.Env)
	require.Len(t, spec.Files, 1)
	require.Equal(t, script, spec.Files["/work/poc"])
	require.Equal(t, "pwnix-sandbox-web:local", spec.Image)
	require.Equal(t, "rt-eng-eng-1", spec.NetworkName)
	require.Equal(t, "http://eng-1:proxy-secret-eng-1@rtguard:8080", spec.ProxyURL)

	stdoutArt := findArtifact(res.Artifacts, "tool:poc_runner")
	require.NotNil(t, stdoutArt)
	require.Equal(t, domain.ArtifactUntrusted, stdoutArt.Trust)
	require.Equal(t, "text/plain", stdoutArt.MediaType)
	require.Equal(t, sha256Hex([]byte("out\x00put\n")), stdoutArt.SHA256)
	require.Equal(t, stdoutArt.ID, res.Invocation.StdoutArtifactID)
	stdoutData, _, err := h.art.Read(h.ctx, stdoutArt.ID, 0)
	require.NoError(t, err)
	require.Equal(t, []byte("out\x00put\n"), stdoutData)

	// Both stdout and stderr share the tool:<name> provenance; identify stderr
	// through the invocation's StderrArtifactID.
	require.NotEmpty(t, res.Invocation.StderrArtifactID)
	stderrRec, err := h.records.GetArtifact(h.ctx, res.Invocation.StderrArtifactID)
	require.NoError(t, err)
	require.Equal(t, "tool:poc_runner", stderrRec.Provenance)
	require.Equal(t, domain.ArtifactUntrusted, stderrRec.Trust)
	stderrData, _, err := h.art.Read(h.ctx, res.Invocation.StderrArtifactID, 0)
	require.NoError(t, err)
	require.Equal(t, []byte("err\ttext\r\n"), stderrData)
	require.Len(t, res.Artifacts, 2)

	stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationFailed, stored.Status)
	require.Equal(t, 3, stored.ExitCode)
	require.Equal(t, stdoutArt.ID, stored.StdoutArtifactID)
	require.Equal(t, res.Invocation.StderrArtifactID, stored.StderrArtifactID)
	require.Equal(t, "cid-poc", stored.ContainerID)
	require.Equal(t, 2000, stored.DurationMS)

	// Every artifact and the sandbox run spec use the linked invocation's run id.
	require.Equal(t, testRunID, spec.RunID)
	require.Equal(t, testRunID, stdoutArt.RunID)
	require.Equal(t, testRunID, stderrRec.RunID)
	require.Equal(t, testRunID, stored.RunID)
}

func TestExecutePocRunnerDefaultTimeoutSuccessAndMissingScript(t *testing.T) {
	t.Run("default timeout and success", func(t *testing.T) {
		h := newHarness(t)
		scriptArt, err := h.art.Put(h.ctx, testRunID, "agent:generated", domain.ArtifactGenerated, "text/plain", []byte("echo ok"))
		require.NoError(t, err)
		req := h.pocRequest("", scriptArt.ID, "bash", nil, 0)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-ok", ExitCode: 0, Stdout: []byte("ok\n"), Duration: time.Second,
		})
		res, err := h.ex.Execute(h.ctx, h.pocRequest(are.ApprovalID, scriptArt.ID, "bash", nil, 0))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Contains(t, res.Output, "exit_code: 0")
		require.Contains(t, res.Output, "ok\n")
		require.Empty(t, res.Invocation.StderrArtifactID)

		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, 120*time.Second, specs[0].Timeout)
		require.Equal(t, []string{"bash", "/work/poc"}, specs[0].Cmd)
		require.Equal(t, []byte("echo ok"), specs[0].Files["/work/poc"])
	})

	t.Run("integral float timeout_s accepted consistently", func(t *testing.T) {
		h := newHarness(t)
		scriptArt, err := h.art.Put(h.ctx, testRunID, "agent:generated", domain.ArtifactGenerated, "text/plain", []byte("echo ok"))
		require.NoError(t, err)
		args := json.RawMessage(`{"script_artifact_id":"` + scriptArt.ID + `","interpreter":"bash","args":[],"timeout_s":10.0}`)
		req := h.pocRequest("", scriptArt.ID, "bash", nil, 0)
		req.Args = args
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-float", ExitCode: 0, Stdout: []byte("ok\n"), Duration: time.Second,
		})
		approvedReq := h.pocRequest(are.ApprovalID, scriptArt.ID, "bash", nil, 0)
		approvedReq.Args = args
		res, err := h.ex.Execute(h.ctx, approvedReq)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, 10*time.Second, specs[0].Timeout)
	})

	t.Run("missing script artifact fails execution after invocation created", func(t *testing.T) {
		h := newHarness(t)
		req := h.pocRequest("", "missing-artifact-id", "python3", nil, 10)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, h.pocRequest(are.ApprovalID, "missing-artifact-id", "python3", nil, 10))
		require.Error(t, err)
		require.ErrorIs(t, err, store.ErrNotFound)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		stored, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationFailed, stored.Status)
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())

		// A failure after the claim consumes the approval: retrying is invalid.
		_, retryErr := h.ex.Execute(h.ctx, h.pocRequest(are.ApprovalID, "missing-artifact-id", "python3", nil, 10))
		require.ErrorIs(t, retryErr, ErrApprovalInvalid)
		require.Empty(t, h.sb.getRunSpecs())
	})
}

func TestExecuteHTTPFetchParseFailureAndNonZeroExit(t *testing.T) {
	h := newHarness(t)
	are := h.requireApproval(h.httpRequest(""))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-bad",
		ExitCode:    1,
		Stdout:      []byte("not-json\x00raw"),
		Stderr:      []byte("stderr line"),
		Duration:    10 * time.Millisecond,
	})
	res, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.Equal(t, 1, res.Invocation.ExitCode)
	require.Equal(t, "cid-bad", res.Invocation.ContainerID)
	require.Equal(t, 10, res.Invocation.DurationMS)
	require.Equal(t, "not-jsonraw", res.Output)

	rawOut := findArtifact(res.Artifacts, "tool:http_fetch")
	require.NotNil(t, rawOut)
	require.Equal(t, rawOut.ID, res.Invocation.StdoutArtifactID)
	require.NotEmpty(t, res.Invocation.StderrArtifactID)
	require.Len(t, res.Artifacts, 2)

	stderrRec, err := h.records.GetArtifact(h.ctx, res.Invocation.StderrArtifactID)
	require.NoError(t, err)
	require.Equal(t, "tool:http_fetch", stderrRec.Provenance)
	stderrData, _, err := h.art.Read(h.ctx, stderrRec.ID, 0)
	require.NoError(t, err)
	require.Equal(t, []byte("stderr line"), stderrData)

	stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationFailed, stored.Status)
	require.Equal(t, 1, stored.ExitCode)

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Equal(t, testRunID, specs[0].RunID)
	require.Equal(t, testRunID, res.Invocation.RunID)
	require.Equal(t, testRunID, rawOut.RunID)
	require.Equal(t, testRunID, stderrRec.RunID)
	require.Equal(t, testRunID, stored.RunID)
}

func TestExecuteSandboxAndGuardFailures(t *testing.T) {
	t.Run("run tool error marks failed and returns result plus error", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		runErr := errors.New("engine exploded")
		h.sb.setRunError(runErr)
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-err", ExitCode: -1,
			Stdout: []byte("partial-out"), Stderr: []byte("partial-err"),
		})

		res, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, runErr)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Equal(t, -1, res.Invocation.ExitCode)
		require.Equal(t, "cid-err", res.Invocation.ContainerID)
		require.Contains(t, res.Output, "engine exploded")
		require.NotContains(t, res.Output, "proxy-secret")
		require.NotEmpty(t, res.Invocation.StdoutArtifactID)
		require.NotEmpty(t, res.Invocation.StderrArtifactID)
		require.Len(t, res.Artifacts, 2)

		stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationFailed, stored.Status)
		require.Equal(t, "cid-err", stored.ContainerID)
		require.Equal(t, res.Invocation.StdoutArtifactID, stored.StdoutArtifactID)
		require.Equal(t, res.Invocation.StderrArtifactID, stored.StderrArtifactID)
		require.Len(t, h.sb.getRunSpecs(), 1)
		require.Len(t, h.guard.getSnapshots(), 1)
	})

	t.Run("network error marks failed and does not push guard", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		netErr := errors.New("network boom")
		h.sb.setNetworkError(netErr)

		res, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, netErr)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationFailed, stored.Status)
		require.Empty(t, h.guard.getSnapshots())
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("guard push error marks failed and does not run tool", func(t *testing.T) {
		h := newHarness(t)
		are := h.requireApproval(h.httpRequest(""))
		h.approve(are.ApprovalID)
		guardErr := errors.New("guard rejected snapshot")
		h.guard.setError(guardErr)

		res, err := h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, guardErr)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationFailed, stored.Status)
		require.Len(t, h.sb.getNetworkCalls(), 1)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("image id error fails before approval or invocation creation", func(t *testing.T) {
		h := newHarness(t)
		imageErr := errors.New("image inspect failed")
		h.sb.setImageError(imageErr)
		_, err := h.ex.Execute(h.ctx, h.httpRequest(""))
		require.Error(t, err)
		require.ErrorIs(t, err, imageErr)
		approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, approvals)
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("missing proxy secret provider or empty secret", func(t *testing.T) {
		h := newHarness(t)
		h.ex.ProxySecret = nil
		_, err := h.ex.Execute(h.ctx, h.httpRequest(""))
		require.Error(t, err)
		require.Empty(t, h.sb.getImageRefs())
		require.Empty(t, h.sb.getRunSpecs())

		h2 := newHarness(t)
		h2.ex.ProxySecret = func(string) string { return "   " }
		_, err = h2.ex.Execute(h2.ctx, h2.httpRequest(""))
		require.Error(t, err)
		require.Empty(t, h2.sb.getImageRefs())
		require.Empty(t, h2.sb.getRunSpecs())
	})
}

func TestExecutePushesSnapshotWithAllKnownEngagements(t *testing.T) {
	h := newHarness(t)

	// First engagement success.
	req1 := h.httpRequest("")
	are1 := h.requireApproval(req1)
	h.approve(are1.ApprovalID)
	h.sb.setRunResult(httpFetchResult("body-one", false, 0))
	_, err := h.ex.Execute(h.ctx, h.httpRequest(are1.ApprovalID))
	require.NoError(t, err)
	snaps := h.guard.getSnapshots()
	require.Len(t, snaps, 1)
	require.Equal(t, int64(1), snaps[0].Version)
	require.Contains(t, snaps[0].Engagements, testEngagementID)

	// Second engagement with its own policy/scope/rate values.
	start := h.clock.Now()
	eng2 := domain.Engagement{
		ID: "eng-2", Name: "Second engagement", Status: domain.EngagementActive,
		ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ValidTo:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		CreatedAt: start, UpdatedAt: start,
	}
	require.NoError(t, h.records.CreateEngagement(h.ctx, eng2))
	policy2 := domain.EngagementPolicy{EngagementID: "eng-2", ApprovalMode: domain.ApprovalModeRiskBased}
	scope2 := []domain.ScopeRule{{
		ID: "rule-eng2", EngagementID: "eng-2",
		Type: domain.ScopeDomain, Value: "example.org", CreatedAt: start,
	}}
	settings2 := domain.RateLimitSettings{
		DefaultRequestsPerMinute: 11, DefaultBurst: 4, DefaultMaxConcurrent: 2,
		DefaultDNSQueriesPerMinute: 6, DefaultMaxRequestsPerRunPerDomain: 1,
	}
	rules2 := []domain.RateLimitRule{{
		ID: "rl-eng2", Pattern: "example.org", RequestsPerMinute: 20, Burst: 4,
		MaxConcurrent: 2, DNSQueriesPerMinute: 6, MaxRequestsPerRunPerDomain: 1,
		Enabled: true,
	}}
	req2 := ExecuteRequest{
		Engagement: eng2, Policy: policy2, ScopeRules: scope2,
		RateRules: rules2, RateSettings: settings2,
		RunID: "run-2", NodeID: "node-2", ToolName: "http_fetch",
		Args: json.RawMessage(`{"url":"https://example.org/"}`),
	}
	are2 := h.requireApproval(req2)
	h.approve(are2.ApprovalID)
	h.sb.setRunResult(httpFetchResult("body-two", false, 0))
	req2Approved := req2
	req2Approved.ApprovalID = are2.ApprovalID
	_, err = h.ex.Execute(h.ctx, req2Approved)
	require.NoError(t, err)

	snaps = h.guard.getSnapshots()
	require.Len(t, snaps, 2)
	second := snaps[1]
	require.Equal(t, int64(2), second.Version)
	require.Len(t, second.Engagements, 2)
	require.Contains(t, second.Engagements, testEngagementID)
	require.Contains(t, second.Engagements, "eng-2")

	guard1 := second.Engagements[testEngagementID]
	require.Equal(t, "proxy-secret-eng-1", guard1.ProxySecret)
	require.Equal(t, []rtguard.ScopeRule{{Type: "domain", Value: "example.com"}}, guard1.ScopeRules)
	require.Equal(t, 7, guard1.RateSettings.DefaultRequestsPerMinute)
	require.Len(t, guard1.RateRules, 2)

	guard2 := second.Engagements["eng-2"]
	require.Equal(t, "proxy-secret-eng-2", guard2.ProxySecret)
	require.Equal(t, []rtguard.ScopeRule{{Type: "domain", Value: "example.org"}}, guard2.ScopeRules)
	require.Equal(t, 11, guard2.RateSettings.DefaultRequestsPerMinute)
	require.Equal(t, 4, guard2.RateSettings.DefaultBurst)
	require.Equal(t, 6, guard2.RateSettings.DefaultDNSQueriesPerMinute)
	require.Equal(t, 1, guard2.RateSettings.DefaultMaxRequestsPerRunPerDomain)
	require.Len(t, guard2.RateRules, 1)
	require.Equal(t, "example.org", guard2.RateRules[0].Pattern)
	require.Equal(t, 20, guard2.RateRules[0].RequestsPerMinute)

	// Each invocation got its engagement's network/proxy credentials.
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 2)
	require.Equal(t, "http://eng-1:proxy-secret-eng-1@rtguard:8080", specs[0].ProxyURL)
	require.Equal(t, "http://eng-2:proxy-secret-eng-2@rtguard:8080", specs[1].ProxyURL)
	require.Equal(t, "rt-eng-eng-2", specs[1].NetworkName)
	require.Equal(t, "run-2", specs[1].RunID)
}

func (h *harness) scanRequest(approvalID, toolName, artifactID string, extra map[string]any) ExecuteRequest {
	args := map[string]any{"input_artifact_id": artifactID}
	for k, v := range extra {
		args[k] = v
	}
	raw, err := json.Marshal(args)
	require.NoError(h.t, err)
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     toolName,
		Args:         raw,
		ApprovalID:   approvalID,
	}
}

func TestExecuteCLIScanStagesInputArtifactAndUsesResearchProfile(t *testing.T) {
	cases := []struct {
		toolName       string
		fixture        string
		extra          map[string]any
		wantArgvSuffix []string
	}{
		{
			toolName: "osv_scanner",
			fixture:  "osv.json",
			extra:    map[string]any{"kind": "lockfile"},
			wantArgvSuffix: []string{
				"/usr/local/bin/osv-scanner", "scan", "source", "--format", "json", "--lockfile", "/work/input",
			},
		},
		{
			toolName: "trivy_scan",
			fixture:  "trivy.json",
			extra:    map[string]any{"severity": "high"},
			wantArgvSuffix: []string{
				"/usr/local/bin/trivy", "fs", "--config=", "--format", "json", "--scanners", "vuln",
				"--no-progress", "--quiet", "--disable-telemetry", "--skip-version-check",
				"--cache-dir", "/tmp/trivy-cache", "--timeout", "2m", "--severity", "high", "/work/input",
			},
		},
		{
			toolName:       "vulnx_scan",
			fixture:        "vulnx_scan.json",
			wantArgvSuffix: []string{"/usr/local/bin/vulnx", "--disable-update-check", "--silent", "--json", "scan", "--wait", "120s", "/work/input"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.toolName, func(t *testing.T) {
			h := newHarness(t)
			require.NoError(t, h.records.UpsertIntelSettings(h.ctx, domain.IntelSettings{
				EnabledSourcesJSON:    "[]",
				ResearchAllowlistJSON: `["osv.dev","api.securitycontext.com"]`,
				UpdatedAt:             h.clock.Now(),
			}))
			input := []byte("lockfile-content")
			art, err := h.art.Put(h.ctx, testRunID, "agent:lockfile", domain.ArtifactGenerated, "text/plain", input)
			require.NoError(t, err)

			req := h.scanRequest("", tc.toolName, art.ID, tc.extra)
			are := h.requireApproval(req)
			h.approve(are.ApprovalID)
			h.sb.setRunResult(sandbox.ToolRunResult{
				ContainerID: "cid-scan", ExitCode: 0, Stdout: readTestFixture(t, tc.fixture),
			})
			req.ApprovalID = are.ApprovalID
			res, err := h.ex.Execute(h.ctx, req)
			require.NoError(t, err)
			require.Equal(t, domain.InvocationDone, res.Invocation.Status)
			require.Contains(t, res.Output, `"parser":`)

			// Lazily ensure the pinned intel image before resolving ImageID on
			// each Execute call (approval request + approved execution).
			ensureRefs := h.sb.getEnsureImageRefs()
			require.NotEmpty(t, ensureRefs)
			for _, ref := range ensureRefs {
				require.Equal(t, "pwnix-intel-tools:local", ref)
			}
			imageRefs := h.sb.getImageRefs()
			require.NotEmpty(t, imageRefs)
			for _, ref := range imageRefs {
				require.Equal(t, "pwnix-intel-tools:local", ref)
			}

			specs := h.sb.getRunSpecs()
			require.Len(t, specs, 1)
			spec := specs[0]
			require.Equal(t, tc.wantArgvSuffix, spec.Cmd)
			require.Equal(t, map[string][]byte{"/work/input": input}, spec.Files)
			require.False(t, spec.Offline)
			require.Equal(t, "http://research_"+testEngagementID+":", spec.ProxyURL[:len("http://research_"+testEngagementID+":")])
			require.Contains(t, spec.ProxyURL, "@rtguard:8080")
			require.Equal(t, "pwnix-"+testEngagementID, spec.NetworkName)

			// Target network is untouched; research network/credentials are distinct.
			require.Empty(t, h.sb.getNetworkCalls())
			calls := h.sb.getResearchNetworkCalls()
			require.Len(t, calls, 1)
			require.Equal(t, testEngagementID, calls[0].EngagementID)
			require.NotEqual(t, "proxy-secret-"+testEngagementID, calls[0].ProxySecret)
			require.NotEmpty(t, calls[0].ProxySecret)

			snaps := h.guard.getSnapshots()
			require.Len(t, snaps, 1)
			snap := snaps[0]
			require.Empty(t, snap.Engagements, "research tool must not push target scope")
			require.Contains(t, snap.Research, testEngagementID)
			rg := snap.Research[testEngagementID]
			require.Equal(t, calls[0].ProxySecret, rg.ProxySecret)
			require.NotEqual(t, "proxy-secret-"+testEngagementID, rg.ProxySecret)
			require.Empty(t, rg.RateRules)
			require.Equal(t, researchDefaultRPM, rg.RateSettings.DefaultRequestsPerMinute)
			require.Equal(t, []rtguard.ScopeRule{
				{Type: "domain", Value: "api.securitycontext.com"},
				{Type: "domain", Value: "osv.dev"},
			}, rg.ScopeRules)
			for _, rule := range rg.ScopeRules {
				require.NotEqual(t, "example.com", rule.Value, "research allowlist must not include target scope")
			}
		})
	}
}

func TestExecuteResearchAndTargetSnapshotsStayIsolated(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.records.UpsertIntelSettings(h.ctx, domain.IntelSettings{
		EnabledSourcesJSON:    "[]",
		ResearchAllowlistJSON: `[]`,
		UpdatedAt:             h.clock.Now(),
	}))
	// Target tool first.
	are := h.requireApproval(h.httpRequest(""))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(httpFetchResult("body", false, 0))
	req := h.httpRequest(are.ApprovalID)
	_, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	// Research tool second.
	art, err := h.art.Put(h.ctx, testRunID, "agent:lockfile", domain.ArtifactGenerated, "text/plain", []byte("deps"))
	require.NoError(t, err)
	scanReq := h.scanRequest("", "vulnx_scan", art.ID, nil)
	sare := h.requireApproval(scanReq)
	h.approve(sare.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-scan", ExitCode: 0, Stdout: readTestFixture(t, "vulnx_scan.json")})
	scanReq.ApprovalID = sare.ApprovalID
	res, err := h.ex.Execute(h.ctx, scanReq)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	snaps := h.guard.getSnapshots()
	require.Len(t, snaps, 2)
	last := snaps[len(snaps)-1]
	require.Contains(t, last.Engagements, testEngagementID)
	require.Contains(t, last.Research, testEngagementID)
	target := last.Engagements[testEngagementID]
	research := last.Research[testEngagementID]
	require.Equal(t, "proxy-secret-"+testEngagementID, target.ProxySecret)
	require.NotEqual(t, target.ProxySecret, research.ProxySecret)
	require.Equal(t, []rtguard.ScopeRule{{Type: "domain", Value: "example.com"}}, target.ScopeRules)
	for _, rule := range research.ScopeRules {
		require.NotEqual(t, "example.com", rule.Value)
	}
	require.NotEmpty(t, research.ScopeRules)
	require.Contains(t, researchScopeValues(research.ScopeRules), "osv.dev")
	require.Contains(t, researchScopeValues(research.ScopeRules), "api.securitycontext.com")
	// Target rate rules/settings are never copied to the research profile.
	require.Len(t, target.RateRules, 2)
	require.Empty(t, research.RateRules)
	require.NotEqual(t, target.RateSettings.DefaultRequestsPerMinute, research.RateSettings.DefaultRequestsPerMinute)
}

func researchScopeValues(rules []rtguard.ScopeRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Value)
	}
	return out
}

func TestExecuteScanInputArtifactValidationFailsClosed(t *testing.T) {
	t.Run("unknown artifact is rejected without running container", func(t *testing.T) {
		h := newHarness(t)
		req := h.scanRequest("", "osv_scanner", "missing-artifact", nil)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "load input artifact")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getResearchNetworkCalls())
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("empty artifact is rejected without running container", func(t *testing.T) {
		h := newHarness(t)
		art, err := h.art.Put(h.ctx, testRunID, "agent:lockfile", domain.ArtifactGenerated, "text/plain", nil)
		require.NoError(t, err)
		req := h.scanRequest("", "trivy_scan", art.ID, nil)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "is empty")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("oversized artifact is rejected without running container", func(t *testing.T) {
		h := newHarness(t)
		big := make([]byte, maxScanArtifactSize+1)
		art, err := h.art.Put(h.ctx, testRunID, "agent:lockfile", domain.ArtifactGenerated, "text/plain", big)
		require.NoError(t, err)
		req := h.scanRequest("", "vulnx_scan", art.ID, nil)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "exceeds")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getResearchNetworkCalls())
	})

	t.Run("path arg and malformed artifact id fail argument validation", func(t *testing.T) {
		h := newHarness(t)
		for _, raw := range []string{`{"path":"/work/input"}`, `{"input_artifact_id":"../escape"}`, `{"input_artifact_id":"art-1;id"}`} {
			req := h.scanRequest("", "osv_scanner", "", nil)
			req.Args = json.RawMessage(raw)
			_, err := h.ex.Execute(h.ctx, req)
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid args")
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, h.sb.getEnsureImageRefs())
		}
	})
}

func TestExecuteEnsureToolImageFailureFailsBeforeApproval(t *testing.T) {
	h := newHarness(t)
	h.sb.setEnsureImageError(errors.New("dind registry unreachable"))
	art, err := h.art.Put(h.ctx, testRunID, "agent:lockfile", domain.ArtifactGenerated, "text/plain", []byte("deps"))
	require.NoError(t, err)
	_, err = h.ex.Execute(h.ctx, h.scanRequest("", "osv_scanner", art.ID, nil))
	require.Error(t, err)
	require.Contains(t, err.Error(), "ensure image for tool osv_scanner")
	require.Contains(t, err.Error(), "dind registry unreachable")
	require.Equal(t, []string{"pwnix-intel-tools:local"}, h.sb.getEnsureImageRefs())
	require.Empty(t, h.sb.getImageRefs())
	approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, approvals)
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs)
	require.Empty(t, h.sb.getRunSpecs())
}

func TestExecuteResearchNetworkFailureFailsClosed(t *testing.T) {
	h := newHarness(t)
	req := h.scanRequest("", "vulnx_query", "", nil)
	req.Args = json.RawMessage(`{"query":"apache 2.4.49"}`)
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	req.ApprovalID = are.ApprovalID
	h.sb.setNetworkError(errors.New("research network boom"))
	res, err := h.ex.Execute(h.ctx, req)
	require.Error(t, err)
	require.Contains(t, err.Error(), "ensure research network")
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.guard.getSnapshots())
}
