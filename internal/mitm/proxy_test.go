package mitm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

var mitmFixedNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func mitmTestRules() []domain.ScopeRule {
	return []domain.ScopeRule{
		{ID: "allow-app", Type: domain.ScopeDomain, Value: "app.example"},
		{ID: "deny-excluded", Type: domain.ScopeExclude, Value: "excluded.app.example"},
	}
}

func mustMatcher(t *testing.T, rules []domain.ScopeRule) *scope.Matcher {
	t.Helper()
	m, err := scope.Compile(rules)
	require.NoError(t, err)
	return m
}

type fakeCapabilitySource struct {
	caps map[platform.CapabilityName]platform.Capability
	err  error
}

func (f fakeCapabilitySource) Capability(ctx context.Context, name platform.CapabilityName) (platform.Capability, bool, error) {
	if f.err != nil {
		return platform.Capability{}, false, f.err
	}
	c, ok := f.caps[name]
	return c, ok, nil
}

func availableMITMCapability() platform.Capability {
	return platform.Capability{
		Name:       platform.CapMITMProxy,
		Status:     platform.CapabilityAvailable,
		Reason:     "pinned mitmproxy image verified",
		ProbeHash:  "sha256:" + strings.Repeat("a", 64),
		VerifiedAt: mitmFixedNow.Add(-time.Hour),
		UpdatedAt:  mitmFixedNow.Add(-time.Hour),
	}
}

func fakeAvailableCaps() fakeCapabilitySource {
	return fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
		platform.CapMITMProxy: availableMITMCapability(),
	}}
}

type fakeApprovalSource struct {
	approvals map[string]*domain.Approval
	err       error
}

func (f *fakeApprovalSource) GetApproval(ctx context.Context, id string) (*domain.Approval, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.approvals == nil {
		return nil, store.ErrNotFound
	}
	a, ok := f.approvals[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *a
	return &cp, nil
}

func approvedMITMApproval(id, engagementID string) *domain.Approval {
	return &domain.Approval{
		ID:                 id,
		EngagementID:       engagementID,
		ApprovalKind:       domain.ApprovalKindToolInvocation,
		Status:             domain.ApprovalApproved,
		Risk:               "high",
		ProposedActionJSON: `{"tool":"mitm_capture","approval_class":"mitm_capture"}`,
		RequestedAt:        mitmFixedNow.Add(-time.Minute),
		DecidedAt:          mitmFixedNow.Add(-30 * time.Second),
		ExpiresAt:          mitmFixedNow.Add(time.Hour),
	}
}

func fakeApprovals() *fakeApprovalSource {
	return &fakeApprovalSource{approvals: map[string]*domain.Approval{
		"apr-mitm":   approvedMITMApproval("apr-mitm", "eng-1"),
		"apr-mitm-2": approvedMITMApproval("apr-mitm-2", "eng-1"),
		"apr-mitm-3": approvedMITMApproval("apr-mitm-3", "eng-1"),
		"apr-eng2":   approvedMITMApproval("apr-eng2", "eng-2"),
		"apr-eng2-2": approvedMITMApproval("apr-eng2-2", "eng-2"),
	}}
}

type fakeMITMRuntime struct {
	mu       sync.Mutex
	starts   []RuntimeSpec
	stops    []string
	startErr error
	stopErr  error
}

func (r *fakeMITMRuntime) Start(ctx context.Context, spec RuntimeSpec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.startErr != nil {
		return r.startErr
	}
	r.starts = append(r.starts, spec)
	return nil
}

func (r *fakeMITMRuntime) Stop(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stops = append(r.stops, id)
	return r.stopErr
}

func (r *fakeMITMRuntime) startSpecs() []RuntimeSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RuntimeSpec, len(r.starts))
	copy(out, r.starts)
	return out
}

func (r *fakeMITMRuntime) stopCalls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.stops))
	copy(out, r.stops)
	return out
}

func newRunnableProxy(t *testing.T) (*Proxy, *fakeMITMRuntime, *MemoryCAStore) {
	t.Helper()
	rules := mitmTestRules()
	rt := &fakeMITMRuntime{}
	certs := NewMemoryCAStore()
	p := &Proxy{
		ImageRef:     "pwnix-mitm:local",
		Network:      "lab-v4-mitm",
		Listen:       "0.0.0.0:8080",
		Scope:        mustMatcher(t, rules),
		ScopeRules:   rules,
		MaxBytes:     1 << 20,
		Capabilities: fakeAvailableCaps(),
		Approvals:    fakeApprovals(),
		Runtime:      rt,
		CAs:          certs,
		Now:          func() time.Time { return mitmFixedNow },
	}
	return p, rt, certs
}

func TestMITMScopeDenied(t *testing.T) {
	ctx := context.Background()

	// Scope is validated before capability/approval/runtime configuration so
	// an out-of-scope target can never reach the proxy.
	scopeOnly := &Proxy{Scope: mustMatcher(t, mitmTestRules())}
	for _, target := range []string{
		"https://out-of-scope.example/api",
		"https://excluded.app.example/api",
		"https://sub.out-of-scope.example/",
	} {
		_, err := scopeOnly.Start(ctx, Session{EngagementID: "eng-1", TargetURL: target})
		require.Equal(t, platform.CodeScopeDenied, platform.Code(err), target)
		require.Empty(t, scopeOnly.activeSessionIDs(), "out-of-scope start must not register a session")
	}
	_, err := scopeOnly.Start(ctx, Session{EngagementID: "eng-1"})
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err), "missing target URL must fail closed")

	// Host and SNI checks use the same fail-closed allowlist.
	require.NoError(t, scopeOnly.CheckURL("https://app.example/api"))
	require.Equal(t, platform.CodeScopeDenied, platform.Code(scopeOnly.CheckURL("https://out-of-scope.example/")))
	require.NoError(t, scopeOnly.CheckHost("app.example", 443))
	require.Equal(t, platform.CodeScopeDenied, platform.Code(scopeOnly.CheckHost("out-of-scope.example", 443)))
	require.NoError(t, scopeOnly.CheckSNI("app.example", 443))
	require.Equal(t, platform.CodeScopeDenied, platform.Code(scopeOnly.CheckSNI("out-of-scope.example", 443)))
	require.Equal(t, platform.CodeScopeDenied, platform.Code((&Proxy{}).CheckURL("https://app.example/")), "nil scope fails closed")

	// Captures are filtered before they are accepted: out-of-scope HTTP,
	// WebSocket and gRPC records are dropped even when they arrive mixed with
	// in-scope records. A cross-host SNI is also rejected.
	p, _, _ := newRunnableProxy(t)
	c := Capture{
		HTTP: []HTTPRecord{
			{Method: "GET", URL: "https://app.example/api/me", SNI: "app.example", RespBody: "in-scope"},
			{Method: "GET", URL: "https://out-of-scope.example/api/me", RespBody: "out-of-scope-body"},
			{Method: "GET", URL: "https://app.example/api/me", SNI: "out-of-scope.example", RespBody: "bad-sni-body"},
		},
		WS: []WSFrame{
			{URL: "https://app.example/ws", Payload: "in-scope-ws"},
			{URL: "wss://out-of-scope.example/ws", Payload: "out-of-scope-ws"},
		},
		GRPC: []GRPCall{
			{URL: "https://app.example/game.Inventory/Get", FullMethod: "/game.Inventory/Get", RequestMetadata: map[string][]string{"x-test": {"in-scope-grpc"}}},
			{URL: "https://out-of-scope.example/game.Inventory/Get", FullMethod: "/game.Inventory/Get", RequestMetadata: map[string][]string{"x-test": {"out-of-scope-grpc"}}},
		},
	}
	filtered, err := p.FilterCapture(c)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	require.Len(t, filtered.HTTP, 1)
	require.Equal(t, "in-scope", filtered.HTTP[0].RespBody)
	require.Len(t, filtered.WS, 1)
	require.Equal(t, "in-scope-ws", filtered.WS[0].Payload)
	require.Len(t, filtered.GRPC, 1)
	require.Equal(t, "in-scope-grpc", filtered.GRPC[0].RequestMetadata["x-test"][0])
	require.NotEmpty(t, filtered.Limitations)
	require.Contains(t, strings.Join(filtered.Limitations, " "), "scope")
	encodedFiltered, merr := json.Marshal(filtered)
	require.NoError(t, merr)
	for _, needle := range []string{"out-of-scope.example", "out-of-scope-body", "out-of-scope-ws", "out-of-scope-grpc", "bad-sni-body"} {
		require.NotContains(t, string(encodedFiltered), needle)
	}

	// A clean capture returns no scope error.
	cleanIn, err := p.FilterCapture(Capture{HTTP: []HTTPRecord{{Method: "GET", URL: "https://app.example/ok"}}})
	require.NoError(t, err)
	require.Len(t, cleanIn.HTTP, 1)
}

func TestMITMCapabilitySkip(t *testing.T) {
	ctx := context.Background()
	rules := mitmTestRules()
	matcher := mustMatcher(t, rules)

	cases := []struct {
		name     string
		caps     platform.CapabilitySource
		wantCode string
		wantText string
	}{
		{
			name:     "nil capability source",
			caps:     nil,
			wantCode: platform.CodeMITMProxyUnavailable,
			wantText: "capability",
		},
		{
			name:     "missing capability row",
			caps:     fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{}},
			wantCode: platform.CodeMITMProxyUnavailable,
			wantText: "not registered",
		},
		{
			name: "unavailable capability",
			caps: fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
				platform.CapMITMProxy: {Name: platform.CapMITMProxy, Status: platform.CapabilityUnavailable, Reason: "mitmproxy image not verified"},
			}},
			wantCode: platform.CodeMITMProxyUnavailable,
			wantText: "mitmproxy image not verified",
		},
		{
			name: "skipped capability",
			caps: fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
				platform.CapMITMProxy: {Name: platform.CapMITMProxy, Status: platform.CapabilitySkipped, Reason: "lab network disabled"},
			}},
			wantCode: platform.CodeCapabilitySkip,
			wantText: "lab network disabled",
		},
		{
			name: "unverified capability",
			caps: fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
				platform.CapMITMProxy: {Name: platform.CapMITMProxy, Status: platform.CapabilityUnverified, Reason: "no verified digest"},
			}},
			wantCode: platform.CodeCapabilitySkip,
			wantText: "no verified digest",
		},
		{
			name: "available capability without verified_at/probe hash",
			caps: fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
				platform.CapMITMProxy: {Name: platform.CapMITMProxy, Status: platform.CapabilityAvailable},
			}},
			wantCode: platform.CodeMITMProxyUnavailable,
			wantText: "capability",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &fakeMITMRuntime{}
			p := &Proxy{
				ImageRef:     "pwnix-mitm:local",
				Network:      "lab-v4-mitm",
				Listen:       "0.0.0.0:8080",
				Scope:        matcher,
				ScopeRules:   rules,
				Capabilities: tc.caps,
				Approvals:    fakeApprovals(),
				Runtime:      rt,
				CAs:          NewMemoryCAStore(),
				Now:          func() time.Time { return mitmFixedNow },
			}
			sess, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/api", ApprovalID: "apr-mitm"})
			require.Error(t, err)
			require.Equal(t, tc.wantCode, platform.Code(err), err)
			require.Contains(t, strings.ToLower(err.Error()), strings.ToLower(tc.wantText))
			require.Empty(t, sess.ID, "capability skip must not fake a running session")
			require.Empty(t, rt.startSpecs(), "runtime must not start when capability is not available")
		})
	}
}

func TestMITMProxyLabOnlyAndPinnedImage(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		mutate func(*Proxy)
	}{
		{"empty image", func(p *Proxy) { p.ImageRef = "" }},
		{"latest tag", func(p *Proxy) { p.ImageRef = "pwnix-mitm:latest" }},
		{"latest alias", func(p *Proxy) { p.ImageRef = "latest" }},
		{"empty network", func(p *Proxy) { p.Network = "" }},
		{"host network", func(p *Proxy) { p.Network = "host" }},
		{"bridge network", func(p *Proxy) { p.Network = "bridge" }},
		{"default network", func(p *Proxy) { p.Network = "default" }},
		{"non-lab network", func(p *Proxy) { p.Network = "corp-net" }},
		{"host gateway listen", func(p *Proxy) { p.Listen = "host.docker.internal:8080" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, rt, _ := newRunnableProxy(t)
			tc.mutate(p)
			sess, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/api", ApprovalID: "apr-mitm"})
			require.Error(t, err)
			require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err), err)
			require.Empty(t, sess.ID)
			require.Empty(t, rt.startSpecs())
		})
	}
}

func TestMITMApprovalRequired(t *testing.T) {
	ctx := context.Background()
	now := mitmFixedNow

	baseApproved := func() *domain.Approval { return approvedMITMApproval("apr-mitm", "eng-1") }
	cases := []struct {
		name      string
		approvals *fakeApprovalSource
		approval  string
	}{
		{"missing approval id", fakeApprovals(), ""},
		{"unknown approval", &fakeApprovalSource{approvals: map[string]*domain.Approval{}}, "apr-missing"},
		{"approval source nil", nil, "apr-mitm"},
		{"pending", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval { a := baseApproved(); a.Status = domain.ApprovalPending; return a }()}}, "apr-mitm"},
		{"denied", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval { a := baseApproved(); a.Status = domain.ApprovalDenied; return a }()}}, "apr-mitm"},
		{"expired status", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval { a := baseApproved(); a.Status = domain.ApprovalExpired; return a }()}}, "apr-mitm"},
		{"expired time", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval { a := baseApproved(); a.ExpiresAt = now.Add(-time.Second); return a }()}}, "apr-mitm"},
		{"consumed", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval { a := baseApproved(); a.ConsumedAt = now; return a }()}}, "apr-mitm"},
		{"other engagement", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": approvedMITMApproval("apr-mitm", "eng-2")}}, "apr-mitm"},
		{"wrong approval class", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval {
			a := baseApproved()
			a.ProposedActionJSON = `{"approval_class":"exploit"}`
			return a
		}()}}, "apr-mitm"},
		{"missing approval class", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval { a := baseApproved(); a.ProposedActionJSON = `{}`; return a }()}}, "apr-mitm"},
		{"malformed proposed action", &fakeApprovalSource{approvals: map[string]*domain.Approval{"apr-mitm": func() *domain.Approval { a := baseApproved(); a.ProposedActionJSON = `{`; return a }()}}, "apr-mitm"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, rt, _ := newRunnableProxy(t)
			p.Approvals = tc.approvals
			sess, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/api", ApprovalID: tc.approval})
			require.Error(t, err)
			require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), err)
			require.Empty(t, sess.ID)
			require.Empty(t, rt.startSpecs())
		})
	}

	// Direct helper validates the same contract.
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(RequireApproval(ctx, nil, "apr", "eng-1", now)))
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(RequireApproval(ctx, &fakeApprovalSource{err: errors.New("lookup failed")}, "apr", "eng-1", now)))
	require.NoError(t, RequireApproval(ctx, fakeApprovals(), "apr-mitm", "eng-1", now))
	require.Equal(t, "mitm_capture", MITMApprovalClass)
}

type fakeConsumingApprovalSource struct {
	*fakeApprovalSource
	mu       sync.Mutex
	consumed int
	fail     error
}

func (f *fakeConsumingApprovalSource) ConsumeApproval(ctx context.Context, id, approvalHash, actorKind, ref string, now time.Time) (*domain.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	if approvalHash == "" {
		return nil, errors.New("missing hash")
	}
	f.consumed++
	a, err := f.GetApproval(ctx, id)
	if err != nil {
		return nil, err
	}
	a.ConsumedAt = now
	return a, nil
}

func TestMITMApprovalConsumeFailureAndPersistentConsume(t *testing.T) {
	ctx := context.Background()

	failingApprovals := fakeApprovals()
	failingApprovals.approvals["apr-mitm"].InvocationHash = "hash-1"
	failing := &fakeConsumingApprovalSource{
		fakeApprovalSource: failingApprovals,
		fail:               errors.New("consume failed"),
	}
	p, rt, _ := newRunnableProxy(t)
	p.Approvals = failing
	_, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm"})
	require.Error(t, err)
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
	require.Empty(t, rt.startSpecs())

	approvals := fakeApprovals()
	approvals.approvals["apr-mitm"].InvocationHash = "hash-1"
	consuming := &fakeConsumingApprovalSource{fakeApprovalSource: approvals}
	p2, rt2, _ := newRunnableProxy(t)
	p2.Approvals = consuming
	sess, err := p2.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm"})
	require.NoError(t, err)
	require.Equal(t, 1, consuming.consumed)
	require.Len(t, rt2.startSpecs(), 1)
	require.NoError(t, p2.Stop(ctx, sess.ID))
}

func TestMITMStartStopCleanupAndIdempotent(t *testing.T) {
	ctx := context.Background()
	p, rt, certs := newRunnableProxy(t)

	sess, err := p.Start(ctx, Session{
		EngagementID: "eng-1", TargetID: "target-1", AppArtifactID: "artifact-1",
		Profile: "lab-mitm", TargetURL: "https://app.example/api/me", ApprovalID: "apr-mitm",
	})
	require.NoError(t, err)
	require.NotEmpty(t, sess.ID)
	require.Equal(t, SessionStatusRunning, sess.Status)
	require.NotEmpty(t, sess.CARef)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), sess.CAFingerprint)
	require.True(t, certs.Active("eng-1"))
	require.Equal(t, "eng-1", sess.EngagementID)
	require.Equal(t, "target-1", sess.TargetID)
	require.Equal(t, "artifact-1", sess.AppArtifactID)
	require.Equal(t, "lab-mitm", sess.Profile)

	starts := rt.startSpecs()
	require.Len(t, starts, 1)
	require.Equal(t, sess.ID, starts[0].SessionID)
	require.Equal(t, "pwnix-mitm:local", starts[0].ImageRef)
	require.Equal(t, "lab-v4-mitm", starts[0].Network)
	require.Equal(t, sess.CARef, starts[0].CARef)
	require.Equal(t, sess.CAFingerprint, starts[0].CAFingerprint)
	require.Equal(t, AddonPath, starts[0].AddonPath)
	require.Equal(t, int64(1<<20), starts[0].MaxBytes)
	require.NotEmpty(t, starts[0].CACertificatePEM)
	require.Len(t, starts[0].ScopeRules, 2)

	// Stop cleans up runtime + per-engagement CA and is idempotent.
	require.NoError(t, p.Stop(ctx, sess.ID))
	require.Equal(t, []string{sess.ID}, rt.stopCalls())
	require.False(t, certs.Active("eng-1"))
	require.NoError(t, p.Stop(ctx, sess.ID))
	require.Equal(t, []string{sess.ID}, rt.stopCalls(), "second stop must not call runtime again")
	require.NoError(t, p.Stop(ctx, "missing-session"), "stopping unknown session is idempotent")
	require.False(t, p.HasSession(sess.ID))
	// A restarted session gets a newly generated CA because cleanup destroyed it.
	restarted, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/api/me", ApprovalID: "apr-mitm-2"})
	require.NoError(t, err)
	require.NotEqual(t, sess.CARef, restarted.CARef)
	require.NoError(t, p.Stop(ctx, restarted.ID))
	require.False(t, certs.Active("eng-1"))
}

func TestMITMApprovalReuseRejectedAndStopFailureKeepsSession(t *testing.T) {
	ctx := context.Background()
	p, rt, certs := newRunnableProxy(t)

	first, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm"})
	require.NoError(t, err)
	// Reusing the same approval for another session fails closed even after
	// the first session is stopped.
	_, err = p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/b", ApprovalID: "apr-mitm"})
	require.Error(t, err)
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	// Stop failure keeps the session and its per-engagement CA for retry.
	rt.stopErr = errors.New("runtime stop failed")
	err = p.Stop(ctx, first.ID)
	require.Error(t, err)
	require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err))
	require.True(t, p.HasSession(first.ID))
	require.True(t, certs.Active("eng-1"))
	require.Equal(t, []string{first.ID}, rt.stopCalls())

	rt.stopErr = nil
	require.NoError(t, p.Stop(ctx, first.ID))
	require.False(t, p.HasSession(first.ID))
	require.False(t, certs.Active("eng-1"))
	require.Equal(t, []string{first.ID, first.ID}, rt.stopCalls())

	// The consumed approval remains single-use after the session stopped.
	_, err = p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/b", ApprovalID: "apr-mitm"})
	require.Error(t, err)
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
	// A fresh approval can start a new session.
	second, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/b", ApprovalID: "apr-mitm-2"})
	require.NoError(t, err)
	require.NoError(t, p.Stop(ctx, second.ID))
}

func TestMITMRejectDuplicateSessionAndRuntimeFailureCleanup(t *testing.T) {
	ctx := context.Background()
	p, rt, certs := newRunnableProxy(t)

	first, err := p.Start(ctx, Session{ID: "mitm-fixed", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm"})
	require.NoError(t, err)
	require.Equal(t, "mitm-fixed", first.ID)
	_, err = p.Start(ctx, Session{ID: "mitm-fixed", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm"})
	require.Error(t, err)
	require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err))
	require.NoError(t, p.Stop(ctx, first.ID))

	// Runtime start failure releases the CA and does not leave an active session.
	rt.startErr = errors.New("docker runtime unavailable")
	_, err = p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm-2"})
	require.Error(t, err)
	require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err))
	require.False(t, certs.Active("eng-1"))
	require.False(t, p.HasSession("mitm-fixed"))
}

func TestMITMPerEngagementCA(t *testing.T) {
	ctx := context.Background()
	p, rt, certs := newRunnableProxy(t)
	p.Approvals = &fakeApprovalSource{approvals: map[string]*domain.Approval{
		"apr-mitm":   approvedMITMApproval("apr-mitm", "eng-1"),
		"apr-mitm-2": approvedMITMApproval("apr-mitm-2", "eng-1"),
		"apr-eng2":   approvedMITMApproval("apr-eng2", "eng-2"),
	}}

	s1, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm"})
	require.NoError(t, err)
	s2, err := p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/b", ApprovalID: "apr-mitm-2"})
	require.NoError(t, err)
	s3, err := p.Start(ctx, Session{EngagementID: "eng-2", TargetURL: "https://app.example/a", ApprovalID: "apr-eng2"})
	require.NoError(t, err)
	require.Equal(t, s1.CARef, s2.CARef, "sessions in one engagement share the per-engagement CA")
	require.Equal(t, s1.CAFingerprint, s2.CAFingerprint)
	require.NotEqual(t, s1.CARef, s3.CARef, "engagements must not share a CA")
	require.NotEqual(t, s1.CAFingerprint, s3.CAFingerprint)

	require.NoError(t, p.Stop(ctx, s1.ID))
	require.True(t, certs.Active("eng-1"), "CA survives while another engagement session is active")
	require.True(t, certs.Active("eng-2"))
	require.NoError(t, p.Stop(ctx, s2.ID))
	require.False(t, certs.Active("eng-1"))
	require.True(t, certs.Active("eng-2"))
	require.NoError(t, p.Stop(ctx, s3.ID))
	require.False(t, certs.Active("eng-2"))
	require.Len(t, rt.startSpecs(), 3)
	require.Len(t, rt.stopCalls(), 3)
}

func TestMITMManifestSchemaAndChecksum(t *testing.T) {
	m, ok := toolcatalog.Get("mitm_capture")
	require.True(t, ok, "mitm_capture manifest must be embedded")
	require.NoError(t, toolcatalog.Validate(m))
	require.Equal(t, "mitm_capture", m.Name)
	require.Equal(t, "active", m.Class)
	require.Equal(t, "pwnix-mitm:local", m.Image)
	require.Equal(t, "high", m.Risk)
	require.Equal(t, "lab_isolated", m.NetworkMode)
	require.True(t, m.RequiresApproval)
	require.Equal(t, "mitm_capture", m.ApprovalClass)
	require.Equal(t, []string{"exploit", "analyst"}, m.AllowedRoles)
	require.Equal(t, []string{"mitm_proxy"}, m.RequiresCapabilities)
	require.NotNil(t, m.SandboxLimits)
	require.NotEmpty(t, m.License)
	require.NotEmpty(t, m.LicenseNote)
	require.NotEmpty(t, m.ActionClasses)
	for _, class := range m.ActionClasses {
		require.Equal(t, "mitm_capture", class)
	}
	require.NotContains(t, strings.ToLower(m.Image), "latest")
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), m.Checksum)

	// The manifest stores the exact checksum of docker/mitm/Dockerfile.
	dockerfile, err := os.ReadFile(filepath.Join("..", "..", "docker", "mitm", "Dockerfile"))
	require.NoError(t, err)
	sum := sha256.Sum256(dockerfile)
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), m.Checksum)

	policy, err := toolcatalog.ActionPolicyForManifest(m, map[string]any{"action": "start", "engagement_id": "eng-1"})
	require.NoError(t, err)
	require.Equal(t, "mitm_capture", policy.ApprovalClass)
	require.True(t, policy.RequiresApproval)
}

func TestMITMDockerAndAddonStatic(t *testing.T) {
	dockerfileBytes, err := os.ReadFile(filepath.Join("..", "..", "docker", "mitm", "Dockerfile"))
	require.NoError(t, err)
	addonBytes, err := os.ReadFile(filepath.Join("..", "..", "docker", "mitm", "addon.py"))
	require.NoError(t, err)
	df := string(dockerfileBytes)
	addon := string(addonBytes)

	fromLines := 0
	for _, line := range strings.Split(df, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			fromLines++
			require.Regexp(t, regexp.MustCompile(`(?i)^FROM\s+[^\s]+@sha256:[0-9a-f]{64}$`), trimmed)
		}
	}
	require.Equal(t, 1, fromLines, "exactly one digest-pinned FROM is required")
	require.Contains(t, df, "ARG MITMPROXY_VERSION=12.3.2")
	require.Contains(t, df, "ARG MITMPROXY_WHEEL_SHA256=96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291")
	require.Contains(t, df, "mitmproxy==${MITMPROXY_VERSION}")
	require.Contains(t, df, "mitmdump --version")
	require.Contains(t, df, "COPY addon.py /opt/pwnix/mitm/addon.py")
	require.Contains(t, df, "chmod 0444 /opt/pwnix/mitm/addon.py")
	require.Contains(t, df, "USER 65532:65532")
	require.Contains(t, df, "body_size_limit=32768")
	require.Contains(t, df, "stream_large_bodies=32768")
	require.Contains(t, df, "not individually hash-pinned")
	require.Contains(t, df, `org.pwnix.mitm.dockerfile_sha256="sha256:`)
	require.Contains(t, df, `org.pwnix.mitm.wheel_sha256="96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291"`)
	lowerDF := strings.ToLower(df)
	require.NotContains(t, lowerDF, ":latest")
	require.NotContains(t, lowerDF, "host.docker.internal")
	require.NotContains(t, lowerDF, "docker.sock")
	require.NotContains(t, lowerDF, "volume ")
	require.NotContains(t, lowerDF, "--privileged")
	require.NotContains(t, lowerDF, "eval(")
	require.NotContains(t, lowerDF, "exec(")

	addonSum := sha256.Sum256(addonBytes)
	addonChecksum := "sha256:" + hex.EncodeToString(addonSum[:])
	require.Contains(t, df, `org.pwnix.mitm.addon_sha256="`+addonChecksum+`"`)
	require.Contains(t, addon, "_safe_capture_dir")
	require.Contains(t, addon, "os.path.commonpath")
	require.Contains(t, addon, "unquote")
	require.Contains(t, addon, "_decode_and_normalize_path")
	require.Contains(t, addon, "_bounded_body_text")
	require.Contains(t, addon, "_bound_ws_payload")
	require.Contains(t, addon, "os.replace")
	require.Contains(t, addon, "content-length")
	require.NotContains(t, lowerDF, "latest")

	for _, needle := range []string{
		"http_connect", "request", "response", "websocket_message",
		"application/grpc", "grpc", "max_bytes", "max_ws_frames", "max_ws_frame_bytes",
		"ca_ref", "ca_fingerprint_sha256", "scope", "har", "json.dump",
	} {
		require.Contains(t, strings.ToLower(addon), strings.ToLower(needle), "addon.py missing %s", needle)
	}
	lowerAddon := strings.ToLower(addon)
	for _, forbidden := range []string{"eval(", "exec(", "subprocess", "os.system", "importlib", "host.docker.internal", "latest"} {
		require.NotContains(t, lowerAddon, forbidden, "addon.py must not contain %s", forbidden)
	}
}

func TestMITMCapabilitySkipFromStore(t *testing.T) {
	// Real store-backed capability resolution: missing row fails closed and a
	// skipped row yields capability_skip without launching a runtime.
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	rules := mitmTestRules()
	rt := &fakeMITMRuntime{}
	p := &Proxy{
		ImageRef: "pwnix-mitm:local", Network: "lab-v4-mitm", Scope: mustMatcher(t, rules),
		Capabilities: st, Approvals: fakeApprovals(), Runtime: rt, CAs: NewMemoryCAStore(),
		Now: func() time.Time { return mitmFixedNow },
	}
	_, err = p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/", ApprovalID: "apr-mitm"})
	require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err), err)
	require.Empty(t, rt.startSpecs())

	// A persisted skipped row yields capability_skip (not a fake pass and not
	// a runtime start).
	require.NoError(t, st.UpsertCapability(ctx, domain.Capability{
		Name: "mitm_proxy", Status: domain.CapabilitySkipped, Reason: "lab network disabled",
		DetailJSON: "{}", UpdatedAt: mitmFixedNow,
	}))
	_, err = p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/", ApprovalID: "apr-mitm"})
	require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
	require.Contains(t, err.Error(), "lab network disabled")
	require.Empty(t, rt.startSpecs())
}

func TestMITMLiveFixture(t *testing.T) {
	if os.Getenv("PWNIX_V4_MITM_LIVE") != "1" {
		t.Skip("PWNIX_V4_MITM_LIVE not set (live lab-v4-xenforo MITM fixture not running)")
	}
	harPath := strings.TrimSpace(os.Getenv("PWNIX_V4_MITM_FIXTURE_HAR"))
	if harPath == "" {
		t.Skip("PWNIX_V4_MITM_LIVE=1 but PWNIX_V4_MITM_FIXTURE_HAR is not set (live mitmproxy lab fixture not running)")
	}
	data, err := os.ReadFile(harPath)
	require.NoError(t, err)
	c, err := ParseHAR(data, 8<<20)
	require.NoError(t, err)
	require.NotEmpty(t, c.HTTP, "live fixture HAR must contain captured HTTP traffic")
}
