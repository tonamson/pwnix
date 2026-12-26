package initialaccess_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/initialaccess"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakePhishing struct {
	mu         sync.Mutex
	sent       []initialaccess.SMTPMessage
	landing    int
	body       []byte
	capture    []initialaccess.CaptureAttempt
	sendErr    error
	landingErr error
}

func (f *fakePhishing) SendSMTP(_ context.Context, _ domain.AssignedTargetEndpoint, msg initialaccess.SMTPMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, msg)
	return f.sendErr
}

func (f *fakePhishing) FetchLanding(_ context.Context, _ domain.AssignedTargetEndpoint, path string) (int, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.landingErr != nil {
		return 0, nil, f.landingErr
	}
	return f.landing, f.body, nil
}

func (f *fakePhishing) ReadCaptureLog(_ context.Context, _ domain.AssignedTargetEndpoint, _ string) ([]initialaccess.CaptureAttempt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]initialaccess.CaptureAttempt(nil), f.capture...), nil
}

type iaEnv struct {
	t         *testing.T
	ctx       context.Context
	st        *store.Store
	approvals *approval.Service
	caps      *policy.CapTracker
	resolver  *assignedtarget.Resolver
	svc       *initialaccess.Service
	phishing  *fakePhishing
	remote    *fakeRemote
	lists     *fakeLists
	packages  *fakePackages
	engID     string
	runID     string
	now       time.Time
	smtpEP    domain.AssignedTargetEndpoint
	httpEP    domain.AssignedTargetEndpoint
	sshEP     domain.AssignedTargetEndpoint
	regEP     domain.AssignedTargetEndpoint
}

type fakeRemote struct {
	mu        sync.Mutex
	seen      []string
	passwords []string
	successAt int
	calls     int
}

func (f *fakeRemote) Attempt(_ context.Context, req initialaccess.RemoteAttemptRequest) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.seen = append(f.seen, req.Username)
	f.passwords = append(f.passwords, req.Password)
	if f.successAt > 0 && f.calls == f.successAt {
		return true, nil
	}
	return false, nil
}

type fakeLists struct{}

func (fakeLists) Users(string) ([]string, error)     { return []string{"alice", "bob", "carol"}, nil }
func (fakeLists) Passwords(string) ([]string, error) { return []string{"pw1", "pw2", "pw3"}, nil }

type fakePackages struct {
	mu      sync.Mutex
	calls   []string
	cleaned int
}

func (f *fakePackages) Resolve(context.Context, domain.AssignedTargetEndpoint, domain.AssignedPackage) (initialaccess.PackageResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "resolve")
	return initialaccess.PackageResult{Status: "resolved"}, nil
}
func (f *fakePackages) Download(context.Context, domain.AssignedTargetEndpoint, domain.AssignedPackage) (initialaccess.PackageResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "download")
	return initialaccess.PackageResult{Status: "downloaded"}, nil
}
func (f *fakePackages) Verify(context.Context, domain.AssignedTargetEndpoint, domain.AssignedPackage) (initialaccess.PackageResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "verify")
	return initialaccess.PackageResult{Status: "verified"}, nil
}
func (f *fakePackages) Cleanup(context.Context, domain.AssignedTargetEndpoint, domain.AssignedPackage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleaned++
	return nil
}

func startBannerListener(t *testing.T, banner string) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if banner != "" {
				_, _ = conn.Write([]byte(banner))
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func newIAEnv(t *testing.T) *iaEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ia.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "assigned-service-banner")
	}))
	t.Cleanup(httpSrv.Close)
	u := strings.TrimPrefix(httpSrv.URL, "http://")
	host, portStr, err := net.SplitHostPort(u)
	require.NoError(t, err)
	httpPort, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	_, smtpPort := startBannerListener(t, "220 assigned.smtp ESMTP\r\n")
	_, sshPort := startBannerListener(t, "SSH-2.0-AssignedTest\r\n")

	probe := func(ref, proto string, port int, kind domain.FingerprintKind) domain.AssignedTargetEndpoint {
		ep := domain.AssignedTargetEndpoint{
			Ref: ref, Host: host, Port: port, Protocol: proto,
			FingerprintKind: kind, ExpectedFingerprint: strings.Repeat("0", 64),
		}
		observed, err := (&assignedtarget.Resolver{}).ObserveFingerprint(ctx, ep)
		require.NoError(t, err, ref)
		ep.ExpectedFingerprint = observed.SHA256
		return ep
	}
	smtpEP := probe("ep-smtp", "smtp", smtpPort, domain.FingerprintProtocolBannerSHA256)
	httpEP := probe("ep-http", "http", httpPort, domain.FingerprintHTTPBannerSHA256)
	sshEP := probe("ep-ssh", "ssh", sshPort, domain.FingerprintSSHBannerSHA256)
	regEP := probe("ep-reg", "package_registry", httpPort, domain.FingerprintHTTPBannerSHA256)

	engID, runID := "eng-ia", "run-ia"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 initial access", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "ia", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	for i, port := range []int{smtpPort, httpPort, sshPort} {
		require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
			ID: "scope-" + strconv.Itoa(i+1), EngagementID: engID, Type: domain.ScopeIP,
			Value: host, Ports: strconv.Itoa(port), CreatedAt: now,
		}))
	}

	key := bytes.Repeat([]byte{7}, 32)
	sealer, err := secrets.New(key)
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: func() time.Time { return now }}
	_, err = vaultSvc.AddCredential(ctx, vault.AddCredentialInput{
		ID: "cred-demo", EngagementID: engID, Kind: domain.CredentialPassword,
		Principal: "demo", Secret: []byte("demo-secret-never-persist"),
	})
	require.NoError(t, err)

	target := domain.AssignedTarget{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints:      []domain.AssignedTargetEndpoint{smtpEP, httpEP, sshEP, regEP},
		CredentialRefs: []string{"cred-demo"},
		Recipients:     []domain.AssignedRecipient{{Ref: "rec-1", Address: "lab-user@assigned.example"}},
		Packages:       []domain.AssignedPackage{{Ref: "pkg-1", Name: "demo-pkg", Version: "1.2.3", SHA256: strings.Repeat("a", 64)}},
		DemoUsers:      []domain.AssignedDemoUser{{Ref: "demo-1", Username: "demo", PasswordCredentialRef: "cred-demo"}},
		Services: []domain.AssignedTargetService{
			{ID: "svc-smtp", Kind: "smtp", EndpointRef: "ep-smtp", RecipientRefs: []string{"rec-1"}},
			{ID: "svc-landing", Kind: "http_landing", EndpointRef: "ep-http", LandingPath: "/landing"},
			{ID: "svc-capture", Kind: "http_capture", EndpointRef: "ep-http", CapturePath: "/capture", DemoUserRefs: []string{"demo-1"}},
			{ID: "svc-ssh", Kind: "ssh", EndpointRef: "ep-ssh"},
			{ID: "svc-reg", Kind: "package_registry", EndpointRef: "ep-reg", PackageRefs: []string{"pkg-1"}},
		},
	}
	raw, err := json.Marshal([]domain.AssignedTarget{target})
	require.NoError(t, err)
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), UpdatedAt: now,
	}))
	approvals := &approval.Service{Store: st, Now: func() time.Time { return now }}
	caps := &policy.CapTracker{Store: st, Now: func() time.Time { return now }}
	resolver := &assignedtarget.Resolver{Store: st, Vault: vaultSvc, Now: func() time.Time { return now }}
	ph := &fakePhishing{landing: 200, body: []byte("inert landing")}
	rm := &fakeRemote{}
	pk := &fakePackages{}
	svc := &initialaccess.Service{
		Store: st, Approvals: approvals, Targets: resolver, Caps: caps,
		Phishing: ph, Remote: rm, Lists: fakeLists{}, Packages: pk,
		Now: func() time.Time { return now }, Sleep: func(time.Duration) {},
	}
	return &iaEnv{
		t: t, ctx: ctx, st: st, approvals: approvals, caps: caps, resolver: resolver,
		svc: svc, phishing: ph, remote: rm, packages: pk,
		engID: engID, runID: runID, now: now,
		smtpEP: smtpEP, httpEP: httpEP, sshEP: sshEP, regEP: regEP,
	}
}

func TestPhishingSimulate(t *testing.T) {
	env := newIAEnv(t)
	env.phishing.capture = []initialaccess.CaptureAttempt{
		{Username: "demo", Matched: true},
		{Username: "other", Matched: false},
	}
	req := initialaccess.PhishingRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
		TargetID: "tgt-1", SMTPServiceRef: "svc-smtp", LandingServiceRef: "svc-landing",
		CaptureServiceRef: "svc-capture", Campaign: "credential_capture",
		RecipientRef: "rec-1", DemoUserRef: "demo-1",
	}
	// Missing approval creates a pending approval and sends nothing.
	_, err := env.svc.ExecutePhishing(env.ctx, req)
	var step *initialaccess.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEmpty(t, step.ApprovalID)
	require.Empty(t, env.phishing.sent)

	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	res, err := env.svc.ExecutePhishing(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, 1, res.MessageCount)
	require.Equal(t, 2, res.CaptureAttempts)
	require.Equal(t, 1, res.DemoUserMatches)
	require.Contains(t, res.MarkerName, "rt-initial-access-")
	require.Len(t, env.phishing.sent, 1)
	require.Equal(t, "lab-user@assigned.example", env.phishing.sent[0].Recipient)
	require.NotContains(t, env.phishing.sent[0].Body, "#!")
	require.False(t, strings.ContainsAny(env.phishing.sent[0].Body, "\x7fELF"))

	// Events never contain passwords or executable payloads.
	events, err := env.st.ListEvents(env.ctx, &env.runID, 0, 100)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "demo-secret-never-persist")
		require.NotContains(t, ev.PayloadJSON, "password")
	}

	// Unassigned/out-of-scope recipient and unknown demo user are rejected.
	badRec := req
	badRec.ApprovalID, badRec.ApprovalHash = "", ""
	badRec.RecipientRef = "rec-unknown"
	_, err = env.svc.ExecutePhishing(env.ctx, badRec)
	require.ErrorIs(t, err, initialaccess.ErrRecipientInvalid)

	badDemo := req
	badDemo.ApprovalID, badDemo.ApprovalHash = "", ""
	badDemo.DemoUserRef = "demo-unknown"
	_, err = env.svc.ExecutePhishing(env.ctx, badDemo)
	require.ErrorIs(t, err, initialaccess.ErrDemoUserInvalid)

	// Missing assigned service → documented skip error.
	badSvc := req
	badSvc.ApprovalID, badSvc.ApprovalHash = "", ""
	badSvc.SMTPServiceRef = "svc-missing"
	_, err = env.svc.ExecutePhishing(env.ctx, badSvc)
	require.ErrorIs(t, err, initialaccess.ErrPhishingServiceUnavailable)

	// Replay of the consumed approval is rejected and sends nothing new.
	before := len(env.phishing.sent)
	_, err = env.svc.ExecutePhishing(env.ctx, req)
	require.Error(t, err)
	require.Equal(t, before, len(env.phishing.sent))
}
