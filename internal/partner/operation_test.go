package partner

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/tor"
)

type fakeTorProvider struct {
	buildCalls, ensureCalls, retryCalls int
	err                                 error
	blocked                             bool
}

func (f *fakeTorProvider) BuildSpec(context.Context, string) (sandbox.TorSpec, error) {
	f.buildCalls++
	return sandbox.TorSpec{Enabled: true}, nil
}
func (f *fakeTorProvider) EnsureTor(context.Context, string, sandbox.TorSpec) (sandbox.TorEndpoint, error) {
	f.ensureCalls++
	return sandbox.TorEndpoint{SOCKSAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353"}, nil
}
func (f *fakeTorProvider) Retry(ctx context.Context, _ string, op func(context.Context) error) error {
	f.retryCalls++
	if f.blocked {
		return tor.ErrTorExitBlocked
	}
	if f.err != nil {
		return f.err
	}
	return op(ctx)
}
func (f *fakeTorProvider) Rotate(context.Context, string) (domain.TorProfile, error) {
	return domain.TorProfile{}, nil
}

type fakeJumpProvider struct {
	calls     int
	sessionID string
	lastReq   JumpSessionRequest
}

func (f *fakeJumpProvider) EnsureJumpSession(_ context.Context, req JumpSessionRequest) (string, error) {
	f.calls++
	f.lastReq = req
	if f.sessionID == "" {
		f.sessionID = "sess-jump-1"
	}
	return f.sessionID, nil
}
func (f *fakeJumpProvider) ExecInSession(context.Context, string, []string) ([]byte, int, error) {
	return nil, 0, nil
}

func newOperationFixture(t *testing.T) (*partnerEnv, *OperationService, *fakeTorProvider, *fakeJumpProvider) {
	t.Helper()
	env := newPartnerEnv(t)
	require.NoError(t, env.st.UpsertTorSettings(env.ctx, domain.TorSettings{
		Enabled: true, SocksPort: 9050, DNSPort: 5353, ControlPort: 9051, ControlEnabled: false,
		BootstrapTimeoutSeconds: 120, MaxRetryAttempts: 5, RetryBaseMS: 2000, RetryMaxMS: 60000,
		RotationStrategy: "socks_credentials", RequestTimeoutSeconds: 60, OASTMode: "disabled", UpdatedAt: env.now,
	}))
	for _, r := range []domain.ScopeRule{
		{ID: "allow", EngagementID: env.engID, Type: domain.ScopeDomain, Value: "example.test", Ports: "443", CreatedAt: env.now},
	} {
		require.NoError(t, env.st.AddScopeRule(env.ctx, r))
	}
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	target, err := env.svc.AddTarget(env.ctx, TargetRequest{
		EngagementID: env.engID, Label: "web", Kind: "host", Endpoint: "app.example.test", Port: 443,
	})
	require.NoError(t, err)
	matcher, err := scope.Compile([]domain.ScopeRule{{ID: "allow", EngagementID: env.engID, Type: domain.ScopeDomain, Value: "example.test", Ports: "443"}})
	require.NoError(t, err)
	fakeTor := &fakeTorProvider{}
	fakeJump := &fakeJumpProvider{}
	settings := &tor.SettingsService{Store: env.st, Sealer: env.sealer, Now: func() time.Time { return env.now }}
	ops := &OperationService{
		Store: env.st, Partner: env.svc, Approvals: &approval.Service{Store: env.st, Now: func() time.Time { return env.now }},
		Tor: fakeTor, Jump: fakeJump, Resolver: mapResolver{ips: map[string][]net.IP{"app.example.test": {net.ParseIP("93.184.216.34")}}},
		Matcher: matcher, Guards: &fakeGuardPusher{}, TorSettings: settings, Now: func() time.Time { return env.now },
	}
	// Keep target ID accessible through closure by storing in env? return through extra helper below.
	_ = target
	env.lastTargetID = target.ID
	return env, ops, fakeTor, fakeJump
}

func TestPartnerOperationWorkflow(t *testing.T) {
	env, ops, fakeTor, _ := newOperationFixture(t)
	req := StartRequest{EngagementID: env.engID, RunID: "run-1", NodeID: "node-1", Kind: "recon", TargetID: env.lastTargetID}
	op, err := ops.Start(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, "awaiting_approval", op.Status)
	require.Equal(t, "tor", op.Plane)
	require.NotEmpty(t, op.AnonymityProfileHash)
	require.Equal(t, 1, fakeTor.buildCalls)
	require.Equal(t, 1, fakeTor.ensureCalls)
	require.Equal(t, 1, fakeTor.retryCalls)

	approvals, err := ops.Approvals.List(env.ctx, domain.ApprovalPending, env.engID)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
	require.Equal(t, domain.ApprovalKindPartnerOperation, approvals[0].ApprovalKind)
	require.Equal(t, op.AnonymityProfileHash, approvals[0].InvocationHash)
	_, err = ops.Approvals.Decide(env.ctx, approvals[0].ID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	req.ApprovalID = approvals[0].ID
	req.ApprovalHash = approvals[0].InvocationHash
	approved, err := ops.Start(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, "running", approved.Status)
	got, err := ops.Get(env.ctx, approved.ID)
	require.NoError(t, err)
	require.Equal(t, "running", got.Status)

	// Approval replay rejected fail-closed.
	replay, err := ops.Start(env.ctx, req)
	require.Error(t, err)
	require.Equal(t, "failed", replay.Status)

	// Tor exit blocked is preserved and fails closed.
	fakeTor.blocked = true
	blocked, err := ops.Start(env.ctx, StartRequest{EngagementID: env.engID, RunID: "run-2", NodeID: "node-2", Kind: "recon", TargetID: env.lastTargetID})
	require.ErrorIs(t, err, tor.ErrTorExitBlocked)
	require.Equal(t, "failed", blocked.Status)
	require.Contains(t, blocked.FailureReason, "blocked")

	// Missing dependencies fail closed.
	_, err = (&OperationService{}).Start(env.ctx, req)
	require.Error(t, err)
}

func TestPartnerOperationTargetMismatch(t *testing.T) {
	env, ops, _, _ := newOperationFixture(t)
	// Target from another engagement rejected.
	otherID := "eng-other"
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{ID: otherID, Name: "Other", Status: domain.EngagementActive, ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour), CreatedAt: env.now, UpdatedAt: env.now}))
	// Reuse target with wrong engagement request.
	_, err := ops.Start(env.ctx, StartRequest{EngagementID: otherID, RunID: "r", NodeID: "n", Kind: "recon", TargetID: env.lastTargetID})
	require.Error(t, err)
}
