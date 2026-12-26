package partner

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
)

type fakeSessionService struct {
	sessions map[string]*domain.Session
	actions  map[string][]domain.SessionAction
}

func (f *fakeSessionService) CreateSession(_ context.Context, s domain.Session) error {
	if f.sessions == nil {
		f.sessions = map[string]*domain.Session{}
	}
	cp := s
	f.sessions[s.ID] = &cp
	return nil
}
func (f *fakeSessionService) GetSession(_ context.Context, id string) (*domain.Session, error) {
	if s, ok := f.sessions[id]; ok {
		cp := *s
		if cp.Status == domain.SessionStatusCreating {
			cp.Status = domain.SessionStatusRunning
		}
		return &cp, nil
	}
	return nil, context.Canceled
}
func (f *fakeSessionService) CreateSessionAction(_ context.Context, a domain.SessionAction) error {
	if f.actions == nil {
		f.actions = map[string][]domain.SessionAction{}
	}
	done := a
	done.Status = domain.SessionActionDone
	f.actions[a.SessionID] = append(f.actions[a.SessionID], done)
	return nil
}
func (f *fakeSessionService) ListSessionActionsBySession(_ context.Context, sessionID string) ([]domain.SessionAction, error) {
	return f.actions[sessionID], nil
}

type fakeSessionOperator struct{ ops []SessionOpPayload }

func (f *fakeSessionOperator) EnqueueSessionOp(_ context.Context, op SessionOpPayload) (string, error) {
	f.ops = append(f.ops, op)
	return "job-1", nil
}

func TestJumpHostCredentialAndExec(t *testing.T) {
	env := newPartnerEnv(t)
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	rules := []domain.ScopeRule{
		{ID: "allow-app", EngagementID: env.engID, Type: domain.ScopeDomain, Value: "app.example.test"},
		{ID: "allow-jump", EngagementID: env.engID, Type: domain.ScopeDomain, Value: "jump.example.test"},
	}
	for _, r := range rules {
		require.NoError(t, env.st.AddScopeRule(env.ctx, r))
	}
	matcher, err := scope.Compile(rules)
	require.NoError(t, err)
	sessions := &fakeSessionService{}
	ops := &fakeSessionOperator{}
	guards := &fakeGuardPusher{}
	network := &fakeNetworkEnsurer{info: sandbox.NetworkInfo{Name: "rt-eng-anon", ProxyURL: "http://rtguard:8080"}}
	endpoint := sandbox.TorEndpoint{SOCKSAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353"}
	provider := &U1JumpProvider{
		Store: env.st, Sessions: sessions, Ops: ops, Resolver: mapResolver{ips: map[string][]net.IP{
			"jump.example.test": {net.ParseIP("93.184.216.34")},
		}}, Matcher: matcher, Guards: guards, Profiles: env.torSvc, Network: network,
		ProxySecret: func(string) string { return "proxy-secret" },
		Endpoint:    func() (sandbox.TorEndpoint, bool) { return endpoint, true },
		Now:         func() time.Time { return env.now },
	}
	req := JumpSessionRequest{EngagementID: env.engID, RunID: "run-1", NodeID: "node-1", CredentialRef: "cred-jump", Endpoint: "jump.example.test:22"}
	sessionID, err := provider.EnsureJumpSession(env.ctx, req)
	require.NoError(t, err)
	require.NotEmpty(t, sessionID)
	require.Equal(t, 1, network.calls)
	require.Equal(t, 1, guards.calls)
	require.Len(t, ops.ops, 1)
	require.Equal(t, "start", ops.ops[0].Op)
	sess := sessions.sessions[sessionID]
	require.NotNil(t, sess)
	require.Equal(t, domain.SessionKindPivot, sess.Kind)
	require.Equal(t, domain.SessionStatusCreating, sess.Status)
	var meta map[string]any
	require.NoError(t, json.Unmarshal([]byte(sess.MetadataJSON), &meta))
	refs, _ := meta["secret_refs"].([]any)
	require.Len(t, refs, 1)
	require.Equal(t, "cred-jump", refs[0])
	require.Equal(t, "rt-eng-anon", meta["anonymous_network"])

	// Exec creates a pending action and enqueues exec, reading done action.
	stdout, exit, err := provider.ExecInSession(env.ctx, sessionID, []string{"id"})
	require.NoError(t, err)
	require.Empty(t, stdout)
	require.Equal(t, 0, exit)
	require.Len(t, ops.ops, 2)
	require.Equal(t, "exec", ops.ops[1].Op)
	require.NotEmpty(t, ops.ops[1].ActionID)

	// Private jump host rejected via resolver.
	privateProvider := *provider
	privateProvider.Resolver = mapResolver{ips: map[string][]net.IP{"jump.example.test": {net.ParseIP("10.0.0.9")}}}
	_, err = privateProvider.EnsureJumpSession(env.ctx, req)
	require.ErrorIs(t, err, ErrJumpHostRequiresTorReachable)

	// Nil network and empty proxy secret fail closed before session creation.
	nilNet := *provider
	nilNet.Network = nil
	_, err = nilNet.EnsureJumpSession(env.ctx, req)
	require.ErrorIs(t, err, ErrNetworkEnsurerRequired)
	emptySecret := *provider
	emptySecret.ProxySecret = func(string) string { return "" }
	_, err = emptySecret.EnsureJumpSession(env.ctx, req)
	require.ErrorIs(t, err, ErrNetworkEnsurerRequired)
}
