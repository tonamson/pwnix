package partner

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/egresspolicy"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/tor"
)

type mapResolver struct {
	ips map[string][]net.IP
	err error
}

func (m mapResolver) LookupIP(_ context.Context, host string) ([]net.IP, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.ips[host], nil
}

func scopeMatcher(t *testing.T, values ...string) *scope.Matcher {
	t.Helper()
	var rules []domain.ScopeRule
	for i, v := range values {
		rules = append(rules, domain.ScopeRule{ID: "r" + string(rune('a'+i)), EngagementID: "eng", Type: domain.ScopeDomain, Value: v})
	}
	m, err := scope.Compile(rules)
	require.NoError(t, err)
	return m
}

func TestSelectPlane(t *testing.T) {
	ctx := context.Background()
	matcher := scopeMatcher(t, "example.test", "jump.example.test")
	target := domain.PartnerTarget{EngagementID: "eng", Endpoint: "app.example.test", Port: 443}

	// Public -> tor.
	dec, err := SelectPlane(ctx, target, matcher, mapResolver{ips: map[string][]net.IP{"app.example.test": {net.ParseIP("93.184.216.34")}}}, JumpHostPolicy{})
	require.NoError(t, err)
	require.Equal(t, domain.PlaneTor, dec.Plane)
	require.Equal(t, []string{"93.184.216.34"}, dec.ResolvedIPs)

	// Private without jump -> denied.
	priv := mapResolver{ips: map[string][]net.IP{"app.example.test": {net.ParseIP("10.0.0.5")}}}
	_, err = SelectPlane(ctx, target, matcher, priv, JumpHostPolicy{})
	require.ErrorIs(t, err, ErrPrivateTargetRequiresJump)

	// Private with allowed public jump -> jump plane.
	jump := JumpHostPolicy{Allowed: true, Endpoint: "jump.example.test:22", CredentialRef: "cred-1"}
	dec, err = SelectPlane(ctx, target, matcher, mapResolver{ips: map[string][]net.IP{
		"app.example.test":  {net.ParseIP("10.0.0.5")},
		"jump.example.test": {net.ParseIP("93.184.216.34")},
	}}, jump)
	require.NoError(t, err)
	require.Equal(t, domain.PlaneJump, dec.Plane)

	// Jump host private -> rejected.
	_, err = SelectPlane(ctx, target, matcher, mapResolver{ips: map[string][]net.IP{
		"app.example.test":  {net.ParseIP("10.0.0.5")},
		"jump.example.test": {net.ParseIP("10.0.0.6")},
	}}, jump)
	require.ErrorIs(t, err, ErrJumpHostRequiresTorReachable)

	// Mixed -> ambiguous.
	_, err = SelectPlane(ctx, target, matcher, mapResolver{ips: map[string][]net.IP{
		"app.example.test": {net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.5")},
	}}, jump)
	require.ErrorIs(t, err, ErrMixedTargetPlaneAmbiguous)

	// Forbidden -> forbidden.
	_, err = SelectPlane(ctx, target, matcher, mapResolver{ips: map[string][]net.IP{
		"app.example.test": {net.ParseIP("169.254.169.254")},
	}}, jump)
	require.ErrorIs(t, err, ErrTargetAddressForbidden)

	// Resolution failure -> tor resolution failed.
	_, err = SelectPlane(ctx, target, matcher, mapResolver{err: errors.New("dns down")}, jump)
	require.ErrorIs(t, err, ErrTorResolutionFailed)

	// Out of scope target.
	outScope := domain.PartnerTarget{EngagementID: "eng", Endpoint: "evil.test", Port: 443}
	_, err = SelectPlane(ctx, outScope, matcher, mapResolver{ips: map[string][]net.IP{"evil.test": {net.ParseIP("93.184.216.34")}}}, jump)
	require.ErrorIs(t, err, ErrOutOfScope)
}

type fakeGuardPusher struct {
	calls int
	last  rtguard.AnonymityProfile
}

func (f *fakeGuardPusher) PushAnonymity(_ context.Context, _ string, profile rtguard.AnonymityProfile, require bool) error {
	f.calls++
	f.last = profile
	if !require {
		return errors.New("must require anonymity")
	}
	return nil
}

type fakeNetworkEnsurer struct {
	calls int
	info  sandbox.NetworkInfo
}

func (f *fakeNetworkEnsurer) EnsureEngagementNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	f.calls++
	return f.info, nil
}

func egressReq(engID string, gateway, l3 bool) egresspolicy.SessionRequest {
	return egresspolicy.SessionRequest{EngagementID: engID, SessionID: "sess-1", Kind: "pivot", Gateway: gateway, L3: l3}
}

func TestSessionEgressPolicyBeforeWorkload(t *testing.T) {
	env := newPartnerEnv(t)
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	profiles := &tor.ProfileService{Store: env.st, Sealer: env.sealer}
	guards := &fakeGuardPusher{}
	network := &fakeNetworkEnsurer{info: sandbox.NetworkInfo{Name: "rt-eng-anon", ProxyURL: "http://rtguard:8080"}}
	endpoint := sandbox.TorEndpoint{SOCKSAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353"}
	policy := &PartnerEgressPolicy{
		Store: env.st, Profiles: profiles, Guards: guards, Network: network,
		Endpoint:    func() (sandbox.TorEndpoint, bool) { return endpoint, true },
		ProxySecret: func(string) string { return "secret" },
	}

	// Internal tool policy: partner allowed only allowlisted with Tor profile.
	require.NoError(t, policy.AllowInternalTool(env.ctx, env.engID, "partner_operation_start", "local"))
	require.NoError(t, policy.AllowInternalTool(env.ctx, env.engID, "session_collect", "proxy"))
	require.ErrorIs(t, policy.AllowInternalTool(env.ctx, env.engID, "web_search", "local"), ErrToolEgressDenied)
	require.ErrorIs(t, policy.AllowInternalTool(env.ctx, env.engID, "exfil_send", "local"), ErrToolEgressDenied)

	// Session egress rejects gateway/L3 before touching network.
	_, err = policy.ApproveSessionEgress(env.ctx, egressReq(env.engID, true, false))
	require.ErrorIs(t, err, ErrTorUnsupportedNetworkMode)
	require.Zero(t, network.calls)

	grant, err := policy.ApproveSessionEgress(env.ctx, egressReq(env.engID, false, false))
	require.NoError(t, err)
	require.True(t, grant.RequireAnonymity)
	require.Equal(t, "rt-eng-anon", grant.NetworkName)
	require.Equal(t, "http://rtguard:8080", grant.ProxyURL)
	require.Equal(t, 1, network.calls)
	require.Equal(t, 1, guards.calls)
	require.Equal(t, endpoint.SOCKSAddr, guards.last.SocksAddr)
	require.NotEmpty(t, guards.last.SocksPassword)

	// Nil network fails closed.
	policy.Network = nil
	_, err = policy.ApproveSessionEgress(env.ctx, egressReq(env.engID, false, false))
	require.ErrorIs(t, err, ErrNetworkEnsurerRequired)
}

func TestLabInternalToolEgressAllowsLocalOnly(t *testing.T) {
	env := newPartnerEnv(t)
	labID := "eng-lab-local-tools"
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: labID, Name: "Lab local tools", Status: domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	policy := &PartnerEgressPolicy{Store: env.st, Profiles: &tor.ProfileService{Store: env.st, Sealer: env.sealer}}
	// Local control-plane internal tools in a lab engagement need no Tor profile.
	require.NoError(t, policy.AllowInternalTool(env.ctx, labID, "labmap_query", "local"))
	require.NoError(t, policy.AllowInternalTool(env.ctx, labID, "list_available_tools", "local"))
	// Internet/research-mode internal tools still fail closed without a Tor profile.
	err := policy.AllowInternalTool(env.ctx, labID, "cve_search", "research")
	require.ErrorIs(t, err, tor.ErrTorProfileRequired)
}

// TestLabSessionEgressBypassesTorButInternetDefaultsOnFailClosed pins the
// operator policy for session egress: Tor is the default for every engagement
// (Environment normalizes to "production"), an explicit local lab engagement
// bypasses Tor and dials direct, and when Tor is the required plane but is not
// ready the session fails closed instead of silently leaking the real IP.
func TestLabSessionEgressBypassesTorButInternetDefaultsOnFailClosed(t *testing.T) {
	env := newPartnerEnv(t)
	guards := &fakeGuardPusher{}
	network := &fakeNetworkEnsurer{info: sandbox.NetworkInfo{Name: "rt-eng-anon", ProxyURL: "http://rtguard:8080"}}
	// Tor endpoint deliberately unavailable: proves the lab path needs no Tor at
	// all, and that a non-lab (production-default) engagement fails closed rather
	// than falling back to a direct connection.
	policy := &PartnerEgressPolicy{
		Store: env.st, Profiles: &tor.ProfileService{Store: env.st, Sealer: env.sealer},
		Guards: guards, Network: network,
		Endpoint:    func() (sandbox.TorEndpoint, bool) { return sandbox.TorEndpoint{}, false },
		ProxySecret: func(string) string { return "secret" },
	}

	// Default (production) engagement: Tor is mandatory. With no Tor profile/
	// endpoint the request fails closed — no direct grant, no anon network pushed.
	_, err := policy.ApproveSessionEgress(env.ctx, egressReq(env.engID, false, false))
	require.ErrorIs(t, err, tor.ErrTorProfileRequired)
	require.Zero(t, network.calls)
	require.Zero(t, guards.calls)

	// Explicit local lab engagement: internal/private, outside the Internet Tor
	// rule. A local session (no L3 segment) gets a direct grant with no anonymity.
	labID := "eng-lab-session"
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: labID, Name: "Lab session", Status: domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	grant, err := policy.ApproveSessionEgress(env.ctx, egressReq(labID, false, false))
	require.NoError(t, err)
	require.False(t, grant.RequireAnonymity)
	require.Empty(t, grant.NetworkName)
	require.Empty(t, grant.ProxyURL)
	require.Zero(t, network.calls)
	require.Zero(t, guards.calls)
}
