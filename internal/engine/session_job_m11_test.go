package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/egresspolicy"
)

type fakeSessionEgress struct {
	calls int
	req   egresspolicy.SessionRequest
	grant egresspolicy.SessionGrant
	err   error
}

func (f *fakeSessionEgress) ApproveSessionEgress(_ context.Context, req egresspolicy.SessionRequest) (egresspolicy.SessionGrant, error) {
	f.calls++
	f.req = req
	return f.grant, f.err
}

func TestSessionEgressPolicyBeforeWorkload(t *testing.T) {
	env := newSessionTestEnv(t, `{"max_sessions":10,"max_vms":4}`)
	egress := &fakeSessionEgress{grant: egresspolicy.SessionGrant{
		RequireAnonymity: true,
		NetworkName:      "rt-eng-anon",
		ProxyURL:         "http://rtguard:8080",
	}}
	env.eng.SessionEgress = egress
	// Seed a non-L3 session (empty segment id).
	meta := `{"env":{"FOO":"bar","NO_PROXY":"*"},"cmd":["sleep","60"]}`
	require.NoError(t, env.st.CreateSession(env.ctx, domain.Session{
		ID: "sess-anon", EngagementID: env.engagementID,
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindPivot,
		Status: domain.SessionStatusCreating, ImageRef: "alpine:3.22",
		MetadataJSON: meta, CleanupSpecJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-anon"}))
	require.Equal(t, 1, egress.calls)
	require.Equal(t, "pivot", egress.req.Kind)
	creates := env.rt.snapshotCreates()
	require.Len(t, creates, 1)
	spec := creates[0]
	require.Equal(t, []string{"127.0.0.1"}, spec.DNS)
	require.Len(t, spec.Networks, 1)
	require.Equal(t, "rt-eng-anon", spec.Networks[0].SegmentID)
	require.Equal(t, "http://rtguard:8080", spec.Envs["HTTP_PROXY"])
	require.Equal(t, "http://rtguard:8080", spec.Envs["HTTPS_PROXY"])
	require.Equal(t, "http://rtguard:8080", spec.Envs["ALL_PROXY"])
	require.NotContains(t, spec.Envs, "NO_PROXY")
	require.Equal(t, "bar", spec.Envs["FOO"])

	// Policy denial fails closed before workload creation.
	env2 := newSessionTestEnv(t, `{}`)
	env2.eng.SessionEgress = &fakeSessionEgress{err: errors.New("egress denied")}
	require.NoError(t, env2.st.CreateSession(env2.ctx, domain.Session{
		ID: "sess-deny", EngagementID: env2.engagementID, Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindPivot, Status: domain.SessionStatusCreating, ImageRef: "alpine:3.22",
		MetadataJSON: "{}", CleanupSpecJSON: "{}", CreatedAt: env2.now, UpdatedAt: env2.now,
	}))
	err := env2.eng.ExecuteSessionOp(env2.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-deny"})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "denied")
	require.Empty(t, env2.rt.snapshotCreates())
}
