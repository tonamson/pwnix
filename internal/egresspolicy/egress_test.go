package egresspolicy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakePolicies struct{}

func (fakePolicies) AllowInternalTool(context.Context, string, string, string) error { return nil }
func (fakePolicies) ApproveSessionEgress(context.Context, SessionRequest) (SessionGrant, error) {
	return SessionGrant{RequireAnonymity: true, NetworkName: "rt-eng", ProxyURL: "http://rtguard:8080"}, nil
}

func TestEgressPolicyContracts(t *testing.T) {
	var internal InternalToolPolicy = fakePolicies{}
	require.NoError(t, internal.AllowInternalTool(context.Background(), "eng", "partner_operation_start", "local"))
	var session SessionPolicy = fakePolicies{}
	grant, err := session.ApproveSessionEgress(context.Background(), SessionRequest{EngagementID: "eng", SessionID: "s1", Kind: "pivot"})
	require.NoError(t, err)
	require.True(t, grant.RequireAnonymity)
	require.Equal(t, "rt-eng", grant.NetworkName)
}
