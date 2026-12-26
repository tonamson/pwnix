package initialaccesstools_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/initialaccesstools"
	"pwnix/internal/policy"
)

func TestInitialAccessTools(t *testing.T) {
	require.Equal(t, "phishing_simulate", initialaccesstools.PhishingToolName)
	require.Equal(t, "remote_access_check", initialaccesstools.RemoteToolName)
	require.Equal(t, "supply_chain_simulate", initialaccesstools.SupplyChainToolName)
	require.Equal(t, []string{"exploit"}, initialaccesstools.Roles)

	// Phishing args: strict schema, credential_capture requires capture+demo.
	ph, err := initialaccesstools.ValidatePhishingArgs(json.RawMessage(`{"target_id":"tgt-1","smtp_service_ref":"svc-smtp","landing_service_ref":"svc-landing","campaign":"link_marker","recipient_ref":"rec-1","max_attempts":3,"timeout_s":60}`))
	require.NoError(t, err)
	a, err := initialaccesstools.DecodePhishingArgs(ph)
	require.NoError(t, err)
	require.Equal(t, 3, a.MaxAttempts)
	require.Equal(t, 60, a.TimeoutS)
	_, err = initialaccesstools.ValidatePhishingArgs(json.RawMessage(`{"target_id":"tgt-1","smtp_service_ref":"svc-smtp","landing_service_ref":"svc-landing","campaign":"link_marker","recipient_ref":"rec-1","recipient":"user@evil.example"}`))
	require.Error(t, err)
	_, err = initialaccesstools.ValidatePhishingArgs(json.RawMessage(`{"target_id":"tgt-1","smtp_service_ref":"svc-smtp","landing_service_ref":"svc-landing","campaign":"credential_capture","recipient_ref":"rec-1"}`))
	require.Error(t, err)
	_, err = initialaccesstools.ValidatePhishingArgs(json.RawMessage(`{"target_id":"tgt-1","smtp_service_ref":"svc-smtp","landing_service_ref":"svc-landing","campaign":"link_marker","recipient_ref":"rec-1","max_attempts":4}`))
	require.Error(t, err)

	// Remote args: curated lists only, rate 1, attempts 1..20.
	rm, err := initialaccesstools.ValidateRemoteArgs(json.RawMessage(`{"target_id":"tgt-1","endpoint_ref":"ep-ssh","action":"ssh","username_list_id":"users-small","password_list_id":"passwords-small","max_attempts":20,"rate_per_second":1}`))
	require.NoError(t, err)
	r, err := initialaccesstools.DecodeRemoteArgs(rm)
	require.NoError(t, err)
	require.Equal(t, 20, r.MaxAttempts)
	for _, raw := range []string{
		`{"target_id":"tgt-1","endpoint_ref":"ep-ssh","action":"ftp","username_list_id":"users-small","password_list_id":"passwords-small"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-ssh","action":"ssh","username_list_id":"custom","password_list_id":"passwords-small"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-ssh","action":"ssh","username_list_id":"users-small","password_list_id":"passwords-small","rate_per_second":2}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-ssh","action":"ssh","username_list_id":"users-small","password_list_id":"passwords-small","max_attempts":21}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-ssh","action":"ssh","username_list_id":"users-small","password_list_id":"passwords-small","password":"raw"}`,
	} {
		_, err := initialaccesstools.ValidateRemoteArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}

	// Supply-chain args: resolve/download/verify only; no publish.
	sc, err := initialaccesstools.ValidateSupplyChainArgs(json.RawMessage(`{"target_id":"tgt-1","registry_service_ref":"svc-reg","package_ref":"pkg-1","version_ref":"1.2.3","action":"verify"}`))
	require.NoError(t, err)
	s, err := initialaccesstools.DecodeSupplyChainArgs(sc)
	require.NoError(t, err)
	require.Equal(t, "verify", s.Action)
	_, err = initialaccesstools.ValidateSupplyChainArgs(json.RawMessage(`{"target_id":"tgt-1","registry_service_ref":"svc-reg","package_ref":"pkg-1","version_ref":"1.2.3","action":"publish"}`))
	require.Error(t, err)
	_, err = initialaccesstools.ValidateSupplyChainArgs(json.RawMessage(`{"target_id":"tgt-1","registry_service_ref":"svc-reg","package_ref":"pkg-1","version_ref":"1.2.3","action":"verify","package":"evil"}`))
	require.Error(t, err)

	// Policy meta for all three tools.
	for name, metaFn := range map[string]func(json.RawMessage) (policy.ToolMeta, error){
		"phishing_simulate":     initialaccesstools.PhishingPolicyMeta,
		"remote_access_check":   initialaccesstools.RemotePolicyMeta,
		"supply_chain_simulate": initialaccesstools.SupplyChainPolicyMeta,
	} {
		meta, err := metaFn(nil)
		require.NoError(t, err)
		require.Equal(t, name, meta.Name)
		require.Equal(t, policy.PackInitialAccess, meta.Pack)
		require.Equal(t, policy.ClassInitialAccess, meta.Class)
		require.Equal(t, "high", meta.Risk)
		require.Equal(t, "local", meta.NetworkMode)
		require.Equal(t, policy.ApprovalClassInitialAccess, meta.ApprovalClass)
		require.True(t, meta.RequiresApproval)
		require.False(t, meta.LabOnly)
		require.Empty(t, meta.LabProfile)
	}

	// Sanitize requires active engagement.
	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	_, err = initialaccesstools.SanitizePhishingArgs(ph, eng, nil, nil)
	require.NoError(t, err)
	_, err = initialaccesstools.SanitizePhishingArgs(ph, domain.Engagement{}, nil, nil)
	require.Error(t, err)
	_, err = initialaccesstools.SanitizeRemoteArgs(rm, eng, nil, nil)
	require.NoError(t, err)
	_, err = initialaccesstools.SanitizeSupplyChainArgs(sc, eng, nil, nil)
	require.NoError(t, err)

	// Executor fails closed without service.
	_, err = (&initialaccesstools.Executor{}).ExecutePhishing(context.Background(), initialaccesstools.ToolRequest{EngagementID: "eng-1", Args: ph})
	require.Error(t, err)
	_, err = (&initialaccesstools.Executor{}).ExecuteRemote(context.Background(), initialaccesstools.ToolRequest{EngagementID: "eng-1", Args: rm})
	require.Error(t, err)
	_, err = (&initialaccesstools.Executor{}).ExecuteSupplyChain(context.Background(), initialaccesstools.ToolRequest{EngagementID: "eng-1", Args: sc})
	require.Error(t, err)
}
