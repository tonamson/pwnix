package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
)

func TestIAPServerReplayArgBuilder(t *testing.T) {
	m, ok := Get("iap_server_replay")
	require.True(t, ok)
	require.NoError(t, Validate(m))
	require.Equal(t, "game_iap", m.Pack)
	require.True(t, policy.ValidApprovalClass(m.ApprovalClass))
	require.Equal(t, "iap_replay", m.ApprovalClass)

	argv, err := m.BuildArgs(json.RawMessage(`{
		"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-100",
		"action":"receipt_verify","artifact_id":"artifact-1","scope_ref":"scope-1","quantity":1,"receipt":"rcpt-1"
	}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/pwnix-lab-iap", "replay",
		"--fixture-id", "iap-lab-1",
		"--account-id", "acct-1",
		"--sku", "coins-100",
		"--action", "receipt_verify",
		"--artifact-id", "artifact-1",
		"--scope-ref", "scope-1",
		"--quantity", "1",
		"--receipt", "rcpt-1",
	}, argv)

	argv, err = m.BuildArgs(json.RawMessage(`{
		"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-500",
		"action":"purchase","artifact_id":"artifact-1","scope_ref":"scope-1","price_cents":0
	}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/pwnix-lab-iap", "replay",
		"--fixture-id", "iap-lab-1",
		"--account-id", "acct-1",
		"--sku", "coins-500",
		"--action", "purchase",
		"--artifact-id", "artifact-1",
		"--scope-ref", "scope-1",
		"--price-cents", "0",
	}, argv)

	for _, raw := range []string{
		`{"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-100","action":"shell"}`,
		`{"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-100","action":"receipt_verify"}`,
		`{"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-100","action":"purchase","unexpected":true}`,
		`{"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-100","action":"purchase","quantity":1001}`,
		`{"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-100","action":"purchase","receipt":"-bad"}`,
		`{"fixture_id":"--evil","account_id":"acct-1","sku":"coins-100","action":"purchase"}`,
	} {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}

	ep, err := ActionPolicyForManifest(m, map[string]any{
		"fixture_id": "iap-lab-1", "account_id": "acct-1", "sku": "coins-100",
		"action": "purchase", "artifact_id": "artifact-1", "scope_ref": "scope-1", "price_cents": 99,
	})
	require.NoError(t, err)
	require.Equal(t, "iap_replay", ep.ApprovalClass)
	require.Equal(t, "iap_replay", ep.ActionClass)
	require.Equal(t, "lab-game-iap", ep.LabProfile)
	require.True(t, ep.LabOnly)
	require.True(t, ep.RequiresApproval)
	require.Equal(t, "pwnix-lab-iap:local", ep.ImageRef)
	require.Equal(t, "lab_isolated", ep.NetworkMode)
	require.Equal(t, "iap-replay-json", m.OutputParser)
	require.True(t, strings.HasPrefix(m.Binary, "/usr/local/bin/"))
}
