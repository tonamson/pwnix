package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/iaplab"
	"pwnix/internal/toolexec"
)

func TestReplayCLIExecutesProofAndMatchesParser(t *testing.T) {
	ctx := context.Background()
	server, err := iaplab.NewFixture(ctx, iaplab.Config{PaymentMode: iaplab.PaymentModeVulnerable})
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Close()) }()
	t.Setenv("PWNIX_IAP_DATA_DIR", t.TempDir())

	var out bytes.Buffer
	err = runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100",
		"--action", "receipt_verify", "--receipt", "rcpt-1", "--endpoint", server.URL(),
	}, &out)
	require.NoError(t, err)
	require.NoError(t, toolexec.ValidateIAPReplayOutput(out.Bytes()))
	var proof map[string]any
	require.NoError(t, json.Unmarshal(out.Bytes(), &proof))
	require.Equal(t, server.ID, proof["fixture_id"])
	require.Equal(t, "receipt_verify", proof["action"])
	require.NotEmpty(t, proof["sha256"])
	require.NotEmpty(t, proof["evidence_ids"])
	require.NotEmpty(t, proof["order_id"])
	require.NotEmpty(t, proof["receipt_id"])
	require.NotContains(t, out.String(), `"receipt":"rcpt-1"`)

	// Purchase without --price-cents resolves the catalog unit price via the
	// replay CLI instead of sending a fake zero-price tamper input.
	out.Reset()
	err = runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-2", "--sku", "no-ads",
		"--action", "purchase", "--endpoint", server.URL(),
	}, &out)
	require.NoError(t, err)
	require.NoError(t, toolexec.ValidateIAPReplayOutput(out.Bytes()))

	// Local fallback mode (no --endpoint / env) also executes a real proof.
	t.Setenv("PWNIX_IAP_ENDPOINT", "")
	t.Setenv("PWNIX_V4_IAP_URL", "")
	out.Reset()
	err = runReplayCLI(ctx, []string{
		"--fixture-id", "iap-cli-local", "--account-id", "acct-1", "--sku", "coins-100",
		"--action", "receipt_verify", "--receipt", "rcpt-1",
	}, &out)
	require.NoError(t, err)
	require.NoError(t, toolexec.ValidateIAPReplayOutput(out.Bytes()))
	require.Contains(t, out.String(), `"fixture_id":"iap-cli-local"`)
}
