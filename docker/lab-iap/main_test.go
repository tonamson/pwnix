package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/iaplab"
	"pwnix/internal/platform"
	"pwnix/internal/toolexec"
)

func TestReplayCLIReplaysEndpointAndPersistsReadableEvidence(t *testing.T) {
	ctx := context.Background()
	t.Setenv("PWNIX_IAP_ENDPOINT", "")
	t.Setenv("PWNIX_V4_IAP_URL", "")
	t.Setenv("PWNIX_IAP_DATA_DIR", "")
	t.Setenv("PWNIX_IAP_PROVISION_LAB_DEFAULTS", "")
	t.Setenv("PWNIX_IAP_APPROVAL_ID", "")
	t.Setenv("PWNIX_IAP_SCOPE_REF", "")
	t.Setenv("PWNIX_IAP_ARTIFACT_ID", "")
	server, err := iaplab.NewFixture(ctx, iaplab.Config{PaymentMode: iaplab.PaymentModeVulnerable})
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Close()) }()

	dir := filepath.Join(t.TempDir(), "cli-evidence")
	var out bytes.Buffer
	err = runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100",
		"--action", "receipt_verify", "--receipt", "rcpt-1",
		"--endpoint", server.URL(), "--data-dir", dir, "--provision-lab-defaults",
		"--engagement-id", "eng-cli-test",
	}, &out)
	require.NoError(t, err)
	require.NoError(t, toolexec.ValidateIAPReplayOutput(out.Bytes()))
	var proof map[string]any
	require.NoError(t, json.Unmarshal(out.Bytes(), &proof))
	require.Equal(t, server.ID, proof["fixture_id"])
	require.Equal(t, "receipt_verify", proof["action"])
	require.NotEmpty(t, proof["sha256"])
	require.NotEmpty(t, proof["order_id"])
	require.NotEmpty(t, proof["receipt_id"])
	require.NotContains(t, out.String(), `"receipt":"rcpt-1"`)
	rawIDs, ok := proof["evidence_ids"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, rawIDs)

	// Evidence survives after the CLI command returns and is retrievable from
	// the persistent platform evidence store directory.
	reopened, closeReopened, err := iaplab.OpenPersistentEvidenceStore(ctx, dir, "eng-cli-test")
	require.NoError(t, err)
	defer func() { require.NoError(t, closeReopened()) }()
	for _, rawID := range rawIDs {
		id, ok := rawID.(string)
		require.True(t, ok)
		rc, ev, err := reopened.OpenRaw(ctx, id, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.NotEmpty(t, raw)
		require.Equal(t, "eng-cli-test", ev.EngagementID)
	}
	require.FileExists(t, filepath.Join(dir, "master.key"))
	require.FileExists(t, filepath.Join(dir, "evidence.db"))

	// Purchase without --price-cents resolves the catalog unit price via the
	// replay service instead of sending a fake zero-price tamper input.
	out.Reset()
	err = runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-2", "--sku", "no-ads",
		"--action", "purchase", "--endpoint", server.URL(), "--data-dir", dir,
		"--provision-lab-defaults", "--engagement-id", "eng-cli-test",
	}, &out)
	require.NoError(t, err)
	require.NoError(t, toolexec.ValidateIAPReplayOutput(out.Bytes()))
}

func TestReplayCLIRequiresExplicitBindingUnlessLabDefaults(t *testing.T) {
	ctx := context.Background()
	t.Setenv("PWNIX_IAP_ENDPOINT", "")
	t.Setenv("PWNIX_V4_IAP_URL", "")
	t.Setenv("PWNIX_IAP_DATA_DIR", "")
	t.Setenv("PWNIX_IAP_PROVISION_LAB_DEFAULTS", "")
	t.Setenv("PWNIX_IAP_APPROVAL_ID", "")
	t.Setenv("PWNIX_IAP_SCOPE_REF", "")
	t.Setenv("PWNIX_IAP_ARTIFACT_ID", "")
	server, err := iaplab.NewFixture(ctx, iaplab.Config{PaymentMode: iaplab.PaymentModeVulnerable})
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Close()) }()

	dir := filepath.Join(t.TempDir(), "preprovisioned")
	evStore, closeEv, err := iaplab.OpenPersistentEvidenceStore(ctx, dir, "eng-cli-prepared")
	require.NoError(t, err)
	binding, err := iaplab.ProvisionEvidenceBinding(ctx, evStore.Records, "eng-cli-prepared", server.ID, "", "", "")
	require.NoError(t, err)
	require.NoError(t, iaplab.ProvisionIAPFixtureCapability(ctx, evStore.Records, server.ID))
	require.NoError(t, closeEv())

	// Without --provision-lab-defaults, the CLI must fail closed instead of
	// auto-provisioning a real approval/capability binding.
	var out bytes.Buffer
	err = runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100",
		"--action", "receipt_verify", "--receipt", "rcpt-1",
		"--endpoint", server.URL(), "--data-dir", dir, "--engagement-id", "eng-cli-prepared",
	}, &out)
	require.Error(t, err)
	require.Contains(t, err.Error(), "approval-id")

	// Explicit pre-provisioned ids work against the same persistent store.
	err = runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100",
		"--action", "receipt_verify", "--receipt", "rcpt-1",
		"--endpoint", server.URL(), "--data-dir", dir, "--engagement-id", "eng-cli-prepared",
		"--artifact-id", binding.ArtifactID, "--scope-ref", binding.ScopeRef, "--approval-id", binding.ApprovalID,
	}, &out)
	require.NoError(t, err)
	require.NoError(t, toolexec.ValidateIAPReplayOutput(out.Bytes()))

	// Missing approval id against a pre-provisioned store fails with the
	// canonical approval gate instead of silently minting an approval.
	out.Reset()
	err = runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100",
		"--action", "receipt_verify", "--receipt", "rcpt-1",
		"--endpoint", server.URL(), "--data-dir", dir, "--engagement-id", "eng-cli-prepared",
		"--artifact-id", binding.ArtifactID, "--scope-ref", binding.ScopeRef, "--approval-id", "apr-missing",
	}, &out)
	require.Error(t, err)
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), err)

	// No endpoint / no data-dir / ephemeral local fallback are rejected.
	require.Error(t, runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100", "--action", "receipt_verify", "--receipt", "rcpt-1",
		"--data-dir", t.TempDir(),
	}, &out))
	require.Error(t, runReplayCLI(ctx, []string{
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100", "--action", "receipt_verify", "--receipt", "rcpt-1",
		"--endpoint", server.URL(), "--provision-lab-defaults",
	}, &out))
}

func TestReplayCLIProofOnlyEmitsBindingForHostEvidenceCapture(t *testing.T) {
	ctx := context.Background()
	t.Setenv("PWNIX_IAP_ENDPOINT", "")
	t.Setenv("PWNIX_V4_IAP_URL", "")
	t.Setenv("PWNIX_IAP_DATA_DIR", "")
	t.Setenv("PWNIX_IAP_PROVISION_LAB_DEFAULTS", "")
	t.Setenv("PWNIX_IAP_APPROVAL_ID", "")
	t.Setenv("PWNIX_IAP_SCOPE_REF", "")
	t.Setenv("PWNIX_IAP_ARTIFACT_ID", "")
	server, err := iaplab.NewFixture(ctx, iaplab.Config{PaymentMode: iaplab.PaymentModeVulnerable})
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Close()) }()

	var out bytes.Buffer
	err = runReplayCLI(ctx, []string{
		"--proof-only",
		"--fixture-id", server.ID, "--account-id", "acct-1", "--sku", "coins-100",
		"--action", "receipt_verify", "--receipt", "rcpt-1",
		"--endpoint", server.URL(),
		"--artifact-id", "app-iap-fixture", "--scope-ref", "scope-iap-fixture",
		"--approval-id", "apr-iap-fixture",
	}, &out)
	require.NoError(t, err)
	var proof map[string]any
	require.NoError(t, json.Unmarshal(out.Bytes(), &proof))
	require.Equal(t, "app-iap-fixture", proof["artifact_id"])
	require.Equal(t, "scope-iap-fixture", proof["scope_ref"])
	require.Equal(t, "apr-iap-fixture", proof["approval_id"])
	require.NotEmpty(t, proof["sha256"])
	require.NotEmpty(t, proof["order_id"])
	require.NotEmpty(t, proof["receipt_id"])
	require.NotNil(t, proof["before"])
	require.NotNil(t, proof["after"])
	ids, ok := proof["evidence_ids"].([]any)
	require.True(t, ok)
	require.Empty(t, ids, "proof-only CLI defers Task 5 evidence capture to the host executor")
}
