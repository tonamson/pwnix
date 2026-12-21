package campaign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

var _ impactproof.CoverageSink = (*CryptoSink)(nil)

func seedCryptoProofRun(t *testing.T, st *store.Store, engagementID string, network impactproof.Network, status domain.CryptoProofStatus) domain.CryptoProofRun {
	t.Helper()
	now := coverageTestNow
	proof := domain.CryptoProofRun{
		ID:           "proof-" + string(status) + "-" + string(network) + "-" + engagementID,
		EngagementID: engagementID,
		Kind:         domain.ProofLabSweep,
		Status:       status,
		Chain:        domain.ChainEVM,
		Network:      domain.Network(network),
		SourceKind:   domain.SourceConfig,
		SourceRef:    "config/app.env",
		CreatedBy:    "operator",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	sum := sha256.Sum256([]byte(proof.ID))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	switch status {
	case domain.ProofApproved, domain.ProofExecuting, domain.ProofBroadcast:
		proof.IntentHash = hash
		proof.PlanHash = hash
	case domain.ProofVerified:
		proof.IntentHash = hash
		proof.PlanHash = hash
		proof.VerifierStatus = "independent_rpc"
		if proof.WalletAddress == "" {
			proof.WalletAddress = "0x4c0883a69102937d6231471b5dbb6204fe512961"
		}
	case domain.ProofSkipped:
		proof.VerifierStatus = "independent_rpc"
		proof.SkipReason = "no_sweepable_assets"
	}
	if domain.Network(network) == domain.NetworkMainnet &&
		(status == domain.ProofApproved || status == domain.ProofExecuting || status == domain.ProofBroadcast || status == domain.ProofVerified) {
		proof.DestinationAddress = "0x00000000000000000000000000000000000000aa"
		proof.LabProofRunID = "lab-proof-1"
		proof.ApprovedBy = "operator"
	}
	require.NoError(t, st.CreateCryptoProofRun(context.Background(), proof))
	return proof
}

func newCampaignSink(t *testing.T) (*CryptoSink, *store.Store, domain.Engagement) {
	t.Helper()
	cs, st := newCoverageService(t)
	eng := seedCampaignEngagement(t, st)
	sink := NewCryptoSink(st, cs, nil)
	return sink, st, eng
}

func goalCoverageItem(t *testing.T, st *store.Store, engagementID, goal string) *domain.CampaignCoverageItem {
	t.Helper()
	item, err := st.GetCampaignCoverageItemByDedupe(context.Background(), engagementID, domain.CoverageImpactGoal, goal)
	require.NoError(t, err)
	return item
}

func captureCampaignBalanceEvidence(t *testing.T, st *store.Store, engagementID string) domain.EvidenceCapture {
	t.Helper()
	nowFn := func() time.Time { return coverageTestNow }
	dir := t.TempDir()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x62}, 32))
	require.NoError(t, err)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	red := vault.NewRedactor()
	reg := evidence.NewRegistry(st, red)
	reg.Artifacts = artStore
	reg.Sealer = sealer
	reg.Now = nowFn
	svc := &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: red, Registry: reg, Now: nowFn,
	}
	capRow, err := svc.Capture(context.Background(), evidence.CaptureRequest{
		EngagementID: engagementID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindWalletBalance, Format: "json", Chain: "evm",
		Address: "0x4c0883a69102937d6231471b5dbb6204fe512961",
		Source:  "cryptoproof.verifier", SourceRef: "plan/zero_balance",
		Data:                   []byte(`{"native_atomic":"0","tokens":[],"block_height":"100"}`),
		ProvenanceJSON:         json.RawMessage(`{"zero_balance":true}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "crypto_verifier",
	})
	require.NoError(t, err)
	return capRow
}

func TestCoverageSinkVerifiedOnlyFromVerifier(t *testing.T) {
	ctx := context.Background()
	cs, st, eng := newCampaignSink(t)
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	require.NoError(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID, CaptureID: "cap-1",
		Format: "evm_private_key", Address: "0x4c0883a69102937d6231471b5dbb6204fe512961",
	}))
	item := goalCoverageItem(t, st, eng.ID, ImpactSecretPrivateKeyFlagExfil)
	require.Equal(t, domain.CoverageVerified, item.Status)
	require.Equal(t, "verifier", item.Source)
	require.Contains(t, item.EvidenceRefsJSON, "cap-1")

	require.NoError(t, cs.RecordSkip(ctx, impactproof.SkipEvidence{
		EngagementID: eng.ID, Goal: ImpactCryptoWalletCompromiseSweep,
		Reason: "capability_unavailable:rpc_not_configured",
	}))
	item = goalCoverageItem(t, st, eng.ID, ImpactCryptoWalletCompromiseSweep)
	require.Equal(t, domain.CoverageSkipped, item.Status)
	require.Equal(t, string(domain.SkipCapabilityUnavailable), item.Reason)

	// A failed proof never verifies, even if evidence looks valid.
	engFailed := seedCampaignEngagementID(t, st, "eng-cov-failed")
	failed := seedCryptoProofRun(t, st, engFailed.ID, impactproof.NetworkLabLocal, domain.ProofFailed)
	require.NoError(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: engFailed.ID, ProofRunID: failed.ID, CaptureID: "cap-failed",
		Format: "evm_private_key", Address: "0x4c0883a69102937d6231471b5dbb6204fe512961",
	}))
	failedItem, err := st.GetCampaignCoverageItemByDedupe(ctx, engFailed.ID, domain.CoverageImpactGoal, ImpactSecretPrivateKeyFlagExfil)
	require.NoError(t, err)
	require.NotEqual(t, domain.CoverageVerified, failedItem.Status, "failed key proof must not verify")

	// A verified proof with a decode_only/empty verifier mode is not trusted.
	eng2 := seedCampaignEngagementID(t, st, "eng-cov-untrusted")
	untrusted := seedCryptoProofRun(t, st, eng2.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	pRow, err := st.GetCryptoProofRun(ctx, untrusted.ID)
	require.NoError(t, err)
	pRow.VerifierStatus = "decode_only"
	pRow.UpdatedAt = coverageTestNow.Add(time.Second)
	require.NoError(t, st.UpdateCryptoProofRun(ctx, *pRow))
	require.NoError(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: eng2.ID, ProofRunID: untrusted.ID, CaptureID: "cap-untrusted",
		Format: "evm_private_key", Address: "0xabc",
	}))
	item2 := goalCoverageItem(t, st, eng2.ID, ImpactSecretPrivateKeyFlagExfil)
	require.NotEqual(t, domain.CoverageVerified, item2.Status)

	// Non-verifier/missing proof run fails closed.
	require.Error(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: eng.ID, ProofRunID: "missing-proof", CaptureID: "cap-x",
		Format: "evm_private_key", Address: "0xabc",
	}))
	require.Error(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID, CaptureID: "", Format: "",
	}))
}

func TestCryptoCoverageSinkGoalMappingsAndDedupe(t *testing.T) {
	ctx := context.Background()
	cs, st, eng := newCampaignSink(t)
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)

	require.NoError(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID, CaptureID: "cap-key-1",
		Format: "evm_private_key", Chain: "evm", Network: "lab_local",
		Address:      "0x4c0883a69102937d6231471b5dbb6204fe512961",
		EvidenceRefs: []string{"cap-key-1", "artifact-1"}, FindingIDs: []string{"find-1"},
	}))
	first := goalCoverageItem(t, st, eng.ID, ImpactSecretPrivateKeyFlagExfil)
	require.Equal(t, domain.CoverageVerified, first.Status)
	require.Contains(t, first.EvidenceRefsJSON, "cap-key-1")
	require.Contains(t, first.EvidenceRefsJSON, "artifact-1")
	require.Contains(t, first.FindingIDsJSON, "find-1")

	// Duplicate recording refreshes the same deduped item.
	require.NoError(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID, CaptureID: "cap-key-1",
		Format: "evm_private_key", Chain: "evm", Network: "lab_local",
		Address:      "0x4c0883a69102937d6231471b5dbb6204fe512961",
		EvidenceRefs: []string{"cap-key-1", "artifact-1"}, FindingIDs: []string{"find-1"},
	}))
	second := goalCoverageItem(t, st, eng.ID, ImpactSecretPrivateKeyFlagExfil)
	require.Equal(t, first.ID, second.ID)
	items, err := st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, items, 1)

	// Sweep verified from proof verified + verifier evidence refs.
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		AssetKind: "native", Status: "verified", Verified: true,
		TransferIDs: []string{"tr-1"}, TxHashes: []string{"0xtx1"},
		EvidenceRefs: []string{"cap-tx-1"},
	}))
	sweep := goalCoverageItem(t, st, eng.ID, ImpactCryptoWalletCompromiseSweep)
	require.Equal(t, domain.CoverageVerified, sweep.Status)
	require.Contains(t, sweep.EvidenceRefsJSON, "cap-tx-1")

	// Fixed skip reasons map to V3 skip reason enum values.
	skipCases := []struct {
		goal        string
		engagement  string
		reason      string
		wantEnum    domain.CoverageSkipReason
		wantDetail  string
		freshGoalID string
	}{
		{ImpactSecretPrivateKeyFlagExfil, eng.ID, "capability_unavailable:rea_provider_unavailable", domain.SkipCapabilityUnavailable, "rea_provider_unavailable", ""},
		{ImpactSecretPrivateKeyFlagExfil, eng.ID, "skipped:chain_unsupported", domain.SkipCapabilityUnavailable, "chain_unsupported", ""},
		{ImpactSecretPrivateKeyFlagExfil, eng.ID, "out_of_scope", domain.SkipOutOfScope, "out_of_scope", ""},
		{ImpactSecretPrivateKeyFlagExfil, eng.ID, "policy_denied", domain.SkipPolicyDenied, "policy_denied", ""},
		{ImpactSecretPrivateKeyFlagExfil, eng.ID, "cap_blocked", domain.SkipCapBlocked, "cap_blocked", ""},
		{ImpactSecretPrivateKeyFlagExfil, eng.ID, "owner_waived", domain.SkipOwnerWaived, "owner_waived", ""},
	}
	for i, tc := range skipCases {
		freshEng := seedCampaignEngagementID(t, st, "eng-cov-skip-"+string(rune('a'+i)))
		require.NoError(t, cs.RecordSkip(ctx, impactproof.SkipEvidence{
			EngagementID: freshEng.ID, Goal: tc.goal,
			Reason: tc.reason, Capability: "rpc", EvidenceRefs: []string{"cap-skip"},
		}))
		it := goalCoverageItem(t, st, freshEng.ID, tc.goal)
		require.Equal(t, domain.CoverageSkipped, it.Status, tc.reason)
		require.Equal(t, string(tc.wantEnum), it.Reason, tc.reason)
		require.Contains(t, it.EvidenceRefsJSON, "cap-skip")
	}
	// The full skip detail is retained in the redacted audit event.
	evs := coverageEventsByKind(t, st, "campaign_coverage_updated")
	var sawDetail bool
	for _, ev := range evs {
		if strings.Contains(ev.PayloadJSON, "capability_unavailable:rea_provider_unavailable") {
			sawDetail = true
		}
	}
	require.True(t, sawDetail)

	// Unknown crypto goal fails closed and creates no item.
	require.Error(t, cs.RecordSkip(ctx, impactproof.SkipEvidence{
		EngagementID: eng.ID, Goal: "not_a_crypto_goal", Reason: "capability_unavailable:x",
	}))
	require.Error(t, cs.RecordSkip(ctx, impactproof.SkipEvidence{
		EngagementID: eng.ID, Goal: ImpactSecretPrivateKeyFlagExfil, Reason: "totally_unknown_reason",
	}))
	// Missing engagement fails closed.
	require.Error(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{ProofRunID: proof.ID, CaptureID: "cap-x"}))
}

func TestZeroBalanceNotVulnerable(t *testing.T) {
	ctx := context.Background()
	cs, st, eng := newCampaignSink(t)
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofSkipped)
	capRow := captureCampaignBalanceEvidence(t, st, eng.ID)
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "not_vulnerable", ZeroBalance: true, Reason: "no_sweepable_assets",
		EvidenceRefs: []string{capRow.ID},
	}))
	item := goalCoverageItem(t, st, eng.ID, ImpactCryptoWalletCompromiseSweep)
	require.Equal(t, domain.CoverageNotVulnerable, item.Status)
	require.Equal(t, "no_sweepable_assets", item.Reason)
	require.Equal(t, "verifier", item.Source)
	require.Contains(t, item.EvidenceRefsJSON, capRow.ID)

	// Executor.Verify reports the truthful non-success as status skipped with
	// reason no_sweepable_assets; with balance evidence it maps to
	// not_vulnerable rather than a capability skip.
	engSkipped := seedCampaignEngagementID(t, st, "eng-cov-zero-skipped")
	proofSkipped := seedCryptoProofRun(t, st, engSkipped.ID, impactproof.NetworkLabLocal, domain.ProofSkipped)
	capSkipped := captureCampaignBalanceEvidence(t, st, engSkipped.ID)
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: engSkipped.ID, ProofRunID: proofSkipped.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "skipped", ZeroBalance: true, Reason: "no_sweepable_assets",
		EvidenceRefs: []string{capSkipped.ID},
	}))
	skippedItem := goalCoverageItem(t, st, engSkipped.ID, ImpactCryptoWalletCompromiseSweep)
	require.Equal(t, domain.CoverageNotVulnerable, skippedItem.Status)
	require.Equal(t, "no_sweepable_assets", skippedItem.Reason)
	require.Contains(t, skippedItem.EvidenceRefsJSON, capSkipped.ID)

	// Zero balance without balance evidence must never become not_vulnerable.
	eng2 := seedCampaignEngagementID(t, st, "eng-cov-zero-noev")
	require.Error(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: eng2.ID, ProofRunID: proof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "not_vulnerable", ZeroBalance: true, Reason: "no_sweepable_assets",
	}))
	_, err := st.GetCampaignCoverageItemByDedupe(ctx, eng2.ID, domain.CoverageImpactGoal, ImpactCryptoWalletCompromiseSweep)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Untrusted proof status/mode is rejected even with valid evidence.
	engUntrusted := seedCampaignEngagementID(t, st, "eng-cov-zero-untrusted")
	untrustedProof := seedCryptoProofRun(t, st, engUntrusted.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	capUntrusted := captureCampaignBalanceEvidence(t, st, engUntrusted.ID)
	require.Error(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: engUntrusted.ID, ProofRunID: untrustedProof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "not_vulnerable", ZeroBalance: true, Reason: "no_sweepable_assets",
		EvidenceRefs: []string{capUntrusted.ID},
	}))
	_, err = st.GetCampaignCoverageItemByDedupe(ctx, engUntrusted.ID, domain.CoverageImpactGoal, ImpactCryptoWalletCompromiseSweep)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Fake/non-existent evidence refs are rejected.
	engFake := seedCampaignEngagementID(t, st, "eng-cov-zero-fake-ev")
	fakeProof := seedCryptoProofRun(t, st, engFake.ID, impactproof.NetworkLabLocal, domain.ProofSkipped)
	require.Error(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: engFake.ID, ProofRunID: fakeProof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "not_vulnerable", ZeroBalance: true, Reason: "no_sweepable_assets",
		EvidenceRefs: []string{"fake-cap-ref"},
	}))
	_, err = st.GetCampaignCoverageItemByDedupe(ctx, engFake.ID, domain.CoverageImpactGoal, ImpactCryptoWalletCompromiseSweep)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Explicit failure status with ZeroBalance must never become not_vulnerable.
	engFailedZero := seedCampaignEngagementID(t, st, "eng-cov-zero-failed")
	failedZeroProof := seedCryptoProofRun(t, st, engFailedZero.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	capFailedZero := captureCampaignBalanceEvidence(t, st, engFailedZero.ID)
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: engFailedZero.ID, ProofRunID: failedZeroProof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "failed", ZeroBalance: true, Reason: "no_sweepable_assets",
		EvidenceRefs: []string{capFailedZero.ID},
	}))
	failedZeroItem := goalCoverageItem(t, st, engFailedZero.ID, ImpactCryptoWalletCompromiseSweep)
	require.Equal(t, domain.CoverageBlocked, failedZeroItem.Status)
	require.NotEqual(t, domain.CoverageNotVulnerable, failedZeroItem.Status)

	// Existing verified item is never downgraded to not_vulnerable.
	engVerified := seedCampaignEngagementID(t, st, "eng-cov-zero-verified-preserve")
	verifiedProof := seedCryptoProofRun(t, st, engVerified.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: engVerified.ID, ProofRunID: verifiedProof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "verified", Verified: true, EvidenceRefs: []string{"cap-tx-verified"},
	}))
	zeroProof := seedCryptoProofRun(t, st, engVerified.ID, impactproof.NetworkLabLocal, domain.ProofSkipped)
	capVerified := captureCampaignBalanceEvidence(t, st, engVerified.ID)
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: engVerified.ID, ProofRunID: zeroProof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "not_vulnerable", ZeroBalance: true, Reason: "no_sweepable_assets",
		EvidenceRefs: []string{capVerified.ID},
	}))
	preserved := goalCoverageItem(t, st, engVerified.ID, ImpactCryptoWalletCompromiseSweep)
	require.Equal(t, domain.CoverageVerified, preserved.Status)
}

func TestSkipReasonInjectionRejected(t *testing.T) {
	ctx := context.Background()
	cs, st, eng := newCampaignSink(t)
	rawKey := "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	addr := "0x4c0883a69102937d6231471b5dbb6204fe512961"
	for _, bad := range []string{
		"capability_unavailable:" + rawKey,
		"skipped:" + rawKey,
		"capability_unavailable:" + addr,
		"skipped:" + addr,
		"capability_unavailable:" + rawKey + " trailing",
		"capability_unavailable:unknown_code_with_key_" + rawKey,
	} {
		err := cs.RecordSkip(ctx, impactproof.SkipEvidence{
			EngagementID: eng.ID, Goal: ImpactCryptoWalletCompromiseSweep,
			Capability: "rpc", Reason: bad,
		})
		require.Error(t, err, bad)
		require.NotContains(t, err.Error(), rawKey)
		require.NotContains(t, err.Error(), addr)
	}
	items, err := st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, items)
	evs := coverageEventsByKind(t, st, "campaign_coverage_updated")
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, rawKey)
		require.NotContains(t, ev.PayloadJSON, addr)
	}

	// Valid allowlisted skip reason persists only the fixed safe detail.
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	require.NoError(t, cs.RecordSkip(ctx, impactproof.SkipEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID,
		Goal:       ImpactCryptoWalletCompromiseSweep,
		Capability: "rpc_" + rawKey,
		Reason:     "capability_unavailable:rpc_not_configured",
	}))
	item := goalCoverageItem(t, st, eng.ID, ImpactCryptoWalletCompromiseSweep)
	require.Equal(t, domain.CoverageSkipped, item.Status)
	require.Equal(t, string(domain.SkipCapabilityUnavailable), item.Reason)
	require.Contains(t, item.MetadataJSON, "capability_unavailable:rpc_not_configured")
	require.NotContains(t, item.MetadataJSON, rawKey)
	require.NotContains(t, item.MetadataJSON, addr)
	for _, ev := range coverageEventsByKind(t, st, "campaign_coverage_updated") {
		require.NotContains(t, ev.PayloadJSON, rawKey)
		require.NotContains(t, ev.PayloadJSON, addr)
	}
}

func TestSweepNotVerifiedOnVerifierFailure(t *testing.T) {
	ctx := context.Background()
	cs, st, eng := newCampaignSink(t)
	// Even a proof row marked verified must not let an explicit verifier
	// failure mark the sweep verified.
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "failed", Verified: false, Reason: "verifier_executor_disagreement",
		EvidenceRefs: []string{"cap-fail-1"},
	}))
	item := goalCoverageItem(t, st, eng.ID, ImpactCryptoWalletCompromiseSweep)
	require.NotEqual(t, domain.CoverageVerified, item.Status)
	require.Equal(t, domain.CoverageBlocked, item.Status)
	require.Equal(t, "verifier_executor_disagreement", item.Reason)
	require.Contains(t, item.EvidenceRefsJSON, "cap-fail-1")

	// A failed proof row is likewise never verified.
	eng2 := seedCampaignEngagementID(t, st, "eng-cov-sweep-failed")
	failed := seedCryptoProofRun(t, st, eng2.ID, impactproof.NetworkLabLocal, domain.ProofFailed)
	require.NoError(t, cs.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: eng2.ID, ProofRunID: failed.ID,
		Goal: ImpactCryptoWalletCompromiseSweep, Chain: "evm", Network: "lab_local",
		Status: "verified", Verified: true, EvidenceRefs: []string{"cap-x"},
	}))
	got := goalCoverageItem(t, st, eng2.ID, ImpactCryptoWalletCompromiseSweep)
	require.NotEqual(t, domain.CoverageVerified, got.Status)
}

func TestCryptoCoverageSinkPreservesEvidenceRefsNotRawValues(t *testing.T) {
	ctx := context.Background()
	cs, st, eng := newCampaignSink(t)
	red := vault.NewRedactor()
	rawKey := "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	red.AddSecret(rawKey)
	cs.Coverage.Redactor = red
	st.SetRedactor(red)
	proofRow := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	proof, err := st.GetCryptoProofRun(ctx, proofRow.ID)
	require.NoError(t, err)
	proof.KeyFindingID = "find-1"
	proof.ResultJSON = `{"note":"` + rawKey + `"}`
	require.NoError(t, st.UpdateCryptoProofRun(ctx, *proof))
	require.NoError(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
		EngagementID: eng.ID, ProofRunID: proofRow.ID, CaptureID: "cap-1",
		Format: "evm_private_key", Address: "0x4c0883a69102937d6231471b5dbb6204fe512961",
		EvidenceRefs: []string{"cap-1", "custody-1"}, FindingIDs: []string{"find-1"},
		Reason: rawKey,
	}))
	item := goalCoverageItem(t, st, eng.ID, ImpactSecretPrivateKeyFlagExfil)
	require.Contains(t, item.EvidenceRefsJSON, "cap-1")
	require.Contains(t, item.EvidenceRefsJSON, "custody-1")
	require.Contains(t, item.FindingIDsJSON, "find-1")
	require.NotContains(t, item.MetadataJSON, rawKey)
	require.NotContains(t, item.MetadataJSON, "0x4c0883a69102937d6231471b5dbb6204fe512961")
	for _, ev := range coverageEventsByKind(t, st, "campaign_coverage_updated") {
		require.NotContains(t, ev.PayloadJSON, rawKey)
	}
	var meta map[string]any
	require.NoError(t, json.Unmarshal([]byte(item.MetadataJSON), &meta))
	require.Equal(t, proofRow.ID, meta["proof_run_id"])
	require.Equal(t, ImpactSecretPrivateKeyFlagExfil, meta["goal"])
}
