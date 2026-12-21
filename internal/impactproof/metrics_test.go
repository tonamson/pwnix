package impactproof_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/impactproof"
)

var _ impactproof.Metrics = impactproof.NopMetrics{}

func TestNopMetricsImplementsInterface(t *testing.T) {
	var m impactproof.Metrics = impactproof.NopMetrics{}
	m.CryptoProofRun("verified", "evm", "lab_local")
	m.CryptoFinding("evm_private_key", "evm")
	m.CryptoSweep("confirmed", "native")
	m.EvidenceCapture("target_evidence", "private_key")
	m.MainnetBlocked("mainnet_disabled")
	m.VerifierFailure()
	m.CapabilitySkip("rpc")
}

func TestSafeMetricLabelRedactsKeysAndAddresses(t *testing.T) {
	key := "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	addr := "0x4c0883a69102937d6231471b5dbb6204fe512961"
	require.NotContains(t, impactproof.SafeMetricLabel("reason "+key), key)
	require.NotContains(t, impactproof.SafeMetricLabel("reason "+addr), addr)
	require.NotContains(t, impactproof.SafeMetricLabel("reason "+strings.Repeat("ab", 32)), strings.Repeat("ab", 32))
	safe := impactproof.SafeMetricLabel("capability_unavailable:rpc_not_configured")
	require.Contains(t, safe, "capability_unavailable:rpc_not_configured")
	require.LessOrEqual(t, len(impactproof.SafeMetricLabel(strings.Repeat("x", 500))), 128)
}

func TestCoverageEvidenceStructsCarryProofRefs(t *testing.T) {
	ke := impactproof.KeyEvidence{
		EngagementID: "eng-1", ProofRunID: "proof-1", CaptureID: "cap-1",
		Format: "evm_private_key", Chain: "evm", Network: "lab_local",
		Address: "0xabc", Goal: impactproof.ImpactGoalSecretPrivateKeyFlagExfil,
		Status: "verified", Verified: true, EvidenceRefs: []string{"cap-1"},
		FindingIDs: []string{"find-1"}, VerifierStatus: "independent_rpc",
	}
	require.Equal(t, "secret_private_key_flag_exfil", ke.Goal)
	se := impactproof.SweepEvidence{
		EngagementID: "eng-1", ProofRunID: "proof-1",
		Goal:  impactproof.ImpactGoalCryptoWalletCompromiseSweep,
		Chain: "evm", Network: "lab_local", AssetKind: "native",
		Status: "verified", Verified: true,
		TransferIDs: []string{"tr-1"}, TxHashes: []string{"0xtx"},
		EvidenceRefs: []string{"cap-tx"}, ZeroBalance: false,
	}
	require.Equal(t, "crypto_wallet_compromise_sweep", se.Goal)
	sk := impactproof.SkipEvidence{
		EngagementID: "eng-1", Goal: impactproof.ImpactGoalCryptoWalletCompromiseSweep,
		Capability: "rpc", Reason: "capability_unavailable:rpc_not_configured",
	}
	require.Contains(t, sk.Reason, "rpc_not_configured")
}
