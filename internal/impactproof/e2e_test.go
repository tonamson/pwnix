package impactproof_test

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
)

// TestFullCryptoFlowE2E exercises the complete V5 lab path with real SQLite,
// sealed evidence/artifact storage, approvals, deterministic signing,
// broadcast, independent verifier and custody linking using only a fake EVM
// chain fixture (no live RPC/provider).
func TestFullCryptoFlowE2E(t *testing.T) {
	env := newApprovalEnv(t)
	lab := env.seedLabProof()

	// Raw authorized target key remains readable under verifier and report scope.
	raw, err := env.ev.OpenRaw(env.ctx, lab.finding.EvidenceID,
		evidence.Actor{Kind: "operator", ID: "op-e2e"}, evidence.PurposeVerifier)
	require.NoError(t, err)
	require.Equal(t, env.rawKey, raw)
	_, err = env.ev.GrantExemption(env.ctx, lab.finding.EvidenceID, domain.EvidenceScopeReport,
		"operator", "e2e report evidence", time.Time{})
	require.NoError(t, err)
	raw, err = env.ev.OpenRaw(env.ctx, lab.finding.EvidenceID,
		evidence.Actor{Kind: "operator", ID: "op-e2e"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, env.rawKey, raw)

	req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
	require.NotEmpty(t, req.ToolApprovalID)
	require.Empty(t, req.ImpactApprovalID, "lab sweep requires only tool_invocation")
	env.approve(t, req.ToolApprovalID)
	approved, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
		ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash,
		IntentHash: lab.proof.IntentHash, PlanHash: lab.proof.PlanHash,
	})
	require.NoError(t, err)
	require.Equal(t, domain.ProofApproved, approved.Status)
	require.Equal(t, 0, lab.state.sendRawCallsCount())

	state, err := env.svc.Execute(env.ctx, lab.proof.ID, false)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, state.Status)
	require.NotEmpty(t, state.TransferID)
	require.NotEmpty(t, state.TxHash)
	require.Equal(t, 1, lab.state.sendRawCallsCount())

	// Replaying execute returns the existing transfer and never double-broadcasts.
	again, err := env.svc.Execute(env.ctx, lab.proof.ID, false)
	require.NoError(t, err)
	require.Equal(t, state.TransferID, again.TransferID)
	require.Equal(t, state.TxHash, again.TxHash)
	require.Equal(t, 1, lab.state.sendRawCallsCount())

	res, err := env.svc.Executor.Verify(env.ctx, lab.proof.ID)
	require.NoError(t, err)
	require.True(t, res.Verified, res.Reason)
	require.Equal(t, "verified", res.Status)
	require.Equal(t, impactproof.VerificationModeSharedNode, res.Mode, "the fake lab adapter uses one shared local node")

	proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofVerified, proof.Status)
	require.Equal(t, string(domain.VerifySharedNode), proof.VerifierStatus)
	require.NotEmpty(t, proof.IntentHash)
	require.NotEmpty(t, proof.PlanHash)
	require.NotContains(t, proof.ResultJSON, string(env.rawKey))

	transfers, err := env.st.ListCryptoTransfersByProofRun(env.ctx, lab.proof.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	tr := transfers[0]
	require.Equal(t, domain.TransferConfirmed, tr.Status)
	require.Equal(t, state.TxHash, tr.TxHash)
	require.Equal(t, int64(1), tr.Confirmations)
	require.Greater(t, tr.BlockNumber, int64(0))
	require.NotEmpty(t, tr.EvidenceID)
	require.NotEmpty(t, tr.RawSignedArtifactID)
	require.NotEmpty(t, tr.SignedTxSHA256)
	require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, tr.EvidenceID))

	txEvidence, err := env.st.ListCryptoTxEvidence(env.ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, txEvidence, 1)
	require.Equal(t, domain.VerifySharedNode, txEvidence[0].VerificationMode)
	require.NotEmpty(t, txEvidence[0].EvidenceID)
	require.NotEmpty(t, txEvidence[0].ReceiptJSON)
	require.NotEmpty(t, txEvidence[0].AfterBalancesJSON)
	require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, txEvidence[0].EvidenceID))

	// No raw key material or operator secrets are written into events/transfers.
	events, err := env.st.ListEvents(env.ctx, nil, 0, 500)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, string(env.rawKey))
		require.NotContains(t, ev.PayloadJSON, hex.EncodeToString(env.rawKey))
	}
	requireEventKind(t, env.st, "crypto_sweep_planned")
	requireEventKind(t, env.st, "crypto_sweep_signed")
	requireEventKind(t, env.st, "crypto_sweep_broadcast")
	requireEventKind(t, env.st, "crypto_sweep_verified")
}
