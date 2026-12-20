package impactproof_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
)

func TestMainnetDisabledByDefault(t *testing.T) {
	env := newApprovalEnv(t)
	lab := env.seedLabProof()
	env.markLabVerified(lab)
	// Default config has mainnet_enabled=false and zero mainnet caps. Build a
	// mainnet proof/plan with an explicitly enabled adapter but leave the DB
	// config default.
	env.seedMainnetRPC()
	proofID := "proof_mainnet_default_off"
	finding := env.seedFinding(proofID, env.from, env.rawKey, domain.ChainEVM)
	proof := env.createProof(proofID, impactproof.ChainEVM, impactproof.NetworkMainnet,
		domain.ProofLiveSweep, env.destID, env.to, finding.ID, env.from)
	mainState := newFakeEVMState()
	mainState.chainID = 1
	mainState.setNative(env.from, "1000000000000000000")
	mainSrv := newFakeEVMServerWithTLS(t, mainState, fakeEVMShareOpts{}, true)
	adapter, err := evm.New(evm.Config{
		RPC: mainSrv.URL + "/exec", VerifierRPC: mainSrv.URL + "/verify",
		ChainID: 1, MainnetEnabled: true, HTTPClient: mainSrv.Client(), Now: env.nowFn,
	})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	env.svc.Executor = ex
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkMainnet, env.from, "1000000000000000000", nil, nil)
	snap.RPCRef = "vault:exec-mainnet"
	_, err = ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkMainnet, From: env.from, To: env.to, Snapshot: snap,
		FeePolicy: defaultCryptoFeePolicy(),
	})
	require.NoError(t, err)

	err = env.svc.CheckLiveGate(env.ctx, proof.ID)
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrMainnetDisabled)

	// Even with mainnet_enabled=true, zero default mainnet caps fail closed.
	cfg, err := env.st.GetCryptoProofConfig(env.ctx, env.eng.ID)
	require.NoError(t, err)
	cfg.MainnetEnabled = true
	cfg.CapsJSON = "{}"
	cfg.UpdatedAt = env.now
	require.NoError(t, env.st.UpsertCryptoProofConfig(env.ctx, *cfg))
	err = env.svc.CheckLiveGate(env.ctx, proof.ID)
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrMainnetDisabled)
	require.Equal(t, 0, mainState.sendRawCallsCount())
}

func TestDestinationMustBeRegisteredAndMatchIntent(t *testing.T) {
	env := newApprovalEnv(t)
	lab := env.seedLabProof()
	proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
	require.NoError(t, err)

	// No destination id.
	proof.DestinationID = ""
	proof.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
	_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
	require.ErrorIs(t, err, impactproof.ErrDestinationNotRegistered)
	require.ErrorIs(t, err, impactproof.ErrThirdPartyWallet)

	// Unregistered destination id.
	proof.DestinationID = "dst_does_not_exist"
	require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
	_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
	require.ErrorIs(t, err, impactproof.ErrDestinationNotRegistered)

	// Registered destination for the same engagement/chain whose address does
	// not match the intent destination.
	_, otherAddr := evmKeyForLabel(t, "pwnix-v5-t8-dest-mismatch")
	require.NoError(t, env.st.CreateCryptoDestination(env.ctx, domain.CryptoDestination{
		ID: "dst_mismatch", EngagementID: env.eng.ID, Chain: domain.ChainEVM,
		Address: otherAddr, Label: "other", RegisteredBy: "operator", CreatedAt: env.now,
	}))
	proof.DestinationID = "dst_mismatch"
	proof.DestinationAddress = ""
	proof.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
	_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
	require.ErrorIs(t, err, impactproof.ErrDestinationMismatch)
	require.ErrorIs(t, err, impactproof.ErrThirdPartyWallet)
	require.ErrorIs(t, err, impactproof.ErrIntentMismatch)
}

func TestFromMustMatchFinding(t *testing.T) {
	t.Run("missing key finding rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.KeyFindingID = ""
		proof.WalletAddress = ""
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrFindingRequired)
	})

	t.Run("finding address differs from intent from address", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		_, otherAddr := evmKeyForLabel(t, "pwnix-v5-t8-other-key")
		otherRaw := sha256.Sum256([]byte("pwnix-v5-t8-other-key"))
		finding := env.seedFinding(lab.proof.ID+"-other", otherAddr, otherRaw[:], domain.ChainEVM)
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.KeyFindingID = finding.ID
		proof.WalletAddress = ""
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrFromMismatch)
	})

	t.Run("proof wallet address differs from finding", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		_, otherAddr := evmKeyForLabel(t, "pwnix-v5-t8-wallet-mismatch")
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.WalletAddress = otherAddr
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrFromMismatch)
	})

	t.Run("finding evidence source mismatch fails closed", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE crypto_wallet_findings SET raw_sha256=? WHERE id=?`,
			"sha256:"+fmt.Sprintf("%064x", 0xdead), lab.finding.ID)
		require.NoError(t, err)
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrFromMismatch)
	})

	t.Run("unvalidated finding rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE crypto_wallet_findings SET validated=0 WHERE id=?`, lab.finding.ID)
		require.NoError(t, err)
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrFindingRequired)
	})
}

func TestMainnetRequiresVerifiedLabProofSameChainKey(t *testing.T) {
	t.Run("positive live gate passes with verified same-key lab proof", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		require.NoError(t, env.svc.CheckLiveGate(env.ctx, live.liveProof.ID))
	})

	t.Run("unverified lab proof rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		labProof, err := env.st.GetCryptoProofRun(env.ctx, live.labProof.ID)
		require.NoError(t, err)
		labProof.Status = domain.ProofPlanned
		labProof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *labProof))
		err = env.svc.CheckLiveGate(env.ctx, live.liveProof.ID)
		require.Error(t, err)
		require.ErrorIs(t, err, impactproof.ErrLabProofRequired)
	})

	t.Run("lab proof different chain rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		labProof, err := env.st.GetCryptoProofRun(env.ctx, live.labProof.ID)
		require.NoError(t, err)
		labProof.Chain = domain.ChainSolana
		labProof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *labProof))
		err = env.svc.CheckLiveGate(env.ctx, live.liveProof.ID)
		require.Error(t, err)
		require.ErrorIs(t, err, impactproof.ErrLabProofRequired)
	})

	t.Run("lab proof different key rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		otherRawSum := sha256.Sum256([]byte("pwnix-v5-t8-different-lab-key"))
		otherRaw := append([]byte(nil), otherRawSum[:]...)
		otherFinding := env.seedFinding(live.labProof.ID+"-diffkey", env.from, otherRaw, domain.ChainEVM)
		labProof, err := env.st.GetCryptoProofRun(env.ctx, live.labProof.ID)
		require.NoError(t, err)
		labProof.KeyFindingID = otherFinding.ID
		labProof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *labProof))
		err = env.svc.CheckLiveGate(env.ctx, live.liveProof.ID)
		require.Error(t, err)
		require.ErrorIs(t, err, impactproof.ErrLabProofRequired)
	})

	t.Run("missing distinct verifier RPC or mode rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		// Build an adapter with only the shared node endpoint (no distinct
		// verifier) and verify the gate blocks independent_verifier_required.
		sharedAdapter, err := evm.New(evm.Config{
			RPC: live.mainSrv.URL + "/exec", ChainID: 1, MainnetEnabled: true,
			HTTPClient: live.mainSrv.Client(), Now: env.nowFn,
		})
		require.NoError(t, err)
		env.svc.Executor = env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: sharedAdapter})
		err = env.svc.CheckLiveGate(env.ctx, live.liveProof.ID)
		require.Error(t, err)
		require.True(t, errorsIsIndependent(err), "expected independent verifier rejection, got %v", err)
	})
}

func errorsIsIndependent(err error) bool {
	return errors.Is(err, impactproof.ErrIndependentVerifierRequired) || errors.Is(err, impactproof.ErrVerifierRequired)
}

func TestLiveGateFinalizeExecuteIdempotentAndIntentMismatch(t *testing.T) {
	env := newApprovalEnv(t)
	live := env.seedLiveProof(t)
	binding := impactproof.ApprovalBinding{IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash}
	req := env.requestApprovals(t, live.liveProof, binding)
	impact := env.approve(t, req.ImpactApprovalID)
	tool := env.approve(t, req.ToolApprovalID)
	finalBinding := impactproof.ApprovalBinding{
		ImpactApprovalID: impact.ID, ImpactHash: impact.InvocationHash,
		ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash,
		IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash, Mainnet: true,
	}
	approved, err := env.svc.FinalizeApproval(env.ctx, live.liveProof.ID, finalBinding)
	require.NoError(t, err)
	require.Equal(t, domain.ProofApproved, approved.Status)
	require.NotEmpty(t, approved.LabProofRunID)
	require.Equal(t, 0, live.mainState.sendRawCallsCount())

	// Dry-run execute/sign-only never broadcasts.
	dryState, err := env.svc.Execute(env.ctx, live.liveProof.ID, true)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferSigned, dryState.Status)
	require.Equal(t, "dry_run", dryState.SkipReason)
	require.Equal(t, 0, live.mainState.sendRawCallsCount())

	state, err := env.svc.Execute(env.ctx, live.liveProof.ID, false)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, state.Status)
	require.NotEmpty(t, state.TxHash)
	require.Equal(t, 1, live.mainState.sendRawCallsCount())
	tr, err := env.st.GetCryptoTransfer(env.ctx, state.TransferID)
	require.NoError(t, err)
	require.Equal(t, impact.ID, tr.ApprovalConfirmationID)
	require.Equal(t, tool.ID, tr.ApprovalToolID)

	// Idempotent repeat: same state and no second broadcast.
	again, err := env.svc.Execute(env.ctx, live.liveProof.ID, false)
	require.NoError(t, err)
	require.Equal(t, state.TransferID, again.TransferID)
	require.Equal(t, state.TxHash, again.TxHash)
	require.Equal(t, 1, live.mainState.sendRawCallsCount(), "repeat execute must not broadcast again")

	// Same proof with a changed destination (even another registered one) is
	// rejected crypto_intent_mismatch with no broadcast.
	_, otherAddr := evmKeyForLabel(t, "pwnix-v5-t8-new-destination")
	require.NoError(t, env.st.CreateCryptoDestination(env.ctx, domain.CryptoDestination{
		ID: "dst_live_other", EngagementID: env.eng.ID, Chain: domain.ChainEVM,
		Address: otherAddr, Label: "other", RegisteredBy: "operator", CreatedAt: env.now,
	}))
	proof, err := env.st.GetCryptoProofRun(env.ctx, live.liveProof.ID)
	require.NoError(t, err)
	proof.DestinationID = "dst_live_other"
	proof.DestinationAddress = otherAddr
	proof.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
	_, err = env.svc.Execute(env.ctx, live.liveProof.ID, false)
	require.ErrorIs(t, err, impactproof.ErrIntentMismatch)
	require.Equal(t, 1, live.mainState.sendRawCallsCount())
	requireEventKind(t, env.st, "crypto_sweep_failed")
}

func TestLiveGateBlockedWithoutPreview(t *testing.T) {
	env := newApprovalEnv(t)
	live := env.seedLiveProof(t)
	// Remove the dry-run preview transfer status by marking it failed so the
	// gate must reject finalization/execution.
	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, live.livePlan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	tr := transfers[0]
	tr.Status = domain.TransferFailed
	tr.SkipReason = "preview_removed_test"
	tr.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateCryptoTransfer(env.ctx, tr))
	err = env.svc.CheckLiveGate(env.ctx, live.liveProof.ID)
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrDryRunRequired)
	require.Equal(t, 0, live.mainState.sendRawCallsCount())

	// Direct execute on a non-approved proof is blocked and audited.
	proof, err := env.st.GetCryptoProofRun(env.ctx, live.liveProof.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.ProofApproved, proof.Status)
	_, err = env.svc.Execute(env.ctx, proof.ID, false)
	require.Error(t, err)
	require.Equal(t, 0, live.mainState.sendRawCallsCount())
	requireEventKind(t, env.st, "crypto_sweep_blocked")
}
