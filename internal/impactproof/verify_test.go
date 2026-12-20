package impactproof_test

import (
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
)

func newEVMIndependentSetup(t *testing.T, native string, mutator func(map[string]any)) (*evmTestSetup, *fakeEVMState) {
	t.Helper()
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, native)
	execSrv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	verSrv := newFakeEVMServer(t, state, fakeEVMShareOpts{receiptMutator: mutator})
	adapter, err := evm.New(evm.Config{
		RPC: execSrv.URL, VerifierRPC: verSrv.URL, ChainID: 31337, Now: env.nowFn,
	})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, native, nil, nil)
	setup := &evmTestSetup{
		env: env, state: state, adapter: adapter, execSrv: execSrv,
		from: from, to: to, ex: ex, proof: proof, snap: snap,
	}
	return setup, state
}

func runNativeEVMPlanSignBroadcast(t *testing.T, setup *evmTestSetup) (impactproof.SweepPlan, impactproof.SignedTransaction, impactproof.TransferState) {
	t.Helper()
	plan, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
	require.NoError(t, err)
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed, err := setup.ex.Sign(setup.env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	out, err := setup.ex.Broadcast(setup.env.ctx, plan.ID, signed)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, out.Status)
	return plan, signed, out
}

func TestVerifierDecodeAndReceiptMismatch(t *testing.T) {
	t.Run("success independent_rpc", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", nil)
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.True(t, res.Verified)
		require.Equal(t, "verified", res.Status)
		require.Equal(t, impactproof.VerificationModeIndependentRPC, res.Mode)
		require.Equal(t, out.TransferID, res.TransferID)
		proof, err := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.Equal(t, domain.ProofVerified, proof.Status)
		require.Equal(t, string(domain.VerifyIndependentRPC), proof.VerifierStatus)
		tr, err := setup.env.st.GetCryptoTransfer(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		require.Equal(t, domain.TransferConfirmed, tr.Status)
		require.Equal(t, int64(1), tr.Confirmations)
		require.Greater(t, tr.BlockNumber, int64(0))
		evs, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		require.Len(t, evs, 1)
		require.Equal(t, domain.VerifyIndependentRPC, evs[0].VerificationMode)
		require.NotEmpty(t, evs[0].EvidenceID)
		require.NotEmpty(t, evs[0].BlockHash)
		require.NoError(t, setup.env.st.VerifyEvidenceCustodyChain(setup.env.ctx, tr.EvidenceID))
	})

	t.Run("receipt verifier disagreement fails", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", func(rec map[string]any) {
			rec["blockHash"] = "0x" + strings.Repeat("d", 64)
		})
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
		require.Contains(t, res.Reason, "verifier_executor_disagreement")
		proof, _ := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.Equal(t, domain.ProofFailed, proof.Status)
		evs, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		require.Empty(t, evs, "disagreement must not write verified tx evidence")
		// Failure evidence is retained.
		caps, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(caps), 2)
	})

	t.Run("receipt missing required fields rejected", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", func(rec map[string]any) {
			delete(rec, "blockHash")
		})
		runNativeEVMPlanSignBroadcast(t, setup)
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
		proof, _ := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.Equal(t, domain.ProofFailed, proof.Status)
	})

	t.Run("decode mismatch fails", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", nil)
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		tr, err := setup.env.st.GetCryptoTransfer(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		tr.AmountAtomic = "123"
		require.NoError(t, setup.env.st.UpdateCryptoTransfer(setup.env.ctx, *tr))
		_ = tr
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
		require.NotEmpty(t, res.Reason)
		proof, _ := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.Equal(t, domain.ProofFailed, proof.Status)
		caps, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(caps), 2)
	})

	t.Run("unconfirmed at timeout remains broadcast not verified", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", func(rec map[string]any) {
			rec["blockNumber"] = "0xffffffff"
		})
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "broadcast", res.Status)
		require.Equal(t, "unconfirmed", res.Reason)
		proof, _ := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.Equal(t, domain.ProofBroadcast, proof.Status)
		tr, _ := setup.env.st.GetCryptoTransfer(setup.env.ctx, out.TransferID)
		require.Equal(t, domain.TransferBroadcast, tr.Status)
		require.Equal(t, int64(0), tr.Confirmations)
		evs, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		require.Empty(t, evs)
	})

	t.Run("decoded transaction mismatch fails", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", nil)
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		tr, err := setup.env.st.GetCryptoTransfer(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		tr.NonceOrBlockhash = "999"
		require.NoError(t, setup.env.st.UpdateCryptoTransfer(setup.env.ctx, *tr))
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
		require.Contains(t, res.Reason, "decode_mismatch")
		proof, _ := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.Equal(t, domain.ProofFailed, proof.Status)
	})

	t.Run("signed hash mismatch fails closed", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", nil)
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		tr, _ := setup.env.st.GetCryptoTransfer(setup.env.ctx, out.TransferID)
		tr.SignedTxSHA256 = "sha256:" + strings.Repeat("0", 64)
		require.NoError(t, setup.env.st.UpdateCryptoTransfer(setup.env.ctx, *tr))
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
	})
}

func TestSharedNodeLabLocalVerification(t *testing.T) {
	setup := newEVMNativeSetup(t, "1000000000000000000")
	_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
	res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
	require.NoError(t, err)
	require.True(t, res.Verified, res.Reason)
	require.Equal(t, impactproof.VerificationModeSharedNode, res.Mode)
	evs, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, out.TransferID)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, domain.VerifySharedNode, evs[0].VerificationMode)
}

func TestNoFakeTxHashWithoutBroadcast(t *testing.T) {
	setup := newEVMNativeSetup(t, "1000000000000000000")
	plan, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
	require.NoError(t, err)
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed, err := setup.ex.Sign(setup.env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	tr := setup.env.getOnlyTransfer(t, plan)
	require.Equal(t, domain.TransferSigned, tr.Status)
	require.Empty(t, tr.TxHash, "local hash is never persisted before broadcast")
	require.Equal(t, 0, setup.state.sendRawCallsCount())

	res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
	require.NoError(t, err)
	require.False(t, res.Verified)
	require.Equal(t, "failed", res.Status)
	require.Equal(t, "not_broadcast", res.Reason)
	proof, _ := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
	require.Equal(t, domain.ProofFailed, proof.Status)
	txEvs, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, tr.ID)
	require.NoError(t, err)
	require.Empty(t, txEvs)

	// Broadcast returning a hash that differs from the signed raw transaction
	// is rejected and never stored as broadcast.
	setup.state.mu.Lock()
	setup.state.sendRawResponseOverride = "0x" + strings.Repeat("f", 64)
	setup.state.mu.Unlock()
	_, err = setup.ex.Broadcast(setup.env.ctx, plan.ID, signed)
	require.Error(t, err)
	require.Equal(t, 1, setup.state.sendRawCallsCount())
	trPtr, err := setup.env.st.GetCryptoTransfer(setup.env.ctx, tr.ID)
	require.NoError(t, err)
	tr = *trPtr
	require.Equal(t, domain.TransferSigned, tr.Status)
	require.Empty(t, tr.TxHash)

	// Fake/default receipt rejected by schema and unknown receipts are not found.
	require.Error(t, (impactproof.TxReceipt{}).Validate())
	_, err = setup.adapter.Receipt(setup.env.ctx, impactproof.TxHash(strings.Repeat("1", 64)))
	require.ErrorIs(t, err, impactproof.ErrReceiptNotFound)
}

// GetCryptoTransferByIDKeyForTest is a tiny test helper via existing store
// queries (keeps assertions explicit without adding production API).
func (e *testEnv) getOnlyTransfer(t *testing.T, plan impactproof.SweepPlan) domain.CryptoAssetTransfer {
	t.Helper()
	transfers, err := e.st.ListCryptoTransfersByPlan(e.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	return transfers[0]
}

func TestAllTokensLocalFork(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	initialNative := "1000000000000000000"
	state.setNative(from, initialNative)
	tokenAddrs := []string{
		common.HexToAddress("0x1000000000000000000000000000000000000001").Hex(),
		common.HexToAddress("0x2000000000000000000000000000000000000002").Hex(),
		common.HexToAddress("0x3000000000000000000000000000000000000003").Hex(),
	}
	balances := []string{"500", "1234567890123456789", "777"}
	decimals := []int{6, 18, 8}
	symbols := []string{"AAA", "BBB", "CCC"}
	tokens := make([]impactproof.TokenBalance, 0, 3)
	for i := range tokenAddrs {
		state.addToken(tokenAddrs[i], decimals[i], symbols[i], map[string]string{from: balances[i]})
		tokens = append(tokens, impactproof.TokenBalance{
			AssetKind: impactproof.AssetERC20, AssetID: tokenAddrs[i], Symbol: symbols[i],
			Decimals: decimals[i], BalanceAtomic: balances[i],
		})
	}
	execSrv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	verSrv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{
		RPC: execSrv.URL, VerifierRPC: verSrv.URL, ChainID: 31337, Now: env.nowFn,
	})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, initialNative, tokens, nil)
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "50000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	require.Len(t, plan.Items, 4)
	for i := 0; i < 3; i++ {
		require.Equal(t, tokenAddrs[i], plan.Items[i].AssetID)
		require.True(t, plan.Items[i].Transferable)
	}
	require.Equal(t, impactproof.AssetNative, plan.Items[3].AssetKind)
	require.True(t, plan.Items[3].Transferable)
	nativePlannedAmount := plan.Items[3].AmountAtomic

	sendCount := 0
	for i := 0; i < 4; i++ {
		km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
		signed, err := ex.Sign(env.ctx, plan.ID, km, false)
		require.NoError(t, err)
		noKeyBytes(t, km)
		stateOut, err := ex.Broadcast(env.ctx, plan.ID, signed)
		require.NoError(t, err)
		require.Equal(t, impactproof.TransferBroadcast, stateOut.Status)
		sendCount++
	}
	require.Equal(t, 4, state.sendRawCallsCount())

	for i := range tokenAddrs {
		require.Equal(t, "0", state.tokenBalanceOf(tokenAddrs[i], from))
		require.Equal(t, balances[i], state.tokenBalanceOf(tokenAddrs[i], to))
	}
	require.Equal(t, 0, state.nativeOf(from).Sign(), "source native fully swept")
	require.Equal(t, nativePlannedAmount, state.nativeOf(to).String())
	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 4)
	seenHashes := map[string]bool{}
	feeSum := big.NewInt(0)
	for _, tr := range transfers {
		require.Equal(t, domain.TransferBroadcast, tr.Status)
		require.NotEmpty(t, tr.TxHash)
		require.False(t, seenHashes[tr.TxHash])
		seenHashes[tr.TxHash] = true
		fee, ok := new(big.Int).SetString(tr.FeeAmountAtomic, 10)
		require.True(t, ok)
		feeSum.Add(feeSum, fee)
	}
	initial, _ := new(big.Int).SetString(initialNative, 10)
	dest, _ := new(big.Int).SetString(state.nativeOf(to).String(), 10)
	require.Equal(t, initial.String(), new(big.Int).Add(dest, feeSum).String())

	res, err := ex.Verify(env.ctx, proof.ID)
	require.NoError(t, err)
	require.True(t, res.Verified, res.Reason)
	require.Equal(t, "verified", res.Status)
	require.Equal(t, impactproof.VerificationModeIndependentRPC, res.Mode)
	proofAfter, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofVerified, proofAfter.Status)
	for _, tr := range transfers {
		got, err := env.st.GetCryptoTransfer(env.ctx, tr.ID)
		require.NoError(t, err)
		require.Equal(t, domain.TransferConfirmed, got.Status)
		evs, err := env.st.ListCryptoTxEvidence(env.ctx, tr.ID)
		require.NoError(t, err)
		require.Len(t, evs, 1)
		require.Equal(t, domain.VerifyIndependentRPC, evs[0].VerificationMode)
		require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, got.EvidenceID))
	}
}

func TestMainnetBlockedWithoutIndependentVerifier(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkMainnet)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.chainID = 1
	state.setNative(from, "1000000000000000000")
	execSrv := newFakeEVMServerWithTLS(t, state, fakeEVMShareOpts{}, true)
	adapter, err := evm.New(evm.Config{RPC: execSrv.URL, ChainID: 1, MainnetEnabled: true, HTTPClient: execSrv.Client(), Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkMainnet, from, "1000000000000000000", nil, nil)
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkMainnet, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed, err := ex.Sign(env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	_, err = ex.Broadcast(env.ctx, plan.ID, signed)
	require.NoError(t, err)
	res, err := ex.Verify(env.ctx, proof.ID)
	require.NoError(t, err)
	require.False(t, res.Verified)
	require.Equal(t, "blocked", res.Status)
	require.Equal(t, impactproof.VerificationModeDecodeOnly, res.Mode)
	require.Equal(t, "blocked:independent_verifier_required", res.Reason)
	proofAfter, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofBlocked, proofAfter.Status)
	require.Equal(t, "blocked:independent_verifier_required", proofAfter.SkipReason)
}
