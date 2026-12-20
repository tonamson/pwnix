package impactproof_test

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/bitcoin"
	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/cryptoproof/solana"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
)

func freshEVMKey(t *testing.T, label string) (impactproof.KeyMaterial, string) {
	t.Helper()
	return evmKeyForLabel(t, label)
}

func noKeyBytes(t *testing.T, km impactproof.KeyMaterial) {
	t.Helper()
	for _, b := range km.Bytes {
		require.Zero(t, b, "Sign must zero key material bytes")
	}
}

func TestSweepPlansAllTokensAndFees(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, "1000000000000000000")
	tokenA := common.HexToAddress("0x1000000000000000000000000000000000000001").Hex()
	tokenB := common.HexToAddress("0x2000000000000000000000000000000000000002").Hex()
	state.addToken(tokenA, 6, "A", map[string]string{from: "500"})
	state.addToken(tokenB, 18, "B", map[string]string{from: "0"})
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{
		RPC: srv.URL, ChainID: 31337, TokenAllowlist: []string{tokenA, tokenB}, Now: env.nowFn,
	})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, "1000000000000000000",
		[]impactproof.TokenBalance{
			{AssetKind: impactproof.AssetERC20, AssetID: tokenA, Symbol: "A", Decimals: 6, BalanceAtomic: "500"},
			{AssetKind: impactproof.AssetERC20, AssetID: tokenB, Symbol: "B", Decimals: 18, BalanceAtomic: "0"},
		}, nil)
	req := impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	}
	plan, err := ex.Plan(env.ctx, req)
	require.NoError(t, err)
	// Spec §8.6 ordering reconciliation: token transfers (including truthful
	// zero-balance skips) come first sorted by asset id; the native sweep is
	// last so token gas can be paid from native balance. The original plan
	// snippet's native-first assertion is intentionally adapted.
	require.Len(t, plan.Items, 3)
	require.Equal(t, impactproof.AssetERC20, plan.Items[0].AssetKind)
	require.Equal(t, tokenA, plan.Items[0].AssetID)
	require.True(t, plan.Items[0].Transferable)
	require.Equal(t, impactproof.AssetERC20, plan.Items[1].AssetKind)
	require.Equal(t, tokenB, plan.Items[1].AssetID)
	require.False(t, plan.Items[1].Transferable)
	require.Equal(t, "skipped:zero_balance", plan.Items[1].SkipReason)
	require.Equal(t, impactproof.AssetNative, plan.Items[2].AssetKind)
	require.True(t, plan.Items[2].Transferable)
	require.NotEmpty(t, plan.IntentHash)
	require.NotEmpty(t, plan.PlanHash)
	require.True(t, strings.HasPrefix(plan.IntentHash, "sha256:"))
	require.True(t, strings.HasPrefix(plan.PlanHash, "sha256:"))
	require.NotEqual(t, "0", plan.Items[2].AmountAtomic)

	// Persisted plan/items/hashes match and preserve ordering.
	persisted, err := env.st.GetCryptoSweepPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Equal(t, plan.IntentHash, persisted.IntentHash)
	require.Equal(t, plan.PlanHash, persisted.PlanHash)
	require.Equal(t, domain.SweepDraft, persisted.Status)
	items, err := env.st.ListCryptoSweepPlanItems(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, items, 3)
	require.Equal(t, tokenA, items[0].AssetID)
	require.Equal(t, tokenB, items[1].AssetID)
	require.Equal(t, domain.AssetNative, items[2].AssetKind)

	// Deterministic hashes across identical plans (fixed clock/snapshot).
	plan2, err := ex.Plan(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, plan.IntentHash, plan2.IntentHash)
	require.Equal(t, plan.PlanHash, plan2.PlanHash)
	proofAfter, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, plan.IntentHash, proofAfter.IntentHash)
	require.Equal(t, plan.PlanHash, proofAfter.PlanHash)
	require.Equal(t, domain.ProofPlanned, proofAfter.Status)
}

func TestBroadcastRetriesSameBytesAndRejectsDoubleSpend(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, "1000000000000000000")
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, "1000000000000000000", nil, nil)
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	require.Len(t, plan.Items, 1)
	require.Equal(t, impactproof.AssetNative, plan.Items[0].AssetKind)

	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed, err := ex.Sign(env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	noKeyBytes(t, km)
	require.NotEmpty(t, signed.Raw)
	require.NotEmpty(t, signed.Hash)
	require.Equal(t, plan.IntentHash, signed.IntentHash)
	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	require.Equal(t, domain.TransferSigned, transfers[0].Status)
	require.Empty(t, transfers[0].TxHash, "local hash must not be persisted as tx hash before broadcast")
	require.NotEmpty(t, transfers[0].RawSignedArtifactID)
	require.NotEqual(t, domain.SweepBroadcast, func() domain.SweepPlanStatus {
		p, _ := env.st.GetCryptoSweepPlan(env.ctx, plan.ID)
		return p.Status
	}())

	state.mu.Lock()
	state.dropNextBroadcastResponse = true
	state.mu.Unlock()
	first, err := ex.Broadcast(env.ctx, plan.ID, signed)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, first.Status)
	require.Equal(t, signed.Hash, first.TxHash)
	require.NotEmpty(t, first.RawSignedArtifactID)
	require.Equal(t, 1, state.sendRawCallsCount())

	second, err := ex.Broadcast(env.ctx, plan.ID, signed)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, second.Status)
	require.Equal(t, first.RawSignedArtifactID, second.RawSignedArtifactID)
	require.Equal(t, first.TxHash, second.TxHash)
	require.Equal(t, 1, state.sendRawCallsCount(), "same bytes must be idempotent without a second tx")

	changed := signed
	changed.Raw = append([]byte{}, signed.Raw...)
	changed.Raw[0] ^= 0xFF
	_, err = ex.Broadcast(env.ctx, plan.ID, changed)
	require.ErrorIs(t, err, impactproof.ErrTxConflict)
	require.Equal(t, 1, state.sendRawCallsCount(), "conflict must not broadcast")

	persisted, err := env.st.GetCryptoTransfer(env.ctx, first.TransferID)
	require.NoError(t, err)
	require.Equal(t, domain.TransferBroadcast, persisted.Status)
	require.Equal(t, signed.Hash, persisted.TxHash)
}

func TestDryRunNeverBroadcasts(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, "1000000000000000000")
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, "1000000000000000000", nil, nil)
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10}, DryRun: true,
	})
	require.NoError(t, err)
	persistedPlan, err := env.st.GetCryptoSweepPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SweepPreviewed, persistedPlan.Status)
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	// A dry-run plan cannot be signed as a live transaction.
	_, err = ex.Sign(env.ctx, plan.ID, km, false)
	require.ErrorIs(t, err, impactproof.ErrDryRun)
	km2, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed, err := ex.Sign(env.ctx, plan.ID, km2, true)
	require.NoError(t, err)
	noKeyBytes(t, km2)
	_, err = ex.Broadcast(env.ctx, plan.ID, signed)
	require.ErrorIs(t, err, impactproof.ErrDryRunBroadcast)
	require.Equal(t, 0, state.sendRawCallsCount())
	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	require.Equal(t, "dry_run", transfers[0].SkipReason)
	require.Empty(t, transfers[0].TxHash)

	// sign_only on a non-dry plan also never broadcasts (fresh env so the
	// active dry-run nonce slot on the prior plan cannot conflict).
	envB := newTestEnv(t)
	proof2 := envB.seedProof("proof-2", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	stateB := newFakeEVMState()
	stateB.setNative(from, "1000000000000000000")
	srvB := newFakeEVMServer(t, stateB, fakeEVMShareOpts{})
	adapterB, err := evm.New(evm.Config{RPC: srvB.URL, ChainID: 31337, Now: envB.nowFn})
	require.NoError(t, err)
	exB := envB.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapterB})
	plan2, err := exB.Plan(envB.ctx, impactproof.PlanRequest{
		EngagementID: envB.eng.ID, ProofRunID: proof2.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	km3, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed2, err := exB.Sign(envB.ctx, plan2.ID, km3, true)
	require.NoError(t, err)
	_, err = exB.Broadcast(envB.ctx, plan2.ID, signed2)
	require.ErrorIs(t, err, impactproof.ErrDryRun)
	require.Equal(t, 0, stateB.sendRawCallsCount())
}

func TestSimulationFailureSkipsToken(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, "1000000000000000000")
	tokenA := common.HexToAddress("0x1000000000000000000000000000000000000001").Hex()
	tokenB := common.HexToAddress("0x2000000000000000000000000000000000000002").Hex()
	state.addToken(tokenA, 6, "A", map[string]string{from: "500"})
	state.addToken(tokenB, 6, "B", map[string]string{from: "700"})
	state.setTokenRevert(tokenB)
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, "1000000000000000000",
		[]impactproof.TokenBalance{
			{AssetKind: impactproof.AssetERC20, AssetID: tokenA, Symbol: "A", Decimals: 6, BalanceAtomic: "500"},
			{AssetKind: impactproof.AssetERC20, AssetID: tokenB, Symbol: "B", Decimals: 6, BalanceAtomic: "700"},
		}, nil)
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	require.Len(t, plan.Items, 3)
	require.Equal(t, tokenA, plan.Items[0].AssetID)
	require.True(t, plan.Items[0].Transferable)
	require.Equal(t, tokenB, plan.Items[1].AssetID)
	require.False(t, plan.Items[1].Transferable)
	require.Equal(t, "skipped:transfer_simulation_failed", plan.Items[1].SkipReason)
	require.Equal(t, impactproof.AssetNative, plan.Items[2].AssetKind)
	require.True(t, plan.Items[2].Transferable)
	// Only token A + native have transfers; token B is never signed.
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signedA, err := ex.Sign(env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	_, err = ex.Broadcast(env.ctx, plan.ID, signedA)
	require.NoError(t, err)
	km2, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signedNative, err := ex.Sign(env.ctx, plan.ID, km2, false)
	require.NoError(t, err)
	_, err = ex.Broadcast(env.ctx, plan.ID, signedNative)
	require.NoError(t, err)
	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 2)
	require.Equal(t, 2, state.sendRawCallsCount())
	require.Equal(t, "700", state.tokenBalanceOf(tokenB, from), "simulation-failed token must not move")
	require.Equal(t, "0", state.tokenBalanceOf(tokenA, from))
}

func TestEVMNonceConflict(t *testing.T) {
	env := newTestEnv(t)
	proof1 := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, "1000000000000000000")
	state.nonces[strings.ToLower(from)] = 5
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, "1000000000000000000", nil, nil)
	plan1, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof1.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	km1, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed1, err := ex.Sign(env.ctx, plan1.ID, km1, false)
	require.NoError(t, err)
	require.Equal(t, "5", signed1.NonceOrBlockhash)

	proof2 := env.seedProof("proof-2", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	plan2, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof2.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	km2, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, err = ex.Sign(env.ctx, plan2.ID, km2, false)
	require.ErrorIs(t, err, impactproof.ErrNonceConflict)
	require.Equal(t, 0, state.sendRawCallsCount())
	transfers2, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan2.ID)
	require.NoError(t, err)
	for _, tr := range transfers2 {
		require.NotEqual(t, domain.TransferSigned, tr.Status)
		require.NotEqual(t, domain.TransferBroadcast, tr.Status)
		require.Empty(t, tr.TxHash)
	}
	// Broadcasting the first transfer advances the nonce; a fresh intent can
	// then sign with nonce 6.
	_, err = ex.Broadcast(env.ctx, plan1.ID, signed1)
	require.NoError(t, err)
	proof3 := env.seedProof("proof-3", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	plan3, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof3.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	km3, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed3, err := ex.Sign(env.ctx, plan3.ID, km3, false)
	require.NoError(t, err)
	require.Equal(t, "6", signed3.NonceOrBlockhash)
}

func TestSolanaExpiredBlockhashResignSameIntent(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainSolana, impactproof.NetworkLabLocal)
	km, from := solanaKeyForLabel(t, "pwnix-v5-t7-solana-test-key")
	dest := solAddressFromLabel("pwnix-v5-t7-solana-dest")
	state := newFakeSolanaState()
	state.setSOL(from, 100_000_000)
	srv := newFakeSolanaServer(t, state, nil)
	adapter, err := solana.New(solana.Config{RPC: srv.URL, ExpectedGenesis: "test-genesis", Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainSolana: adapter})
	snap := validWalletSnapshot(impactproof.ChainSolana, impactproof.NetworkLabLocal, from, "100000000", nil, nil)
	snap.RentExemptReserveAtomic = "2039280"
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainSolana,
		Network: impactproof.NetworkLabLocal, From: from, To: dest, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "100000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	require.Len(t, plan.Items, 1)
	require.Equal(t, impactproof.AssetNative, plan.Items[0].AssetKind)
	require.True(t, plan.Items[0].Transferable)
	plannedAmount := plan.Items[0].AmountAtomic
	require.NotEqual(t, "0", plannedAmount)

	signed1, err := ex.Sign(env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	require.Equal(t, solBlockhashFromLabel("bh1"), signed1.NonceOrBlockhash)
	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	tr1 := transfers[0]
	require.Equal(t, 1, tr1.Attempt)
	require.Equal(t, domain.TransferSigned, tr1.Status)
	require.Empty(t, tr1.TxHash)

	state.mu.Lock()
	state.latestBlockhash = solBlockhashFromLabel("bh2")
	state.expiredBlockhashes[solBlockhashFromLabel("bh1")] = true
	state.mu.Unlock()
	_, err = ex.Broadcast(env.ctx, plan.ID, signed1)
	require.ErrorIs(t, err, impactproof.ErrBlockhashExpired)
	require.Equal(t, 1, state.sendCallsCount())
	trAfterExpiry, err := env.st.GetCryptoTransfer(env.ctx, tr1.ID)
	require.NoError(t, err)
	require.Equal(t, domain.TransferFailed, trAfterExpiry.Status)
	require.Equal(t, "blockhash_expired", trAfterExpiry.SkipReason)
	require.Empty(t, trAfterExpiry.TxHash, "expired payload must not persist a tx hash")

	km2, _ := solanaKeyForLabel(t, "pwnix-v5-t7-solana-test-key")
	signed2, err := ex.Sign(env.ctx, plan.ID, km2, false)
	require.NoError(t, err)
	noKeyBytes(t, km2)
	require.Equal(t, solBlockhashFromLabel("bh2"), signed2.NonceOrBlockhash)
	require.NotEqual(t, signed1.Hash, signed2.Hash)
	require.Equal(t, plan.IntentHash, signed2.IntentHash)
	tr2, err := env.st.GetCryptoTransfer(env.ctx, tr1.ID)
	require.NoError(t, err)
	require.Equal(t, 2, tr2.Attempt)
	require.Equal(t, domain.TransferSigned, tr2.Status)
	require.NotEqual(t, tr1.EvidenceID, tr2.EvidenceID, "re-sign creates a new evidence attempt row")
	require.NotEqual(t, tr1.SignedTxSHA256, tr2.SignedTxSHA256)
	require.Equal(t, plannedAmount, tr2.AmountAtomic)
	require.Equal(t, plan.ToAddress, tr2.ToAddress)

	stateOut, err := ex.Broadcast(env.ctx, plan.ID, signed2)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, stateOut.Status)
	require.Equal(t, signed2.Hash, stateOut.TxHash)
	require.Equal(t, uint64(890880), state.solOf(from), "native sweep leaves rent-exempt reserve")
	require.Equal(t, plannedAmount, strconv.FormatUint(state.solOf(dest), 10))
}

func TestBitcoinUTXOSelectionFee(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainBitcoin, impactproof.NetworkLabLocal)
	fx := newBTCTestFixture(t)
	state := newFakeBitcoinState()
	// Only the source wallet is known to the node wallet; the destination is
	// external to listunspent so VerifyTransaction must use scantxoutset (or a
	// confirmed output fallback) for destination balances.
	state.addWalletAddress(fx.Address)
	txidA := strings.Repeat("a", 64)
	txidB := strings.Repeat("b", 64)
	txidC := strings.Repeat("c", 64)
	state.addUTXO(txidC, 1, fx.Address, 30000)
	state.addUTXO(txidA, 0, fx.Address, 100000)
	state.addUTXO(txidB, 2, fx.Address, 45000)
	srv := newFakeBitcoinServer(t, state, nil)
	verSrv := newFakeBitcoinServer(t, state, nil)
	adapter, err := bitcoin.New(bitcoin.Config{
		RPC: srv.URL, VerifierRPC: verSrv.URL, ExpectedChain: "regtest", Now: env.nowFn,
	})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainBitcoin: adapter})
	snap := validWalletSnapshot(impactproof.ChainBitcoin, impactproof.NetworkLabLocal, fx.Address, "175000", nil,
		[]impactproof.CapabilitySkip{{Capability: "bitcoin_non_bitcoin_assets", Reason: "skipped:non_bitcoin_asset"}})
	snap.FeeRateSatPerVB = "2"
	req := impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainBitcoin,
		Network: impactproof.NetworkLabLocal, From: fx.Address, To: fx.DestAddr, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "100000000", MaxFeePercent: 10, MaxSatPerVbyte: 50},
	}
	plan, err := ex.Plan(env.ctx, req)
	require.NoError(t, err)
	require.Len(t, plan.Items, 1)
	item := plan.Items[0]
	require.Equal(t, impactproof.AssetBTCUTXO, item.AssetKind)
	require.True(t, item.Transferable)
	require.Equal(t, "175000", item.BalanceBeforeAtomic)
	amount, ok := new(big.Int).SetString(item.AmountAtomic, 10)
	require.True(t, ok)
	require.True(t, amount.Sign() > 0)
	require.True(t, amount.Int64() < 175000)
	fee := int64(175000) - amount.Int64()
	require.True(t, fee > 0)

	plan2, err := ex.Plan(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, plan.Items[0].AmountAtomic, plan2.Items[0].AmountAtomic)
	require.Equal(t, plan.PlanHash, plan2.PlanHash)

	km := btcKeyMaterial(fx.WIF)
	signed, err := ex.Sign(env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	noKeyBytes(t, km)
	require.NotEmpty(t, signed.Raw)
	require.NotEmpty(t, signed.Hash)
	require.Equal(t, fmt.Sprintf("%d", fee), signed.FeeAtomic)
	require.Empty(t, signed.NonceOrBlockhash)
	require.Equal(t, plan.IntentHash, signed.IntentHash)

	var tx wire.MsgTx
	require.NoError(t, tx.Deserialize(bytes.NewReader(signed.Raw)))
	require.Len(t, tx.TxIn, 3)
	require.Len(t, tx.TxOut, 1)
	// Deterministic; adapts txid ascending order.
	wantOrder := []string{txidA, txidB, txidC}
	for i, in := range tx.TxIn {
		require.Equal(t, wantOrder[i], in.PreviousOutPoint.Hash.String())
		require.GreaterOrEqual(t, in.Sequence, uint32(0xfffffffe), "RBF disabled")
	}
	require.Equal(t, amount.Int64(), tx.TxOut[0].Value)
	decoded, err := adapter.DecodeRawTransaction(env.ctx, impactproof.NetworkLabLocal, signed.Raw)
	require.NoError(t, err)
	require.Equal(t, fx.Address, decoded.From)
	require.Equal(t, fx.DestAddr, decoded.Destination)
	require.Equal(t, item.AmountAtomic, decoded.AmountAtomic)

	// Deterministic RFC6979 signing: same plan yields identical raw bytes.
	km2 := btcKeyMaterial(fx.WIF)
	signedAgain, err := adapter.Sign(env.ctx, plan, km2)
	require.NoError(t, err)
	require.Equal(t, signed.Raw, signedAgain.Raw)
	require.Equal(t, signed.Hash, signedAgain.Hash)

	// Fee rate cap rejected.
	badSnap := snap
	badSnap.FeeRateSatPerVB = "100"
	_, err = ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainBitcoin,
		Network: impactproof.NetworkLabLocal, From: fx.Address, To: fx.DestAddr, Snapshot: badSnap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "100000000", MaxFeePercent: 10, MaxSatPerVbyte: 50},
	})
	require.ErrorIs(t, err, impactproof.ErrFeeCapExceeded)

	stateOut, err := ex.Broadcast(env.ctx, plan.ID, signed)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, stateOut.Status)
	require.Equal(t, signed.Hash, stateOut.TxHash)
	require.Equal(t, 1, state.sendCallsCount())
	require.Equal(t, 1, state.utxoCount())

	res, err := ex.Verify(env.ctx, proof.ID)
	require.NoError(t, err)
	require.True(t, res.Verified, res.Reason)
	require.Equal(t, "verified", res.Status)
	require.Equal(t, impactproof.VerificationModeIndependentRPC, res.Mode)
	proofAfter, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofVerified, proofAfter.Status)
	trAfter, err := env.st.GetCryptoTransfer(env.ctx, stateOut.TransferID)
	require.NoError(t, err)
	require.Equal(t, domain.TransferConfirmed, trAfter.Status)
	require.Equal(t, int64(1), trAfter.Confirmations)
	require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, trAfter.EvidenceID))
	evs, err := env.st.ListCryptoTxEvidence(env.ctx, stateOut.TransferID)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, domain.VerifyIndependentRPC, evs[0].VerificationMode)
}

func TestSolanaAllTokensLocalFork(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainSolana, impactproof.NetworkLabLocal)
	km, from := solanaKeyForLabel(t, "pwnix-v5-t7-solana-spl-key")
	dest := solAddressFromLabel("pwnix-v5-t7-solana-spl-dest")
	mint1 := solAddressFromLabel("pwnix-v5-t7-solana-mint-1")
	mint2 := solAddressFromLabel("pwnix-v5-t7-solana-mint-2")
	src1 := solAddressFromLabel("pwnix-v5-t7-solana-src-1")
	src2 := solAddressFromLabel("pwnix-v5-t7-solana-src-2")
	srcZero := solAddressFromLabel("pwnix-v5-t7-solana-src-zero")
	state := newFakeSolanaState()
	state.setSOL(from, 1_000_000_000)
	state.setMint(mint1, 6)
	state.setMint(mint2, 9)
	state.addTokenAccount(src1, mint1, from, 100, 6, 2039280)
	state.addTokenAccount(src2, mint2, from, 250, 9, 2039280)
	// A zero-balance source token account is intentionally left unclosed to
	// keep the strict offline decoder from accepting unbound CloseAccount
	// instructions (rent stays with this account).
	state.addTokenAccount(srcZero, mint1, from, 0, 6, 2039280)
	execSrv := newFakeSolanaServer(t, state, nil)
	verSrv := newFakeSolanaServer(t, state, nil)
	adapter, err := solana.New(solana.Config{
		RPC: execSrv.URL, VerifierRPC: verSrv.URL, ExpectedGenesis: "test-genesis", Now: env.nowFn,
	})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainSolana: adapter})
	snap := validWalletSnapshot(impactproof.ChainSolana, impactproof.NetworkLabLocal, from, "1000000000",
		[]impactproof.TokenBalance{
			{AssetKind: impactproof.AssetSPL, AssetID: mint1, Decimals: 6, BalanceAtomic: "100"},
			{AssetKind: impactproof.AssetSPL, AssetID: mint2, Decimals: 9, BalanceAtomic: "250"},
		}, nil)
	snap.RentExemptReserveAtomic = "2039280"
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainSolana,
		Network: impactproof.NetworkLabLocal, From: from, To: dest, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "1000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	require.Len(t, plan.Items, 3)
	require.Equal(t, impactproof.AssetSPL, plan.Items[0].AssetKind)
	require.True(t, plan.Items[0].Transferable)
	require.Equal(t, impactproof.AssetSPL, plan.Items[1].AssetKind)
	require.True(t, plan.Items[1].Transferable)
	require.Equal(t, impactproof.AssetNative, plan.Items[2].AssetKind)
	require.True(t, plan.Items[2].Transferable)
	nativePlanned := plan.Items[2].AmountAtomic

	for i := 0; i < 3; i++ {
		keyMat, _ := solanaKeyForLabel(t, "pwnix-v5-t7-solana-spl-key")
		signed, err := ex.Sign(env.ctx, plan.ID, keyMat, false)
		require.NoError(t, err)
		noKeyBytes(t, keyMat)
		out, err := ex.Broadcast(env.ctx, plan.ID, signed)
		require.NoError(t, err)
		require.Equal(t, impactproof.TransferBroadcast, out.Status)
	}
	_ = km
	require.Equal(t, uint64(890880), state.solOf(from))
	destBal, err := strconv.ParseUint(nativePlanned, 10, 64)
	require.NoError(t, err)
	require.Equal(t, destBal, state.solOf(dest))
	require.False(t, state.hasTokenAccount(src1), "source token account closed after sweep")
	require.False(t, state.hasTokenAccount(src2))
	require.True(t, state.hasTokenAccount(srcZero), "zero-balance source account intentionally left unclosed")

	res, err := ex.Verify(env.ctx, proof.ID)
	require.NoError(t, err)
	require.True(t, res.Verified, res.Reason)
	require.Equal(t, "verified", res.Status)
	require.Equal(t, impactproof.VerificationModeIndependentRPC, res.Mode)
	proofAfter, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofVerified, proofAfter.Status)
	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 3)
	for _, tr := range transfers {
		got, err := env.st.GetCryptoTransfer(env.ctx, tr.ID)
		require.NoError(t, err)
		require.Equal(t, domain.TransferConfirmed, got.Status)
		require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, got.EvidenceID))
	}
}

func TestUnsupportedTokenSkip(t *testing.T) {
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, "1000000000000000000")
	tokenA := common.HexToAddress("0x1000000000000000000000000000000000000001").Hex()
	wrongKindID := "0x9999999999999999999999999999999999999999"
	state.addToken(tokenA, 6, "A", map[string]string{from: "500"})
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, "1000000000000000000",
		[]impactproof.TokenBalance{
			{AssetKind: impactproof.AssetERC20, AssetID: tokenA, Symbol: "A", Decimals: 6, BalanceAtomic: "500"},
			{AssetKind: impactproof.AssetSPL, AssetID: wrongKindID, Symbol: "BAD", Decimals: 6, BalanceAtomic: "77"},
		},
		[]impactproof.CapabilitySkip{{Capability: "evm_token", Reason: "skipped:unsupported_token_standard"}})
	plan, err := ex.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.NoError(t, err)
	unsupported := 0
	transferable := 0
	for _, item := range plan.Items {
		if item.Transferable {
			transferable++
			continue
		}
		if item.SkipReason == "skipped:unsupported_token_standard" {
			unsupported++
		}
	}
	require.GreaterOrEqual(t, unsupported, 2, "wrong-kind token and snapshot capability skip are both recorded as unsupported token skips")
	require.Equal(t, 2, transferable, "only supported token A and native are transferable")
	require.Equal(t, impactproof.AssetNative, plan.Items[len(plan.Items)-1].AssetKind)
	require.True(t, plan.Items[len(plan.Items)-1].Transferable)
	// Unsupported token is never signed/broadcast.
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed, err := ex.Sign(env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	require.Equal(t, tokenA, mustDecodeAssetID(t, adapter, env.ctx, signed.Raw))
}

func mustDecodeAssetID(t *testing.T, tv impactproof.TransactionVerifier, ctx context.Context, raw []byte) string {
	t.Helper()
	dec, err := tv.DecodeRawTransaction(ctx, impactproof.NetworkLabLocal, raw)
	require.NoError(t, err)
	return dec.AssetID
}
