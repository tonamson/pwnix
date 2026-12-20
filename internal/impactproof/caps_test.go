package impactproof_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/impactproof"
)

func newEVMPlanRequestForCaps(t *testing.T, feePolicy impactproof.FeePolicy, native string) (*testEnv, *impactproof.Executor, impactproof.PlanRequest) {
	t.Helper()
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, native)
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, native, nil, nil)
	req := impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: from, To: to, Snapshot: snap, FeePolicy: feePolicy,
	}
	return env, ex, req
}

func TestFeeCapRejected(t *testing.T) {
	// MaxTotalFeeAtomic below the estimated fee (8.6e13 wei with default fake
	// base fee 1 gwei, tokenless native gas 21000) is rejected.
	env, ex, req := newEVMPlanRequestForCaps(t, impactproof.FeePolicy{MaxTotalFeeAtomic: "1", MaxFeePercent: 10}, "1000000000000000000")
	_, err := ex.Plan(env.ctx, req)
	require.ErrorIs(t, err, impactproof.ErrFeeCapExceeded)

	// MaxFeeAtomic caps maxFeePerGas; base fee 1 gwei exceeds 1 wei.
	env2, ex2, req2 := newEVMPlanRequestForCaps(t, impactproof.FeePolicy{MaxFeeAtomic: "1", MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10}, "1000000000000000000")
	_, err = ex2.Plan(env2.ctx, req2)
	require.ErrorIs(t, err, impactproof.ErrFeeCapExceeded)

	// MaxFeePercent (default 10%) rejects when fee is >10% of swept native
	// value: native 1e14 wei, fee 2.1e13 wei = 21%.
	env3, ex3, req3 := newEVMPlanRequestForCaps(t, impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10}, "100000000000000")
	_, err = ex3.Plan(env3.ctx, req3)
	require.ErrorIs(t, err, impactproof.ErrFeeCapExceeded)

	// Invalid/negative/overflow fee policy fails validation.
	env4, ex4, req4 := newEVMPlanRequestForCaps(t, impactproof.FeePolicy{MaxTotalFeeAtomic: "-1"}, "1000000000000000000")
	_, err = ex4.Plan(env4.ctx, req4)
	require.Error(t, err)
	require.NotErrorIs(t, err, impactproof.ErrFeeCapExceeded)
}

func TestFeeCapsValidationAndDefaults(t *testing.T) {
	norm, err := impactproof.NormalizeFeePolicy(impactproof.FeePolicy{})
	require.NoError(t, err)
	require.Equal(t, 10, norm.MaxFeePercent)
	require.Equal(t, 50, norm.MaxSatPerVbyte)

	_, err = impactproof.NormalizeFeePolicy(impactproof.FeePolicy{MaxFeePercent: -1})
	require.Error(t, err)
	_, err = impactproof.NormalizeFeePolicy(impactproof.FeePolicy{MaxFeePercent: 101})
	require.Error(t, err)
	_, err = impactproof.NormalizeFeePolicy(impactproof.FeePolicy{MaxSatPerVbyte: -1})
	require.Error(t, err)
	for _, bad := range []string{"-1", "0.5", "1.0", "not-atomic", "0001", "115792089237316195423570985008687907853269984665640564039457584007913129639936"} {
		_, err = impactproof.NormalizeFeePolicy(impactproof.FeePolicy{MaxFeeAtomic: bad})
		require.Error(t, err, "bad atomic %q", bad)
	}

	policy := impactproof.FeePolicy{MaxTotalFeeAtomic: "1000", MaxFeePercent: 10, MaxSatPerVbyte: 50}
	// Exact boundary: fee 100 * 100 <= swept 1000 * 10.
	require.NoError(t, impactproof.CheckFeeTotalCaps(policy, "100", "1000"))
	require.ErrorIs(t, impactproof.CheckFeeTotalCaps(policy, "101", "1000"), impactproof.ErrFeeCapExceeded)
	require.ErrorIs(t, impactproof.CheckFeeTotalCaps(policy, "1001", "100000"), impactproof.ErrFeeCapExceeded)
	require.ErrorIs(t, impactproof.CheckFeeTotalCaps(policy, "1", "0"), impactproof.ErrFeeCapExceeded)
	require.NoError(t, impactproof.CheckFeeTotalCaps(policy, "0", "0"))

	require.NoError(t, impactproof.CheckFeeLimit("max_fee_per_gas", "10", ""))
	require.NoError(t, impactproof.CheckFeeLimit("max_fee_per_gas", "10", "10"))
	require.ErrorIs(t, impactproof.CheckFeeLimit("max_fee_per_gas", "11", "10"), impactproof.ErrFeeCapExceeded)
	require.Error(t, impactproof.CheckFeeLimit("max_fee_per_gas", "-1", "10"))

	require.Equal(t, "500000000000000", impactproof.EffectiveNativeReserve(impactproof.ChainEVM, impactproof.NetworkMainnet, impactproof.FeePolicy{}))
	require.Equal(t, "0", impactproof.EffectiveNativeReserve(impactproof.ChainEVM, impactproof.NetworkLabLocal, impactproof.FeePolicy{}))
	require.Equal(t, "123", impactproof.EffectiveNativeReserve(impactproof.ChainEVM, impactproof.NetworkLabLocal, impactproof.FeePolicy{ReserveAtomic: "123"}))

	sum, err := impactproof.SumAtomicStrings("fee", "10", "20", "0")
	require.NoError(t, err)
	require.Equal(t, "30", sum)
	_, err = impactproof.SumAtomicStrings("fee", "-1")
	require.Error(t, err)
}
