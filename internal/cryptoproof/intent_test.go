package cryptoproof_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

func TestKeyMaterialAndPlanHelpers(t *testing.T) {
	original := impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte{1, 2, 3}}
	copied, err := cryptoproof.CopyKeyBytes(original, "evm_private_key")
	require.NoError(t, err)
	require.Equal(t, original.Bytes, copied)
	copied[0] = 9
	require.Equal(t, byte(1), original.Bytes[0], "copy must be independent")
	_, err = cryptoproof.CopyKeyBytes(original, "solana_keypair")
	require.Error(t, err)
	_, err = cryptoproof.CopyKeyBytes(impactproof.KeyMaterial{Format: "evm_private_key"}, "evm_private_key")
	require.Error(t, err)
	cryptoproof.ZeroKeyMaterial(&original)
	require.Equal(t, []byte{0, 0, 0}, original.Bytes)

	for _, method := range []string{"native_transfer", "erc20_transfer", "spl_transfer_checked", "native_sol_transfer", "utxo_spend"} {
		require.True(t, cryptoproof.AllowedTransferMethod(method))
	}
	for _, method := range []string{"approve", "transferFrom", "multicall", "swap", "stake", "deploy", ""} {
		require.False(t, cryptoproof.AllowedTransferMethod(method))
	}

	tokens := []impactproof.TokenBalance{
		{AssetKind: impactproof.AssetERC20, AssetID: "0xBBB", Decimals: 18, BalanceAtomic: "1"},
		{AssetKind: impactproof.AssetERC20, AssetID: "0xaaa", Decimals: 6, BalanceAtomic: "2"},
		{AssetKind: impactproof.AssetERC20, AssetID: "0xCCC", Decimals: 8, BalanceAtomic: "3"},
	}
	sorted := cryptoproof.CandidateTokens(impactproof.WalletSnapshot{Tokens: tokens})
	require.Equal(t, []string{"0xaaa", "0xBBB", "0xCCC"}, []string{sorted[0].AssetID, sorted[1].AssetID, sorted[2].AssetID})

	skips := cryptoproof.SyntheticSkipItems(impactproof.ChainEVM, impactproof.WalletSnapshot{
		Skipped: []impactproof.CapabilitySkip{{Capability: "evm_token", Reason: "skipped:unsupported_token_standard"}},
	})
	require.Len(t, skips, 1)
	require.False(t, skips[0].Transferable)
	require.Equal(t, impactproof.AssetERC20, skips[0].AssetKind)
	require.Equal(t, "skipped:unsupported_token_standard", skips[0].SkipReason)
	require.Nil(t, cryptoproof.SyntheticSkipItems(impactproof.ChainBitcoin, impactproof.WalletSnapshot{
		Skipped: []impactproof.CapabilitySkip{{Capability: "bitcoin_non_bitcoin_assets", Reason: "skipped:non_bitcoin_asset"}},
	}))

	amount, ok, err := cryptoproof.NativeTransferAmount("1000", "100", "50")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "850", amount)
	amount, ok, err = cryptoproof.NativeTransferAmount("100", "100", "50")
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "0", amount)
	_, _, err = cryptoproof.NativeTransferAmount("-1", "0", "0")
	require.Error(t, err)

	validItem := impactproof.PlanItem{AssetKind: impactproof.AssetNative, AmountAtomic: "1", BalanceBeforeAtomic: "2"}
	require.NoError(t, cryptoproof.ValidatePlanItemAmounts(validItem))
	validItem.AmountAtomic = "0.5"
	require.Error(t, cryptoproof.ValidatePlanItemAmounts(validItem))
	err = cryptoproof.ValidatePlanItemAmounts(impactproof.PlanItem{AssetKind: impactproof.AssetNative, AmountAtomic: "1", BalanceBeforeAtomic: "0.1"})
	require.Error(t, err)

	gt, err := cryptoproof.AtomicGreaterThan("2", "1")
	require.NoError(t, err)
	require.True(t, gt)
	gt, err = cryptoproof.AtomicGreaterThan("1", "1")
	require.NoError(t, err)
	require.False(t, gt)

	signed := impactproof.SignedTransaction{Raw: []byte{1}, Hash: "0xabc", FeeAtomic: "1", IntentHash: "sha256:" + "a"}
	require.NoError(t, cryptoproof.ValidateSignedPayload(signed, signed.IntentHash))
	require.Error(t, cryptoproof.ValidateSignedPayload(signed, "sha256:other"))
	signed.Raw = nil
	require.Error(t, cryptoproof.ValidateSignedPayload(signed, signed.IntentHash))
	signed.Raw = []byte{1}
	signed.FeeAtomic = "-1"
	require.Error(t, cryptoproof.ValidateSignedPayload(signed, signed.IntentHash))
}
