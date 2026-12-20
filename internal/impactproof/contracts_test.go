package impactproof_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/impactproof"
)

func testSHA(hexChar string) string {
	return "sha256:" + strings.Repeat(hexChar, 64)
}

func TestInspectionContractsValidation(t *testing.T) {
	for _, c := range []impactproof.Chain{
		impactproof.ChainEVM, impactproof.ChainSolana, impactproof.ChainBitcoin,
	} {
		require.True(t, c.Valid(), "chain %s", c)
	}
	require.False(t, impactproof.Chain("cosmos").Valid())
	require.False(t, impactproof.Chain("").Valid())

	for _, n := range []impactproof.Network{
		impactproof.NetworkLabLocal, impactproof.NetworkTestnet, impactproof.NetworkMainnet,
	} {
		require.True(t, n.Valid(), "network %s", n)
	}
	require.False(t, impactproof.Network("devnet").Valid())

	for _, a := range []impactproof.AssetKind{
		impactproof.AssetNative, impactproof.AssetERC20, impactproof.AssetSPL, impactproof.AssetBTCUTXO,
	} {
		require.True(t, a.Valid(), "asset kind %s", a)
	}
	require.False(t, impactproof.AssetKind("erc721").Valid())

	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	token := impactproof.TokenBalance{
		AssetKind:       impactproof.AssetERC20,
		AssetID:         "0x0000000000000000000000000000000000000aAa",
		Symbol:          "USDT",
		Decimals:        6,
		BalanceAtomic:   "500",
		Owner:           "0x0000000000000000000000000000000000000bBb",
		AllowanceAtomic: "0",
	}
	require.NoError(t, token.Validate())
	token.BalanceAtomic = "0.5"
	require.Error(t, token.Validate(), "fractional atomic balance must fail")
	token.BalanceAtomic = "-1"
	require.Error(t, token.Validate())
	token.BalanceAtomic = "500"
	token.Decimals = 37
	require.Error(t, token.Validate())
	token.Decimals = 6
	token.AssetKind = impactproof.AssetKind("bogus")
	require.Error(t, token.Validate())
	token.AssetKind = impactproof.AssetERC20
	token.AssetID = ""
	require.Error(t, token.Validate(), "erc20 requires asset id")
	token.AssetKind = impactproof.AssetNative
	token.AssetID = ""
	token.Decimals = 18
	require.NoError(t, token.Validate())

	req := impactproof.InspectRequest{
		EngagementID:   "eng-1",
		Address:        "0x0000000000000000000000000000000000000aAa",
		Chain:          impactproof.ChainEVM,
		Network:        impactproof.NetworkLabLocal,
		TokenAllowlist: []string{"0x0000000000000000000000000000000000000aAa"},
		FromBlock:      1,
		ToBlock:        100,
		MaxCalls:       50,
		Deadline:       now.Add(time.Minute),
		RPCRef:         "rpc-ref-1",
	}
	require.NoError(t, req.Validate())
	req.Chain = impactproof.Chain("cosmos")
	require.Error(t, req.Validate())
	req.Chain = impactproof.ChainEVM
	req.Network = impactproof.Network("devnet")
	require.Error(t, req.Validate())
	req.Network = impactproof.NetworkLabLocal
	req.Address = ""
	require.Error(t, req.Validate())
	req.Address = "0x0000000000000000000000000000000000000aAa"
	req.FromBlock = 101
	req.ToBlock = 100
	require.Error(t, req.Validate())
	req.FromBlock = -1
	req.ToBlock = 100
	require.Error(t, req.Validate())

	snap := impactproof.WalletSnapshot{
		Chain:                   impactproof.ChainEVM,
		Network:                 impactproof.NetworkLabLocal,
		Address:                 "0x0000000000000000000000000000000000000aAa",
		NativeAtomic:            "1000000000000000000",
		Tokens:                  []impactproof.TokenBalance{token},
		Skipped:                 []impactproof.CapabilitySkip{{Capability: "evm_token", Reason: "skipped:unsupported_token_standard"}},
		BlockHeight:             "100",
		CapturedAt:              now,
		RawResponseSHA256:       testSHA("a"),
		RPCRef:                  "rpc-ref-1",
		RentExemptReserveAtomic: "2039280",
	}
	require.NoError(t, snap.Validate())
	snap.RawResponseSHA256 = "sha256:bad"
	require.Error(t, snap.Validate())
	snap.RawResponseSHA256 = testSHA("a")
	snap.BlockHeight = "-1"
	require.Error(t, snap.Validate())
	snap.BlockHeight = "100"
	snap.NativeAtomic = "-1"
	require.Error(t, snap.Validate())
	snap.NativeAtomic = "1000"
	snap.CapturedAt = time.Time{}
	require.Error(t, snap.Validate(), "captured_at is required")
	snap.CapturedAt = now
	snap.Tokens = append(snap.Tokens, impactproof.TokenBalance{AssetKind: impactproof.AssetERC20, AssetID: "0xtok", Decimals: 6, BalanceAtomic: "-2"})
	require.Error(t, snap.Validate())
	snap.Tokens = []impactproof.TokenBalance{token}
	snap.Skipped = append(snap.Skipped, impactproof.CapabilitySkip{Capability: "x", Reason: ""})
	require.Error(t, snap.Validate())
	snap.Skipped = nil
	snap.FeeRateSatPerVB = "-1"
	require.Error(t, snap.Validate())
	snap.FeeRateSatPerVB = "1.5"
	require.NoError(t, snap.Validate())
	snap.RentExemptReserveAtomic = "-1"
	require.Error(t, snap.Validate())
	snap.RentExemptReserveAtomic = "not-atomic"
	require.Error(t, snap.Validate())
	snap.RentExemptReserveAtomic = "2039280"
	require.NoError(t, snap.Validate())

	cap := impactproof.Capability{Name: "rpc", Status: "available"}
	require.NoError(t, cap.Validate())
	cap.Status = "bogus"
	require.Error(t, cap.Validate())
	cap.Status = "skipped"
	cap.Reason = ""
	require.Error(t, cap.Validate(), "skipped capability requires a reason")
	cap.Reason = "skipped:token2022_unsupported"
	require.NoError(t, cap.Validate())
	cap.Status = "available"
	cap.Name = ""
	require.Error(t, cap.Validate())

	skip := impactproof.CapabilitySkip{Capability: "solana_token2022", Reason: "skipped:token2022_unsupported"}
	require.NoError(t, skip.Validate())
	skip.Reason = ""
	require.Error(t, skip.Validate())

	km := impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte{1, 2, 3}}
	km.Zero()
	require.Equal(t, []byte{0, 0, 0}, km.Bytes, "Zero wipes key material bytes")
	require.Error(t, impactproof.Chain("").Validate())
}

type fakeInspector struct{}

func (fakeInspector) Chain() impactproof.Chain { return impactproof.ChainEVM }
func (fakeInspector) Networks() []impactproof.Network {
	return []impactproof.Network{impactproof.NetworkLabLocal}
}
func (fakeInspector) ValidateAddress(string) error                          { return nil }
func (fakeInspector) DeriveAddress(impactproof.KeyMaterial) (string, error) { return "", nil }
func (fakeInspector) Inspect(context.Context, impactproof.InspectRequest) (impactproof.WalletSnapshot, error) {
	return impactproof.WalletSnapshot{}, nil
}
func (fakeInspector) Capabilities() []impactproof.Capability { return nil }

func TestInspectorContractAndErrors(t *testing.T) {
	var inspector impactproof.Inspector = fakeInspector{}
	require.Equal(t, impactproof.ChainEVM, inspector.Chain())
	require.Equal(t, []impactproof.Network{impactproof.NetworkLabLocal}, inspector.Networks())
	require.Error(t, impactproof.ErrChainUnsupported)
	require.Error(t, impactproof.ErrInspectionIncomplete)
}

type fakeSweeperAdapter struct {
	fakeInspector
}

func (fakeSweeperAdapter) PlanSweep(context.Context, impactproof.SweepRequest) (impactproof.SweepPlan, error) {
	return impactproof.SweepPlan{}, nil
}
func (fakeSweeperAdapter) Sign(context.Context, impactproof.SweepPlan, impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	return impactproof.SignedTransaction{}, nil
}
func (fakeSweeperAdapter) Broadcast(context.Context, impactproof.SignedTransaction) (impactproof.TxHash, error) {
	return "", nil
}
func (fakeSweeperAdapter) Receipt(context.Context, impactproof.TxHash) (impactproof.TxReceipt, error) {
	return impactproof.TxReceipt{}, nil
}

func TestSweepContractsValidation(t *testing.T) {
	var adapter impactproof.ChainAdapter = fakeSweeperAdapter{}
	require.Equal(t, impactproof.ChainEVM, adapter.Chain())
	require.Equal(t, "planned", impactproof.TransferPlanned)
	require.Equal(t, "signed", impactproof.TransferSigned)
	require.Equal(t, "broadcast", impactproof.TransferBroadcast)
	require.Equal(t, "confirmed", impactproof.TransferConfirmed)
	require.Equal(t, "failed", impactproof.TransferFailed)
	require.Equal(t, "skipped", impactproof.TransferSkipped)
	require.Equal(t, "reverted", impactproof.TransferReverted)
	for _, sentinel := range []error{
		impactproof.ErrTxConflict, impactproof.ErrIntentMismatch, impactproof.ErrFeeCapExceeded,
		impactproof.ErrNonceConflict, impactproof.ErrSimulationFailed, impactproof.ErrVerifierRequired,
		impactproof.ErrReceiptNotFound, impactproof.ErrBlockhashExpired, impactproof.ErrDryRun,
		impactproof.ErrDryRunBroadcast, impactproof.ErrArbitraryCall,
	} {
		require.Error(t, sentinel)
	}
	require.ErrorIs(t, impactproof.ErrDryRunBroadcast, impactproof.ErrDryRun)

	ctx := impactproof.WithAdapterContext(context.Background(), impactproof.AdapterContext{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
	})
	ac, ok := impactproof.AdapterContextFromContext(ctx)
	require.True(t, ok)
	require.Equal(t, "eng-1", ac.EngagementID)
	require.Equal(t, impactproof.ChainEVM, ac.Chain)

	validReceipt := impactproof.TxReceipt{
		TxHash: "0xabc", BlockNumber: 10, BlockHash: "0xbh", Confirmations: 1,
		Status: "success", FeeAtomic: "21000", RawResponseSHA256: testSHA("a"),
	}
	require.NoError(t, validReceipt.Validate())
	bad := validReceipt
	require.Error(t, (impactproof.TxReceipt{}).Validate())
	bad.BlockNumber = 0
	require.Error(t, bad.Validate())
	bad = validReceipt
	bad.BlockHash = ""
	require.Error(t, bad.Validate())
	bad = validReceipt
	bad.Status = "unknown"
	require.Error(t, bad.Validate())
	bad = validReceipt
	bad.Confirmations = 0
	require.Error(t, bad.Validate())
	bad = validReceipt
	bad.RawResponseSHA256 = "sha256:bad"
	require.Error(t, bad.Validate())
	bad = validReceipt
	bad.FeeAtomic = "1.5"
	require.Error(t, bad.Validate())

	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	intent := impactproof.TransferIntent{
		EngagementID: "eng-1", ProofRunID: "proof-1",
		Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		FromAddress: "0xfrom", ToAddress: "0xto",
		Assets:              []impactproof.AssetAmount{{AssetKind: impactproof.AssetNative, AmountAtomic: "100", Decimals: 18}},
		NativeReserveAtomic: "0",
		FeePolicy:           impactproof.FeePolicy{MaxTotalFeeAtomic: "10", MaxFeePercent: 10, MaxSatPerVbyte: 50},
		TokenScopeHash:      testSHA("b"), CreatedAt: now,
	}
	require.NoError(t, intent.Validate())
	badIntent := intent
	badIntent.EngagementID = ""
	require.Error(t, badIntent.Validate())
	badIntent = intent
	badIntent.Chain = impactproof.Chain("cosmos")
	require.Error(t, badIntent.Validate())
	badIntent = intent
	badIntent.CreatedAt = now.In(time.FixedZone("x", 60))
	require.Error(t, badIntent.Validate())
	badIntent = intent
	badIntent.Assets = []impactproof.AssetAmount{{AssetKind: impactproof.AssetERC20, AssetID: "", AmountAtomic: "1"}}
	require.Error(t, badIntent.Validate())
	badIntent = intent
	badIntent.FeePolicy.MaxFeePercent = 101
	require.Error(t, badIntent.Validate())
	badIntent = intent
	badIntent.TokenScopeHash = "bad"
	require.Error(t, badIntent.Validate())

	asset := impactproof.AssetAmount{AssetKind: impactproof.AssetNative, AmountAtomic: "0", Decimals: 18}
	require.NoError(t, asset.Validate())
	asset.AmountAtomic = "-1"
	require.Error(t, asset.Validate())
	asset = impactproof.AssetAmount{AssetKind: impactproof.AssetERC20, AssetID: "0xt", AmountAtomic: "1", Decimals: 6}
	require.NoError(t, asset.Validate())
	asset.AssetID = ""
	require.Error(t, asset.Validate())
	asset.AssetID = "0xt"
	asset.Decimals = 37
	require.Error(t, asset.Validate())
}
