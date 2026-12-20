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
