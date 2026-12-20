package cryptoproof

import (
	"fmt"
	"math/big"
	"sort"
	"strings"

	"pwnix/internal/impactproof"
)

// Truthful per-asset skip reasons shared by the chain adapters. The strings
// match spec §6.5/§8.2-8.5 exact vocabulary.
const (
	ReasonZeroBalance              = "skipped:zero_balance"
	ReasonTransferSimulationFailed = "skipped:transfer_simulation_failed"
	ReasonInsufficientGas          = "insufficient_gas"
	ReasonDust                     = "skipped:dust"
	ReasonRentRequired             = "skipped:rent_required"
	ReasonToken2022Unsupported     = "skipped:token2022_unsupported"
	ReasonUnsupportedTokenStandard = "skipped:unsupported_token_standard"
	ReasonTokenAccountMissing      = "skipped:token_account_missing"
	ReasonTokenAccountFrozen       = "skipped:token_account_frozen"
	ReasonInsufficientFunds        = "skipped:insufficient_funds"
	ReasonInvalidTokenAddress      = "skipped:invalid_token_address"
)

// CandidateTokens returns a deterministic sorted copy of snapshot tokens
// (asset kind, case-insensitive asset id, exact asset id).
func CandidateTokens(snapshot impactproof.WalletSnapshot) []impactproof.TokenBalance {
	out := append([]impactproof.TokenBalance(nil), snapshot.Tokens...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].AssetKind != out[j].AssetKind {
			return out[i].AssetKind < out[j].AssetKind
		}
		li := strings.ToLower(out[i].AssetID)
		lj := strings.ToLower(out[j].AssetID)
		if li != lj {
			return li < lj
		}
		return out[i].AssetID < out[j].AssetID
	})
	return out
}

// SyntheticSkipItems converts snapshot capability skips into explicit
// non-transferable PlanItems so unsupported token standards are visible in
// the plan with their exact reason. Only EVM/Solana token skips are mapped;
// Bitcoin non-bitcoin asset skips stay in token_scope.
func SyntheticSkipItems(chain impactproof.Chain, snapshot impactproof.WalletSnapshot) []impactproof.PlanItem {
	if len(snapshot.Skipped) == 0 || chain == impactproof.ChainBitcoin {
		return nil
	}
	kind := impactproof.AssetERC20
	if chain == impactproof.ChainSolana {
		kind = impactproof.AssetSPL
	}
	out := make([]impactproof.PlanItem, 0, len(snapshot.Skipped))
	for _, skip := range snapshot.Skipped {
		assetID := "skip:" + strings.ToLower(strings.TrimSpace(skip.Capability)) + ":" + strings.ToLower(strings.TrimSpace(skip.Reason))
		if len(assetID) > 256 {
			assetID = assetID[:256]
		}
		out = append(out, impactproof.PlanItem{
			AssetKind:           kind,
			AssetID:             assetID,
			Symbol:              skip.Capability,
			Decimals:            0,
			AmountAtomic:        "0",
			BalanceBeforeAtomic: "0",
			Transferable:        false,
			SkipReason:          skip.Reason,
		})
	}
	return out
}

// PlanItemSymbolOrDefault returns symbol or a chain default for a native item.
func NativeSymbol(chain impactproof.Chain) string {
	switch chain {
	case impactproof.ChainEVM:
		return "ETH"
	case impactproof.ChainSolana:
		return "SOL"
	case impactproof.ChainBitcoin:
		return "BTC"
	default:
		return "NATIVE"
	}
}

// NativeTransferAmount computes balance - reserve - fees; ok is false when
// the result is non-positive.
func NativeTransferAmount(balance, reserve, fees string) (string, bool, error) {
	b, err := ParseAtomic("native balance", balance, true)
	if err != nil {
		return "", false, err
	}
	r, err := ParseAtomic("native reserve", reserve, true)
	if err != nil {
		return "", false, err
	}
	f, err := ParseAtomic("native fees", fees, true)
	if err != nil {
		return "", false, err
	}
	need := new(big.Int).Add(r, f)
	if b.Cmp(need) <= 0 {
		return "0", false, nil
	}
	return new(big.Int).Sub(b, need).String(), true, nil
}

// ValidatePlanItemAmounts validates a plan item's atomic amounts before an
// adapter returns it.
func ValidatePlanItemAmounts(item impactproof.PlanItem) error {
	if _, err := ParseAtomic("plan item amount_atomic", item.AmountAtomic, true); err != nil {
		return err
	}
	if _, err := ParseAtomic("plan item balance_before_atomic", item.BalanceBeforeAtomic, true); err != nil {
		return err
	}
	return nil
}

// AtomicGreaterThan reports whether a > b for canonical atomic strings.
func AtomicGreaterThan(a, b string) (bool, error) {
	an, err := ParseAtomic("atomic a", a, true)
	if err != nil {
		return false, err
	}
	bn, err := ParseAtomic("atomic b", b, true)
	if err != nil {
		return false, err
	}
	return an.Cmp(bn) > 0, nil
}

// FinalizePlanHashes fills an adapter SweepPlan's IntentHash and PlanHash from
// the request intent plus the finalized transferable items/effective fee
// policy. Executor.Plan recomputes the same canonical hashes independently and
// overwrites them fail-closed; this helper keeps direct adapter calls truthful.
func FinalizePlanHashes(req impactproof.SweepRequest, plan *impactproof.SweepPlan, effectivePolicy impactproof.FeePolicy) error {
	if plan == nil {
		return fmt.Errorf("cryptoproof: plan is required")
	}
	assets := make([]impactproof.AssetAmount, 0, len(plan.Items))
	for _, item := range plan.Items {
		if !item.Transferable {
			continue
		}
		assets = append(assets, impactproof.AssetAmount{
			AssetKind: item.AssetKind, AssetID: item.AssetID,
			AmountAtomic: item.AmountAtomic, Decimals: item.Decimals,
		})
	}
	intent := req.Intent
	intent.Assets = assets
	intent.FromAddress = plan.FromAddress
	intent.ToAddress = plan.ToAddress
	intent.NativeReserveAtomic = effectivePolicy.ReserveAtomic
	intent.FeePolicy = effectivePolicy
	intentHash, err := impactproof.ComputeIntentHash(intent)
	if err != nil {
		return err
	}
	plan.IntentHash = intentHash
	planHash, err := impactproof.ComputePlanHash(*plan)
	if err != nil {
		return err
	}
	plan.PlanHash = planHash
	return nil
}
