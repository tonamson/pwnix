package impactproof

import (
	"fmt"
	"math/big"
	"strings"
)

// Default fee policy values from spec §8.2/§8.4/§10.2. No USD oracle or
// fiat conversion is used anywhere in V5.
const (
	DefaultMaxFeePercent  = 10
	DefaultMaxSatPerVbyte = 50
	// DefaultMaxTransfersPerPlan is the default transfer/plan cap (spec §10.2).
	DefaultMaxTransfersPerPlan = 10
	// EVMMainnetDefaultReserveWei is 0.0005 ETH in wei for live mainnet; lab
	// default reserve is 0.
	EVMMainnetDefaultReserveWei = "500000000000000"
)

// NormalizeFeePolicy validates the fee policy fields and applies defaults:
// MaxFeePercent 0 => 10 (10%), MaxSatPerVbyte 0 => 50 sat/vB. Negative,
// fractional or overflowing atomic values and out-of-range percentages are
// rejected fail-closed.
func NormalizeFeePolicy(p FeePolicy) (FeePolicy, error) {
	for _, field := range []struct {
		name  string
		value string
	}{
		{"max_fee_atomic", p.MaxFeeAtomic},
		{"max_priority_fee_atomic", p.MaxPriorityFeeAtomic},
		{"max_total_fee_atomic", p.MaxTotalFeeAtomic},
		{"reserve_atomic", p.ReserveAtomic},
	} {
		if err := validateAtomic("fee_policy "+field.name, field.value, false); err != nil {
			return FeePolicy{}, err
		}
	}
	if p.MaxFeePercent < 0 || p.MaxFeePercent > 100 {
		return FeePolicy{}, fmt.Errorf("impactproof: fee_policy max_fee_percent must be between 0 and 100")
	}
	if p.MaxSatPerVbyte < 0 || p.MaxSatPerVbyte > 100000 {
		return FeePolicy{}, fmt.Errorf("impactproof: fee_policy max_sat_per_vbyte must be between 0 and 100000")
	}
	if p.MaxFeePercent == 0 {
		p.MaxFeePercent = DefaultMaxFeePercent
	}
	if p.MaxSatPerVbyte == 0 {
		p.MaxSatPerVbyte = DefaultMaxSatPerVbyte
	}
	return p, nil
}

// parseAtomicBig parses a validated non-negative uint256 atomic integer.
func parseAtomicBig(field, value string, required bool) (*big.Int, error) {
	if err := validateAtomic(field, value, required); err != nil {
		return nil, err
	}
	if value == "" {
		if required {
			return nil, fmt.Errorf("impactproof: %s is required", field)
		}
		return nil, nil
	}
	n, ok := new(big.Int).SetString(value, 10)
	if !ok {
		return nil, fmt.Errorf("impactproof: %s is not a base-10 integer", field)
	}
	return n, nil
}

// CheckFeeLimit enforces one per-unit fee cap when the cap is configured.
func CheckFeeLimit(field, valueAtomic, capAtomic string) error {
	value, err := parseAtomicBig(field, valueAtomic, true)
	if err != nil {
		return err
	}
	if strings.TrimSpace(capAtomic) == "" {
		return nil
	}
	limit, err := parseAtomicBig("fee cap "+field, capAtomic, true)
	if err != nil {
		return err
	}
	if value.Cmp(limit) > 0 {
		return fmt.Errorf("%w: %s %s exceeds cap %s", ErrFeeCapExceeded, field, value.String(), limit.String())
	}
	return nil
}

// CheckFeeTotalCaps enforces MaxTotalFeeAtomic and
// MaxFeePercent (default 10%) against the swept native value. Fee and swept
// values are atomic integers in the chain's native unit; no USD conversion is
// performed.
func CheckFeeTotalCaps(policy FeePolicy, totalFeeAtomic, sweptNativeAtomic string) error {
	normalized, err := NormalizeFeePolicy(policy)
	if err != nil {
		return err
	}
	totalFee, err := parseAtomicBig("total fee", totalFeeAtomic, true)
	if err != nil {
		return err
	}
	if normalized.MaxTotalFeeAtomic != "" {
		limit, err := parseAtomicBig("max_total_fee_atomic", normalized.MaxTotalFeeAtomic, true)
		if err != nil {
			return err
		}
		if totalFee.Cmp(limit) > 0 {
			return fmt.Errorf("%w: total fee %s exceeds max_total_fee_atomic %s", ErrFeeCapExceeded, totalFee.String(), limit.String())
		}
	}
	if totalFee.Sign() == 0 {
		return nil
	}
	swept, err := parseAtomicBig("swept native value", sweptNativeAtomic, true)
	if err != nil {
		return err
	}
	if swept.Sign() <= 0 {
		return fmt.Errorf("%w: total fee %s exceeds swept value 0", ErrFeeCapExceeded, totalFee.String())
	}
	// fee * 100 <= swept * MaxFeePercent (integer arithmetic, no floats).
	lhs := new(big.Int).Mul(totalFee, big.NewInt(100))
	rhs := new(big.Int).Mul(swept, big.NewInt(int64(normalized.MaxFeePercent)))
	if lhs.Cmp(rhs) > 0 {
		return fmt.Errorf("%w: total fee %s exceeds %d%% of swept native value %s", ErrFeeCapExceeded, totalFee.String(), normalized.MaxFeePercent, swept.String())
	}
	return nil
}

// EffectiveNativeReserve resolves the native reserve used in planning. EVM
// lab/testnet default to 0; live mainnet defaults to 0.0005 ETH when the
// operator did not supply a reserve. Other chains let the adapter resolve
// chain-specific rent/dust reserves when ReserveAtomic is empty.
func EffectiveNativeReserve(chain Chain, network Network, policy FeePolicy) string {
	if strings.TrimSpace(policy.ReserveAtomic) != "" {
		return policy.ReserveAtomic
	}
	if chain == ChainEVM {
		if network == NetworkMainnet {
			return EVMMainnetDefaultReserveWei
		}
		return "0"
	}
	return ""
}

// SumAtomicStrings sums decimal atomic strings and returns the canonical
// decimal result (used for fee totals).
func SumAtomicStrings(field string, values ...string) (string, error) {
	total := new(big.Int)
	for _, v := range values {
		n, err := parseAtomicBig(field, v, true)
		if err != nil {
			return "", err
		}
		total.Add(total, n)
	}
	return total.String(), nil
}
