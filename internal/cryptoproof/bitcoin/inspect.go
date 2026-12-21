package bitcoin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	reasonNonBitcoinAsset = "skipped:non_bitcoin_asset"
	reasonFeeUnavailable  = "capability_unavailable:estimatesmartfee"
)

type skipCollector struct {
	items []impactproof.CapabilitySkip
	seen  map[string]bool
}

func (s *skipCollector) add(capability, reason string) {
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	key := capability + "\x00" + reason
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.items = append(s.items, impactproof.CapabilitySkip{Capability: capability, Reason: reason})
}

func (s *skipCollector) list() []impactproof.CapabilitySkip {
	if len(s.items) == 0 {
		return nil
	}
	return append([]impactproof.CapabilitySkip(nil), s.items...)
}

func incompleteErr(err error) error {
	if err == nil {
		return impactproof.ErrInspectionIncomplete
	}
	if errors.Is(err, impactproof.ErrInspectionIncomplete) {
		return err
	}
	return fmt.Errorf("%w: %w", impactproof.ErrInspectionIncomplete, err)
}

// btcAmount decodes a BTC amount from a JSON number/string (including
// scientific notation produced by JSON encoders) into exact satoshis without
// floating point.
type btcAmount struct {
	sats *big.Int
}

func (a *btcAmount) UnmarshalJSON(data []byte) error {
	rat, err := parseDecimalRat(data)
	if err != nil {
		return fmt.Errorf("bitcoin: invalid amount")
	}
	rat.Mul(rat, new(big.Rat).SetInt(big.NewInt(100_000_000)))
	if !rat.IsInt() {
		return fmt.Errorf("bitcoin: amount precision exceeds satoshis")
	}
	sats := new(big.Int).Set(rat.Num())
	if sats.Sign() < 0 || sats.BitLen() > 64 {
		return fmt.Errorf("bitcoin: invalid amount")
	}
	a.sats = sats
	return nil
}

func parseDecimalRat(data []byte) (*big.Rat, error) {
	s := strings.TrimSpace(string(data))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var unquoted string
		if err := json.Unmarshal(data, &unquoted); err != nil {
			return nil, fmt.Errorf("bitcoin: invalid decimal")
		}
		s = strings.TrimSpace(unquoted)
	}
	if s == "" || s == "null" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return nil, fmt.Errorf("bitcoin: invalid decimal")
	}
	mantissa := s
	exp := 0
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		mantissa = s[:idx]
		expPart := s[idx+1:]
		if expPart == "" || strings.ContainsAny(expPart, "eE") {
			return nil, fmt.Errorf("bitcoin: invalid decimal exponent")
		}
		parsedExp, err := strconv.Atoi(expPart)
		if err != nil || parsedExp < -1000 || parsedExp > 1000 {
			return nil, fmt.Errorf("bitcoin: invalid decimal exponent")
		}
		exp = parsedExp
	}
	parts := strings.Split(mantissa, ".")
	if len(parts) > 2 {
		return nil, fmt.Errorf("bitcoin: invalid decimal")
	}
	whole := parts[0]
	if whole == "" {
		whole = "0"
	}
	frac := ""
	if len(parts) == 2 {
		frac = parts[1]
	}
	digitsOnly := strings.Replace(mantissa, ".", "", 1)
	if digitsOnly == "" {
		return nil, fmt.Errorf("bitcoin: invalid decimal")
	}
	for _, r := range digitsOnly {
		if r < '0' || r > '9' {
			return nil, fmt.Errorf("bitcoin: invalid decimal")
		}
	}
	digits, ok := new(big.Int).SetString(whole+frac, 10)
	if !ok {
		return nil, fmt.Errorf("bitcoin: invalid decimal")
	}
	scale := exp - len(frac)
	rat := new(big.Rat).SetInt(digits)
	if scale >= 0 {
		mul := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(scale)), nil)
		rat.Mul(rat, new(big.Rat).SetInt(mul))
	} else {
		div := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(-scale)), nil)
		rat.Quo(rat, new(big.Rat).SetInt(div))
	}
	return rat, nil
}

// Inspect performs a bounded read-only Bitcoin inspection: chain check,
// getblockcount, listunspent sum and estimatesmartfee. Bitcoin has no token
// enumeration; inscriptions/Runes/BRC-20 are recorded as honest skips.
func (a *Adapter) Inspect(ctx context.Context, req impactproof.InspectRequest) (impactproof.WalletSnapshot, error) {
	var zero impactproof.WalletSnapshot
	if a == nil {
		return zero, errors.New("bitcoin: adapter is not configured")
	}
	if req.Chain != impactproof.ChainBitcoin {
		return zero, fmt.Errorf("bitcoin: adapter cannot inspect chain %q", req.Chain)
	}
	if err := req.Validate(); err != nil {
		return zero, err
	}
	params, err := paramsForNetwork(req.Network)
	if err != nil {
		return zero, err
	}
	if err := validateBitcoinAddress(req.Address, params); err != nil {
		return zero, err
	}
	expectedChain, err := a.expectedChainForNetwork(ctx, req.EngagementID, req.Network)
	if err != nil {
		return zero, err
	}
	maxCalls, err := a.resolveMaxCalls(req.MaxCalls)
	if err != nil {
		return zero, err
	}
	inspectCtx, cancel, err := cryptoproof.InspectionContext(ctx, a.cfg.Timeout, req.Deadline)
	if err != nil {
		return zero, err
	}
	defer cancel()

	rpc, closeRPC, err := a.openRPC(inspectCtx, req)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	budget := cryptoproof.NewCallBudget(rpc, maxCalls)

	var chainInfo struct {
		Chain string `json:"chain"`
	}
	if err := budget.Call(inspectCtx, "getblockchaininfo", nil, &chainInfo); err != nil {
		return zero, incompleteErr(err)
	}
	actualChain := normalizeBitcoinChain(chainInfo.Chain)
	if actualChain == "" || actualChain != expectedChain {
		return zero, fmt.Errorf("bitcoin: rpc chain %q does not match expected chain %q for network %s", chainInfo.Chain, expectedChain, req.Network)
	}

	var blockCount int64
	if err := budget.Call(inspectCtx, "getblockcount", nil, &blockCount); err != nil {
		return zero, incompleteErr(err)
	}
	if blockCount < 0 {
		return zero, incompleteErr(fmt.Errorf("bitcoin: rpc returned negative block count"))
	}

	var utxos []struct {
		Amount    btcAmount `json:"amount"`
		Spendable *bool     `json:"spendable"`
	}
	if err := budget.Call(inspectCtx, "listunspent", []any{1, 9999999, []string{req.Address}}, &utxos); err != nil {
		return zero, incompleteErr(err)
	}
	total := new(big.Int)
	for i, utxo := range utxos {
		if utxo.Amount.sats == nil {
			return zero, incompleteErr(fmt.Errorf("bitcoin: listunspent entry %d is missing amount", i))
		}
		total.Add(total, utxo.Amount.sats)
	}

	skips := &skipCollector{}
	skips.add("bitcoin_non_bitcoin_assets", reasonNonBitcoinAsset)

	feeRate := ""
	var feeResult struct {
		Feerate json.RawMessage `json:"feerate"`
		Errors  []string        `json:"errors"`
	}
	if err := budget.Call(inspectCtx, "estimatesmartfee", []any{2}, &feeResult); err != nil {
		var rpcErr *cryptoproof.RPCError
		if errors.As(err, &rpcErr) {
			skips.add("bitcoin_fee_estimate", reasonFeeUnavailable)
		} else {
			return zero, incompleteErr(err)
		}
	} else if len(bytes.TrimSpace(feeResult.Feerate)) == 0 || bytes.Equal(bytes.TrimSpace(feeResult.Feerate), []byte("null")) {
		skips.add("bitcoin_fee_estimate", reasonFeeUnavailable)
	} else if rate, err := parseFeeRate(feeResult.Feerate); err != nil {
		skips.add("bitcoin_fee_estimate", reasonFeeUnavailable)
	} else {
		feeRate = rate
	}

	snap := impactproof.WalletSnapshot{
		Chain:             impactproof.ChainBitcoin,
		Network:           req.Network,
		Address:           req.Address,
		NativeAtomic:      total.String(),
		Tokens:            nil,
		Skipped:           skips.list(),
		BlockHeight:       strconv.FormatInt(blockCount, 10),
		CapturedAt:        a.nowUTC(),
		RawResponseSHA256: budget.Digest(),
		RPCRef:            a.endpointRef(rpc),
		FeeRateSatPerVB:   feeRate,
	}
	if err := snap.Validate(); err != nil {
		return zero, err
	}
	return snap, nil
}

// parseFeeRate converts a bitcoind estimatesmartfee feerate (BTC per kvB)
// into an exact sat/vB decimal string (multiply by 100000).
func parseFeeRate(raw json.RawMessage) (string, error) {
	rat, err := parseDecimalRat(raw)
	if err != nil {
		return "", fmt.Errorf("bitcoin: invalid feerate")
	}
	rat.Mul(rat, new(big.Rat).SetInt(big.NewInt(100000)))
	return formatRatDecimal(rat, 8), nil
}

func formatRatDecimal(r *big.Rat, maxFrac int) string {
	num := new(big.Int).Set(r.Num())
	den := new(big.Int).Set(r.Denom())
	intPart, rem := new(big.Int).QuoRem(num, den, new(big.Int))
	out := intPart.String()
	if rem.Sign() == 0 {
		return out
	}
	var frac strings.Builder
	ten := big.NewInt(10)
	for i := 0; i < maxFrac && rem.Sign() != 0; i++ {
		rem.Mul(rem, ten)
		digit, next := new(big.Int).QuoRem(rem, den, new(big.Int))
		frac.WriteString(digit.String())
		rem = next
	}
	trimmed := strings.TrimRight(frac.String(), "0")
	if trimmed == "" {
		return out
	}
	return out + "." + trimmed
}
