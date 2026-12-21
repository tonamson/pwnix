package evm

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/common"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	defaultLogRange = int64(50_000)
	maxLogRange     = int64(200_000)
	logChunkSize    = int64(10_000)

	transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
	selBalanceOf  = "70a08231"
	selDecimals   = "313ce567"
	selSymbol     = "95d89b41"
	selOwner      = "8da5cb5b"
	selAllowance  = "dd62ed3e"

	reasonUnsupportedToken = "skipped:unsupported_token_standard"
	reasonInvalidTokenAddr = "skipped:invalid_token_address"
	reasonLogTruncated     = "skipped:log_scan_truncated"
)

type rpcLog struct {
	Address string   `json:"address"`
	Topics  []string `json:"topics"`
	Data    string   `json:"data"`
}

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

func evmEngagementIDFromContext(ctx context.Context) string {
	if id := cryptoproof.EngagementIDFromContext(ctx); id != "" {
		return id
	}
	if ac, ok := impactproof.AdapterContextFromContext(ctx); ok {
		return strings.TrimSpace(ac.EngagementID)
	}
	return ""
}

func (a *Adapter) mainnetEnabled(ctx context.Context, engagementID string) bool {
	if a == nil {
		return false
	}
	if a.cfg.MainnetEnabledFunc != nil {
		return a.cfg.MainnetEnabledFunc(ctx, engagementID)
	}
	return a.cfg.MainnetEnabled
}

func (a *Adapter) expectedChainID(network impactproof.Network) (int64, error) {
	return a.expectedChainIDFor(context.Background(), "", network)
}

func (a *Adapter) expectedChainIDStatic(network impactproof.Network) (int64, error) {
	switch network {
	case impactproof.NetworkLabLocal:
		if a.cfg.ChainID != 0 && a.cfg.ChainID != evmLabChainID {
			return 0, fmt.Errorf("evm: configured chain id %d does not match lab_local chain id %d", a.cfg.ChainID, evmLabChainID)
		}
		return evmLabChainID, nil
	case impactproof.NetworkTestnet:
		if a.cfg.ChainID <= 0 {
			return 0, fmt.Errorf("evm: testnet requires an explicitly configured expected chain id")
		}
		if a.cfg.ChainID == evmMainnetChainID {
			return 0, fmt.Errorf("evm: chain id 1 is mainnet and cannot be used as testnet")
		}
		return a.cfg.ChainID, nil
	case impactproof.NetworkMainnet:
		if !a.mainnetEnabled(context.Background(), "") {
			return 0, fmt.Errorf("evm: mainnet is disabled by default; explicit enablement required")
		}
		if a.cfg.ChainID != evmMainnetChainID {
			return 0, fmt.Errorf("evm: mainnet requires configured chain id %d", evmMainnetChainID)
		}
		return evmMainnetChainID, nil
	default:
		return 0, fmt.Errorf("evm: unknown network %q", network)
	}
}

func (a *Adapter) expectedChainIDFor(ctx context.Context, engagementID string, network impactproof.Network) (int64, error) {
	if a == nil {
		return 0, errors.New("evm: adapter is not configured")
	}
	if a.cfg.EndpointProvider == nil {
		// Static adapter configuration keeps the existing behavior. Mainnet
		// runtime override still applies when provided.
		if network == impactproof.NetworkMainnet && !a.mainnetEnabled(ctx, engagementID) {
			return 0, fmt.Errorf("evm: mainnet is disabled by default; explicit enablement required")
		}
		if network == impactproof.NetworkMainnet {
			if a.cfg.ChainID != evmMainnetChainID {
				return 0, fmt.Errorf("evm: mainnet requires configured chain id %d", evmMainnetChainID)
			}
			return evmMainnetChainID, nil
		}
		if network == impactproof.NetworkLabLocal {
			if a.cfg.ChainID != 0 && a.cfg.ChainID != evmLabChainID {
				return 0, fmt.Errorf("evm: configured chain id %d does not match lab_local chain id %d", a.cfg.ChainID, evmLabChainID)
			}
			return evmLabChainID, nil
		}
		if network == impactproof.NetworkTestnet {
			if a.cfg.ChainID <= 0 {
				return 0, fmt.Errorf("evm: testnet requires an explicitly configured expected chain id")
			}
			if a.cfg.ChainID == evmMainnetChainID {
				return 0, fmt.Errorf("evm: chain id 1 is mainnet and cannot be used as testnet")
			}
			return a.cfg.ChainID, nil
		}
		return 0, fmt.Errorf("evm: unknown network %q", network)
	}
	if network == impactproof.NetworkMainnet && !a.mainnetEnabled(ctx, engagementID) {
		return 0, fmt.Errorf("evm: mainnet is disabled by default; explicit enablement required")
	}
	ep, err := cryptoproof.ResolveProviderEndpoint(ctx, a.cfg.EndpointProvider, engagementID, impactproof.ChainEVM, network, cryptoproof.EndpointExecution)
	if err != nil {
		return 0, err
	}
	configured := strings.TrimSpace(ep.ChainID)
	if configured == "" {
		if network == impactproof.NetworkLabLocal {
			return a.expectedChainIDStatic(network)
		}
		return 0, fmt.Errorf("evm: %s endpoint expected_chain_id is not configured", network)
	}
	parsed, err := strconv.ParseInt(configured, 10, 64)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("evm: endpoint expected chain id is invalid")
	}
	if a.cfg.ChainID > 0 && a.cfg.ChainID != parsed {
		return 0, fmt.Errorf("evm: configured chain id %d does not match endpoint expected chain id %d", a.cfg.ChainID, parsed)
	}
	switch network {
	case impactproof.NetworkLabLocal:
		if parsed != evmLabChainID {
			return 0, fmt.Errorf("evm: configured chain id %d does not match lab_local chain id %d", parsed, evmLabChainID)
		}
	case impactproof.NetworkTestnet:
		if parsed == evmMainnetChainID {
			return 0, fmt.Errorf("evm: chain id 1 is mainnet and cannot be used as testnet")
		}
	case impactproof.NetworkMainnet:
		if parsed != evmMainnetChainID {
			return 0, fmt.Errorf("evm: mainnet requires configured chain id %d", evmMainnetChainID)
		}
	default:
		return 0, fmt.Errorf("evm: unknown network %q", network)
	}
	return parsed, nil
}

// Inspect performs a bounded read-only EVM wallet inspection through the
// configured JSON-RPC endpoint. Partial RPC failures return
// impactproof.ErrInspectionIncomplete and never a fake-zero snapshot.
func (a *Adapter) Inspect(ctx context.Context, req impactproof.InspectRequest) (impactproof.WalletSnapshot, error) {
	var zero impactproof.WalletSnapshot
	if a == nil {
		return zero, errors.New("evm: adapter is not configured")
	}
	if req.Chain != impactproof.ChainEVM {
		return zero, fmt.Errorf("evm: adapter cannot inspect chain %q", req.Chain)
	}
	if err := req.Validate(); err != nil {
		return zero, err
	}
	address, err := normalizeAddress(req.Address)
	if err != nil {
		return zero, err
	}
	expectedChainID, err := a.expectedChainIDFor(ctx, req.EngagementID, req.Network)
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

	var chainIDHex string
	if err := budget.Call(inspectCtx, "eth_chainId", nil, &chainIDHex); err != nil {
		return zero, incompleteErr(err)
	}
	actualChainID, err := parseHexQuantityInt64(chainIDHex)
	if err != nil {
		return zero, incompleteErr(err)
	}
	if actualChainID != expectedChainID {
		return zero, fmt.Errorf("evm: rpc chain id %d does not match expected chain id %d", actualChainID, expectedChainID)
	}

	var blockHex string
	if err := budget.Call(inspectCtx, "eth_blockNumber", nil, &blockHex); err != nil {
		return zero, incompleteErr(err)
	}
	latestBlock, err := parseHexQuantityInt64(blockHex)
	if err != nil {
		return zero, incompleteErr(err)
	}

	var nativeHex string
	if err := budget.Call(inspectCtx, "eth_getBalance", []any{address, "latest"}, &nativeHex); err != nil {
		return zero, incompleteErr(err)
	}
	native, err := parseHexQuantityBig(nativeHex)
	if err != nil {
		return zero, incompleteErr(err)
	}

	skips := &skipCollector{}
	candidates := make([]string, 0, len(req.TokenAllowlist)+len(a.cfg.TokenAllowlist))
	seen := map[string]bool{}
	addCandidate := func(raw string) {
		normalized, err := normalizeAddress(strings.TrimSpace(raw))
		if err != nil {
			skips.add("evm_token", reasonInvalidTokenAddr)
			return
		}
		key := strings.ToLower(normalized)
		if seen[key] {
			return
		}
		seen[key] = true
		candidates = append(candidates, normalized)
	}
	for _, token := range req.TokenAllowlist {
		addCandidate(token)
	}
	for _, token := range a.cfg.TokenAllowlist {
		addCandidate(token)
	}

	fromBlock, toBlock, truncated, err := resolveLogRange(req.FromBlock, req.ToBlock, latestBlock)
	if err != nil {
		return zero, err
	}
	if truncated {
		skips.add("evm_token_enum", reasonLogTruncated)
	}
	discovered := map[string]string{}
	walletTopic := "0x" + strings.Repeat("0", 24) + strings.ToLower(strings.TrimPrefix(address, "0x"))
	for start := fromBlock; start <= toBlock; {
		end := start + logChunkSize - 1
		if end < start || end > toBlock {
			end = toBlock
		}
		chunkFrom := hexQuantity(start)
		chunkTo := hexQuantity(end)
		filters := []map[string]any{
			{
				"fromBlock": chunkFrom,
				"toBlock":   chunkTo,
				"topics":    []any{transferTopic, walletTopic},
			},
			{
				"fromBlock": chunkFrom,
				"toBlock":   chunkTo,
				"topics":    []any{transferTopic, nil, walletTopic},
			},
		}
		for _, filter := range filters {
			var logs []rpcLog
			if err := budget.Call(inspectCtx, "eth_getLogs", []any{filter}, &logs); err != nil {
				return zero, incompleteErr(err)
			}
			for _, lg := range logs {
				if len(lg.Topics) < 3 {
					continue
				}
				if !strings.EqualFold(lg.Topics[0], transferTopic) {
					continue
				}
				if !topicMatchesAddress(lg.Topics[1], address) && !topicMatchesAddress(lg.Topics[2], address) {
					continue
				}
				if len(lg.Topics) >= 4 {
					// ERC721-style Transfer (tokenId indexed) is not a
					// fungible balance and must not be miscounted.
					skips.add("evm_token", reasonUnsupportedToken)
					continue
				}
				tokenAddr, err := normalizeAddress(lg.Address)
				if err != nil {
					skips.add("evm_token", reasonInvalidTokenAddr)
					continue
				}
				key := strings.ToLower(tokenAddr)
				if !seen[key] {
					discovered[key] = tokenAddr
				}
			}
		}
		if end == toBlock {
			break
		}
		start = end + 1
	}
	discoveredKeys := make([]string, 0, len(discovered))
	for key := range discovered {
		discoveredKeys = append(discoveredKeys, key)
	}
	sort.Strings(discoveredKeys)
	for _, key := range discoveredKeys {
		if seen[key] {
			continue
		}
		seen[key] = true
		candidates = append(candidates, discovered[key])
	}

	tokens := make([]impactproof.TokenBalance, 0, len(candidates))
	for _, tokenAddr := range candidates {
		token, skipReason, err := a.inspectToken(inspectCtx, budget, tokenAddr, address)
		if err != nil {
			return zero, err
		}
		if skipReason != "" {
			skips.add("evm_token", skipReason)
			continue
		}
		tokens = append(tokens, token)
	}

	snap := impactproof.WalletSnapshot{
		Chain:             impactproof.ChainEVM,
		Network:           req.Network,
		Address:           address,
		NativeAtomic:      native.String(),
		Tokens:            tokens,
		Skipped:           skips.list(),
		BlockHeight:       strconv.FormatInt(latestBlock, 10),
		CapturedAt:        a.nowUTC(),
		RawResponseSHA256: budget.Digest(),
		RPCRef:            a.endpointRef(rpc),
	}
	if err := snap.Validate(); err != nil {
		return zero, err
	}
	return snap, nil
}

func (a *Adapter) inspectToken(ctx context.Context, budget *cryptoproof.CallBudget, tokenAddr, walletAddr string) (impactproof.TokenBalance, string, error) {
	var balanceRaw string
	err := budget.Call(ctx, "eth_call", []any{
		map[string]any{"to": tokenAddr, "data": "0x" + selBalanceOf + padAddress(walletAddr)},
		"latest",
	}, &balanceRaw)
	if err != nil {
		if cryptoproof.IsExecutionReverted(err) {
			return impactproof.TokenBalance{}, reasonUnsupportedToken, nil
		}
		return impactproof.TokenBalance{}, "", incompleteErr(err)
	}
	balance, err := decodeUint256Hex(balanceRaw)
	if err != nil {
		return impactproof.TokenBalance{}, reasonUnsupportedToken, nil
	}

	var decimalsRaw string
	err = budget.Call(ctx, "eth_call", []any{
		map[string]any{"to": tokenAddr, "data": "0x" + selDecimals},
		"latest",
	}, &decimalsRaw)
	if err != nil {
		if cryptoproof.IsExecutionReverted(err) {
			return impactproof.TokenBalance{}, reasonUnsupportedToken, nil
		}
		return impactproof.TokenBalance{}, "", incompleteErr(err)
	}
	decimalsBig, err := decodeUint256Hex(decimalsRaw)
	if err != nil || !decimalsBig.IsInt64() {
		return impactproof.TokenBalance{}, reasonUnsupportedToken, nil
	}
	decimals := decimalsBig.Int64()
	if decimals < 0 || decimals > 36 {
		return impactproof.TokenBalance{}, reasonUnsupportedToken, nil
	}

	var symbolRaw string
	err = budget.Call(ctx, "eth_call", []any{
		map[string]any{"to": tokenAddr, "data": "0x" + selSymbol},
		"latest",
	}, &symbolRaw)
	if err != nil {
		if cryptoproof.IsExecutionReverted(err) {
			return impactproof.TokenBalance{}, reasonUnsupportedToken, nil
		}
		return impactproof.TokenBalance{}, "", incompleteErr(err)
	}
	symbol, err := decodeABIString(symbolRaw)
	if err != nil {
		return impactproof.TokenBalance{}, reasonUnsupportedToken, nil
	}

	token := impactproof.TokenBalance{
		AssetKind:     impactproof.AssetERC20,
		AssetID:       tokenAddr,
		Symbol:        symbol,
		Decimals:      int(decimals),
		BalanceAtomic: balance.String(),
	}

	// owner() is optional read-only reporting for contracts that expose it.
	var ownerRaw string
	if err := budget.Call(ctx, "eth_call", []any{
		map[string]any{"to": tokenAddr, "data": "0x" + selOwner},
		"latest",
	}, &ownerRaw); err != nil {
		if !cryptoproof.IsExecutionReverted(err) {
			return impactproof.TokenBalance{}, "", incompleteErr(err)
		}
	} else if owner, ok := decodeAddressWord(ownerRaw); ok {
		token.Owner = owner
	}

	// allowance(wallet, spender) is read-only and only attempted when an
	// explicit spender was configured.
	if a.cfg.AllowanceSpender != "" {
		spender, err := normalizeAddress(a.cfg.AllowanceSpender)
		if err != nil {
			return impactproof.TokenBalance{}, "", err
		}
		data := "0x" + selAllowance + padAddress(walletAddr) + padAddress(spender)
		var allowanceRaw string
		if err := budget.Call(ctx, "eth_call", []any{
			map[string]any{"to": tokenAddr, "data": data},
			"latest",
		}, &allowanceRaw); err != nil {
			if !cryptoproof.IsExecutionReverted(err) {
				return impactproof.TokenBalance{}, "", incompleteErr(err)
			}
		} else if allowance, err := decodeUint256Hex(allowanceRaw); err == nil {
			token.AllowanceAtomic = allowance.String()
		}
	}
	return token, "", nil
}

func resolveLogRange(from, to, latest int64) (int64, int64, bool, error) {
	if latest < 0 {
		return 0, 0, false, fmt.Errorf("evm: latest block height is negative")
	}
	if to == 0 {
		to = latest
	}
	if from == 0 {
		from = to - defaultLogRange + 1
		if from < 0 {
			from = 0
		}
	}
	if from > to {
		return 0, 0, false, fmt.Errorf("evm: from_block %d exceeds to_block %d", from, to)
	}
	truncated := false
	if to-from >= maxLogRange {
		from = to - maxLogRange + 1
		if from < 0 {
			from = 0
		}
		truncated = true
	}
	return from, to, truncated, nil
}

func topicMatchesAddress(topic, address string) bool {
	expected := "0x" + strings.Repeat("0", 24) + strings.ToLower(strings.TrimPrefix(address, "0x"))
	return strings.EqualFold(strings.TrimSpace(topic), expected)
}

func padAddress(address string) string {
	return strings.Repeat("0", 24) + strings.ToLower(strings.TrimPrefix(address, "0x"))
}

func hexQuantity(n int64) string {
	return "0x" + strconv.FormatInt(n, 16)
}

func parseHexQuantityBig(raw string) (*big.Int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("evm: empty hex quantity")
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if s == "" || len(s) > 64 {
		return nil, fmt.Errorf("evm: invalid hex quantity")
	}
	for _, r := range s {
		if !isHexDigit(r) {
			return nil, fmt.Errorf("evm: invalid hex quantity")
		}
	}
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		return nil, fmt.Errorf("evm: invalid hex quantity")
	}
	return n, nil
}

func parseHexQuantityInt64(raw string) (int64, error) {
	n, err := parseHexQuantityBig(raw)
	if err != nil {
		return 0, err
	}
	if !n.IsInt64() || n.Sign() < 0 {
		return 0, fmt.Errorf("evm: quantity out of int64 range")
	}
	return n.Int64(), nil
}

func isHexDigit(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func decodeWordHex(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if len(s) != 64 {
		return nil, fmt.Errorf("evm: expected 32-byte ABI word")
	}
	b := make([]byte, 32)
	if _, err := hex.Decode(b, []byte(s)); err != nil {
		return nil, fmt.Errorf("evm: invalid ABI word")
	}
	return b, nil
}

func decodeUint256Hex(raw string) (*big.Int, error) {
	b, err := decodeWordHex(raw)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func decodeAddressWord(raw string) (string, bool) {
	b, err := decodeWordHex(raw)
	if err != nil {
		return "", false
	}
	for _, x := range b[:12] {
		if x != 0 {
			return "", false
		}
	}
	addr := common.BytesToAddress(b[12:])
	if addr == (common.Address{}) {
		return "", false
	}
	return addr.Hex(), true
}

const maxABIStringBytes = 256

func decodeABIString(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "0x") && !strings.HasPrefix(s, "0X") {
		return "", fmt.Errorf("evm: invalid ABI string")
	}
	s = s[2:]
	if len(s) == 0 || len(s)%2 != 0 {
		return "", fmt.Errorf("evm: empty or malformed ABI string")
	}
	data := make([]byte, len(s)/2)
	if _, err := hex.Decode(data, []byte(s)); err != nil {
		return "", fmt.Errorf("evm: invalid ABI string hex")
	}
	if len(data) == 32 {
		return sanitizeSymbol(strings.TrimRight(string(data), "\x00"))
	}
	if len(data) < 64 {
		return "", fmt.Errorf("evm: malformed ABI string")
	}
	dataLen := int64(len(data))
	offset := new(big.Int).SetBytes(data[:32])
	if !offset.IsInt64() || offset.Sign() < 0 {
		return "", fmt.Errorf("evm: malformed ABI string offset")
	}
	off := offset.Int64()
	// Overflow-safe bounds: off must leave 32 bytes for the length word.
	if off > dataLen-32 {
		return "", fmt.Errorf("evm: ABI string offset out of bounds")
	}
	length := new(big.Int).SetBytes(data[off : off+32])
	if !length.IsInt64() || length.Sign() < 0 {
		return "", fmt.Errorf("evm: malformed ABI string length")
	}
	n := length.Int64()
	if n > maxABIStringBytes {
		return "", fmt.Errorf("evm: ABI string length exceeds cap")
	}
	start := off + 32
	if n > dataLen-start {
		return "", fmt.Errorf("evm: ABI string out of bounds")
	}
	if n == 0 {
		return "", nil
	}
	end := start + n
	return sanitizeSymbol(string(data[start:end]))
}

func sanitizeSymbol(s string) (string, error) {
	s = strings.TrimRight(s, "\x00")
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("evm: invalid UTF-8 symbol")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("evm: symbol contains control characters")
		}
	}
	if len(s) > 64 {
		return "", fmt.Errorf("evm: symbol exceeds maximum length")
	}
	return s, nil
}
