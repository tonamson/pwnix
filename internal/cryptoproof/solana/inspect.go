package solana

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/mr-tron/base58"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	// SPLTokenProgramID is the classic SPL Token program.
	SPLTokenProgramID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
	// Token2022ProgramID is the read-only Token-2022 program.
	Token2022ProgramID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

	reasonToken2022     = "skipped:token2022_unsupported"
	reasonFrozen        = "skipped:token_account_frozen"
	reasonUninitialized = "skipped:token_account_uninitialized"
	reasonAccountState  = "skipped:token_account_state_unsupported"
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

type flexUint64 uint64

func (u *flexUint64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		return fmt.Errorf("solana: missing numeric value")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, err := strconv.ParseUint(s[2:], 16, 64)
		if err != nil {
			return fmt.Errorf("solana: invalid hex u64")
		}
		*u = flexUint64(v)
		return nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return fmt.Errorf("solana: invalid u64")
	}
	*u = flexUint64(v)
	return nil
}

type jsonRPCContext struct {
	Slot flexUint64 `json:"slot"`
}

type tokenAccountsResult struct {
	Context jsonRPCContext      `json:"context"`
	Value   []tokenAccountEntry `json:"value"`
}

type tokenAccountEntry struct {
	Pubkey  string `json:"pubkey"`
	Account struct {
		Data       json.RawMessage `json:"data"`
		Executable bool            `json:"executable"`
		Lamports   uint64          `json:"lamports"`
		Owner      string          `json:"owner"`
		Space      uint64          `json:"space"`
	} `json:"account"`
}

type parsedAccountData struct {
	Program string `json:"program"`
	Parsed  struct {
		Type string `json:"type"`
		Info struct {
			Mint        string `json:"mint"`
			Owner       string `json:"owner"`
			TokenAmount struct {
				Amount   string `json:"amount"`
				Decimals int    `json:"decimals"`
			} `json:"tokenAmount"`
			State string `json:"state"`
		} `json:"info"`
	} `json:"parsed"`
}

// Inspect performs a bounded read-only Solana inspection. It verifies the
// configured genesis hash before reading balances, queries SPL Token accounts,
// records Token-2022/frozen accounts as honest skips and returns
// impactproof.ErrInspectionIncomplete on partial RPC failures.
func (a *Adapter) Inspect(ctx context.Context, req impactproof.InspectRequest) (impactproof.WalletSnapshot, error) {
	var zero impactproof.WalletSnapshot
	if a == nil {
		return zero, errors.New("solana: adapter is not configured")
	}
	if req.Chain != impactproof.ChainSolana {
		return zero, fmt.Errorf("solana: adapter cannot inspect chain %q", req.Chain)
	}
	if err := req.Validate(); err != nil {
		return zero, err
	}
	if err := validateSolanaAddress(req.Address); err != nil {
		return zero, err
	}
	if req.Network == impactproof.NetworkMainnet && !a.cfg.MainnetEnabled {
		return zero, fmt.Errorf("solana: mainnet is disabled by default; explicit enablement required")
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

	var genesis string
	if err := budget.Call(inspectCtx, "getGenesisHash", nil, &genesis); err != nil {
		return zero, incompleteErr(err)
	}
	if strings.TrimSpace(genesis) != a.cfg.ExpectedGenesis {
		return zero, fmt.Errorf("solana: rpc genesis hash does not match expected genesis")
	}

	var slot flexUint64
	if err := budget.Call(inspectCtx, "getSlot", nil, &slot); err != nil {
		return zero, incompleteErr(err)
	}

	var balanceResult struct {
		Context jsonRPCContext `json:"context"`
		Value   flexUint64     `json:"value"`
	}
	if err := budget.Call(inspectCtx, "getBalance", []any{req.Address}, &balanceResult); err != nil {
		return zero, incompleteErr(err)
	}

	allowlist := map[string]bool{}
	for _, mint := range req.TokenAllowlist {
		if trimmed := strings.TrimSpace(mint); trimmed != "" {
			allowlist[trimmed] = true
		}
	}
	for _, mint := range a.cfg.TokenAllowlist {
		if trimmed := strings.TrimSpace(mint); trimmed != "" {
			allowlist[trimmed] = true
		}
	}

	var splResult tokenAccountsResult
	if err := budget.Call(inspectCtx, "getTokenAccountsByOwner", []any{
		req.Address,
		map[string]any{"programId": SPLTokenProgramID},
		map[string]any{"encoding": "jsonParsed"},
	}, &splResult); err != nil {
		return zero, incompleteErr(err)
	}

	skips := &skipCollector{}
	tokens, err := a.processSPLAccounts(inspectCtx, budget, splResult.Value, allowlist, skips)
	if err != nil {
		return zero, err
	}

	var token2022Result tokenAccountsResult
	if err := budget.Call(inspectCtx, "getTokenAccountsByOwner", []any{
		req.Address,
		map[string]any{"programId": Token2022ProgramID},
		map[string]any{"encoding": "jsonParsed"},
	}, &token2022Result); err != nil {
		return zero, incompleteErr(err)
	}
	if len(token2022Result.Value) > 0 {
		skips.add("solana_token2022", reasonToken2022)
	}

	snap := impactproof.WalletSnapshot{
		Chain:             impactproof.ChainSolana,
		Network:           req.Network,
		Address:           req.Address,
		NativeAtomic:      strconv.FormatUint(uint64(balanceResult.Value), 10),
		Tokens:            tokens,
		Skipped:           skips.list(),
		BlockHeight:       strconv.FormatUint(uint64(slot), 10),
		CapturedAt:        a.nowUTC(),
		RawResponseSHA256: budget.Digest(),
		RPCRef:            a.endpointRef(rpc),
	}
	if err := snap.Validate(); err != nil {
		return zero, err
	}
	return snap, nil
}

type tokenAccum struct {
	token   impactproof.TokenBalance
	balance *big.Int
}

func (a *Adapter) processSPLAccounts(ctx context.Context, budget *cryptoproof.CallBudget, entries []tokenAccountEntry, allowlist map[string]bool, skips *skipCollector) ([]impactproof.TokenBalance, error) {
	accums := make([]tokenAccum, 0, len(entries))
	index := map[string]int{}
	decimalsCache := map[string]int{}

	for _, entry := range entries {
		data := bytes.TrimSpace(entry.Account.Data)
		if len(data) == 0 {
			return nil, incompleteErr(fmt.Errorf("solana: token account is missing data"))
		}
		var mint, amount, state string
		decimals := 0
		switch data[0] {
		case '{':
			var parsed parsedAccountData
			if err := json.Unmarshal(data, &parsed); err != nil {
				return nil, incompleteErr(fmt.Errorf("solana: token account jsonParsed data is malformed"))
			}
			if parsed.Parsed.Type != "" && parsed.Parsed.Type != "account" {
				return nil, incompleteErr(fmt.Errorf("solana: unexpected parsed token account type"))
			}
			info := parsed.Parsed.Info
			if strings.TrimSpace(info.Mint) == "" {
				return nil, incompleteErr(fmt.Errorf("solana: token account is missing mint"))
			}
			if strings.TrimSpace(info.TokenAmount.Amount) == "" {
				return nil, incompleteErr(fmt.Errorf("solana: token account is missing amount"))
			}
			mint = info.Mint
			amount = info.TokenAmount.Amount
			decimals = info.TokenAmount.Decimals
			state = info.State
			if decimals < 0 || decimals > 36 {
				return nil, incompleteErr(fmt.Errorf("solana: token account decimals out of range"))
			}
		case '[':
			var arr []string
			if err := json.Unmarshal(data, &arr); err != nil || len(arr) < 1 {
				return nil, incompleteErr(fmt.Errorf("solana: base64 token account data is malformed"))
			}
			raw, err := base64.StdEncoding.DecodeString(arr[0])
			if err != nil || len(raw) != 165 {
				return nil, incompleteErr(fmt.Errorf("solana: base64 token account data has invalid length"))
			}
			mint = base58.Encode(raw[0:32])
			amount = strconv.FormatUint(binary.LittleEndian.Uint64(raw[64:72]), 10)
			switch raw[108] {
			case 0:
				skips.add("solana_token_account", reasonUninitialized)
				continue
			case 1:
				state = "initialized"
			case 2:
				skips.add("solana_token_account", reasonFrozen)
				continue
			default:
				skips.add("solana_token_account", reasonAccountState)
				continue
			}
			dec, ok := decimalsCache[mint]
			if !ok {
				dec, err = a.fetchMintDecimals(ctx, budget, mint)
				if err != nil {
					return nil, err
				}
				decimalsCache[mint] = dec
			}
			decimals = dec
			if decimals < 0 || decimals > 36 {
				return nil, incompleteErr(fmt.Errorf("solana: mint decimals out of range"))
			}
		default:
			return nil, incompleteErr(fmt.Errorf("solana: unrecognized token account data encoding"))
		}

		if state == "frozen" {
			skips.add("solana_token_account", reasonFrozen)
			continue
		}
		if state == "uninitialized" {
			skips.add("solana_token_account", reasonUninitialized)
			continue
		}
		if state != "" && state != "initialized" {
			skips.add("solana_token_account", reasonAccountState)
			continue
		}
		if len(allowlist) > 0 && !allowlist[mint] {
			continue
		}
		normalized, err := normalizeAtomic(amount)
		if err != nil {
			return nil, incompleteErr(fmt.Errorf("solana: token account amount is invalid"))
		}
		n, ok := new(big.Int).SetString(normalized, 10)
		if !ok {
			return nil, incompleteErr(fmt.Errorf("solana: token account amount is invalid"))
		}
		if idx, exists := index[mint]; exists {
			accums[idx].balance.Add(accums[idx].balance, n)
			continue
		}
		index[mint] = len(accums)
		accums = append(accums, tokenAccum{
			token: impactproof.TokenBalance{
				AssetKind: impactproof.AssetSPL,
				AssetID:   mint,
				Decimals:  decimals,
			},
			balance: n,
		})
	}

	tokens := make([]impactproof.TokenBalance, 0, len(accums))
	for _, acc := range accums {
		acc.token.BalanceAtomic = acc.balance.String()
		tokens = append(tokens, acc.token)
	}
	return tokens, nil
}

func normalizeAtomic(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("empty atomic amount")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("non-decimal atomic amount")
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() < 0 {
		return "", fmt.Errorf("invalid atomic amount")
	}
	return n.String(), nil
}

func (a *Adapter) fetchMintDecimals(ctx context.Context, budget *cryptoproof.CallBudget, mint string) (int, error) {
	var result struct {
		Value *struct {
			Data json.RawMessage `json:"data"`
		} `json:"value"`
	}
	if err := budget.Call(ctx, "getAccountInfo", []any{
		mint,
		map[string]any{"encoding": "jsonParsed"},
	}, &result); err != nil {
		return 0, incompleteErr(err)
	}
	if result.Value == nil {
		return 0, incompleteErr(fmt.Errorf("solana: mint account %s not found", mint))
	}
	data := bytes.TrimSpace(result.Value.Data)
	if len(data) == 0 {
		return 0, incompleteErr(fmt.Errorf("solana: mint account data is empty"))
	}
	switch data[0] {
	case '{':
		var parsed struct {
			Parsed struct {
				Info struct {
					Decimals int `json:"decimals"`
				} `json:"info"`
			} `json:"parsed"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			return 0, incompleteErr(fmt.Errorf("solana: mint account data is malformed"))
		}
		return parsed.Parsed.Info.Decimals, nil
	case '[':
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil || len(arr) < 1 {
			return 0, incompleteErr(fmt.Errorf("solana: mint base64 data is malformed"))
		}
		raw, err := base64.StdEncoding.DecodeString(arr[0])
		if err != nil || len(raw) < 82 {
			return 0, incompleteErr(fmt.Errorf("solana: mint base64 data has invalid length"))
		}
		return int(raw[44]), nil
	default:
		return 0, incompleteErr(fmt.Errorf("solana: unrecognized mint account data encoding"))
	}
}
