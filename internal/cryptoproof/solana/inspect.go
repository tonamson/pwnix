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

	reasonInvalidTokenAddress = "skipped:invalid_token_address"
	reasonMintNotFound        = "skipped:mint_not_found"
	reasonRentUnavailable     = "capability_unavailable:rent_exempt_query_failed"
	reasonUnsupportedProgram  = "skipped:token_program_unsupported"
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
// configured genesis hash before reading balances, queries all SPL Token
// accounts union configured allowlist mints, records Token-2022/frozen
// accounts as honest skips, records the token-account rent-exempt reserve from
// getMinimumBalanceForRentExemption(165) (capability skip/empty on failure),
// and returns impactproof.ErrInspectionIncomplete on partial RPC failures.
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
	if req.Network == impactproof.NetworkMainnet && !a.mainnetEnabled(ctx, req.EngagementID) {
		return zero, fmt.Errorf("solana: mainnet is disabled by default; explicit enablement required")
	}
	expectedGenesis, err := a.expectedGenesisFor(ctx, req.EngagementID, req.Network)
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

	var genesis string
	if err := budget.Call(inspectCtx, "getGenesisHash", nil, &genesis); err != nil {
		return zero, incompleteErr(err)
	}
	if strings.TrimSpace(genesis) != expectedGenesis {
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

	allowSeen := map[string]bool{}
	allowMints := make([]string, 0, len(req.TokenAllowlist)+len(a.cfg.TokenAllowlist))
	addAllow := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || allowSeen[trimmed] {
			return
		}
		allowSeen[trimmed] = true
		allowMints = append(allowMints, trimmed)
	}
	for _, mint := range req.TokenAllowlist {
		addAllow(mint)
	}
	for _, mint := range a.cfg.TokenAllowlist {
		addAllow(mint)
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
	set := newTokenSet()
	// Spec §8.5: token candidates are EVERY SPL account returned by
	// getTokenAccountsByOwner, unioned with the operator allowlist. Never
	// filter discovered accounts by the allowlist.
	if err := a.processSPLAccounts(inspectCtx, budget, splResult.Value, skips, set); err != nil {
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

	if err := a.inspectAllowlistMints(inspectCtx, budget, req.Address, allowMints, skips, set); err != nil {
		return zero, err
	}

	rentExemptReserve := ""
	var rentExempt flexUint64
	if err := budget.Call(inspectCtx, "getMinimumBalanceForRentExemption", []any{165}, &rentExempt); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, cryptoproof.ErrMaxCallsExceeded) {
			return zero, incompleteErr(err)
		}
		// Rent reserve is auxiliary to balance discovery: record an honest
		// capability skip/empty value on failure rather than fabricating it.
		skips.add("solana_rent_exempt", reasonRentUnavailable)
	} else {
		rentExemptReserve = strconv.FormatUint(uint64(rentExempt), 10)
	}

	snap := impactproof.WalletSnapshot{
		Chain:                   impactproof.ChainSolana,
		Network:                 req.Network,
		Address:                 req.Address,
		NativeAtomic:            strconv.FormatUint(uint64(balanceResult.Value), 10),
		Tokens:                  set.tokens(),
		Skipped:                 skips.list(),
		BlockHeight:             strconv.FormatUint(uint64(slot), 10),
		CapturedAt:              a.nowUTC(),
		RawResponseSHA256:       budget.Digest(),
		RPCRef:                  a.endpointRef(rpc),
		RentExemptReserveAtomic: rentExemptReserve,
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

type tokenSet struct {
	accums    []tokenAccum
	index     map[string]int
	seenMints map[string]bool
	decimals  map[string]int
}

func newTokenSet() *tokenSet {
	return &tokenSet{
		index:     map[string]int{},
		seenMints: map[string]bool{},
		decimals:  map[string]int{},
	}
}

func (s *tokenSet) add(mint string, decimals int, amount *big.Int) {
	if idx, exists := s.index[mint]; exists {
		s.accums[idx].balance.Add(s.accums[idx].balance, amount)
		return
	}
	s.index[mint] = len(s.accums)
	s.accums = append(s.accums, tokenAccum{
		token: impactproof.TokenBalance{
			AssetKind: impactproof.AssetSPL,
			AssetID:   mint,
			Decimals:  decimals,
		},
		balance: new(big.Int).Set(amount),
	})
}

func (s *tokenSet) tokens() []impactproof.TokenBalance {
	tokens := make([]impactproof.TokenBalance, 0, len(s.accums))
	for _, acc := range s.accums {
		acc.token.BalanceAtomic = acc.balance.String()
		tokens = append(tokens, acc.token)
	}
	return tokens
}

func (a *Adapter) inspectAllowlistMints(ctx context.Context, budget *cryptoproof.CallBudget, owner string, mints []string, skips *skipCollector, set *tokenSet) error {
	for _, mint := range mints {
		if set.seenMints[mint] {
			continue
		}
		if err := validateSolanaAddress(mint); err != nil {
			skips.add("solana_token_allowlist", reasonInvalidTokenAddress)
			set.seenMints[mint] = true
			continue
		}
		var result tokenAccountsResult
		if err := budget.Call(ctx, "getTokenAccountsByOwner", []any{
			owner,
			map[string]any{"mint": mint},
			map[string]any{"encoding": "jsonParsed"},
		}, &result); err != nil {
			return incompleteErr(err)
		}
		if len(result.Value) > 0 {
			if err := a.processSPLAccounts(ctx, budget, result.Value, skips, set); err != nil {
				return err
			}
			if !set.seenMints[mint] {
				skips.add("solana_token_allowlist", reasonMintNotFound)
				set.seenMints[mint] = true
			}
			continue
		}
		// Allowlist mint with no token account for the owner: include the
		// zero-balance candidate when the mint exists, else record a skip.
		set.seenMints[mint] = true
		decimals, found, err := a.fetchMintDecimals(ctx, budget, mint)
		if err != nil {
			return err
		}
		if !found {
			skips.add("solana_token_allowlist", reasonMintNotFound)
			continue
		}
		if decimals < 0 || decimals > 36 {
			return incompleteErr(fmt.Errorf("solana: mint decimals out of range"))
		}
		set.decimals[mint] = decimals
		set.add(mint, decimals, big.NewInt(0))
	}
	return nil
}

func parsedProgramID(program string) string {
	switch strings.ToLower(strings.TrimSpace(program)) {
	case "spl-token":
		return SPLTokenProgramID
	case "spl-token-2022":
		return Token2022ProgramID
	default:
		return ""
	}
}

func extractMintFromAccountData(data json.RawMessage) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return ""
	}
	switch trimmed[0] {
	case '{':
		var parsed parsedAccountData
		if err := json.Unmarshal(trimmed, &parsed); err != nil {
			return ""
		}
		return strings.TrimSpace(parsed.Parsed.Info.Mint)
	case '[':
		var arr []string
		if err := json.Unmarshal(trimmed, &arr); err != nil || len(arr) < 1 {
			return ""
		}
		raw, err := base64.StdEncoding.DecodeString(arr[0])
		if err != nil || len(raw) < 32 {
			return ""
		}
		return base58.Encode(raw[:32])
	default:
		return ""
	}
}

func (a *Adapter) processSPLAccounts(ctx context.Context, budget *cryptoproof.CallBudget, entries []tokenAccountEntry, skips *skipCollector, set *tokenSet) error {
	for _, entry := range entries {
		data := bytes.TrimSpace(entry.Account.Data)
		ownerProgram := strings.TrimSpace(entry.Account.Owner)
		if ownerProgram == Token2022ProgramID {
			skips.add("solana_token2022", reasonToken2022)
			if mint := extractMintFromAccountData(entry.Account.Data); mint != "" {
				set.seenMints[mint] = true
			}
			continue
		}
		if ownerProgram != "" && ownerProgram != SPLTokenProgramID {
			skips.add("solana_token_account", reasonUnsupportedProgram)
			if mint := extractMintFromAccountData(entry.Account.Data); mint != "" {
				set.seenMints[mint] = true
			}
			continue
		}
		if len(data) == 0 {
			return incompleteErr(fmt.Errorf("solana: token account is missing data"))
		}
		var mint, amount, state string
		decimals := 0
		switch data[0] {
		case '{':
			var parsed parsedAccountData
			if err := json.Unmarshal(data, &parsed); err != nil {
				return incompleteErr(fmt.Errorf("solana: token account jsonParsed data is malformed"))
			}
			if parsed.Parsed.Type != "" && parsed.Parsed.Type != "account" {
				return incompleteErr(fmt.Errorf("solana: unexpected parsed token account type"))
			}
			info := parsed.Parsed.Info
			if strings.TrimSpace(info.Mint) == "" {
				return incompleteErr(fmt.Errorf("solana: token account is missing mint"))
			}
			if parsed.Program != "" {
				programID := parsedProgramID(parsed.Program)
				if programID == Token2022ProgramID {
					skips.add("solana_token2022", reasonToken2022)
					set.seenMints[info.Mint] = true
					continue
				}
				if programID != SPLTokenProgramID {
					skips.add("solana_token_account", reasonUnsupportedProgram)
					set.seenMints[info.Mint] = true
					continue
				}
			} else if ownerProgram == "" {
				skips.add("solana_token_account", reasonUnsupportedProgram)
				set.seenMints[info.Mint] = true
				continue
			}
			if strings.TrimSpace(info.TokenAmount.Amount) == "" {
				return incompleteErr(fmt.Errorf("solana: token account is missing amount"))
			}
			mint = info.Mint
			amount = info.TokenAmount.Amount
			decimals = info.TokenAmount.Decimals
			state = info.State
			if decimals < 0 || decimals > 36 {
				return incompleteErr(fmt.Errorf("solana: token account decimals out of range"))
			}
		case '[':
			if ownerProgram != SPLTokenProgramID {
				skips.add("solana_token_account", reasonUnsupportedProgram)
				if mint := extractMintFromAccountData(data); mint != "" {
					set.seenMints[mint] = true
				}
				continue
			}
			var arr []string
			if err := json.Unmarshal(data, &arr); err != nil || len(arr) < 1 {
				return incompleteErr(fmt.Errorf("solana: base64 token account data is malformed"))
			}
			raw, err := base64.StdEncoding.DecodeString(arr[0])
			if err != nil || len(raw) != 165 {
				return incompleteErr(fmt.Errorf("solana: base64 token account data has invalid length"))
			}
			mint = base58.Encode(raw[0:32])
			amount = strconv.FormatUint(binary.LittleEndian.Uint64(raw[64:72]), 10)
			switch raw[108] {
			case 0:
				state = "uninitialized"
			case 1:
				state = "initialized"
				dec, ok := set.decimals[mint]
				if !ok {
					var found bool
					dec, found, err = a.fetchMintDecimals(ctx, budget, mint)
					if err != nil {
						return err
					}
					if !found {
						return incompleteErr(fmt.Errorf("solana: mint account %s not found", mint))
					}
					set.decimals[mint] = dec
				}
				decimals = dec
				if decimals < 0 || decimals > 36 {
					return incompleteErr(fmt.Errorf("solana: mint decimals out of range"))
				}
			case 2:
				state = "frozen"
			default:
				state = "unsupported"
			}
		default:
			return incompleteErr(fmt.Errorf("solana: unrecognized token account data encoding"))
		}

		if mint == "" {
			return incompleteErr(fmt.Errorf("solana: token account is missing mint"))
		}
		set.seenMints[mint] = true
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
		normalized, err := normalizeAtomic(amount)
		if err != nil {
			return incompleteErr(fmt.Errorf("solana: token account amount is invalid"))
		}
		n, ok := new(big.Int).SetString(normalized, 10)
		if !ok {
			return incompleteErr(fmt.Errorf("solana: token account amount is invalid"))
		}
		set.add(mint, decimals, n)
	}
	return nil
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

func (a *Adapter) fetchMintDecimals(ctx context.Context, budget *cryptoproof.CallBudget, mint string) (int, bool, error) {
	var result struct {
		Value *struct {
			Data json.RawMessage `json:"data"`
		} `json:"value"`
	}
	if err := budget.Call(ctx, "getAccountInfo", []any{
		mint,
		map[string]any{"encoding": "jsonParsed"},
	}, &result); err != nil {
		return 0, false, incompleteErr(err)
	}
	if result.Value == nil {
		return 0, false, nil
	}
	data := bytes.TrimSpace(result.Value.Data)
	if len(data) == 0 {
		return 0, false, incompleteErr(fmt.Errorf("solana: mint account data is empty"))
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
			return 0, false, incompleteErr(fmt.Errorf("solana: mint account data is malformed"))
		}
		return parsed.Parsed.Info.Decimals, true, nil
	case '[':
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil || len(arr) < 1 {
			return 0, false, incompleteErr(fmt.Errorf("solana: mint base64 data is malformed"))
		}
		raw, err := base64.StdEncoding.DecodeString(arr[0])
		if err != nil || len(raw) < 82 {
			return 0, false, incompleteErr(fmt.Errorf("solana: mint base64 data has invalid length"))
		}
		return int(raw[44]), true, nil
	default:
		return 0, false, incompleteErr(fmt.Errorf("solana: unrecognized mint account data encoding"))
	}
}
