package solana

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	solanago "github.com/gagliardetto/solana-go"
	associatedtokenaccount "github.com/gagliardetto/solana-go/programs/associated-token-account"
	"github.com/gagliardetto/solana-go/programs/system"
	"github.com/gagliardetto/solana-go/programs/token"
	"github.com/mr-tron/base58"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	associatedTokenProgramID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
	solanaBaseFeeLamports    = uint64(5000)
)

type solTokenAccount struct {
	Pubkey      string
	Mint        string
	Owner       string
	Amount      uint64
	Decimals    int
	State       string
	Lamports    uint64
	HasDelegate bool
	ProgramID   string
}

func solProviderContext(ctx context.Context) context.Context {
	if cryptoproof.EngagementIDFromContext(ctx) == "" {
		if ac, ok := impactproof.AdapterContextFromContext(ctx); ok && ac.EngagementID != "" {
			return cryptoproof.WithEngagementID(ctx, ac.EngagementID)
		}
	}
	return ctx
}

// solRequestContext enriches ctx with request routing context when a direct
// caller did not attach an engagement ID. Existing explicit context values
// win.
func solRequestContext(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if cryptoproof.EngagementIDFromContext(ctx) != "" {
		return ctx
	}
	ac, _ := impactproof.AdapterContextFromContext(ctx)
	if strings.TrimSpace(ac.EngagementID) != "" {
		return ctx
	}
	id := strings.TrimSpace(engagementID)
	if id == "" {
		return ctx
	}
	ac.EngagementID = id
	if ac.Chain == "" {
		ac.Chain = chain
	}
	if ac.Network == "" {
		ac.Network = network
	}
	return impactproof.WithAdapterContext(ctx, ac)
}

func (a *Adapter) openSweepRPC(ctx context.Context, network impactproof.Network, kind cryptoproof.EndpointKind) (cryptoproof.JSONRPC, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	pctx := solProviderContext(ctx)
	if kind == cryptoproof.EndpointVerifier {
		if a.cfg.VerifierRPCClient != nil {
			return a.cfg.VerifierRPCClient, func() {}, nil
		}
		if a.cfg.VerifierEndpointProvider != nil {
			factory := &cryptoproof.Factory{Endpoints: a.cfg.VerifierEndpointProvider, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
			rpc, err := factory.Client(pctx, impactproof.ChainSolana, network, cryptoproof.EndpointVerifier)
			if err != nil {
				return nil, nil, err
			}
			return rpc, func() { _ = rpc.Close() }, nil
		}
		if strings.TrimSpace(a.cfg.VerifierRPC) != "" {
			provider := cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{URL: a.cfg.VerifierRPC, GenesisHash: a.cfg.ExpectedGenesis, Ref: "verifier-config"}}
			factory := &cryptoproof.Factory{Endpoints: provider, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
			rpc, err := factory.Client(pctx, impactproof.ChainSolana, network, cryptoproof.EndpointVerifier)
			if err != nil {
				return nil, nil, err
			}
			return rpc, func() { _ = rpc.Close() }, nil
		}
		if network != impactproof.NetworkLabLocal {
			return nil, nil, fmt.Errorf("%w: independent verifier RPC not configured", impactproof.ErrVerifierRequired)
		}
		kind = cryptoproof.EndpointExecution
	}
	if a.cfg.RPCClient != nil {
		return a.cfg.RPCClient, func() {}, nil
	}
	endpoints := a.endpoints
	if endpoints == nil && strings.TrimSpace(a.cfg.RPC) != "" {
		endpoints = cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{URL: a.cfg.RPC, GenesisHash: a.cfg.ExpectedGenesis, Ref: "config"}}
	}
	factory := &cryptoproof.Factory{Endpoints: endpoints, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
	rpc, err := factory.Client(pctx, impactproof.ChainSolana, network, cryptoproof.EndpointExecution)
	if err != nil {
		return nil, nil, err
	}
	return rpc, func() { _ = rpc.Close() }, nil
}

func (a *Adapter) verifierMode(ctx context.Context, network impactproof.Network) string {
	if a == nil {
		return impactproof.VerificationModeDecodeOnly
	}
	if a.cfg.VerifierRPCClient != nil {
		return impactproof.VerificationModeIndependentRPC
	}
	if a.cfg.VerifierEndpointProvider != nil {
		pctx := solProviderContext(ctx)
		vep, verr := a.cfg.VerifierEndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainSolana, network, cryptoproof.EndpointVerifier)
		if verr != nil || strings.TrimSpace(vep.URL) == "" {
			if network == impactproof.NetworkLabLocal {
				return impactproof.VerificationModeSharedNode
			}
			return impactproof.VerificationModeDecodeOnly
		}
		if a.cfg.EndpointProvider != nil {
			if eep, eerr := a.cfg.EndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainSolana, network, cryptoproof.EndpointExecution); eerr == nil &&
				strings.EqualFold(strings.TrimSpace(eep.URL), strings.TrimSpace(vep.URL)) {
				if network == impactproof.NetworkLabLocal {
					return impactproof.VerificationModeSharedNode
				}
				return impactproof.VerificationModeDecodeOnly
			}
		}
		return impactproof.VerificationModeIndependentRPC
	}
	if strings.TrimSpace(a.cfg.VerifierRPC) != "" {
		execURL := strings.TrimSpace(a.cfg.RPC)
		if execURL == "" && a.cfg.EndpointProvider != nil {
			pctx := solProviderContext(ctx)
			if ep, err := a.cfg.EndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainSolana, network, cryptoproof.EndpointExecution); err == nil {
				execURL = strings.TrimSpace(ep.URL)
			}
		}
		if execURL != "" && strings.EqualFold(execURL, strings.TrimSpace(a.cfg.VerifierRPC)) {
			if network == impactproof.NetworkLabLocal {
				return impactproof.VerificationModeSharedNode
			}
			return impactproof.VerificationModeDecodeOnly
		}
		return impactproof.VerificationModeIndependentRPC
	}
	if network == impactproof.NetworkLabLocal {
		return impactproof.VerificationModeSharedNode
	}
	return impactproof.VerificationModeDecodeOnly
}

func (a *Adapter) VerifierMode(ctx context.Context, network impactproof.Network) string {
	return a.verifierMode(ctx, network)
}

func (a *Adapter) verifyGenesis(ctx context.Context, rpc cryptoproof.JSONRPC, network impactproof.Network) error {
	expected, err := a.expectedGenesisFor(ctx, solanaEngagementIDFromContext(ctx), network)
	if err != nil {
		return err
	}
	var genesis string
	if err := rpc.Call(ctx, "getGenesisHash", nil, &genesis); err != nil {
		return fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	if strings.TrimSpace(genesis) != strings.TrimSpace(expected) {
		return fmt.Errorf("solana: rpc genesis hash does not match expected genesis")
	}
	return nil
}

func (a *Adapter) getRentExemption(ctx context.Context, rpc cryptoproof.JSONRPC, size uint64) (uint64, error) {
	var out flexUint64
	if err := rpc.Call(ctx, "getMinimumBalanceForRentExemption", []any{size}, &out); err != nil {
		return 0, err
	}
	return uint64(out), nil
}

func (a *Adapter) getLatestBlockhash(ctx context.Context, rpc cryptoproof.JSONRPC) (string, error) {
	var result struct {
		Value struct {
			Blockhash string `json:"blockhash"`
		} `json:"value"`
	}
	if err := rpc.Call(ctx, "getLatestBlockhash", []any{map[string]any{"commitment": "confirmed"}}, &result); err != nil {
		return "", err
	}
	if strings.TrimSpace(result.Value.Blockhash) == "" {
		return "", errors.New("solana: latest blockhash response is empty")
	}
	if _, err := solanaHash(result.Value.Blockhash); err != nil {
		return "", err
	}
	return result.Value.Blockhash, nil
}

func solanaHash(s string) (solanago.Hash, error) {
	h, err := solanago.HashFromBase58(s)
	if err != nil {
		return solanago.Hash{}, fmt.Errorf("solana: invalid blockhash")
	}
	return h, nil
}

func parseSolanaPrivateKeyMaterial(material impactproof.KeyMaterial) (solanago.PrivateKey, error) {
	if material.Format != keyFormatSolana {
		return nil, fmt.Errorf("solana: unsupported key format %q", material.Format)
	}
	if len(material.Bytes) == 0 {
		return nil, fmt.Errorf("solana: key material is empty")
	}
	makePair := func(seed []byte) (solanago.PrivateKey, error) {
		if len(seed) != 32 {
			return nil, fmt.Errorf("solana: key seed must be 32 bytes")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		out := make(solanago.PrivateKey, len(priv))
		copy(out, priv)
		wipe(priv)
		return out, nil
	}
	switch len(material.Bytes) {
	case 32:
		return makePair(material.Bytes)
	case 64:
		priv := ed25519.NewKeyFromSeed(material.Bytes[:32])
		defer wipe(priv)
		if !bytes.Equal(priv[32:], material.Bytes[32:]) {
			return nil, fmt.Errorf("solana: keypair public key does not match seed")
		}
		out := make(solanago.PrivateKey, 64)
		copy(out, priv)
		return out, nil
	}
	raw := bytes.TrimSpace(material.Bytes)
	if len(raw) == 0 {
		return nil, fmt.Errorf("solana: key material is empty")
	}
	if raw[0] == '[' {
		var arr []int
		if err := json.Unmarshal(raw, &arr); err != nil || len(arr) != 64 {
			return nil, fmt.Errorf("solana: keypair JSON array is malformed")
		}
		decoded := make([]byte, 64)
		for i, v := range arr {
			if v < 0 || v > 255 {
				return nil, fmt.Errorf("solana: keypair JSON array contains out-of-range byte")
			}
			decoded[i] = byte(v)
		}
		defer wipe(decoded)
		priv := ed25519.NewKeyFromSeed(decoded[:32])
		defer wipe(priv)
		if !bytes.Equal(priv[32:], decoded[32:]) {
			return nil, fmt.Errorf("solana: keypair public key does not match seed")
		}
		out := make(solanago.PrivateKey, 64)
		copy(out, priv)
		return out, nil
	}
	decoded, err := base58.Decode(string(raw))
	if err != nil {
		return nil, fmt.Errorf("solana: key material is not a valid JSON keypair or base58 secret")
	}
	defer wipe(decoded)
	if len(decoded) == 32 {
		return makePair(decoded)
	}
	if len(decoded) == 64 {
		priv := ed25519.NewKeyFromSeed(decoded[:32])
		defer wipe(priv)
		if !bytes.Equal(priv[32:], decoded[32:]) {
			return nil, fmt.Errorf("solana: keypair public key does not match seed")
		}
		out := make(solanago.PrivateKey, 64)
		copy(out, priv)
		return out, nil
	}
	return nil, fmt.Errorf("solana: base58 secret must decode to 32 or 64 bytes")
}

func fetchSPLTokenAccounts(ctx context.Context, rpc cryptoproof.JSONRPC, owner string) ([]solTokenAccount, error) {
	var result tokenAccountsResult
	if err := rpc.Call(ctx, "getTokenAccountsByOwner", []any{
		owner,
		map[string]any{"programId": SPLTokenProgramID},
		map[string]any{"encoding": "jsonParsed"},
	}, &result); err != nil {
		return nil, err
	}
	out := make([]solTokenAccount, 0, len(result.Value))
	for _, entry := range result.Value {
		acc := solTokenAccount{Pubkey: entry.Pubkey, Lamports: entry.Account.Lamports, ProgramID: strings.TrimSpace(entry.Account.Owner)}
		data := bytes.TrimSpace(entry.Account.Data)
		if len(data) == 0 {
			return nil, fmt.Errorf("solana: token account %s has empty data", entry.Pubkey)
		}
		switch data[0] {
		case '{':
			var parsed struct {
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
						State    string          `json:"state"`
						Delegate json.RawMessage `json:"delegate"`
					} `json:"info"`
				} `json:"parsed"`
			}
			if err := json.Unmarshal(data, &parsed); err != nil {
				return nil, fmt.Errorf("solana: token account data is malformed")
			}
			program := strings.ToLower(strings.TrimSpace(parsed.Program))
			if program == "spl-token-2022" || acc.ProgramID == Token2022ProgramID {
				acc.ProgramID = Token2022ProgramID
			} else if acc.ProgramID == "" {
				acc.ProgramID = SPLTokenProgramID
			}
			info := parsed.Parsed.Info
			acc.Mint = info.Mint
			acc.Owner = info.Owner
			acc.Decimals = info.TokenAmount.Decimals
			acc.State = info.State
			amt, err := strconv.ParseUint(strings.TrimSpace(info.TokenAmount.Amount), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("solana: token account amount is invalid")
			}
			acc.Amount = amt
			trimmedDelegate := bytes.TrimSpace(info.Delegate)
			acc.HasDelegate = len(trimmedDelegate) > 0 && string(trimmedDelegate) != "null"
		case '[':
			var arr []string
			if err := json.Unmarshal(data, &arr); err != nil || len(arr) < 1 {
				return nil, fmt.Errorf("solana: base64 token account data is malformed")
			}
			raw, err := base64.StdEncoding.DecodeString(arr[0])
			if err != nil || len(raw) != 165 {
				return nil, fmt.Errorf("solana: base64 token account data has invalid length")
			}
			acc.Mint = base58.Encode(raw[0:32])
			acc.Owner = base58.Encode(raw[32:64])
			acc.Amount = binary.LittleEndian.Uint64(raw[64:72])
			acc.HasDelegate = binary.LittleEndian.Uint32(raw[72:76]) != 0
			switch raw[108] {
			case 0:
				acc.State = "uninitialized"
			case 1:
				acc.State = "initialized"
			case 2:
				acc.State = "frozen"
			default:
				acc.State = "unsupported"
			}
			if acc.ProgramID == "" {
				acc.ProgramID = SPLTokenProgramID
			}
		default:
			return nil, fmt.Errorf("solana: unrecognized token account data encoding")
		}
		if acc.Mint == "" {
			return nil, fmt.Errorf("solana: token account is missing mint")
		}
		cd, found, err := fetchMintDecimalsRPC(ctx, rpc, acc.Mint)
		if err != nil {
			return nil, err
		}
		if found {
			acc.Decimals = cd
		}
		// Re-fetch decimals for jsonParsed accounts only when missing/zero is ambiguous.
		out = append(out, acc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pubkey < out[j].Pubkey })
	return out, nil
}

func fetchMintDecimalsRPC(ctx context.Context, rpc cryptoproof.JSONRPC, mint string) (int, bool, error) {
	var result struct {
		Value *struct {
			Data json.RawMessage `json:"data"`
		} `json:"value"`
	}
	if err := rpc.Call(ctx, "getAccountInfo", []any{mint, map[string]any{"encoding": "jsonParsed"}}, &result); err != nil {
		return 0, false, err
	}
	if result.Value == nil {
		return 0, false, nil
	}
	data := bytes.TrimSpace(result.Value.Data)
	if len(data) == 0 {
		return 0, false, nil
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
			return 0, false, fmt.Errorf("solana: mint account data is malformed")
		}
		return parsed.Parsed.Info.Decimals, true, nil
	case '[':
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil || len(arr) < 1 {
			return 0, false, fmt.Errorf("solana: mint base64 account data is malformed")
		}
		raw, err := base64.StdEncoding.DecodeString(arr[0])
		if err != nil || len(raw) < 82 {
			return 0, false, fmt.Errorf("solana: mint base64 account data has invalid length")
		}
		return int(raw[44]), true, nil
	default:
		return 0, false, fmt.Errorf("solana: unrecognized mint account data encoding")
	}
}

func fetchSolAccountExists(ctx context.Context, rpc cryptoproof.JSONRPC, pubkey string) (bool, error) {
	var raw json.RawMessage
	if err := rpc.Call(ctx, "getAccountInfo", []any{pubkey, map[string]any{"encoding": "base64"}}, &raw); err != nil {
		return false, err
	}
	var result struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return false, fmt.Errorf("solana: invalid getAccountInfo response")
	}
	trimmed := bytes.TrimSpace(result.Value)
	return len(trimmed) > 0 && string(trimmed) != "null", nil
}

func simulateSolanaTx(ctx context.Context, rpc cryptoproof.JSONRPC, tx *solanago.Transaction) error {
	b64, err := tx.ToBase64()
	if err != nil {
		return err
	}
	var result struct {
		Value struct {
			Err json.RawMessage `json:"err"`
		} `json:"value"`
	}
	if err := rpc.Call(ctx, "simulateTransaction", []any{b64, map[string]any{
		"encoding":               "base64",
		"sigVerify":              false,
		"replaceRecentBlockhash": true,
	}}, &result); err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(result.Value.Err)
	if len(trimmed) > 0 && string(trimmed) != "null" {
		return fmt.Errorf("%w: solana simulation returned error", impactproof.ErrSimulationFailed)
	}
	return nil
}

func buildSPLInstructions(ctx context.Context, rpc cryptoproof.JSONRPC, fromPub, toPub, mintPub solanago.PublicKey, decimals uint8, accounts []solTokenAccount, expectedAmount uint64) ([]solanago.Instruction, uint64, error) {
	destATA, _, err := solanago.FindAssociatedTokenAddress(toPub, mintPub)
	if err != nil {
		return nil, 0, fmt.Errorf("solana: derive destination ATA failed")
	}
	exists, err := fetchSolAccountExists(ctx, rpc, destATA.String())
	if err != nil {
		return nil, 0, err
	}
	ixs := make([]solanago.Instruction, 0, len(accounts)*2+1)
	if !exists {
		ixs = append(ixs, associatedtokenaccount.NewCreateInstruction(fromPub, toPub, mintPub).Build())
	}
	var total uint64
	var reclaimed uint64
	sorted := append([]solTokenAccount(nil), accounts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Pubkey < sorted[j].Pubkey })
	for _, acc := range sorted {
		if acc.Amount == 0 {
			// Zero-balance source token accounts are intentionally left
			// untouched rather than closed: close-only accounts are not bound
			// to a TransferChecked source in the signed transaction and the
			// strict offline decoder rejects unbound CloseAccount instructions.
			// Their rent remains with the source account; this is covered by a
			// test assertion.
			continue
		}
		srcPub, perr := solanago.PublicKeyFromBase58(acc.Pubkey)
		if perr != nil {
			return nil, 0, fmt.Errorf("solana: invalid source token account")
		}
		ixs = append(ixs, token.NewTransferCheckedInstruction(acc.Amount, decimals, srcPub, mintPub, destATA, fromPub, nil).Build())
		total += acc.Amount
		if !acc.HasDelegate {
			ixs = append(ixs, token.NewCloseAccountInstruction(srcPub, fromPub, fromPub, nil).Build())
			reclaimed += acc.Lamports
		}
	}
	if total != expectedAmount {
		return nil, 0, fmt.Errorf("%w: source token accounts total %d does not match planned amount %d", impactproof.ErrIntentMismatch, total, expectedAmount)
	}
	return ixs, reclaimed, nil
}

// PlanSweep plans Solana token transfers first (sorted), closes source token
// accounts to reclaim rent, and sweeps remaining SOL last leaving the
// rent-exempt reserve + fee reserve. Token-2022/frozen/rent-required assets
// are truthful skips; simulation uses simulateTransaction.
func (a *Adapter) PlanSweep(ctx context.Context, req impactproof.SweepRequest) (impactproof.SweepPlan, error) {
	var zero impactproof.SweepPlan
	if a == nil {
		return zero, errors.New("solana: adapter is not configured")
	}
	ctx = solRequestContext(ctx, req.Intent.EngagementID, req.Intent.Chain, req.Intent.Network)
	if req.Intent.Chain != impactproof.ChainSolana || req.Snapshot.Chain != impactproof.ChainSolana {
		return zero, fmt.Errorf("solana: cannot plan sweep for chain %q/%q", req.Intent.Chain, req.Snapshot.Chain)
	}
	if err := req.Snapshot.Validate(); err != nil {
		return zero, err
	}
	if err := req.Intent.Network.Validate(); err != nil {
		return zero, err
	}
	if req.Snapshot.Network != req.Intent.Network {
		return zero, fmt.Errorf("solana: snapshot network does not match intent network")
	}
	if err := validateSolanaAddress(req.Snapshot.Address); err != nil {
		return zero, err
	}
	if err := validateSolanaAddress(req.Destination); err != nil {
		return zero, err
	}
	if req.Intent.ToAddress != req.Destination {
		return zero, fmt.Errorf("%w: request destination does not match intent", impactproof.ErrIntentMismatch)
	}
	if req.Intent.Network == impactproof.NetworkMainnet && !a.mainnetEnabled(ctx, solanaEngagementIDFromContext(ctx)) {
		return zero, fmt.Errorf("solana: mainnet is disabled by default; explicit enablement required")
	}
	if _, gerr := a.expectedGenesisFor(ctx, solanaEngagementIDFromContext(ctx), req.Intent.Network); gerr != nil {
		return zero, gerr
	}
	policy, err := impactproof.NormalizeFeePolicy(req.FeePolicy)
	if err != nil {
		return zero, err
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, req.Intent.Network, cryptoproof.EndpointExecution)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	if err := a.verifyGenesis(ctx, rpc, req.Intent.Network); err != nil {
		return zero, err
	}
	var tokenAccountRent uint64
	if strings.TrimSpace(req.Snapshot.RentExemptReserveAtomic) != "" {
		parsed, perr := strconv.ParseUint(strings.TrimSpace(req.Snapshot.RentExemptReserveAtomic), 10, 64)
		if perr != nil {
			return zero, fmt.Errorf("solana: invalid snapshot rent exempt reserve")
		}
		tokenAccountRent = parsed
	} else {
		rent, rerr := a.getRentExemption(ctx, rpc, 165)
		if rerr != nil {
			return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, rerr)
		}
		tokenAccountRent = rent
	}
	systemRent, err := a.getRentExemption(ctx, rpc, 0)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	var reserve uint64
	if strings.TrimSpace(policy.ReserveAtomic) != "" {
		parsed, perr := strconv.ParseUint(strings.TrimSpace(policy.ReserveAtomic), 10, 64)
		if perr != nil {
			return zero, fmt.Errorf("solana: invalid reserve_atomic")
		}
		reserve = parsed
	} else {
		reserve = systemRent
	}
	policy.ReserveAtomic = strconv.FormatUint(reserve, 10)
	if err := impactproof.CheckFeeLimit("solana fee per signature", strconv.FormatUint(solanaBaseFeeLamports, 10), policy.MaxFeeAtomic); err != nil {
		return zero, err
	}
	if policy.MaxPriorityFeeAtomic != "" {
		if err := impactproof.CheckFeeLimit("solana priority fee", "0", policy.MaxPriorityFeeAtomic); err != nil {
			return zero, err
		}
	}
	nativeBig, err := cryptoproof.ParseAtomic("snapshot native_atomic", req.Snapshot.NativeAtomic, true)
	if err != nil || !nativeBig.IsUint64() {
		return zero, fmt.Errorf("solana: snapshot native balance is invalid")
	}
	nativeBalance := nativeBig.Uint64()
	fromPub, err := solanago.PublicKeyFromBase58(req.Snapshot.Address)
	if err != nil {
		return zero, err
	}
	toPub, err := solanago.PublicKeyFromBase58(req.Destination)
	if err != nil {
		return zero, err
	}
	allAccounts, err := fetchSPLTokenAccounts(ctx, rpc, fromPub.String())
	if err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	accountsByMint := map[string][]solTokenAccount{}
	for _, acc := range allAccounts {
		accountsByMint[acc.Mint] = append(accountsByMint[acc.Mint], acc)
	}
	blockhashStr, err := a.getLatestBlockhash(ctx, rpc)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	blockhash, err := solanaHash(blockhashStr)
	if err != nil {
		return zero, err
	}
	items := make([]impactproof.PlanItem, 0)
	type tokenPlan struct {
		item      impactproof.PlanItem
		mint      solanago.PublicKey
		decimals  uint8
		accounts  []solTokenAccount
		rentNeed  uint64
		reclaimed uint64
		fee       uint64
	}
	planned := make([]tokenPlan, 0)
	for _, tok := range cryptoproof.CandidateTokens(req.Snapshot) {
		if tok.AssetKind != impactproof.AssetSPL {
			items = append(items, impactproof.PlanItem{
				AssetKind: tok.AssetKind, AssetID: tok.AssetID, Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: "0", Transferable: false,
				SkipReason: cryptoproof.ReasonUnsupportedTokenStandard,
			})
			continue
		}
		mintPub, merr := solanago.PublicKeyFromBase58(tok.AssetID)
		if merr != nil {
			items = append(items, impactproof.PlanItem{
				AssetKind: impactproof.AssetSPL, AssetID: tok.AssetID, Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: "0", Transferable: false,
				SkipReason: cryptoproof.ReasonInvalidTokenAddress,
			})
			continue
		}
		balBig, berr := cryptoproof.ParseAtomic("token balance", tok.BalanceAtomic, true)
		if berr != nil || !balBig.IsUint64() {
			return zero, fmt.Errorf("solana: token balance is invalid")
		}
		bal := balBig.Uint64()
		if bal == 0 {
			items = append(items, impactproof.PlanItem{
				AssetKind: impactproof.AssetSPL, AssetID: mintPub.String(), Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: "0", Transferable: false,
				SkipReason: cryptoproof.ReasonZeroBalance,
			})
			continue
		}
		accounts := accountsByMint[mintPub.String()]
		if len(accounts) == 0 {
			items = append(items, impactproof.PlanItem{
				AssetKind: impactproof.AssetSPL, AssetID: mintPub.String(), Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: balBig.String(), Transferable: false,
				SkipReason: cryptoproof.ReasonTokenAccountMissing,
			})
			continue
		}
		skipReason := ""
		var sum uint64
		for _, acc := range accounts {
			if acc.ProgramID == Token2022ProgramID {
				skipReason = cryptoproof.ReasonToken2022Unsupported
				break
			}
			if acc.State == "frozen" {
				skipReason = cryptoproof.ReasonTokenAccountFrozen
				break
			}
			if acc.State != "" && acc.State != "initialized" {
				skipReason = cryptoproof.ReasonTokenAccountFrozen
				break
			}
			if acc.Owner != "" && acc.Owner != fromPub.String() {
				skipReason = cryptoproof.ReasonTokenAccountMissing
				break
			}
			sum += acc.Amount
		}
		if skipReason != "" {
			items = append(items, impactproof.PlanItem{
				AssetKind: impactproof.AssetSPL, AssetID: mintPub.String(), Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: balBig.String(), Transferable: false,
				SkipReason: skipReason,
			})
			continue
		}
		if sum != bal {
			return zero, fmt.Errorf("%w: SPL token account total does not match snapshot balance", impactproof.ErrIntentMismatch)
		}
		destATA, _, aerr := solanago.FindAssociatedTokenAddress(toPub, mintPub)
		if aerr != nil {
			return zero, fmt.Errorf("solana: derive destination ATA failed")
		}
		exists, eerr := fetchSolAccountExists(ctx, rpc, destATA.String())
		if eerr != nil {
			return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, eerr)
		}
		var rentNeed uint64
		if !exists {
			rentNeed = tokenAccountRent
		}
		ixs, reclaimed, berr := buildSPLInstructions(ctx, rpc, fromPub, toPub, mintPub, uint8(tok.Decimals), accounts, bal)
		if berr != nil {
			if errors.Is(berr, impactproof.ErrIntentMismatch) {
				return zero, berr
			}
			return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, berr)
		}
		tx, terr := solanago.NewTransaction(ixs, blockhash, solanago.TransactionPayer(fromPub))
		if terr != nil {
			return zero, fmt.Errorf("solana: build simulation transaction failed")
		}
		if serr := simulateSolanaTx(ctx, rpc, tx); serr != nil {
			if errors.Is(serr, impactproof.ErrSimulationFailed) {
				items = append(items, impactproof.PlanItem{
					AssetKind: impactproof.AssetSPL, AssetID: mintPub.String(), Symbol: tok.Symbol, Decimals: tok.Decimals,
					AmountAtomic: "0", BalanceBeforeAtomic: balBig.String(), Transferable: false,
					SkipReason: cryptoproof.ReasonTransferSimulationFailed,
				})
				continue
			}
			return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, serr)
		}
		planned = append(planned, tokenPlan{
			item: impactproof.PlanItem{
				AssetKind: impactproof.AssetSPL, AssetID: mintPub.String(), Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: balBig.String(), BalanceBeforeAtomic: balBig.String(), Transferable: true,
			},
			mint: mintPub, decimals: uint8(tok.Decimals), accounts: accounts,
			rentNeed: rentNeed, reclaimed: reclaimed, fee: solanaBaseFeeLamports,
		})
	}
	items = append(items, cryptoproof.SyntheticSkipItems(impactproof.ChainSolana, req.Snapshot)...)

	// Filter tokens that cannot be funded by native SOL (rent/fees) in
	// deterministic order.
	kept := make([]tokenPlan, 0, len(planned))
	cumulative := reserve
	var tokenFees, tokenRent, reclaimed uint64
	for _, tp := range planned {
		need := tp.fee + tp.rentNeed
		if nativeBalance < cumulative+need {
			reason := cryptoproof.ReasonInsufficientGas
			if tp.rentNeed > 0 {
				reason = cryptoproof.ReasonRentRequired
			}
			items = append(items, impactproof.PlanItem{
				AssetKind: tp.item.AssetKind, AssetID: tp.item.AssetID, Symbol: tp.item.Symbol, Decimals: tp.item.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: tp.item.BalanceBeforeAtomic, Transferable: false,
				SkipReason: reason,
			})
			continue
		}
		cumulative += need
		kept = append(kept, tp)
		tokenFees += tp.fee
		tokenRent += tp.rentNeed
		reclaimed += tp.reclaimed
	}
	for _, tp := range kept {
		items = append(items, tp.item)
	}
	nativeItem := impactproof.PlanItem{
		AssetKind: impactproof.AssetNative, AssetID: "", Symbol: cryptoproof.NativeSymbol(impactproof.ChainSolana), Decimals: 9,
		AmountAtomic: "0", BalanceBeforeAtomic: nativeBig.String(), Transferable: false,
	}
	totalFees := tokenFees
	if nativeBalance == 0 {
		nativeItem.SkipReason = cryptoproof.ReasonZeroBalance
	} else {
		grossOut := reserve + tokenFees + tokenRent + solanaBaseFeeLamports
		if nativeBalance < grossOut {
			nativeItem.SkipReason = cryptoproof.ReasonInsufficientGas
		} else {
			amount := nativeBalance - grossOut + reclaimed
			if amount == 0 {
				nativeItem.SkipReason = cryptoproof.ReasonInsufficientGas
			} else {
				nativeIx := system.NewTransferInstruction(amount, fromPub, toPub).Build()
				nativeTx, nerr := solanago.NewTransaction([]solanago.Instruction{nativeIx}, blockhash, solanago.TransactionPayer(fromPub))
				if nerr != nil {
					return zero, fmt.Errorf("solana: build native simulation transaction failed")
				}
				if serr := simulateSolanaTx(ctx, rpc, nativeTx); serr != nil {
					if errors.Is(serr, impactproof.ErrSimulationFailed) {
						nativeItem.SkipReason = cryptoproof.ReasonTransferSimulationFailed
					} else {
						return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, serr)
					}
				} else {
					nativeItem.AmountAtomic = strconv.FormatUint(amount, 10)
					nativeItem.Transferable = true
					totalFees += solanaBaseFeeLamports
				}
			}
		}
	}
	items = append(items, nativeItem)
	if err := impactproof.CheckFeeTotalCaps(policy, strconv.FormatUint(totalFees, 10), req.Snapshot.NativeAtomic); err != nil {
		return zero, err
	}
	items = impactproof.SortPlanItems(items)
	plan := impactproof.SweepPlan{
		ID:          req.PlanID,
		ProofRunID:  req.Intent.ProofRunID,
		Chain:       impactproof.ChainSolana,
		Network:     req.Intent.Network,
		FromAddress: fromPub.String(),
		ToAddress:   toPub.String(),
		Items:       items,
		FeePolicy:   policy,
		DryRun:      req.DryRun,
	}
	if err := cryptoproof.FinalizePlanHashes(req, &plan, policy); err != nil {
		return zero, err
	}
	return plan, nil
}

// Sign deterministically signs (Ed25519 with fixed message) the first
// transferable Solana item with a recent blockhash. SPL transfers use
// TransferChecked + optional destination ATA create + close source token
// accounts; native transfers use SystemProgram transfer only.
func (a *Adapter) Sign(ctx context.Context, plan impactproof.SweepPlan, material impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	var zero impactproof.SignedTransaction
	if a == nil {
		return zero, errors.New("solana: adapter is not configured")
	}
	if plan.Chain != impactproof.ChainSolana {
		return zero, fmt.Errorf("solana: cannot sign chain %q", plan.Chain)
	}
	if err := plan.Network.Validate(); err != nil {
		return zero, err
	}
	item, err := firstTransferableSolanaItem(plan)
	if err != nil {
		return zero, err
	}
	if err := cryptoproof.ValidatePlanItemAmounts(item); err != nil {
		return zero, err
	}
	priv, err := parseSolanaPrivateKeyMaterial(material)
	if err != nil {
		return zero, err
	}
	defer wipe(priv)
	fromPub := solanago.PublicKey(priv.PublicKey())
	if fromPub.String() != plan.FromAddress {
		return zero, fmt.Errorf("%w: key does not match plan source address", impactproof.ErrIntentMismatch)
	}
	toPub, err := solanago.PublicKeyFromBase58(plan.ToAddress)
	if err != nil {
		return zero, err
	}
	policy, err := impactproof.NormalizeFeePolicy(plan.FeePolicy)
	if err != nil {
		return zero, err
	}
	if err := impactproof.CheckFeeLimit("solana fee per signature", strconv.FormatUint(solanaBaseFeeLamports, 10), policy.MaxFeeAtomic); err != nil {
		return zero, err
	}
	ctxAdapter := impactproof.WithAdapterContext(ctx, impactproof.AdapterContext{
		EngagementID: solanaEngagementIDFromContext(ctx),
		Chain:        impactproof.ChainSolana,
		Network:      plan.Network,
	})
	rpc, closeRPC, err := a.openSweepRPC(ctxAdapter, plan.Network, cryptoproof.EndpointExecution)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	if err := a.verifyGenesis(ctxAdapter, rpc, plan.Network); err != nil {
		return zero, err
	}
	blockhashStr, err := a.getLatestBlockhash(ctxAdapter, rpc)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	blockhash, err := solanaHash(blockhashStr)
	if err != nil {
		return zero, err
	}
	amountBig, err := cryptoproof.ParseAtomic("item amount_atomic", item.AmountAtomic, true)
	if err != nil || !amountBig.IsUint64() {
		return zero, fmt.Errorf("solana: item amount is invalid")
	}
	amount := amountBig.Uint64()
	var ixs []solanago.Instruction
	switch item.AssetKind {
	case impactproof.AssetNative:
		ixs = append(ixs, system.NewTransferInstruction(amount, fromPub, toPub).Build())
	case impactproof.AssetSPL:
		mintPub, merr := solanago.PublicKeyFromBase58(item.AssetID)
		if merr != nil {
			return zero, fmt.Errorf("solana: invalid SPL mint")
		}
		all, aerr := fetchSPLTokenAccounts(ctxAdapter, rpc, fromPub.String())
		if aerr != nil {
			return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, aerr)
		}
		mining := make([]solTokenAccount, 0)
		for _, acc := range all {
			if acc.Mint == mintPub.String() {
				mining = append(mining, acc)
			}
		}
		if len(mining) == 0 {
			return zero, fmt.Errorf("%w: no source token accounts for mint", impactproof.ErrIntentMismatch)
		}
		ixs, _, err = buildSPLInstructions(ctxAdapter, rpc, fromPub, toPub, mintPub, uint8(item.Decimals), mining, amount)
		if err != nil {
			return zero, err
		}
	default:
		return zero, fmt.Errorf("%w: unsupported solana asset kind %s", impactproof.ErrArbitraryCall, item.AssetKind)
	}
	tx, err := solanago.NewTransaction(ixs, blockhash, solanago.TransactionPayer(fromPub))
	if err != nil {
		return zero, fmt.Errorf("solana: build transaction failed")
	}
	if _, err := tx.Sign(func(key solanago.PublicKey) *solanago.PrivateKey {
		if key.Equals(fromPub) {
			return &priv
		}
		return nil
	}); err != nil {
		return zero, fmt.Errorf("solana: sign transaction failed")
	}
	raw, err := tx.MarshalBinary()
	if err != nil {
		return zero, fmt.Errorf("solana: encode signed transaction failed")
	}
	fee := uint64(len(tx.Signatures)) * solanaBaseFeeLamports
	if err := impactproof.CheckFeeLimit("total fee", strconv.FormatUint(fee, 10), policy.MaxTotalFeeAtomic); err != nil {
		return zero, err
	}
	signed := impactproof.SignedTransaction{
		Raw:              raw,
		Hash:             tx.Signatures[0].String(),
		NonceOrBlockhash: blockhashStr,
		FeeAtomic:        strconv.FormatUint(fee, 10),
		IntentHash:       plan.IntentHash,
	}
	if err := cryptoproof.ValidateSignedPayload(signed, plan.IntentHash); err != nil {
		return zero, err
	}
	return signed, nil
}

func firstTransferableSolanaItem(plan impactproof.SweepPlan) (impactproof.PlanItem, error) {
	for _, item := range plan.Items {
		if item.Transferable {
			return item, nil
		}
	}
	return impactproof.PlanItem{}, fmt.Errorf("solana: plan has no transferable item")
}

func resolveSolanaDestinationOwner(ctx context.Context, rpc cryptoproof.JSONRPC, destTokenAccount, mint string) (string, error) {
	var result struct {
		Value *struct {
			Data json.RawMessage `json:"data"`
		} `json:"value"`
	}
	if err := rpc.Call(ctx, "getAccountInfo", []any{destTokenAccount, map[string]any{"encoding": "jsonParsed"}}, &result); err != nil {
		return "", err
	}
	if result.Value == nil {
		return "", fmt.Errorf("solana: destination token account not found")
	}
	data := bytes.TrimSpace(result.Value.Data)
	if len(data) == 0 || data[0] != '{' {
		return "", fmt.Errorf("solana: destination token account data unavailable")
	}
	var parsed struct {
		Parsed struct {
			Info struct {
				Mint  string `json:"mint"`
				Owner string `json:"owner"`
			} `json:"info"`
		} `json:"parsed"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil || parsed.Parsed.Info.Mint != mint {
		return "", fmt.Errorf("solana: destination token account mint mismatch")
	}
	if parsed.Parsed.Info.Owner == "" {
		return "", fmt.Errorf("solana: destination token account owner missing")
	}
	return parsed.Parsed.Info.Owner, nil
}

// DecodeRawTransaction independently decodes and verifies an Ed25519 signed
// Solana transaction. Only SystemProgram transfer, SPL TransferChecked, SPL
// CloseAccount (to source owner) and ATA create are allowed; any other
// instruction/program is rejected fail-closed.
func (a *Adapter) DecodeRawTransaction(ctx context.Context, network impactproof.Network, raw []byte) (impactproof.DecodedTransaction, error) {
	var zero impactproof.DecodedTransaction
	if a == nil {
		return zero, errors.New("solana: adapter is not configured")
	}
	if len(raw) == 0 {
		return zero, fmt.Errorf("solana: raw transaction is empty")
	}
	tx, err := solanago.TransactionFromBytes(raw)
	if err != nil {
		return zero, fmt.Errorf("solana: invalid signed transaction encoding")
	}
	if len(tx.Signatures) == 0 {
		return zero, fmt.Errorf("solana: transaction has no signature")
	}
	if err := tx.VerifySignatures(); err != nil {
		return zero, fmt.Errorf("solana: invalid transaction signature")
	}
	if len(tx.Message.AccountKeys) == 0 {
		return zero, fmt.Errorf("solana: transaction has no account keys")
	}
	feePayer := tx.Message.AccountKeys[0]
	type systemTransfer struct {
		from, to string
		amount   uint64
	}
	type splTransfer struct {
		source, mint, dest, owner string
		amount                    uint64
	}
	type ataCreate struct {
		ata, wallet, mint, tokenProgram string
	}
	type closeAccount struct {
		account, destination, owner string
	}
	var sysTransfers []systemTransfer
	var splTransfers []splTransfer
	var ataCreates []ataCreate
	var closes []closeAccount
	accountAt := func(idx uint16) (solanago.PublicKey, error) {
		if int(idx) >= len(tx.Message.AccountKeys) {
			return solanago.PublicKey{}, fmt.Errorf("solana: instruction account index out of range")
		}
		return tx.Message.AccountKeys[idx], nil
	}
	for idx, ix := range tx.Message.Instructions {
		prog, err := tx.ResolveProgramIDIndex(ix.ProgramIDIndex)
		if err != nil {
			return zero, fmt.Errorf("solana: resolve program id failed")
		}
		data := []byte(ix.Data)
		switch prog {
		case solanago.SystemProgramID:
			if len(data) != 12 || binary.LittleEndian.Uint32(data[:4]) != 2 || len(ix.Accounts) != 2 {
				return zero, fmt.Errorf("%w: unsupported system instruction", impactproof.ErrArbitraryCall)
			}
			from, err := accountAt(ix.Accounts[0])
			if err != nil {
				return zero, err
			}
			to, err := accountAt(ix.Accounts[1])
			if err != nil {
				return zero, err
			}
			if !from.Equals(feePayer) || !tx.Message.IsSigner(from) {
				return zero, fmt.Errorf("%w: system transfer must be signed by fee payer", impactproof.ErrArbitraryCall)
			}
			sysTransfers = append(sysTransfers, systemTransfer{from: from.String(), to: to.String(), amount: binary.LittleEndian.Uint64(data[4:12])})
		case solanago.TokenProgramID:
			if len(data) == 0 {
				return zero, fmt.Errorf("%w: empty token instruction", impactproof.ErrArbitraryCall)
			}
			switch data[0] {
			case 12: // TransferChecked
				if len(data) != 10 || len(ix.Accounts) != 4 {
					return zero, fmt.Errorf("%w: malformed SPL TransferChecked instruction", impactproof.ErrArbitraryCall)
				}
				source, err := accountAt(ix.Accounts[0])
				if err != nil {
					return zero, err
				}
				mint, err := accountAt(ix.Accounts[1])
				if err != nil {
					return zero, err
				}
				dest, err := accountAt(ix.Accounts[2])
				if err != nil {
					return zero, err
				}
				owner, err := accountAt(ix.Accounts[3])
				if err != nil {
					return zero, err
				}
				if !owner.Equals(feePayer) || !tx.Message.IsSigner(owner) {
					return zero, fmt.Errorf("%w: SPL transfer owner must be fee payer", impactproof.ErrArbitraryCall)
				}
				amount := binary.LittleEndian.Uint64(data[1:9])
				if amount == 0 {
					return zero, fmt.Errorf("%w: SPL transfer amount must be positive", impactproof.ErrArbitraryCall)
				}
				splTransfers = append(splTransfers, splTransfer{
					source: source.String(), mint: mint.String(), dest: dest.String(), owner: owner.String(), amount: amount,
				})
			case 9: // CloseAccount
				if len(data) != 1 || len(ix.Accounts) != 3 {
					return zero, fmt.Errorf("%w: malformed SPL CloseAccount instruction", impactproof.ErrArbitraryCall)
				}
				account, err := accountAt(ix.Accounts[0])
				if err != nil {
					return zero, err
				}
				destination, err := accountAt(ix.Accounts[1])
				if err != nil {
					return zero, err
				}
				owner, err := accountAt(ix.Accounts[2])
				if err != nil {
					return zero, err
				}
				if !owner.Equals(feePayer) || !destination.Equals(feePayer) {
					return zero, fmt.Errorf("%w: SPL CloseAccount must refund fee payer", impactproof.ErrArbitraryCall)
				}
				closes = append(closes, closeAccount{account: account.String(), destination: destination.String(), owner: owner.String()})
			default:
				return zero, fmt.Errorf("%w: SPL token instruction %d is not permitted", impactproof.ErrArbitraryCall, data[0])
			}
		case solanago.MustPublicKeyFromBase58(associatedTokenProgramID):
			if (len(data) != 0 && !(len(data) == 1 && data[0] == 0)) || len(ix.Accounts) != 6 {
				return zero, fmt.Errorf("%w: malformed associated token account instruction", impactproof.ErrArbitraryCall)
			}
			_, err := accountAt(ix.Accounts[0])
			if err != nil {
				return zero, err
			}
			ata, err := accountAt(ix.Accounts[1])
			if err != nil {
				return zero, err
			}
			wallet, err := accountAt(ix.Accounts[2])
			if err != nil {
				return zero, err
			}
			mint, err := accountAt(ix.Accounts[3])
			if err != nil {
				return zero, err
			}
			sysProg, err := accountAt(ix.Accounts[4])
			if err != nil {
				return zero, err
			}
			tokenProg, err := accountAt(ix.Accounts[5])
			if err != nil {
				return zero, err
			}
			if !sysProg.Equals(solanago.SystemProgramID) || !tokenProg.Equals(solanago.TokenProgramID) {
				return zero, fmt.Errorf("%w: unsupported ATA create programs", impactproof.ErrArbitraryCall)
			}
			expectedATA, _, aerr := solanago.FindAssociatedTokenAddress(wallet, mint)
			if aerr != nil || !expectedATA.Equals(ata) {
				return zero, fmt.Errorf("%w: ATA create address does not match derived ATA", impactproof.ErrArbitraryCall)
			}
			ataCreates = append(ataCreates, ataCreate{ata: ata.String(), wallet: wallet.String(), mint: mint.String(), tokenProgram: tokenProg.String()})
		default:
			return zero, fmt.Errorf("%w: solana program %s is not permitted", impactproof.ErrArbitraryCall, prog.String())
		}
		_ = idx
	}
	fee := strconv.FormatUint(uint64(len(tx.Signatures))*solanaBaseFeeLamports, 10)
	base := impactproof.DecodedTransaction{
		Chain:            impactproof.ChainSolana,
		Hash:             tx.Signatures[0].String(),
		FeeAtomic:        fee,
		NonceOrBlockhash: tx.Message.RecentBlockhash.String(),
	}
	if len(sysTransfers) > 0 {
		if len(sysTransfers) != 1 || len(splTransfers) > 0 || len(ataCreates) > 0 || len(closes) > 0 {
			return zero, fmt.Errorf("%w: mixed native/SPL instructions are not permitted", impactproof.ErrArbitraryCall)
		}
		st := sysTransfers[0]
		base.From = st.from
		base.To = st.to
		base.Destination = st.to
		base.AssetKind = impactproof.AssetNative
		base.AssetID = ""
		base.AmountAtomic = strconv.FormatUint(st.amount, 10)
		base.Method = "native_sol_transfer"
		return base, nil
	}
	if len(splTransfers) > 0 {
		if len(sysTransfers) > 0 {
			return zero, fmt.Errorf("%w: mixed native/SPL instructions are not permitted", impactproof.ErrArbitraryCall)
		}
		mint := splTransfers[0].mint
		owner := splTransfers[0].owner
		destToken := splTransfers[0].dest
		var total uint64
		sourceAccounts := map[string]bool{}
		for _, tr := range splTransfers {
			if tr.mint != mint || tr.owner != owner || tr.dest != destToken {
				return zero, fmt.Errorf("%w: SPL transfers must share mint/owner/destination", impactproof.ErrArbitraryCall)
			}
			total += tr.amount
			sourceAccounts[tr.source] = true
		}
		if len(ataCreates) > 1 {
			return zero, fmt.Errorf("%w: only one destination ATA create instruction is permitted", impactproof.ErrArbitraryCall)
		}
		destOwner := ""
		if len(ataCreates) == 1 {
			create := ataCreates[0]
			if create.mint != mint || create.ata != destToken {
				return zero, fmt.Errorf("%w: ATA create instruction is not bound to the SPL transfer destination", impactproof.ErrArbitraryCall)
			}
			destOwner = create.wallet
		}
		if destOwner == "" {
			rpc, closeRPC, err := a.openSweepRPC(ctx, network, cryptoproof.EndpointExecution)
			if err != nil {
				return zero, err
			}
			defer closeRPC()
			ownerResolved, rerr := resolveSolanaDestinationOwner(ctx, rpc, destToken, mint)
			if rerr != nil {
				return zero, fmt.Errorf("solana: cannot resolve destination token account owner: %v", rerr)
			}
			destOwner = ownerResolved
		}
		destOwnerPub, err := solanago.PublicKeyFromBase58(destOwner)
		if err != nil {
			return zero, err
		}
		mintPub, err := solanago.PublicKeyFromBase58(mint)
		if err != nil {
			return zero, err
		}
		expectedATA, _, err := solanago.FindAssociatedTokenAddress(destOwnerPub, mintPub)
		if err != nil || expectedATA.String() != destToken {
			return zero, fmt.Errorf("%w: destination token account is not the destination ATA", impactproof.ErrArbitraryCall)
		}
		closedSources := map[string]bool{}
		for _, c := range closes {
			if c.owner != owner || c.destination != owner {
				return zero, fmt.Errorf("%w: token account close must refund source owner", impactproof.ErrArbitraryCall)
			}
			if !sourceAccounts[c.account] {
				return zero, fmt.Errorf("%w: token account close is not bound to a transferred source account", impactproof.ErrArbitraryCall)
			}
			if closedSources[c.account] {
				return zero, fmt.Errorf("%w: duplicate token account close instruction", impactproof.ErrArbitraryCall)
			}
			closedSources[c.account] = true
		}
		base.From = owner
		base.To = destToken
		base.Destination = destOwner
		base.AssetKind = impactproof.AssetSPL
		base.AssetID = mint
		base.AmountAtomic = strconv.FormatUint(total, 10)
		base.Method = "spl_transfer_checked"
		return base, nil
	}
	return zero, fmt.Errorf("%w: no permitted transfer instruction", impactproof.ErrArbitraryCall)
}

func solanaLookupSignature(ctx context.Context, rpc cryptoproof.JSONRPC, sig string) (string, bool, error) {
	var raw json.RawMessage
	if err := rpc.Call(ctx, "getTransaction", []any{sig, map[string]any{
		"encoding": "json", "maxSupportedTransactionVersion": 0,
	}}, &raw); err != nil {
		return "", false, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", false, nil
	}
	var tx struct {
		Transaction struct {
			Signatures []string `json:"signatures"`
		} `json:"transaction"`
	}
	if err := json.Unmarshal(raw, &tx); err != nil {
		return "", false, nil
	}
	if len(tx.Transaction.Signatures) > 0 && tx.Transaction.Signatures[0] == sig {
		return sig, true, nil
	}
	return "", false, nil
}

// Broadcast submits the base64 signed transaction and resolves the signature
// from the response or a chain lookup. Expired blockhash errors map to
// ErrBlockhashExpired so the same intent can be re-signed as a new attempt.
func (a *Adapter) Broadcast(ctx context.Context, signed impactproof.SignedTransaction) (impactproof.TxHash, error) {
	if a == nil {
		return "", errors.New("solana: adapter is not configured")
	}
	if len(signed.Raw) == 0 {
		return "", fmt.Errorf("solana: signed raw transaction is empty")
	}
	tx, err := solanago.TransactionFromBytes(signed.Raw)
	if err != nil || len(tx.Signatures) == 0 {
		return "", fmt.Errorf("solana: invalid signed transaction encoding")
	}
	if err := tx.VerifySignatures(); err != nil {
		return "", fmt.Errorf("solana: invalid transaction signature")
	}
	localSig := tx.Signatures[0].String()
	if signed.Hash != "" && signed.Hash != localSig {
		return "", fmt.Errorf("%w: signed signature does not match raw transaction", impactproof.ErrTxConflict)
	}
	network := impactproof.NetworkLabLocal
	if ac, ok := impactproof.AdapterContextFromContext(ctx); ok && ac.Network.Valid() {
		network = ac.Network
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, network, cryptoproof.EndpointExecution)
	if err != nil {
		return "", err
	}
	defer closeRPC()
	if err := a.verifyGenesis(ctx, rpc, network); err != nil {
		return "", err
	}
	b64 := base64.StdEncoding.EncodeToString(signed.Raw)
	send := func(c context.Context) (string, error) {
		var out string
		if err := rpc.Call(c, "sendTransaction", []any{b64, map[string]any{
			"encoding": "base64", "preflightCommitment": "confirmed",
		}}, &out); err != nil {
			return "", err
		}
		return out, nil
	}
	lookup := func(c context.Context) (string, bool, error) {
		return solanaLookupSignature(c, rpc, localSig)
	}
	sig, err := cryptoproof.BroadcastWithLookup(ctx, localSig, false, send, lookup)
	if err != nil {
		var rpcErr *cryptoproof.RPCError
		if errors.As(err, &rpcErr) {
			msg := strings.ToLower(rpcErr.Message)
			if strings.Contains(msg, "blockhash") && (strings.Contains(msg, "not found") || strings.Contains(msg, "expired")) {
				return "", fmt.Errorf("%w: %v", impactproof.ErrBlockhashExpired, err)
			}
			if strings.Contains(msg, "already processed") {
				return "", fmt.Errorf("%w: %v", impactproof.ErrTxConflict, err)
			}
		}
		return "", err
	}
	return impactproof.TxHash(sig), nil
}

type solanaReceiptFetch struct {
	receipt impactproof.TxReceipt
	raw     []byte
	extra   []byte
}

func fetchSolanaReceiptRaw(ctx context.Context, rpc cryptoproof.JSONRPC, sig string) (solanaReceiptFetch, error) {
	var zero solanaReceiptFetch
	var raw json.RawMessage
	if err := rpc.Call(ctx, "getTransaction", []any{sig, map[string]any{
		"encoding": "json", "maxSupportedTransactionVersion": 0,
	}}, &raw); err != nil {
		return zero, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return zero, fmt.Errorf("%w: solana transaction not found", impactproof.ErrReceiptNotFound)
	}
	var tx struct {
		Slot uint64 `json:"slot"`
		Meta *struct {
			Err json.RawMessage `json:"err"`
			Fee *uint64         `json:"fee"`
		} `json:"meta"`
		Transaction struct {
			Signatures []string `json:"signatures"`
		} `json:"transaction"`
	}
	if err := json.Unmarshal(raw, &tx); err != nil {
		return zero, fmt.Errorf("solana: malformed getTransaction response")
	}
	if tx.Meta == nil {
		return zero, fmt.Errorf("%w: solana transaction meta not available", impactproof.ErrReceiptNotFound)
	}
	if len(tx.Transaction.Signatures) == 0 || tx.Transaction.Signatures[0] != sig {
		return zero, fmt.Errorf("solana: transaction signature mismatch")
	}
	if tx.Slot == 0 {
		return zero, fmt.Errorf("solana: transaction slot is invalid")
	}
	status := "success"
	if errBytes := bytes.TrimSpace(tx.Meta.Err); len(errBytes) > 0 && string(errBytes) != "null" {
		status = "reverted"
	}
	fee := uint64(0)
	if tx.Meta.Fee != nil {
		fee = *tx.Meta.Fee
	} else {
		return zero, fmt.Errorf("solana: transaction fee is missing")
	}
	var blockRaw json.RawMessage
	if err := rpc.Call(ctx, "getBlock", []any{tx.Slot, map[string]any{
		"transactionDetails": "none", "rewards": false,
	}}, &blockRaw); err != nil {
		var rpcErr *cryptoproof.RPCError
		if errors.As(err, &rpcErr) {
			return zero, fmt.Errorf("%w: solana transaction block is not available", impactproof.ErrReceiptNotFound)
		}
		return zero, err
	}
	blockTrimmed := bytes.TrimSpace(blockRaw)
	if len(blockTrimmed) == 0 || string(blockTrimmed) == "null" {
		return zero, fmt.Errorf("%w: solana transaction block is not available", impactproof.ErrReceiptNotFound)
	}
	var block struct {
		Blockhash   string  `json:"blockhash"`
		BlockHeight *uint64 `json:"blockHeight"`
	}
	if err := json.Unmarshal(blockRaw, &block); err != nil || strings.TrimSpace(block.Blockhash) == "" {
		return zero, fmt.Errorf("solana: block hash missing from receipt")
	}
	if block.BlockHeight == nil {
		return zero, fmt.Errorf("solana: block height missing from receipt")
	}
	var height flexUint64
	if err := rpc.Call(ctx, "getBlockHeight", nil, &height); err != nil {
		return zero, err
	}
	latest := uint64(height)
	txHeight := *block.BlockHeight
	if latest < txHeight {
		return zero, fmt.Errorf("%w: solana transaction has no confirmations yet", impactproof.ErrReceiptNotFound)
	}
	confirmations := latest - txHeight + 1
	receipt := impactproof.TxReceipt{
		TxHash:            impactproof.TxHash(sig),
		BlockNumber:       int64(tx.Slot),
		BlockHash:         block.Blockhash,
		Confirmations:     int(confirmations),
		Status:            status,
		FeeAtomic:         strconv.FormatUint(fee, 10),
		RawResponseSHA256: cryptoproof.SHA256Ref(append(append([]byte(nil), raw...), blockRaw...)),
	}
	if err := cryptoproof.ValidateReceipt(receipt); err != nil {
		return zero, err
	}
	return solanaReceiptFetch{receipt: receipt, raw: raw, extra: blockRaw}, nil
}

// Receipt fetches and validates a Solana transaction receipt from the
// execution RPC.
func (a *Adapter) Receipt(ctx context.Context, hash impactproof.TxHash) (impactproof.TxReceipt, error) {
	if a == nil {
		return impactproof.TxReceipt{}, errors.New("solana: adapter is not configured")
	}
	if strings.TrimSpace(string(hash)) == "" {
		return impactproof.TxReceipt{}, fmt.Errorf("solana: signature is required")
	}
	network := impactproof.NetworkLabLocal
	if ac, ok := impactproof.AdapterContextFromContext(ctx); ok && ac.Network.Valid() {
		network = ac.Network
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, network, cryptoproof.EndpointExecution)
	if err != nil {
		return impactproof.TxReceipt{}, err
	}
	defer closeRPC()
	if err := a.verifyGenesis(ctx, rpc, network); err != nil {
		return impactproof.TxReceipt{}, err
	}
	fetched, err := fetchSolanaReceiptRaw(ctx, rpc, string(hash))
	if err != nil {
		return impactproof.TxReceipt{}, err
	}
	return fetched.receipt, nil
}

func fetchSPLBalanceForMint(ctx context.Context, rpc cryptoproof.JSONRPC, owner, mint string) (string, []byte, error) {
	var raw json.RawMessage
	if err := rpc.Call(ctx, "getTokenAccountsByOwner", []any{
		owner,
		map[string]any{"mint": mint},
		map[string]any{"encoding": "jsonParsed"},
	}, &raw); err != nil {
		return "", nil, err
	}
	var result tokenAccountsResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", nil, fmt.Errorf("solana: malformed token accounts response")
	}
	total := new(big.Int)
	for _, entry := range result.Value {
		data := bytes.TrimSpace(entry.Account.Data)
		if len(data) == 0 || data[0] != '{' {
			return "", nil, fmt.Errorf("solana: token account balance unavailable")
		}
		var parsed struct {
			Parsed struct {
				Info struct {
					Mint        string `json:"mint"`
					TokenAmount struct {
						Amount string `json:"amount"`
					} `json:"tokenAmount"`
				} `json:"info"`
			} `json:"parsed"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			return "", nil, fmt.Errorf("solana: malformed token account data")
		}
		if parsed.Parsed.Info.Mint != mint {
			continue
		}
		n, ok := new(big.Int).SetString(strings.TrimSpace(parsed.Parsed.Info.TokenAmount.Amount), 10)
		if !ok || n.Sign() < 0 {
			return "", nil, fmt.Errorf("solana: invalid token account amount")
		}
		total.Add(total, n)
	}
	return total.String(), raw, nil
}

// VerifyTransaction fetches the transaction receipt and source/destination
// token/native balances via the independent verifier RPC (or shared lab node
// when labelled shared_node).
func (a *Adapter) VerifyTransaction(ctx context.Context, req impactproof.VerifyTransactionRequest) (impactproof.OnChainVerification, error) {
	var zero impactproof.OnChainVerification
	if a == nil {
		return zero, errors.New("solana: adapter is not configured")
	}
	if req.Chain != impactproof.ChainSolana {
		return zero, fmt.Errorf("solana: cannot verify chain %q", req.Chain)
	}
	ctx = solRequestContext(ctx, req.EngagementID, req.Chain, req.Network)
	mode := a.verifierMode(ctx, req.Network)
	if mode == impactproof.VerificationModeDecodeOnly {
		return zero, fmt.Errorf("%w: verifier RPC not configured", impactproof.ErrVerifierRequired)
	}
	kind := cryptoproof.EndpointVerifier
	if mode == impactproof.VerificationModeSharedNode {
		kind = cryptoproof.EndpointExecution
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, req.Network, kind)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	if err := a.verifyGenesis(ctx, rpc, req.Network); err != nil {
		return zero, err
	}
	fetched, err := fetchSolanaReceiptRaw(ctx, rpc, req.TxHash)
	if err != nil {
		return zero, err
	}
	digestParts := append([]byte(nil), fetched.raw...)
	digestParts = append(digestParts, fetched.extra...)
	after := make([]impactproof.BalanceObservation, 0, 2)
	switch req.AssetKind {
	case impactproof.AssetNative:
		for _, owner := range []string{req.FromAddress, req.ToAddress} {
			var result struct {
				Value flexUint64 `json:"value"`
			}
			if err := rpc.Call(ctx, "getBalance", []any{owner}, &result); err != nil {
				return zero, err
			}
			after = append(after, impactproof.BalanceObservation{
				Address: owner, AssetKind: impactproof.AssetNative, AssetID: "", BalanceAtomic: strconv.FormatUint(uint64(result.Value), 10),
			})
			digestParts = append(digestParts, []byte(strconv.FormatUint(uint64(result.Value), 10))...)
		}
	case impactproof.AssetSPL:
		for _, owner := range []string{req.FromAddress, req.ToAddress} {
			bal, rawBal, berr := fetchSPLBalanceForMint(ctx, rpc, owner, req.AssetID)
			if berr != nil {
				return zero, berr
			}
			after = append(after, impactproof.BalanceObservation{
				Address: owner, AssetKind: impactproof.AssetSPL, AssetID: req.AssetID, BalanceAtomic: bal,
			})
			digestParts = append(digestParts, rawBal...)
		}
	default:
		return zero, fmt.Errorf("%w: unsupported asset kind %s", impactproof.ErrArbitraryCall, req.AssetKind)
	}
	return impactproof.OnChainVerification{
		Receipt:           fetched.receipt,
		AfterBalances:     after,
		RawResponseSHA256: cryptoproof.SHA256Ref(digestParts),
	}, nil
}
