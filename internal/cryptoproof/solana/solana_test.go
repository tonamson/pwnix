package solana_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-tron/base58"
	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/solana"
	"pwnix/internal/impactproof"
)

const (
	splTokenProgram  = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
	token2022Program = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
)

type fakeSolanaState struct {
	mu             sync.Mutex
	genesis        string
	slot           uint64
	sol            uint64
	splAccounts    []map[string]any
	token2022Accts []map[string]any
	mintDecimals   map[string]int
	tokenQueryErr  string
	failMethod     string
	calls          map[string]int
	methodOrder    []string
}

func splAccount(pubkey, mint, owner, amount string, decimals int, state string, program string) map[string]any {
	return map[string]any{
		"pubkey": pubkey,
		"account": map[string]any{
			"data": map[string]any{
				"program": "spl-token",
				"parsed": map[string]any{
					"type": "account",
					"info": map[string]any{
						"mint":              mint,
						"owner":             owner,
						"tokenAmount":       map[string]any{"amount": amount, "decimals": decimals, "uiAmount": 0.0001, "uiAmountString": "0.0001"},
						"state":             state,
						"isNative":          false,
						"rentExemptReserve": nil,
						"delegatedAmount":   map[string]any{"amount": "0", "decimals": decimals},
						"closeAuthority":    nil,
					},
				},
				"space": 165,
			},
			"executable": false,
			"lamports":   2039280,
			"owner":      program,
			"rentEpoch":  0,
			"space":      165,
		},
	}
}

func newFakeSolana(t *testing.T, state *fakeSolanaState) (*httptest.Server, *fakeSolanaState) {
	t.Helper()
	if state.calls == nil {
		state.calls = map[string]int{}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string            `json:"jsonrpc"`
			ID      json.RawMessage   `json:"id"`
			Method  string            `json:"method"`
			Params  []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		state.mu.Lock()
		state.calls[req.Method]++
		state.methodOrder = append(state.methodOrder, req.Method)
		state.mu.Unlock()
		writeResult := func(result any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		}
		writeError := func(code int, message string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": code, "message": message}})
		}
		if state.failMethod == req.Method {
			writeError(-32000, "backend unavailable")
			return
		}
		switch req.Method {
		case "getGenesisHash":
			writeResult(state.genesis)
		case "getSlot":
			writeResult(state.slot)
		case "getBalance":
			writeResult(map[string]any{
				"context": map[string]any{"slot": state.slot},
				"value":   state.sol,
			})
		case "getAccountInfo":
			mint := ""
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &mint)
			}
			decimals, ok := state.mintDecimals[mint]
			if !ok {
				writeResult(map[string]any{"context": map[string]any{"slot": state.slot}, "value": nil})
				return
			}
			writeResult(map[string]any{
				"context": map[string]any{"slot": state.slot},
				"value": map[string]any{
					"data": map[string]any{
						"program": "spl-token",
						"parsed":  map[string]any{"type": "mint", "info": map[string]any{"decimals": decimals}},
						"space":   82,
					},
					"executable": false,
					"lamports":   1461600,
					"owner":      splTokenProgram,
					"rentEpoch":  0,
					"space":      82,
				},
			})
		case "getTokenAccountsByOwner":
			if state.tokenQueryErr != "" {
				writeError(-32000, state.tokenQueryErr)
				return
			}
			programID := ""
			if len(req.Params) >= 2 {
				var filter map[string]any
				if err := json.Unmarshal(req.Params[1], &filter); err == nil {
					programID, _ = filter["programId"].(string)
				}
			}
			switch programID {
			case splTokenProgram:
				writeResult(map[string]any{"context": map[string]any{"slot": state.slot}, "value": state.splAccounts})
			case token2022Program:
				writeResult(map[string]any{"context": map[string]any{"slot": state.slot}, "value": state.token2022Accts})
			default:
				writeError(-32602, "unexpected token program filter")
			}
		default:
			writeError(-32601, "method not found")
		}
	}))
	return srv, state
}

func solanaKeyFixture(t *testing.T, seed byte) (address string, keypairJSON string, keypairBase58 string, seedBase58 string, rawKeypair []byte) {
	t.Helper()
	seedBytes := make([]byte, 32)
	for i := range seedBytes {
		seedBytes[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(seedBytes)
	pub := priv.Public().(ed25519.PublicKey)
	return base58.Encode(pub), "", base58.Encode(priv), base58.Encode(seedBytes), priv
}

func TestSolanaInspectSPLAndToken2022Skip(t *testing.T) {
	address, _, _, _, _ := solanaKeyFixture(t, 7)
	state := &fakeSolanaState{
		genesis: "test-genesis",
		slot:    4242,
		sol:     2_000_000_000,
		splAccounts: []map[string]any{
			splAccount("TokenAcct111111111111111111111111111111111", "Mint1", address, "100", 6, "initialized", splTokenProgram),
		},
		token2022Accts: []map[string]any{
			splAccount("Token2022Acct1111111111111111111111111111", "Mint2022", address, "5", 9, "initialized", token2022Program),
		},
	}
	srv, state := newFakeSolana(t, state)
	defer srv.Close()
	now := time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC)
	ad, err := solana.New(solana.Config{RPC: srv.URL, ExpectedGenesis: "test-genesis", Now: func() time.Time { return now }})
	require.NoError(t, err)
	require.Equal(t, impactproof.ChainSolana, ad.Chain())
	require.Equal(t, []impactproof.Network{impactproof.NetworkLabLocal, impactproof.NetworkTestnet, impactproof.NetworkMainnet}, ad.Networks())

	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1",
		Chain:        impactproof.ChainSolana,
		Network:      impactproof.NetworkLabLocal,
		Address:      address,
		MaxCalls:     20,
		Deadline:     now.Add(30 * time.Second),
	})
	require.NoError(t, err)
	require.NoError(t, snap.Validate())
	require.Equal(t, impactproof.ChainSolana, snap.Chain)
	require.Equal(t, impactproof.NetworkLabLocal, snap.Network)
	require.Equal(t, address, snap.Address)
	require.Equal(t, "2000000000", snap.NativeAtomic)
	require.Equal(t, "4242", snap.BlockHeight)
	require.Equal(t, now, snap.CapturedAt)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, snap.RawResponseSHA256)
	require.NotEmpty(t, snap.RPCRef)
	require.NotEqual(t, srv.URL, snap.RPCRef)
	require.Len(t, snap.Tokens, 1)
	require.Equal(t, impactproof.AssetSPL, snap.Tokens[0].AssetKind)
	require.Equal(t, "Mint1", snap.Tokens[0].AssetID)
	require.Equal(t, "100", snap.Tokens[0].BalanceAtomic)
	require.Equal(t, 6, snap.Tokens[0].Decimals)
	require.NotEmpty(t, snap.Skipped)
	require.Equal(t, "solana_token2022", snap.Skipped[0].Capability)
	require.Equal(t, "skipped:token2022_unsupported", snap.Skipped[0].Reason)
	totalCalls := 0
	for _, n := range state.calls {
		totalCalls += n
	}
	require.LessOrEqual(t, totalCalls, 20)
	require.NotContains(t, state.methodOrder, "sendTransaction")
}

func TestSolanaInspectBase64TokenAccount(t *testing.T) {
	address, _, _, _, _ := solanaKeyFixture(t, 13)
	mintAddr, _, _, _, _ := solanaKeyFixture(t, 14)
	mintBytes, err := base58.Decode(mintAddr)
	require.NoError(t, err)
	raw := make([]byte, 165)
	copy(raw[0:32], mintBytes)
	binary.LittleEndian.PutUint64(raw[64:72], 100)
	raw[108] = 1
	entry := map[string]any{
		"pubkey": "Base64Acct11111111111111111111111111111111",
		"account": map[string]any{
			"data":       []string{base64.StdEncoding.EncodeToString(raw), "base64"},
			"executable": false,
			"lamports":   2039280,
			"owner":      splTokenProgram,
			"rentEpoch":  0,
			"space":      165,
		},
	}
	state := &fakeSolanaState{
		genesis: "test-genesis", slot: 77, sol: 10,
		splAccounts:  []map[string]any{entry},
		mintDecimals: map[string]int{mintAddr: 9},
	}
	srv, state := newFakeSolana(t, state)
	defer srv.Close()
	ad, err := solana.New(solana.Config{RPC: srv.URL, ExpectedGenesis: "test-genesis"})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal,
		Address: address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Len(t, snap.Tokens, 1)
	require.Equal(t, mintAddr, snap.Tokens[0].AssetID)
	require.Equal(t, "100", snap.Tokens[0].BalanceAtomic)
	require.Equal(t, 9, snap.Tokens[0].Decimals)
	require.Equal(t, 1, state.calls["getAccountInfo"])
}

func TestInspectionIncompleteOnPartialRPC(t *testing.T) {
	address, _, _, _, _ := solanaKeyFixture(t, 17)
	state := &fakeSolanaState{genesis: "test-genesis", slot: 5, sol: 100, failMethod: "getTokenAccountsByOwner"}
	srv, state := newFakeSolana(t, state)
	defer srv.Close()
	ad, err := solana.New(solana.Config{RPC: srv.URL, ExpectedGenesis: "test-genesis"})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal,
		Address: address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrInspectionIncomplete)
	require.Equal(t, impactproof.WalletSnapshot{}, snap)
	require.Equal(t, 1, state.calls["getTokenAccountsByOwner"])
}

func TestSolanaAddressValidation(t *testing.T) {
	address, _, keypairBase58, seedBase58, rawKeypair := solanaKeyFixture(t, 9)
	ad, err := solana.New(solana.Config{RPC: "http://127.0.0.1:8899", ExpectedGenesis: "test-genesis"})
	require.NoError(t, err)
	require.NoError(t, ad.ValidateAddress(address))
	bad31 := base58.Encode(make([]byte, 31))
	bad33 := base58.Encode(make([]byte, 33))
	for _, bad := range []string{"", "0OIl", "short", bad31, bad33, strings.Repeat("1", 31)} {
		require.Error(t, ad.ValidateAddress(bad), "invalid solana address %q", bad)
	}

	array := make([]int, len(rawKeypair))
	for i, b := range rawKeypair {
		array[i] = int(b)
	}
	jsonBytes, err := json.Marshal(array)
	require.NoError(t, err)
	derived, err := ad.DeriveAddress(impactproof.KeyMaterial{Format: "solana_keypair", Bytes: jsonBytes})
	require.NoError(t, err)
	require.Equal(t, address, derived)
	derived, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "solana_keypair", Bytes: []byte(keypairBase58)})
	require.NoError(t, err)
	require.Equal(t, address, derived)
	derived, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "solana_keypair", Bytes: []byte(seedBase58)})
	require.NoError(t, err)
	require.Equal(t, address, derived)
	derived, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "solana_keypair", Bytes: rawKeypair})
	require.NoError(t, err)
	require.Equal(t, address, derived)

	// Public-key half mismatch is rejected.
	wrong := append([]byte(nil), rawKeypair...)
	wrong[63] ^= 0xff
	wrongArray := make([]int, len(wrong))
	for i, b := range wrong {
		wrongArray[i] = int(b)
	}
	wrongJSON, _ := json.Marshal(wrongArray)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "solana_keypair", Bytes: wrongJSON})
	require.Error(t, err)
	require.NotContains(t, err.Error(), keypairBase58[:16])

	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "solana_keypair", Bytes: []byte("[1,2,3]")})
	require.Error(t, err)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "solana_keypair", Bytes: []byte("not base58 0OIl")})
	require.Error(t, err)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: rawKeypair})
	require.Error(t, err)
}

func TestSolanaGatesIncompleteFrozenAndCapabilities(t *testing.T) {
	capsAd, err := solana.New(solana.Config{RPC: "http://127.0.0.1:8899", ExpectedGenesis: "test-genesis"})
	require.NoError(t, err)
	caps := capsAd.Capabilities()
	require.NotEmpty(t, caps)
	found2022 := false
	for _, c := range caps {
		require.NoError(t, c.Validate())
		if c.Name == "solana_token2022" {
			require.Equal(t, "skipped", c.Status)
			require.Equal(t, "skipped:token2022_unsupported", c.Reason)
			found2022 = true
		}
	}
	require.True(t, found2022)

	_, err = solana.New(solana.Config{RPC: "http://127.0.0.1:8899"})
	require.Error(t, err, "expected genesis is required")

	address, _, _, _, _ := solanaKeyFixture(t, 11)
	state := &fakeSolanaState{
		genesis: "test-genesis", slot: 1, sol: 7,
		splAccounts: []map[string]any{
			splAccount("FrozenAcct1111111111111111111111111111111111", "FrozenMint", address, "10", 6, "frozen", splTokenProgram),
			splAccount("OtherAcct11111111111111111111111111111111111", "MintOther", address, "20", 6, "initialized", splTokenProgram),
		},
	}
	srv, state := newFakeSolana(t, state)
	defer srv.Close()
	ad, err := solana.New(solana.Config{RPC: srv.URL, ExpectedGenesis: "test-genesis"})
	require.NoError(t, err)

	// Genesis mismatch fails closed.
	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal,
		Address: address, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err, "same genesis succeeds")

	// Forked state with a wrong genesis.
	state.genesis = "other-genesis"
	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal,
		Address: address, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "genesis")

	// Mainnet requires explicit enablement and fails before dialing.
	state.genesis = "test-genesis"
	callsBefore := state.calls["getGenesisHash"]
	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkMainnet,
		Address: address, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, callsBefore, state.calls["getGenesisHash"])

	// Frozen accounts and allowlist filtering are honest skips.
	state2 := &fakeSolanaState{
		genesis: "test-genesis", slot: 1, sol: 7,
		splAccounts: []map[string]any{
			splAccount("FrozenAcct1111111111111111111111111111111111", "FrozenMint", address, "10", 6, "frozen", splTokenProgram),
			splAccount("OtherAcct11111111111111111111111111111111111", "MintKeep", address, "20", 6, "initialized", splTokenProgram),
			splAccount("ThirdAcct11111111111111111111111111111111111", "MintDrop", address, "30", 6, "initialized", splTokenProgram),
		},
	}
	srv2, state2 := newFakeSolana(t, state2)
	defer srv2.Close()
	ad2, err := solana.New(solana.Config{RPC: srv2.URL, ExpectedGenesis: "test-genesis"})
	require.NoError(t, err)
	snap, err := ad2.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal,
		Address: address, TokenAllowlist: []string{"MintKeep"}, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Len(t, snap.Tokens, 1)
	require.Equal(t, "MintKeep", snap.Tokens[0].AssetID)
	require.NotEmpty(t, snap.Skipped)
	require.Equal(t, "skipped:token_account_frozen", snap.Skipped[0].Reason)

	// Partial RPC failure returns inspection_incomplete with no snapshot.
	state2.failMethod = "getBalance"
	state2.calls = map[string]int{}
	snap, err = ad2.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal,
		Address: address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrInspectionIncomplete)
	require.Equal(t, impactproof.WalletSnapshot{}, snap)
	require.Equal(t, 1, state2.calls["getBalance"])
}
