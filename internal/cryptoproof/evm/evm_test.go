package evm_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/impactproof"
)

const (
	transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
	selBalanceOf  = "70a08231"
	selDecimals   = "313ce567"
	selSymbol     = "95d89b41"
	selOwner      = "8da5cb5b"
	selAllowance  = "dd62ed3e"
)

type fakeToken struct {
	balance   string
	decimals  int
	symbol    string
	symbolRaw string
	owner     string
	allowance string
	revert    bool
	failRPC   bool
}

type fakeEVMState struct {
	mu          sync.Mutex
	chainID     int64
	native      string
	blockNumber int64
	tokens      map[string]fakeToken // lowercase token address -> token
	logs        []map[string]any
	logQueries  []map[string]any
	calls       map[string]int
	methodOrder []string
}

func newFakeEVM(t *testing.T, state *fakeEVMState) (*httptest.Server, *fakeEVMState) {
	t.Helper()
	if state.calls == nil {
		state.calls = map[string]int{}
	}
	if state.tokens == nil {
		state.tokens = map[string]fakeToken{}
	}
	if state.blockNumber == 0 {
		state.blockNumber = 100
	}
	if state.native == "" {
		state.native = "0"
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
		switch req.Method {
		case "eth_chainId":
			writeResult(fmt.Sprintf("0x%x", state.chainID))
		case "eth_blockNumber":
			writeResult(fmt.Sprintf("0x%x", state.blockNumber))
		case "eth_getBalance":
			n, ok := new(big.Int).SetString(state.native, 10)
			if !ok {
				writeError(-32000, "bad fake native balance")
				return
			}
			writeResult("0x" + hex.EncodeToString(common.LeftPadBytes(n.Bytes(), 32)))
		case "eth_getLogs":
			state.mu.Lock()
			var filter map[string]any
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &filter)
			}
			state.logQueries = append(state.logQueries, filter)
			logs := append([]map[string]any(nil), state.logs...)
			state.mu.Unlock()
			writeResult(logs)
		case "eth_call":
			if len(req.Params) == 0 {
				writeError(-32602, "missing call params")
				return
			}
			var call struct {
				To    string `json:"to"`
				Data  string `json:"data"`
				Input string `json:"input"`
			}
			if err := json.Unmarshal(req.Params[0], &call); err != nil {
				writeError(-32602, "bad call params")
				return
			}
			data := call.Data
			if data == "" {
				data = call.Input
			}
			data = strings.TrimPrefix(strings.TrimPrefix(data, "0x"), "0X")
			if len(data) < 8 {
				writeError(-32602, "bad call data")
				return
			}
			selector := strings.ToLower(data[:8])
			token, ok := state.tokens[strings.ToLower(call.To)]
			if !ok {
				writeError(3, "execution reverted")
				return
			}
			if token.failRPC {
				writeError(-32000, "backend unavailable")
				return
			}
			if token.revert {
				writeError(3, "execution reverted")
				return
			}
			switch selector {
			case selBalanceOf:
				n, ok := new(big.Int).SetString(token.balance, 10)
				if !ok {
					writeError(-32000, "bad fake balance")
					return
				}
				writeResult("0x" + hex.EncodeToString(common.LeftPadBytes(n.Bytes(), 32)))
			case selDecimals:
				writeResult("0x" + hex.EncodeToString(common.LeftPadBytes(big.NewInt(int64(token.decimals)).Bytes(), 32)))
			case selSymbol:
				if token.symbolRaw != "" {
					writeResult(token.symbolRaw)
					return
				}
				writeResult("0x" + hex.EncodeToString(abiString(token.symbol)))
			case selOwner:
				owner := common.HexToAddress(token.owner)
				writeResult("0x" + hex.EncodeToString(common.LeftPadBytes(owner.Bytes(), 32)))
			case selAllowance:
				n, _ := new(big.Int).SetString(token.allowance, 10)
				if token.allowance == "" {
					n = big.NewInt(0)
				}
				writeResult("0x" + hex.EncodeToString(common.LeftPadBytes(n.Bytes(), 32)))
			default:
				writeError(3, "execution reverted")
			}
		default:
			writeError(-32601, "method not found")
		}
	}))
	return srv, state
}

func abiString(s string) []byte {
	data := []byte(s)
	padded := make([]byte, ((len(data)+31)/32)*32)
	copy(padded, data)
	out := make([]byte, 0, 64+len(padded))
	out = append(out, common.LeftPadBytes(big.NewInt(32).Bytes(), 32)...)
	out = append(out, common.LeftPadBytes(big.NewInt(int64(len(data))).Bytes(), 32)...)
	out = append(out, padded...)
	return out
}

func checksumAddress(t *testing.T, raw string) string {
	t.Helper()
	require.True(t, common.IsHexAddress(raw), "fixture must be a hex address: %s", raw)
	return common.HexToAddress(raw).Hex()
}

func testWallet(t *testing.T) (string, string) {
	t.Helper()
	keyHex := "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	keyBytes, err := hex.DecodeString(keyHex)
	require.NoError(t, err)
	key, err := gethcrypto.ToECDSA(keyBytes)
	require.NoError(t, err)
	return keyHex, gethcrypto.PubkeyToAddress(key.PublicKey).Hex()
}

func TestEVMInspectNativeAndTokens(t *testing.T) {
	tokenA := checksumAddress(t, "0x0000000000000000000000000000000000000aAa")
	tokenB := checksumAddress(t, "0x0000000000000000000000000000000000000bBb")
	state := &fakeEVMState{
		chainID:     31337,
		native:      "1000000000000000000",
		blockNumber: 100,
		tokens: map[string]fakeToken{
			strings.ToLower(tokenA): {balance: "500", decimals: 6, symbol: "USDT"},
			strings.ToLower(tokenB): {balance: "0", decimals: 18, symbol: "ZERO"},
		},
	}
	srv, state := newFakeEVM(t, state)
	defer srv.Close()
	_, wallet := testWallet(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, TokenAllowlist: []string{tokenA, tokenB}, Now: func() time.Time { return now }})
	require.NoError(t, err)
	require.Equal(t, impactproof.ChainEVM, ad.Chain())
	require.Equal(t, []impactproof.Network{impactproof.NetworkLabLocal, impactproof.NetworkTestnet, impactproof.NetworkMainnet}, ad.Networks())

	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID:   "eng-1",
		Chain:          impactproof.ChainEVM,
		Network:        impactproof.NetworkLabLocal,
		Address:        wallet,
		TokenAllowlist: []string{tokenA, tokenB},
		MaxCalls:       50,
		Deadline:       now.Add(30 * time.Second),
	})
	require.NoError(t, err)
	require.NoError(t, snap.Validate())
	require.Equal(t, impactproof.ChainEVM, snap.Chain)
	require.Equal(t, impactproof.NetworkLabLocal, snap.Network)
	require.Equal(t, wallet, snap.Address)
	require.Equal(t, "1000000000000000000", snap.NativeAtomic)
	require.Equal(t, "100", snap.BlockHeight)
	require.Equal(t, now, snap.CapturedAt)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, snap.RawResponseSHA256)
	require.NotEmpty(t, snap.RPCRef)
	require.NotEqual(t, srv.URL, snap.RPCRef)
	require.Len(t, snap.Tokens, 2)
	require.Equal(t, impactproof.AssetERC20, snap.Tokens[0].AssetKind)
	require.Equal(t, tokenA, snap.Tokens[0].AssetID)
	require.Equal(t, "USDT", snap.Tokens[0].Symbol)
	require.Equal(t, 6, snap.Tokens[0].Decimals)
	require.Equal(t, "500", snap.Tokens[0].BalanceAtomic)
	require.Equal(t, impactproof.AssetERC20, snap.Tokens[1].AssetKind)
	require.Equal(t, tokenB, snap.Tokens[1].AssetID)
	require.Equal(t, "ZERO", snap.Tokens[1].Symbol)
	require.Equal(t, 18, snap.Tokens[1].Decimals)
	require.Equal(t, "0", snap.Tokens[1].BalanceAtomic)
	require.Greater(t, state.calls["eth_getLogs"], 0, "bounded log scan must be attempted")
	require.Contains(t, state.methodOrder, "eth_getLogs")
}

func TestEVMAddressChecksumAndChainIDMismatch(t *testing.T) {
	keyHex, wallet := testWallet(t)
	state := &fakeEVMState{chainID: 1, native: "1000", blockNumber: 10}
	srv, state := newFakeEVM(t, state)
	defer srv.Close()
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337})
	require.NoError(t, err)

	require.NoError(t, ad.ValidateAddress(wallet))
	require.NoError(t, ad.ValidateAddress(strings.ToLower(wallet)))
	require.NoError(t, ad.ValidateAddress("0x"+strings.ToUpper(wallet[2:])))

	// Flip the case of one hex letter to produce a bad mixed-case checksum.
	badChecksum := ""
	for i := 2; i < len(wallet); i++ {
		c := wallet[i]
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			lower := strings.ToLower(wallet)
			flipped := []byte(lower)
			flipped[i] = byte(strings.ToUpper(string(lower[i]))[0])
			badChecksum = "0x" + string(flipped[2:])
			break
		}
	}
	require.NotEmpty(t, badChecksum)
	require.Error(t, ad.ValidateAddress(badChecksum), "bad EIP-55 mixed-case checksum must be rejected")
	require.Error(t, ad.ValidateAddress("0x0000000000000000000000000000000000000000"))
	require.Error(t, ad.ValidateAddress("0x1234"))
	require.Error(t, ad.ValidateAddress("not-an-address"))
	require.Error(t, ad.ValidateAddress(""))

	rawKey, err := hex.DecodeString(keyHex)
	require.NoError(t, err)
	derived, err := ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: rawKey})
	require.NoError(t, err)
	require.Equal(t, wallet, derived)
	derivedHex, err := ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte("0x" + keyHex)})
	require.NoError(t, err)
	require.Equal(t, wallet, derivedHex)

	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "bip39_mnemonic", Bytes: rawKey})
	require.Error(t, err)
	zeroKey := make([]byte, 32)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: zeroKey})
	require.Error(t, err)
	require.NotContains(t, err.Error(), strings.Repeat("0", 16))
	badLen := make([]byte, 31)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: badLen})
	require.Error(t, err)
	require.NotContains(t, err.Error(), keyHex[:16])
	orderKey, err := hex.DecodeString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
	require.NoError(t, err)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: orderKey})
	require.Error(t, err, "scalar equal to curve order must be rejected")
	orderPlusOne, err := hex.DecodeString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364142")
	require.NoError(t, err)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: orderPlusOne})
	require.Error(t, err, "scalar above curve order must be rejected")

	// RPC chain ID mismatch fails closed without returning a snapshot.
	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, MaxCalls: 30, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain id")
	require.Greater(t, state.calls["eth_chainId"], 0)

	// Testnet requires an explicitly configured expected chain ID.
	noChainID, err := evm.New(evm.Config{RPC: srv.URL})
	require.NoError(t, err)
	callsBefore := state.calls["eth_chainId"]
	_, err = noChainID.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkTestnet,
		Address: wallet, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, callsBefore, state.calls["eth_chainId"], "missing testnet chain id fails before dialing")
}

func TestEVMNoMainnetDefault(t *testing.T) {
	_, wallet := testWallet(t)
	state := &fakeEVMState{chainID: 31337, native: "42", blockNumber: 10}
	srv, state := newFakeEVM(t, state)
	defer srv.Close()

	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337})
	require.NoError(t, err)
	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkMainnet,
		Address: wallet, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, 0, state.calls["eth_chainId"], "mainnet must fail closed before dialing")

	enabledWrongID, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, MainnetEnabled: true})
	require.NoError(t, err)
	_, err = enabledWrongID.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkMainnet,
		Address: wallet, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, 0, state.calls["eth_chainId"])

	enabledHTTP, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 1, MainnetEnabled: true})
	require.NoError(t, err)
	_, err = enabledHTTP.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkMainnet,
		Address: wallet, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err, "mainnet requires HTTPS")
	require.Equal(t, 0, state.calls["eth_chainId"])

	// Explicitly enabled mainnet with chain ID 1 over HTTPS succeeds.
	mainnetState := &fakeEVMState{chainID: 1, native: "1000", blockNumber: 55}
	tlsSrv, _ := newFakeEVM(t, mainnetState)
	defer tlsSrv.Close()
	tls := httptest.NewTLSServer(tlsSrv.Config.Handler)
	defer tls.Close()
	adMain, err := evm.New(evm.Config{RPC: tls.URL, ChainID: 1, MainnetEnabled: true, HTTPClient: tls.Client()})
	require.NoError(t, err)
	snap, err := adMain.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkMainnet,
		Address: wallet, MaxCalls: 30, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.NetworkMainnet, snap.Network)
	require.Equal(t, "1000", snap.NativeAtomic)
	require.Equal(t, "55", snap.BlockHeight)

	// Mainnet RPC returning a different chain ID fails closed.
	mismatchState := &fakeEVMState{chainID: 31337, native: "1", blockNumber: 2}
	handler, _ := newFakeEVM(t, mismatchState)
	defer handler.Close()
	tlsMismatch := httptest.NewTLSServer(handler.Config.Handler)
	defer tlsMismatch.Close()
	adMismatch, err := evm.New(evm.Config{RPC: tlsMismatch.URL, ChainID: 1, MainnetEnabled: true, HTTPClient: tlsMismatch.Client()})
	require.NoError(t, err)
	_, err = adMismatch.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkMainnet,
		Address: wallet, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain id")
}

func TestEVMUnknownTokenStandardSkip(t *testing.T) {
	tokenOK := checksumAddress(t, "0x0000000000000000000000000000000000000c01")
	tokenUnknown := checksumAddress(t, "0x0000000000000000000000000000000000000c02")
	state := &fakeEVMState{
		chainID:     31337,
		native:      "1000",
		blockNumber: 10,
		tokens: map[string]fakeToken{
			strings.ToLower(tokenOK):      {balance: "7", decimals: 6, symbol: "OK"},
			strings.ToLower(tokenUnknown): {revert: true},
		},
	}
	srv, _ := newFakeEVM(t, state)
	defer srv.Close()
	_, wallet := testWallet(t)
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, TokenAllowlist: []string{tokenOK, tokenUnknown}})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, TokenAllowlist: []string{tokenOK, tokenUnknown}, MaxCalls: 50, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Len(t, snap.Tokens, 1)
	require.Equal(t, tokenOK, snap.Tokens[0].AssetID)
	require.NotEmpty(t, snap.Skipped)
	require.Equal(t, "skipped:unsupported_token_standard", snap.Skipped[0].Reason)
	require.Equal(t, "evm_token", snap.Skipped[0].Capability)

	caps := ad.Capabilities()
	require.NotEmpty(t, caps)
	foundSkip := false
	for _, c := range caps {
		require.NoError(t, c.Validate())
		if strings.Contains(c.Name, "erc721") || strings.Contains(c.Name, "erc1155") {
			foundSkip = true
		}
	}
	require.True(t, foundSkip)
}

func TestInspectionIncompleteOnPartialRPC(t *testing.T) {
	token := checksumAddress(t, "0x0000000000000000000000000000000000000d01")
	state := &fakeEVMState{
		chainID:     31337,
		native:      "1000",
		blockNumber: 10,
		tokens: map[string]fakeToken{
			strings.ToLower(token): {balance: "5", decimals: 6, symbol: "TST", failRPC: true},
		},
	}
	srv, state := newFakeEVM(t, state)
	defer srv.Close()
	_, wallet := testWallet(t)
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, TokenAllowlist: []string{token}, MaxCalls: 50, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrInspectionIncomplete)
	require.Contains(t, err.Error(), "inspection_incomplete")
	require.Equal(t, impactproof.WalletSnapshot{}, snap, "partial RPC must not return a fake-zero snapshot")
	require.Equal(t, 1, state.calls["eth_call"], "JSON-RPC errors are not retried")
}

func TestEVMInspectOwnerAndAllowance(t *testing.T) {
	token := checksumAddress(t, "0x0000000000000000000000000000000000000d02")
	owner := checksumAddress(t, "0x0000000000000000000000000000000000000d03")
	spender := checksumAddress(t, "0x0000000000000000000000000000000000000d04")
	state := &fakeEVMState{
		chainID: 31337, native: "10", blockNumber: 10,
		tokens: map[string]fakeToken{
			strings.ToLower(token): {balance: "5", decimals: 6, symbol: "OWN", owner: owner, allowance: "12345"},
		},
	}
	srv, _ := newFakeEVM(t, state)
	defer srv.Close()
	_, wallet := testWallet(t)
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, AllowanceSpender: spender})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, TokenAllowlist: []string{token}, MaxCalls: 50, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Len(t, snap.Tokens, 1)
	require.Equal(t, owner, snap.Tokens[0].Owner)
	require.Equal(t, "12345", snap.Tokens[0].AllowanceAtomic)
}

func TestEVMMalformedSymbolNoPanic(t *testing.T) {
	token := checksumAddress(t, "0x0000000000000000000000000000000000000d10")
	_, wallet := testWallet(t)
	maxInt64Word := "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	negOneWord := strings.Repeat("f", 64)
	offset32Word := "0x0000000000000000000000000000000000000000000000000000000000000020"
	lengthMaxInt64Word := "0x" + maxInt64Word
	length257Word := "0x0000000000000000000000000000000000000000000000000000000000000101"
	cases := map[string]string{
		"offset_max_int64":   "0x" + maxInt64Word + strings.Repeat("0", 64),
		"offset_uint256_max": "0x" + negOneWord + strings.Repeat("0", 64),
		"offset_beyond_data": "0x0000000000000000000000000000000000000000000000000000000000000040" + strings.Repeat("0", 64),
		"length_max_int64":   offset32Word + strings.TrimPrefix(lengthMaxInt64Word, "0x"),
		"length_over_cap":    offset32Word + strings.TrimPrefix(length257Word, "0x") + strings.Repeat("00", 300),
		"length_beyond_data": offset32Word + strings.TrimPrefix("0x0000000000000000000000000000000000000000000000000000000000000020", "0x"),
	}
	for name, symbolRaw := range cases {
		t.Run(name, func(t *testing.T) {
			state := &fakeEVMState{
				chainID: 31337, native: "1", blockNumber: 10,
				tokens: map[string]fakeToken{
					strings.ToLower(token): {balance: "1", decimals: 6, symbolRaw: symbolRaw},
				},
			}
			srv, _ := newFakeEVM(t, state)
			defer srv.Close()
			ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337})
			require.NoError(t, err)
			snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
				EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
				Address: wallet, TokenAllowlist: []string{token}, MaxCalls: 50, Deadline: time.Now().Add(time.Minute),
			})
			require.NoError(t, err, "malformed token response must not crash inspection")
			require.Empty(t, snap.Tokens)
			require.NotEmpty(t, snap.Skipped)
			require.Equal(t, "skipped:unsupported_token_standard", snap.Skipped[0].Reason)
		})
	}
}

func TestEVMLogScanBoundsAndTruncation(t *testing.T) {
	token := checksumAddress(t, "0x0000000000000000000000000000000000000e01")
	state := &fakeEVMState{chainID: 31337, native: "1", blockNumber: 250000}
	srv, state := newFakeEVM(t, state)
	defer srv.Close()
	_, wallet := testWallet(t)
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337})
	require.NoError(t, err)
	// The requested range exceeds the 200k maximum and must be truncated to
	// the most recent 200k blocks, scanned in 10k-block chunks.
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, FromBlock: 1, ToBlock: 250000, MaxCalls: 100, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Contains(t, snap.Skipped[0].Reason, "log_scan_truncated")
	require.NotEmpty(t, state.logQueries)
	firstFilter := state.logQueries[0]
	require.Equal(t, "0xc351", firstFilter["fromBlock"], "truncated range starts at block 50001 (0xc351)")

	// Log discovery finds a Transfer log token when not in the allowlist.
	walletPad := "0x" + strings.Repeat("0", 24) + strings.ToLower(strings.TrimPrefix(wallet, "0x"))
	otherPad := "0x" + strings.Repeat("0", 24) + "0000000000000000000000000000000000000001"
	state2 := &fakeEVMState{
		chainID: 31337, native: "1", blockNumber: 10,
		tokens: map[string]fakeToken{strings.ToLower(token): {balance: "9", decimals: 6, symbol: "LOG"}},
		logs: []map[string]any{{
			"address": token,
			"topics":  []string{transferTopic, walletPad, otherPad},
			"data":    "0x" + fmt.Sprintf("%064x", 9),
		}},
	}
	srv2, _ := newFakeEVM(t, state2)
	defer srv2.Close()
	ad2, err := evm.New(evm.Config{RPC: srv2.URL, ChainID: 31337})
	require.NoError(t, err)
	snap2, err := ad2.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, FromBlock: 1, ToBlock: 10, MaxCalls: 50, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Len(t, snap2.Tokens, 1)
	require.Equal(t, token, snap2.Tokens[0].AssetID)
	require.Equal(t, "9", snap2.Tokens[0].BalanceAtomic)
}

func TestEVMDeadlineAndMaxCalls(t *testing.T) {
	_, wallet := testWallet(t)
	state := &fakeEVMState{chainID: 31337, native: "1", blockNumber: 10}
	srv, state := newFakeEVM(t, state)
	defer srv.Close()
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337})
	require.NoError(t, err)
	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, Deadline: time.Now().Add(-time.Second),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, 0, state.calls["eth_chainId"])

	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, MaxCalls: 1, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrInspectionIncomplete)
}

func TestEVMLogDiscoveryERC721Skip(t *testing.T) {
	// ERC721 Transfer logs (4 topics) are recorded as unsupported token
	// standards instead of being miscounted as ERC20 balances.
	token := checksumAddress(t, "0x0000000000000000000000000000000000000f01")
	wallet := checksumAddress(t, "0x0000000000000000000000000000000000000f02")
	walletPad := "0x" + strings.Repeat("0", 24) + strings.ToLower(strings.TrimPrefix(wallet, "0x"))
	otherPad := "0x" + strings.Repeat("0", 24) + "0000000000000000000000000000000000000001"
	state := &fakeEVMState{
		chainID: 31337, native: "1", blockNumber: 10,
		logs: []map[string]any{{
			"address": token,
			"topics":  []string{transferTopic, walletPad, otherPad, "0x" + strings.Repeat("0", 63) + "1"},
			"data":    "0x",
		}},
	}
	srv, _ := newFakeEVM(t, state)
	defer srv.Close()
	ad, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		Address: wallet, FromBlock: 1, ToBlock: 10, MaxCalls: 50, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Empty(t, snap.Tokens)
	require.NotEmpty(t, snap.Skipped)
	require.Equal(t, "skipped:unsupported_token_standard", snap.Skipped[0].Reason)
}
