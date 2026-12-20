package bitcoin_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/bitcoin"
	"pwnix/internal/impactproof"
)

type fakeBitcoinState struct {
	mu                    sync.Mutex
	chain                 string
	blockCount            int64
	listunspent           string
	feeResult             string
	feeError              bool
	expectedAuthorization string
	observedAuths         []string
	failMethod            string
	calls                 map[string]int
	methodOrder           []string
}

func newFakeBitcoin(t *testing.T, state *fakeBitcoinState) (*httptest.Server, *fakeBitcoinState) {
	t.Helper()
	if state.calls == nil {
		state.calls = map[string]int{}
	}
	if state.listunspent == "" {
		state.listunspent = "[]"
	}
	if state.feeResult == "" {
		state.feeResult = `{"feerate":0.00001000,"blocks":2}`
	}
	if state.blockCount == 0 {
		state.blockCount = 810000
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if state.expectedAuthorization != "" {
			auth := r.Header.Get("Authorization")
			state.mu.Lock()
			state.observedAuths = append(state.observedAuths, auth)
			state.mu.Unlock()
			if auth != state.expectedAuthorization {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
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
		writeRaw := func(result string) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, string(req.ID), result)
		}
		writeError := func(code int, message string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": code, "message": message}})
		}
		if state.failMethod == req.Method {
			writeError(-32000, "backend unavailable")
			return
		}
		switch req.Method {
		case "getblockchaininfo":
			info, _ := json.Marshal(map[string]any{"chain": state.chain, "blocks": state.blockCount})
			writeRaw(string(info))
		case "getblockcount":
			writeRaw(fmt.Sprintf("%d", state.blockCount))
		case "listunspent":
			writeRaw(state.listunspent)
		case "estimatesmartfee":
			if state.feeError {
				writeError(-8, "Insufficient data or no feerate found")
				return
			}
			writeRaw(state.feeResult)
		default:
			writeError(-32601, "method not found")
		}
	}))
	return srv, state
}

type bitcoinFixture struct {
	wif        string
	address    string
	p2wpkh     string
	mainAddr   string
	mainWIF    string
	mainP2WPKH string
	testAddr   string
	testWIF    string
	testP2WPKH string
}

func newBitcoinFixture(t *testing.T) bitcoinFixture {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv, _ := btcec.PrivKeyFromBytes(seed)
	hash160 := btcutil.Hash160(priv.PubKey().SerializeCompressed())

	regWIF, err := btcutil.NewWIF(priv, &chaincfg.RegressionNetParams, true)
	require.NoError(t, err)
	regAddr, err := btcutil.NewAddressPubKeyHash(hash160, &chaincfg.RegressionNetParams)
	require.NoError(t, err)
	regP2WPKH, err := btcutil.NewAddressWitnessPubKeyHash(hash160, &chaincfg.RegressionNetParams)
	require.NoError(t, err)

	mainWIF, err := btcutil.NewWIF(priv, &chaincfg.MainNetParams, true)
	require.NoError(t, err)
	mainAddr, err := btcutil.NewAddressPubKeyHash(hash160, &chaincfg.MainNetParams)
	require.NoError(t, err)
	mainP2WPKH, err := btcutil.NewAddressWitnessPubKeyHash(hash160, &chaincfg.MainNetParams)
	require.NoError(t, err)

	testWIF, err := btcutil.NewWIF(priv, &chaincfg.TestNet3Params, true)
	require.NoError(t, err)
	testAddr, err := btcutil.NewAddressPubKeyHash(hash160, &chaincfg.TestNet3Params)
	require.NoError(t, err)
	testP2WPKH, err := btcutil.NewAddressWitnessPubKeyHash(hash160, &chaincfg.TestNet3Params)
	require.NoError(t, err)

	return bitcoinFixture{
		wif: regWIF.String(), address: regAddr.EncodeAddress(), p2wpkh: regP2WPKH.EncodeAddress(),
		mainAddr: mainAddr.EncodeAddress(), mainWIF: mainWIF.String(), mainP2WPKH: mainP2WPKH.EncodeAddress(),
		testAddr: testAddr.EncodeAddress(), testWIF: testWIF.String(), testP2WPKH: testP2WPKH.EncodeAddress(),
	}
}

func TestBitcoinInspectUTXOsAndNoTokenAssets(t *testing.T) {
	fx := newBitcoinFixture(t)
	state := &fakeBitcoinState{
		chain:      "regtest",
		blockCount: 810000,
		listunspent: fmt.Sprintf(`[
			{"txid":"%s","vout":0,"address":%q,"amount":0.01000000,"confirmations":6,"spendable":true},
			{"txid":"%s","vout":1,"address":%q,"amount":0.02000000,"confirmations":6,"spendable":true},
			{"txid":"%s","vout":2,"address":%q,"amount":0.00000001,"confirmations":1,"spendable":true}
		]`, strings.Repeat("a", 64), fx.address, strings.Repeat("b", 64), fx.address, strings.Repeat("c", 64), fx.address),
		feeResult: `{"feerate":0.00001000,"blocks":2}`,
	}
	srv, state := newFakeBitcoin(t, state)
	defer srv.Close()
	now := time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)
	ad, err := bitcoin.New(bitcoin.Config{RPC: srv.URL, ExpectedChain: "regtest", Now: func() time.Time { return now }})
	require.NoError(t, err)
	require.Equal(t, impactproof.ChainBitcoin, ad.Chain())
	require.Equal(t, []impactproof.Network{impactproof.NetworkLabLocal, impactproof.NetworkTestnet, impactproof.NetworkMainnet}, ad.Networks())
	require.NoError(t, ad.ValidateAddress(fx.address))

	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1",
		Chain:        impactproof.ChainBitcoin,
		Network:      impactproof.NetworkLabLocal,
		Address:      fx.address,
		MaxCalls:     20,
		Deadline:     now.Add(30 * time.Second),
	})
	require.NoError(t, err)
	require.NoError(t, snap.Validate())
	require.Equal(t, impactproof.ChainBitcoin, snap.Chain)
	require.Equal(t, impactproof.NetworkLabLocal, snap.Network)
	require.Equal(t, fx.address, snap.Address)
	require.Equal(t, "3000001", snap.NativeAtomic)
	require.Empty(t, snap.Tokens, "Bitcoin inspection never enumerates tokens")
	require.Equal(t, "810000", snap.BlockHeight)
	require.Equal(t, "1", snap.FeeRateSatPerVB)
	require.Equal(t, now, snap.CapturedAt)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, snap.RawResponseSHA256)
	require.NotEmpty(t, snap.RPCRef)
	require.NotEqual(t, srv.URL, snap.RPCRef)
	foundNonBTC := false
	for _, skip := range snap.Skipped {
		require.NoError(t, skip.Validate())
		if skip.Reason == "skipped:non_bitcoin_asset" {
			foundNonBTC = true
		}
	}
	require.True(t, foundNonBTC, "inscriptions/runes/BRC-20 are honest skips")
	require.Greater(t, state.calls["getblockchaininfo"], 0)
	require.Greater(t, state.calls["getblockcount"], 0)
	require.Greater(t, state.calls["listunspent"], 0)
	require.Greater(t, state.calls["estimatesmartfee"], 0)
	for method := range state.calls {
		require.NotContains(t, method, "send")
		require.NotEqual(t, "getrawtransaction", method)
	}

	// estimatesmartfee application errors are recorded as a capability skip
	// without failing inspection.
	state.feeError = true
	state.calls = map[string]int{}
	snapFeeErr, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Empty(t, snapFeeErr.FeeRateSatPerVB)
	foundFeeSkip := false
	for _, skip := range snapFeeErr.Skipped {
		if skip.Capability == "bitcoin_fee_estimate" && skip.Reason == "capability_unavailable:estimatesmartfee" {
			foundFeeSkip = true
		}
	}
	require.True(t, foundFeeSkip)
}

func TestBitcoinNetworkMismatch(t *testing.T) {
	fx := newBitcoinFixture(t)
	state := &fakeBitcoinState{chain: "main", blockCount: 100, listunspent: "[]"}
	srv, state := newFakeBitcoin(t, state)
	defer srv.Close()
	ad, err := bitcoin.New(bitcoin.Config{RPC: srv.URL, ExpectedChain: "regtest"})
	require.NoError(t, err)
	_, err = ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain")
	require.Greater(t, state.calls["getblockchaininfo"], 0)

	// Config expected chain inconsistent with requested network fails closed
	// before dialing.
	badCfg, err := bitcoin.New(bitcoin.Config{RPC: srv.URL, ExpectedChain: "main"})
	require.NoError(t, err)
	callsBefore := state.calls["getblockchaininfo"]
	_, err = badCfg.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, callsBefore, state.calls["getblockchaininfo"])

	// Mainnet is disabled unless explicitly enabled and expected chain is main.
	disabled, err := bitcoin.New(bitcoin.Config{RPC: srv.URL, ExpectedChain: "main"})
	require.NoError(t, err)
	_, err = disabled.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkMainnet,
		Address: fx.mainAddr, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, callsBefore, state.calls["getblockchaininfo"], "disabled mainnet fails before dialing")

	// Explicit mainnet/testnet over HTTPS succeed with matching chain fields.
	mainState := &fakeBitcoinState{chain: "main", blockCount: 900000, listunspent: `[{"txid":"` + strings.Repeat("d", 64) + `","vout":0,"amount":0.5,"spendable":true}]`}
	mainHandler, _ := newFakeBitcoin(t, mainState)
	mainTLS := httptest.NewTLSServer(mainHandler.Config.Handler)
	defer mainTLS.Close()
	defer mainHandler.Close()
	adMain, err := bitcoin.New(bitcoin.Config{RPC: mainTLS.URL, ExpectedChain: "main", MainnetEnabled: true, HTTPClient: mainTLS.Client()})
	require.NoError(t, err)
	snapMain, err := adMain.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkMainnet,
		Address: fx.mainAddr, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.NetworkMainnet, snapMain.Network)
	require.Equal(t, "50000000", snapMain.NativeAtomic)

	testState := &fakeBitcoinState{chain: "test", blockCount: 2500000, listunspent: "[]"}
	testHandler, _ := newFakeBitcoin(t, testState)
	testTLS := httptest.NewTLSServer(testHandler.Config.Handler)
	defer testTLS.Close()
	defer testHandler.Close()
	adTest, err := bitcoin.New(bitcoin.Config{RPC: testTLS.URL, ExpectedChain: "test", HTTPClient: testTLS.Client()})
	require.NoError(t, err)
	snapTest, err := adTest.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkTestnet,
		Address: fx.testAddr, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.NetworkTestnet, snapTest.Network)
	require.Equal(t, "0", snapTest.NativeAtomic)
}

func TestBitcoinAddressValidationAndDerive(t *testing.T) {
	fx := newBitcoinFixture(t)
	ad, err := bitcoin.New(bitcoin.Config{RPC: "http://127.0.0.1:18443", ExpectedChain: "regtest"})
	require.NoError(t, err)
	require.NoError(t, ad.ValidateAddress(fx.address))
	require.NoError(t, ad.ValidateAddress(fx.p2wpkh))
	require.Error(t, ad.ValidateAddress(fx.mainAddr), "wrong network prefix must be rejected")
	require.Error(t, ad.ValidateAddress(fx.mainP2WPKH), "wrong bech32 hrp must be rejected")
	require.Error(t, ad.ValidateAddress(fx.testP2WPKH), "testnet bech32 hrp must be rejected on regtest")
	require.Error(t, ad.ValidateAddress(fx.mainWIF), "garbage/non-address must be rejected")
	require.Error(t, ad.ValidateAddress("not-an-address"))
	require.Error(t, ad.ValidateAddress(""))
	require.Error(t, ad.ValidateAddress(" "+fx.address))

	derived, err := ad.DeriveAddress(impactproof.KeyMaterial{Format: "bitcoin_wif", Bytes: []byte(fx.wif)})
	require.NoError(t, err)
	require.Equal(t, fx.address, derived)
	derivedWitness, err := ad.DeriveAddress(impactproof.KeyMaterial{Format: "bitcoin_wif_p2wpkh", Bytes: []byte(fx.wif)})
	require.NoError(t, err)
	require.Equal(t, fx.p2wpkh, derivedWitness)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "bitcoin_wif", Bytes: []byte(fx.mainWIF)})
	require.Error(t, err, "mainnet WIF must be rejected on regtest adapter")
	require.NotContains(t, err.Error(), fx.mainWIF)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte(fx.wif)})
	require.Error(t, err)
	_, err = ad.DeriveAddress(impactproof.KeyMaterial{Format: "bitcoin_wif", Bytes: []byte("not-a-wif")})
	require.Error(t, err)

	mainAd, err := bitcoin.New(bitcoin.Config{RPC: "http://127.0.0.1:8332", ExpectedChain: "main", MainnetEnabled: true})
	require.NoError(t, err)
	require.NoError(t, mainAd.ValidateAddress(fx.mainAddr))
	require.NoError(t, mainAd.ValidateAddress(fx.mainP2WPKH))
	require.Error(t, mainAd.ValidateAddress(fx.address))
	require.Error(t, mainAd.ValidateAddress(fx.p2wpkh))
	derivedMain, err := mainAd.DeriveAddress(impactproof.KeyMaterial{Format: "bitcoin_wif", Bytes: []byte(fx.mainWIF)})
	require.NoError(t, err)
	require.Equal(t, fx.mainAddr, derivedMain)

	testAd, err := bitcoin.New(bitcoin.Config{RPC: "http://127.0.0.1:18332", ExpectedChain: "test"})
	require.NoError(t, err)
	require.NoError(t, testAd.ValidateAddress(fx.testAddr))
	require.NoError(t, testAd.ValidateAddress(fx.testP2WPKH))
	require.Error(t, testAd.ValidateAddress(fx.p2wpkh))
	require.Error(t, testAd.ValidateAddress(fx.mainP2WPKH))
	derivedTest, err := testAd.DeriveAddress(impactproof.KeyMaterial{Format: "bitcoin_wif", Bytes: []byte(fx.testWIF)})
	require.NoError(t, err)
	require.Equal(t, fx.testAddr, derivedTest)
}

func TestInspectionIncompleteOnPartialRPC(t *testing.T) {
	fx := newBitcoinFixture(t)
	state := &fakeBitcoinState{chain: "regtest", blockCount: 100, failMethod: "listunspent"}
	srv, state := newFakeBitcoin(t, state)
	defer srv.Close()
	ad, err := bitcoin.New(bitcoin.Config{RPC: srv.URL, ExpectedChain: "regtest"})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrInspectionIncomplete)
	require.Equal(t, impactproof.WalletSnapshot{}, snap)
	require.Equal(t, 1, state.calls["listunspent"])
}

func TestBitcoinCapabilitiesAndFeeConversion(t *testing.T) {
	ad, err := bitcoin.New(bitcoin.Config{RPC: "http://127.0.0.1:18443", ExpectedChain: "regtest"})
	require.NoError(t, err)
	caps := ad.Capabilities()
	require.NotEmpty(t, caps)
	foundNonBTC := false
	for _, c := range caps {
		require.NoError(t, c.Validate())
		if c.Status == "skipped" && c.Reason == "skipped:non_bitcoin_asset" {
			foundNonBTC = true
		}
	}
	require.True(t, foundNonBTC)

	fx := newBitcoinFixture(t)
	state := &fakeBitcoinState{chain: "regtest", blockCount: 1, listunspent: "[]", feeResult: `{"feerate":0.00001234,"blocks":2}`}
	srv, _ := newFakeBitcoin(t, state)
	defer srv.Close()
	adFee, err := bitcoin.New(bitcoin.Config{RPC: srv.URL, ExpectedChain: "regtest"})
	require.NoError(t, err)
	snap, err := adFee.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, "1.234", snap.FeeRateSatPerVB)
}

type observingRoundTripper struct {
	mu      sync.Mutex
	base    http.RoundTripper
	gotAuth string
	calls   int
}

func (rt *observingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.gotAuth = req.Header.Get("Authorization")
	rt.calls++
	base := rt.base
	rt.mu.Unlock()
	return base.RoundTrip(req)
}

func TestBitcoinBasicAuthViaInjectedTransport(t *testing.T) {
	fx := newBitcoinFixture(t)
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("btcuser:btc-secret-pass"))
	state := &fakeBitcoinState{chain: "regtest", blockCount: 10, listunspent: "[]", expectedAuthorization: expectedAuth}
	srv, state := newFakeBitcoin(t, state)
	defer srv.Close()
	rt := &observingRoundTripper{base: srv.Client().Transport}
	ad, err := bitcoin.New(bitcoin.Config{
		RPC: srv.URL, ExpectedChain: "regtest",
		HTTPClient: &http.Client{Transport: rt},
		BasicAuth: func(context.Context) (string, string, error) {
			return "btcuser", "btc-secret-pass", nil
		},
	})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, snap.Validate())
	rt.mu.Lock()
	gotAuth, calls := rt.gotAuth, rt.calls
	rt.mu.Unlock()
	require.Equal(t, expectedAuth, gotAuth)
	require.Greater(t, calls, 0)
	require.Greater(t, state.calls["getblockchaininfo"], 0)
	rawSnap, err := json.Marshal(snap)
	require.NoError(t, err)
	require.NotContains(t, string(rawSnap), "btc-secret-pass")
	require.NotContains(t, string(rawSnap), "btcuser")
	state.mu.Lock()
	observed := append([]string(nil), state.observedAuths...)
	state.mu.Unlock()
	require.NotEmpty(t, observed)
	for _, auth := range observed {
		require.Equal(t, expectedAuth, auth)
	}

	// Auth provider failure is sanitized and fails before any HTTP request.
	state.mu.Lock()
	state.calls = map[string]int{}
	state.observedAuths = nil
	state.mu.Unlock()
	badAd, err := bitcoin.New(bitcoin.Config{
		RPC: srv.URL, ExpectedChain: "regtest",
		HTTPClient: &http.Client{Transport: rt},
		BasicAuth: func(context.Context) (string, string, error) {
			return "", "", errors.New("vault failed btc-secret-pass https://btcuser:btc-secret-pass@example")
		},
	})
	require.NoError(t, err)
	badSnap, err := badAd.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, impactproof.WalletSnapshot{}, badSnap)
	require.Contains(t, err.Error(), "basic auth unavailable")
	require.NotContains(t, err.Error(), "btc-secret-pass")
	require.NotContains(t, err.Error(), "btcuser")
	state.mu.Lock()
	require.Empty(t, state.observedAuths)
	state.mu.Unlock()
}

func TestBitcoinScientificNotationAmountsAndFee(t *testing.T) {
	fx := newBitcoinFixture(t)
	state := &fakeBitcoinState{
		chain: "regtest", blockCount: 1,
		listunspent: `[{"txid":"` + strings.Repeat("e", 64) + `","vout":0,"amount":1e-08,"spendable":true}]`,
		feeResult:   `{"feerate":1e-05,"blocks":2}`,
	}
	srv, _ := newFakeBitcoin(t, state)
	defer srv.Close()
	ad, err := bitcoin.New(bitcoin.Config{RPC: srv.URL, ExpectedChain: "regtest"})
	require.NoError(t, err)
	snap, err := ad.Inspect(context.Background(), impactproof.InspectRequest{
		EngagementID: "eng-1", Chain: impactproof.ChainBitcoin, Network: impactproof.NetworkLabLocal,
		Address: fx.address, MaxCalls: 20, Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, "1", snap.NativeAtomic)
	require.Equal(t, "1", snap.FeeRateSatPerVB)
}
