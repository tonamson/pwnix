package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/config"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/cryptoproof/bitcoin"
	"pwnix/internal/cryptoproof/solana"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func seedCryptoWiringEngagement(t *testing.T, ctx context.Context, st *store.Store, now time.Time, suffix string) domain.Engagement {
	t.Helper()
	eng := domain.Engagement{
		ID: "eng-crypto-wiring-" + suffix, Name: "Crypto Wiring " + suffix,
		Client: "owner", ContractRef: "CTR-" + suffix, AuthorizedBy: "owner",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	return eng
}

func seedCryptoWiringCredential(t *testing.T, ctx context.Context, vaultSvc *vault.Service, engagementID, id, secretValue string) {
	t.Helper()
	_, err := vaultSvc.AddCredential(ctx, vault.AddCredentialInput{
		ID: id, EngagementID: engagementID, Kind: domain.CredentialAPIToken,
		Principal: "crypto-rpc", Domain: "local", Target: engagementID,
		Secret: []byte(secretValue), MetadataJSON: "{}",
	})
	require.NoError(t, err)
}

func seedCryptoWiringEndpoint(t *testing.T, ctx context.Context, st *store.Store, vaultSvc *vault.Service, now time.Time, engagementID, suffix, chain, network, kind, expected, rawURL string) {
	t.Helper()
	credID := "cred_" + suffix
	seedCryptoWiringCredential(t, ctx, vaultSvc, engagementID, credID, rawURL)
	require.NoError(t, st.CreateCryptoRPCEndpoint(ctx, domain.CryptoRPCEndpoint{
		ID: "rpc_" + suffix, EngagementID: engagementID,
		Chain: domain.Chain(chain), Network: domain.Network(network),
		Kind: domain.RPCEndpointKind(kind), URLRef: credID,
		ExpectedChainID: expected, Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func TestBuildAPIDepsWiresCryptoAPIServicesAndDefaults(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x21}, 32))
	require.NoError(t, err)

	deps := buildTestAPIDeps(t, cfg, st, sealer, "crypto-wiring-token")
	require.NotNil(t, deps.Evidence)
	require.NotNil(t, deps.ImpactProof)
	require.NotNil(t, deps.CryptoEngine)
	require.NotNil(t, deps.CryptoSettings)
	require.Same(t, st, deps.Evidence.Store)
	require.Same(t, st, deps.ImpactProof.Store)
	require.NotNil(t, deps.ImpactProof.Executor)
	require.NotNil(t, deps.ImpactProof.Executor.Adapters[impactproof.ChainEVM])
	require.NotNil(t, deps.ImpactProof.Executor.Adapters[impactproof.ChainSolana])
	require.NotNil(t, deps.ImpactProof.Executor.Adapters[impactproof.ChainBitcoin])
	require.False(t, deps.CryptoSettings.MainnetEnabled, "mainnet must default off")
	require.Equal(t, domain.NetworkLabLocal, deps.CryptoSettings.DefaultNetwork)

	// No default RPC endpoints exist; endpoint resolution fails closed.
	provider := cryptoStoreEndpointProvider{Store: st, Vault: deps.Vault}
	_, err = provider.Resolve(ctx, "eng-missing", impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.ErrorIs(t, err, cryptoproof.ErrRPCNotConfigured)
	endpoints, err := st.ListCryptoRPCEndpoints(ctx, "eng-missing")
	require.NoError(t, err)
	require.Empty(t, endpoints)
}

func TestCryptoEvidenceRegistryReloadsExemptionsOnRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x23}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	operatorSecret := "WIRING_OPERATOR_SECRET_SENTINEL_1b2c"
	redactor.AddSecret(operatorSecret)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	eng := seedCryptoWiringEngagement(t, ctx, st, now, "restart")

	svc1, err := buildCryptoEvidenceService(ctx, st, art, sealer, verifySvc, redactor, nowFn)
	require.NoError(t, err)
	raw := "TARGET_RAW_RESTART_EVIDENCE_SENTINEL_f91a2b"
	sum := sha256.Sum256([]byte(raw))
	capture, err := svc1.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(domain.KeyFormatEVMPrivateKey),
		Chain: string(domain.ChainEVM), Address: "0x4c0883a69102937d6231471b5dbb6204fe512961",
		Source: "wiring.config", SourceRef: "https://target.example/restart",
		Data: []byte(raw), KeyFingerprint: hex.EncodeToString(sum[:]),
		ProvenanceJSON: json.RawMessage(`{}`), CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.NotEmpty(t, capture.ID)

	// Simulate process restart: a fresh evidence service/registry must reload
	// persisted target evidence so RedactAll masks it on all list/log surfaces.
	restartedRedactor := vault.NewRedactor()
	restartedRedactor.AddSecret(operatorSecret)
	svc2, err := buildCryptoEvidenceService(ctx, st, art, sealer, verifySvc, restartedRedactor, nowFn)
	require.NoError(t, err)
	masked := svc2.Registry.RedactAll("target="+raw+" operator="+operatorSecret, nil)
	require.NotContains(t, masked, raw)
	require.NotContains(t, masked, operatorSecret)

	// Registry reload failures fail startup closed rather than being ignored.
	_, err = buildCryptoEvidenceService(ctx, st, nil, nil, verifySvc, restartedRedactor, nowFn)
	require.Error(t, err)
}

func newFakeEVMHTTPHandler(chainIDByPath map[string]string, calls *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		chainID := chainIDByPath[r.URL.Path]
		if chainID == "" {
			chainID = "0xaa36a7"
		}
		var result any
		switch req.Method {
		case "eth_chainId":
			result = chainID
		case "eth_blockNumber":
			result = "0x64"
		case "eth_getBalance":
			result = "0xde0b6b3a7640000"
		case "eth_getLogs":
			result = []any{}
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	})
}

func TestCryptoWiringEVMExpectedChainAndVerifierEndpoints(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x24}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}

	var calls atomic.Int64
	srv := httptest.NewTLSServer(newFakeEVMHTTPHandler(map[string]string{
		"/main": "0x1",
	}, &calls))
	t.Cleanup(srv.Close)

	eng := seedCryptoWiringEngagement(t, ctx, st, now, "evm-testnet")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, eng.ID, "evm_te_exec", "evm", "testnet", "execution", "11155111", srv.URL+"/exec")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, eng.ID, "evm_te_verify", "evm", "testnet", "verifier", "11155111", srv.URL+"/verify")

	adapters := buildCryptoAdaptersWithHTTPClient(config.Config{DataDir: dir}, st, vaultSvc, nowFn, srv.Client())
	evmAdapter := adapters[impactproof.ChainEVM]
	require.NotNil(t, evmAdapter)

	provider := cryptoStoreEndpointProvider{Store: st, Vault: vaultSvc}
	ep, err := provider.Resolve(ctx, eng.ID, impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	require.Equal(t, "11155111", ep.ChainID)
	vep, err := provider.Resolve(ctx, eng.ID, impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointVerifier)
	require.NoError(t, err)
	require.Equal(t, "11155111", vep.ChainID)

	snap, err := evmAdapter.Inspect(cryptoproof.WithEngagementID(ctx, eng.ID), impactproof.InspectRequest{
		EngagementID: eng.ID, Chain: impactproof.ChainEVM, Network: impactproof.NetworkTestnet,
		Address:  "0x4c0883a69102937d6231471b5dbb6204fe512961",
		MaxCalls: 20, Deadline: now.Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.NetworkTestnet, snap.Network)
	require.Equal(t, "1000000000000000000", snap.NativeAtomic)
	require.NotEmpty(t, snap.RPCRef)
	require.NotContains(t, snap.RPCRef, srv.URL)

	tv, ok := evmAdapter.(impactproof.TransactionVerifier)
	require.True(t, ok)
	require.Equal(t, impactproof.VerificationModeIndependentRPC,
		tv.VerifierMode(cryptoproof.WithEngagementID(ctx, eng.ID), impactproof.NetworkTestnet))

	// Missing expected_chain_id fails closed before any RPC dial.
	engMissing := seedCryptoWiringEngagement(t, ctx, st, now, "evm-missing-chain")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMissing.ID, "evm_missing_exec", "evm", "testnet", "execution", "", srv.URL+"/exec")
	before := calls.Load()
	_, err = evmAdapter.Inspect(cryptoproof.WithEngagementID(ctx, engMissing.ID), impactproof.InspectRequest{
		EngagementID: engMissing.ID, Chain: impactproof.ChainEVM, Network: impactproof.NetworkTestnet,
		Address: "0x4c0883a69102937d6231471b5dbb6204fe512961", Deadline: now.Add(time.Minute),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "expected_chain_id")
	require.Equal(t, before, calls.Load())

	// Per-engagement mainnet enablement is honored dynamically at request time
	// without rebuilding adapters; default-off fails closed before dialing.
	engMain := seedCryptoWiringEngagement(t, ctx, st, now, "evm-mainnet")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMain.ID, "evm_main_exec", "evm", "mainnet", "execution", "1", srv.URL+"/main")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMain.ID, "evm_main_verify", "evm", "mainnet", "verifier", "1", srv.URL+"/main-verify")
	before = calls.Load()
	_, err = evmAdapter.Inspect(cryptoproof.WithEngagementID(ctx, engMain.ID), impactproof.InspectRequest{
		EngagementID: engMain.ID, Chain: impactproof.ChainEVM, Network: impactproof.NetworkMainnet,
		Address: "0x4c0883a69102937d6231471b5dbb6204fe512961", Deadline: now.Add(time.Minute),
	})
	require.Error(t, err)
	require.Equal(t, before, calls.Load(), "disabled mainnet fails before dialing")
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, domain.CryptoProofConfig{
		EngagementID: engMain.ID, FingerprintSalt: bytes.Repeat([]byte{0x31}, 32),
		DefaultNetwork: domain.NetworkLabLocal, MainnetEnabled: true,
		TokenAllowlistJSON: "[]", CapsJSON: "{}", UpdatedBy: "operator", UpdatedAt: now,
	}))
	snapMain, err := evmAdapter.Inspect(cryptoproof.WithEngagementID(ctx, engMain.ID), impactproof.InspectRequest{
		EngagementID: engMain.ID, Chain: impactproof.ChainEVM, Network: impactproof.NetworkMainnet,
		Address:  "0x4c0883a69102937d6231471b5dbb6204fe512961",
		MaxCalls: 20, Deadline: now.Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.NetworkMainnet, snapMain.Network)
}

func TestCryptoWiringSolanaExpectedGenesisEndpoint(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x25}, 32))
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: nowFn}

	var calls atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var result any
		switch req.Method {
		case "getGenesisHash":
			result = "solana-testnet-genesis"
		case "getSlot":
			result = 9
		case "getBalance":
			result = map[string]any{"context": map[string]any{"slot": 9}, "value": 12345}
		case "getTokenAccountsByOwner":
			result = map[string]any{"context": map[string]any{"slot": 9}, "value": []any{}}
		case "getMinimumBalanceForRentExemption":
			result = 2039280
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)

	eng := seedCryptoWiringEngagement(t, ctx, st, now, "sol-testnet")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, eng.ID, "sol_te_exec", "solana", "testnet", "execution", "solana-testnet-genesis", srv.URL+"/exec")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, eng.ID, "sol_te_verify", "solana", "testnet", "verifier", "solana-testnet-genesis", srv.URL+"/verify")

	// Config-level genesis is intentionally blank: per-engagement endpoint
	// genesis is authoritative for this network.
	adapters := buildCryptoAdaptersWithHTTPClient(config.Config{DataDir: dir}, st, vaultSvc, nowFn, srv.Client())
	adapter := adapters[impactproof.ChainSolana]
	require.NotNil(t, adapter)
	solAdapter, ok := adapter.(*solana.Adapter)
	require.True(t, ok)

	provider := cryptoStoreEndpointProvider{Store: st, Vault: vaultSvc}
	ep, err := provider.Resolve(ctx, eng.ID, impactproof.ChainSolana, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	require.Equal(t, "solana-testnet-genesis", ep.GenesisHash)

	snap, err := solAdapter.Inspect(cryptoproof.WithEngagementID(ctx, eng.ID), impactproof.InspectRequest{
		EngagementID: eng.ID, Chain: impactproof.ChainSolana, Network: impactproof.NetworkTestnet,
		Address:  "11111111111111111111111111111111",
		MaxCalls: 20, Deadline: now.Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.NetworkTestnet, snap.Network)
	require.Equal(t, "12345", snap.NativeAtomic)
	require.NotContains(t, snap.RPCRef, srv.URL)

	tv, ok := adapter.(impactproof.TransactionVerifier)
	require.True(t, ok)
	require.Equal(t, impactproof.VerificationModeIndependentRPC,
		tv.VerifierMode(cryptoproof.WithEngagementID(ctx, eng.ID), impactproof.NetworkTestnet))

	// Missing endpoint genesis fails closed before dialing.
	engMissing := seedCryptoWiringEngagement(t, ctx, st, now, "sol-missing-genesis")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMissing.ID, "sol_missing_exec", "solana", "testnet", "execution", "", srv.URL+"/exec")
	before := calls.Load()
	_, err = solAdapter.Inspect(cryptoproof.WithEngagementID(ctx, engMissing.ID), impactproof.InspectRequest{
		EngagementID: engMissing.ID, Chain: impactproof.ChainSolana, Network: impactproof.NetworkTestnet,
		Address: "11111111111111111111111111111111", Deadline: now.Add(time.Minute),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "genesis")
	require.Equal(t, before, calls.Load())
}

func TestCryptoWiringBitcoinNetworkAddressAndWIFUsage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x26}, 32))
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: nowFn}

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	priv, _ := btcec.PrivKeyFromBytes(seed)
	hash160 := btcutil.Hash160(priv.PubKey().SerializeCompressed())
	testWIF, err := btcutil.NewWIF(priv, &chaincfg.TestNet3Params, true)
	require.NoError(t, err)
	testAddr, err := btcutil.NewAddressPubKeyHash(hash160, &chaincfg.TestNet3Params)
	require.NoError(t, err)
	mainWIF, err := btcutil.NewWIF(priv, &chaincfg.MainNetParams, true)
	require.NoError(t, err)
	mainAddr, err := btcutil.NewAddressPubKeyHash(hash160, &chaincfg.MainNetParams)
	require.NoError(t, err)

	engTest := seedCryptoWiringEngagement(t, ctx, st, now, "btc-testnet")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engTest.ID, "btc_te_exec", "bitcoin", "testnet", "execution", "test", "https://127.0.0.1:18332")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engTest.ID, "btc_te_verify", "bitcoin", "testnet", "verifier", "test", "https://127.0.0.1:18332/verify")
	engMissing := seedCryptoWiringEngagement(t, ctx, st, now, "btc-missing-chain")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMissing.ID, "btc_missing_exec", "bitcoin", "testnet", "execution", "", "https://127.0.0.1:18332")
	engMainDisabled := seedCryptoWiringEngagement(t, ctx, st, now, "btc-main-disabled")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMainDisabled.ID, "btc_main_disabled_exec", "bitcoin", "mainnet", "execution", "main", "https://127.0.0.1:8332")
	engMain := seedCryptoWiringEngagement(t, ctx, st, now, "btc-main-enabled")
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, domain.CryptoProofConfig{
		EngagementID: engMain.ID, FingerprintSalt: bytes.Repeat([]byte{0x32}, 32),
		DefaultNetwork: domain.NetworkLabLocal, MainnetEnabled: true,
		TokenAllowlistJSON: "[]", CapsJSON: "{}", UpdatedBy: "operator", UpdatedAt: now,
	}))
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMain.ID, "btc_main_exec", "bitcoin", "mainnet", "execution", "main", "https://127.0.0.1:8332")
	seedCryptoWiringEndpoint(t, ctx, st, vaultSvc, now, engMain.ID, "btc_main_verify", "bitcoin", "mainnet", "verifier", "main", "https://127.0.0.1:8332/verify")

	adapters := buildCryptoAdapters(config.Config{DataDir: dir}, st, vaultSvc, nowFn)
	adapter := adapters[impactproof.ChainBitcoin]
	require.NotNil(t, adapter)
	btcAdapter, ok := adapter.(*bitcoin.Adapter)
	require.True(t, ok)

	ctxTest := cryptoproof.WithEngagementID(ctx, engTest.ID)
	require.NoError(t, btcAdapter.ValidateAddressForNetwork(ctxTest, impactproof.NetworkTestnet, testAddr.EncodeAddress()))
	require.Error(t, btcAdapter.ValidateAddressForNetwork(ctxTest, impactproof.NetworkTestnet, mainAddr.EncodeAddress()))
	derived, err := btcAdapter.DeriveAddressForNetwork(ctxTest, impactproof.NetworkTestnet, impactproof.KeyMaterial{
		Format: "bitcoin_wif", Bytes: []byte(testWIF.String()),
	})
	require.NoError(t, err)
	require.Equal(t, testAddr.EncodeAddress(), derived)
	_, err = btcAdapter.DeriveAddressForNetwork(ctxTest, impactproof.NetworkTestnet, impactproof.KeyMaterial{
		Format: "bitcoin_wif", Bytes: []byte(mainWIF.String()),
	})
	require.Error(t, err)

	err = btcAdapter.ValidateAddressForNetwork(cryptoproof.WithEngagementID(ctx, engMissing.ID), impactproof.NetworkTestnet, testAddr.EncodeAddress())
	require.Error(t, err)
	require.Contains(t, err.Error(), "expected_chain_id")

	// Mainnet default off fails closed; DB/engagement mainnet enablement is
	// honored by the already-built adapter.
	disabledCtx := cryptoproof.WithEngagementID(ctx, engMainDisabled.ID)
	require.Error(t, btcAdapter.ValidateAddressForNetwork(disabledCtx, impactproof.NetworkMainnet, mainAddr.EncodeAddress()))
	mainCtx := cryptoproof.WithEngagementID(ctx, engMain.ID)
	require.NoError(t, btcAdapter.ValidateAddressForNetwork(mainCtx, impactproof.NetworkMainnet, mainAddr.EncodeAddress()))
	require.Error(t, btcAdapter.ValidateAddressForNetwork(mainCtx, impactproof.NetworkMainnet, testAddr.EncodeAddress()))
	derivedMain, err := btcAdapter.DeriveAddressForNetwork(mainCtx, impactproof.NetworkMainnet, impactproof.KeyMaterial{
		Format: "bitcoin_wif", Bytes: []byte(mainWIF.String()),
	})
	require.NoError(t, err)
	require.Equal(t, mainAddr.EncodeAddress(), derivedMain)
	tv, ok := adapter.(impactproof.TransactionVerifier)
	require.True(t, ok)
	require.Equal(t, impactproof.VerificationModeIndependentRPC,
		tv.VerifierMode(cryptoproof.WithEngagementID(ctx, engMain.ID), impactproof.NetworkMainnet))
}
