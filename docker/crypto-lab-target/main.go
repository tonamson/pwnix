// Command pwnix-crypto-lab-target is the lab-only fixture target for the V5
// crypto impact proof lab. It generates ephemeral, non-production test key
// material (or serves material injected by the lab provisioner) and exposes
// /config.json and /debug.log for Task 4 scanner discovery and evidence
// capture. It binds no host mounts, no Docker socket and no production
// credentials.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAddr      = "0.0.0.0:8080"
	maxMaterialBytes = 1 << 20
)

type material struct {
	chain   string
	config  []byte
	debug   []byte
	address string
	tokens  []string
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--http-do" {
		if err := httpDo(); err != nil {
			log.Fatalf("crypto-lab-target: http-do: %v", err)
		}
		return
	}
	m, err := loadMaterial()
	if err != nil {
		log.Fatalf("crypto-lab-target: %v", err)
	}
	handler := newHandler(m)
	addr := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_FIXTURE_ADDR"))
	if addr == "" {
		addr = defaultAddr
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	log.Printf("crypto-lab-target: listening on %s chain=%s lab_only=true", addr, m.chain)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("crypto-lab-target: serve: %v", err)
	}
}

func loadMaterial() (material, error) {
	chain := strings.ToLower(strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_FIXTURE_CHAIN")))
	if chain == "" {
		chain = "evm"
	}
	cfgB64 := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_FIXTURE_CONFIG_B64"))
	dbgB64 := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_FIXTURE_DEBUG_B64"))
	if cfgB64 != "" || dbgB64 != "" {
		if cfgB64 == "" || dbgB64 == "" {
			return material{}, errors.New("both PWNIX_CRYPTO_FIXTURE_CONFIG_B64 and PWNIX_CRYPTO_FIXTURE_DEBUG_B64 are required together")
		}
		cfg, err := decodeMaterial(cfgB64)
		if err != nil {
			return material{}, fmt.Errorf("decode config material: %w", err)
		}
		dbg, err := decodeMaterial(dbgB64)
		if err != nil {
			return material{}, fmt.Errorf("decode debug material: %w", err)
		}
		tokens, address := extractAddresses(cfg)
		return material{chain: chain, config: cfg, debug: dbg, address: address, tokens: tokens}, nil
	}
	return generateFallbackMaterial(chain)
}

func decodeMaterial(raw string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxMaterialBytes {
		return nil, errors.New("material size is outside bounds")
	}
	return data, nil
}

type configExtract struct {
	Wallet struct {
		Address string `json:"address"`
	} `json:"wallet"`
	Tokens []struct {
		Address string `json:"address"`
		Mint    string `json:"mint"`
	} `json:"tokens"`
	Mints []string `json:"mints"`
}

func extractAddresses(cfg []byte) ([]string, string) {
	var parsed configExtract
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		return nil, ""
	}
	var tokens []string
	for _, t := range parsed.Tokens {
		if t.Address != "" {
			tokens = append(tokens, t.Address)
		} else if t.Mint != "" {
			tokens = append(tokens, t.Mint)
		}
	}
	tokens = append(tokens, parsed.Mints...)
	return tokens, parsed.Wallet.Address
}

func generateFallbackMaterial(chain string) (material, error) {
	switch chain {
	case "evm":
		count := envInt("PWNIX_CRYPTO_FIXTURE_TOKEN_COUNT", 3, 0, 16)
		return fallbackEVM(count)
	case "solana":
		count := envInt("PWNIX_CRYPTO_FIXTURE_TOKEN_COUNT", 2, 0, 16)
		return fallbackSolana(count)
	case "bitcoin":
		count := envInt("PWNIX_CRYPTO_FIXTURE_UTXO_COUNT", 3, 1, 64)
		return fallbackBitcoin(count)
	default:
		return material{}, fmt.Errorf("unsupported fixture chain %q", chain)
	}
}

func envInt(key string, fallback, min, max int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < min || v > max {
		return fallback
	}
	return v
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type walletJSON struct {
	PrivateKey string `json:"private_key,omitempty"`
	Address    string `json:"address,omitempty"`
	Keypair    []int  `json:"keypair,omitempty"`
	WIF        string `json:"wif,omitempty"`
}

type tokenJSON struct {
	AssetKind string `json:"asset_kind"`
	Address   string `json:"address,omitempty"`
	Mint      string `json:"mint,omitempty"`
	Symbol    string `json:"symbol"`
	Decimals  int    `json:"decimals"`
	Supply    string `json:"supply_atomic,omitempty"`
	Amount    string `json:"amount_atomic,omitempty"`
}

type fixtureConfig struct {
	Schema       string      `json:"schema"`
	LabOnly      bool        `json:"lab_only"`
	Chain        string      `json:"chain"`
	Network      string      `json:"network"`
	GeneratedAt  string      `json:"generated_at"`
	Wallet       walletJSON  `json:"wallet"`
	Tokens       []tokenJSON `json:"tokens"`
	Mints        []string    `json:"mints,omitempty"`
	UTXOs        []utxoJSON  `json:"utxos,omitempty"`
	FixtureNotes string      `json:"fixture_notes,omitempty"`
}

type utxoJSON struct {
	Address       string `json:"address,omitempty"`
	AmountSats    int64  `json:"amount_sats"`
	Confirmations int    `json:"confirmations"`
}

func fallbackEVM(count int) (material, error) {
	key, err := randomHex(32)
	if err != nil {
		return material{}, err
	}
	var tokens []tokenJSON
	var tokenAddrs []string
	var debug strings.Builder
	debug.WriteString("[fixture] chain=evm network=lab_local\n")
	debug.WriteString("[fixture] wallet private_key=0x" + key + "\n")
	for i := 0; i < count; i++ {
		addrPart, err := randomHex(20)
		if err != nil {
			return material{}, err
		}
		addr := "0x" + addrPart
		symbol := fmt.Sprintf("LAB%d", i)
		decimals := []int{18, 6, 8}[i%3]
		tokens = append(tokens, tokenJSON{
			AssetKind: "erc20", Address: addr, Symbol: symbol, Decimals: decimals,
			Supply: supplyAtomic(decimals),
		})
		tokenAddrs = append(tokenAddrs, addr)
		fmt.Fprintf(&debug, "[fixture] token[%d] address=%s symbol=%s decimals=%d\n", i, addr, symbol, decimals)
	}
	cfg := fixtureConfig{
		Schema: "pwnix.crypto-lab.fixture.v1", LabOnly: true, Chain: "evm", Network: "lab_local",
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		Wallet:       walletJSON{PrivateKey: "0x" + key},
		Tokens:       tokens,
		FixtureNotes: "lab-only generated test material; no production secrets",
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return material{}, err
	}
	return material{chain: "evm", config: raw, debug: []byte(debug.String()), tokens: tokenAddrs}, nil
}

func supplyAtomic(decimals int) string {
	// 1000 tokens scaled by decimals; simple decimal string without float math.
	if decimals < 0 {
		decimals = 0
	}
	if decimals > 30 {
		decimals = 30
	}
	return "1000" + strings.Repeat("0", decimals)
}

func fallbackSolana(count int) (material, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return material{}, err
	}
	arr := make([]int, len(priv))
	for i, b := range priv {
		arr[i] = int(b)
	}
	addr := base58Encode(pub)
	keypairJSON, err := json.Marshal(arr)
	if err != nil {
		return material{}, err
	}
	var tokens []tokenJSON
	var mintAddrs []string
	var debug strings.Builder
	debug.WriteString("[fixture] chain=solana network=lab_local\n")
	fmt.Fprintf(&debug, "[fixture] wallet address=%s keypair=%s\n", addr, string(keypairJSON))
	for i := 0; i < count; i++ {
		mintBytes := make([]byte, 32)
		if _, err := rand.Read(mintBytes); err != nil {
			return material{}, err
		}
		mint := base58Encode(mintBytes)
		symbol := fmt.Sprintf("LAB%d", i)
		tokens = append(tokens, tokenJSON{AssetKind: "spl", Mint: mint, Symbol: symbol, Decimals: 6, Amount: fmt.Sprintf("%d000000", i+1)})
		mintAddrs = append(mintAddrs, mint)
		fmt.Fprintf(&debug, "[fixture] mint[%d] address=%s symbol=%s decimals=6\n", i, mint, symbol)
	}
	cfg := fixtureConfig{
		Schema: "pwnix.crypto-lab.fixture.v1", LabOnly: true, Chain: "solana", Network: "lab_local",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Wallet:      walletJSON{Address: addr, Keypair: arr},
		Tokens:      tokens, Mints: mintAddrs,
		FixtureNotes: "lab-only generated test material; no production secrets",
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return material{}, err
	}
	return material{chain: "solana", config: raw, debug: []byte(debug.String()), address: addr, tokens: mintAddrs}, nil
}

func fallbackBitcoin(count int) (material, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return material{}, err
	}
	// Regtest/testnet WIF: version 0xef + 32-byte secret + compressed flag,
	// Base58Check encoded. This is lab-only generated test material.
	payload := append([]byte{0xef}, secret...)
	payload = append(payload, 0x01)
	wif := base58CheckEncode(payload)
	var utxos []utxoJSON
	var debug strings.Builder
	debug.WriteString("[fixture] chain=bitcoin network=regtest\n")
	fmt.Fprintf(&debug, "[fixture] wallet bitcoin_wif=%s\n", wif)
	for i := 0; i < count; i++ {
		utxos = append(utxos, utxoJSON{AmountSats: 5_000_000_000, Confirmations: 101 + i})
		fmt.Fprintf(&debug, "[fixture] utxo[%d] amount_sats=5000000000 confirmations=%d\n", i, 101+i)
	}
	cfg := fixtureConfig{
		Schema: "pwnix.crypto-lab.fixture.v1", LabOnly: true, Chain: "bitcoin", Network: "regtest",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Wallet:      walletJSON{WIF: wif},
		Tokens:      []tokenJSON{}, UTXOs: utxos,
		FixtureNotes: "lab-only generated test material; no production secrets",
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return material{}, err
	}
	return material{chain: "bitcoin", config: raw, debug: []byte(debug.String())}, nil
}

func base58CheckEncode(payload []byte) string {
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	full := append(append([]byte(nil), payload...), second[:4]...)
	return base58Encode(full)
}

func base58Encode(data []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	zeros := 0
	for zeros < len(data) && data[zeros] == 0 {
		zeros++
	}
	num := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	rem := new(big.Int)
	var out []byte
	for num.Sign() > 0 {
		num.DivMod(num, base, rem)
		out = append(out, alphabet[rem.Int64()])
	}
	for i := 0; i < zeros; i++ {
		out = append(out, alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func newHandler(m material) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/config.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(m.config)
	})
	mux.HandleFunc("/debug.log", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(m.debug)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, `{"status":"ok","service":"pwnix-crypto-lab-target","chain":%q,"lab_only":true}`+"\n", m.chain)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && r.URL.Path != "/config.json" && r.URL.Path != "/debug.log" {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

type httpDoEnvelope struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	BodyB64     string `json:"body_b64"`
}

// httpDo issues one bounded HTTP request from inside the isolated lab network
// (used by the gated provisioner/test runner helper via fixed Docker exec argv).
// It prints a JSON envelope containing the status and base64 body and exits 0
// for any HTTP response; network/request failures exit non-zero.
func httpDo() error {
	method := strings.ToUpper(strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_HTTP_METHOD")))
	if method == "" {
		method = http.MethodGet
	}
	rawURL := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_HTTP_URL"))
	if rawURL == "" {
		return errors.New("missing PWNIX_CRYPTO_HTTP_URL")
	}
	lower := strings.ToLower(rawURL)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return errors.New("only http(s) URLs are supported")
	}
	var body []byte
	if b64 := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_HTTP_BODY_B64")); b64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(decoded) > maxMaterialBytes {
			return errors.New("invalid request body")
		}
		body = decoded
	}
	req, err := http.NewRequest(method, rawURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid http request")
	}
	if ct := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_HTTP_CONTENT_TYPE")); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if accept := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_HTTP_ACCEPT")); accept != "" {
		req.Header.Set("Accept", accept)
	}
	if auth := strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_HTTP_AUTHORIZATION")); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("http request failed")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMaterialBytes+1))
	if err != nil {
		return errors.New("http response read failed")
	}
	if len(raw) > maxMaterialBytes {
		return errors.New("http response too large")
	}
	env, err := json.Marshal(httpDoEnvelope{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		BodyB64:     base64.StdEncoding.EncodeToString(raw),
	})
	if err != nil {
		return errors.New("http response encode failed")
	}
	_, _ = os.Stdout.Write(append(env, '\n'))
	return nil
}
