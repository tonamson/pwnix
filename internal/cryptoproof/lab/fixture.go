package lab

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"pwnix/internal/impactproof"
)

// FixtureOptions configures the generated lab fixture target.
type FixtureOptions struct {
	ID         string
	Chain      impactproof.Chain
	TokenCount int
	UTXOCount  int
}

// FixtureTarget exposes /config.json and /debug.log with generated, non-
// production test keys/seeds and token/UTXO descriptors.
type FixtureTarget struct {
	URL        string
	ArtifactID string

	chain    impactproof.Chain
	material fixtureMaterial
}

type fixtureWalletJSON struct {
	PrivateKey string `json:"private_key,omitempty"`
	Address    string `json:"address,omitempty"`
	Keypair    []int  `json:"keypair,omitempty"`
	WIF        string `json:"wif,omitempty"`
}

type fixtureTokenJSON struct {
	AssetKind    string `json:"asset_kind"`
	Address      string `json:"address"`
	Symbol       string `json:"symbol"`
	Decimals     int    `json:"decimals"`
	SupplyAtomic string `json:"supply_atomic,omitempty"`
	AmountAtomic string `json:"amount_atomic,omitempty"`
}

type fixtureUTXOJSON struct {
	Address       string `json:"address,omitempty"`
	AmountSats    int64  `json:"amount_sats"`
	Confirmations int    `json:"confirmations"`
}

type fixtureConfigJSON struct {
	Schema       string             `json:"schema"`
	LabOnly      bool               `json:"lab_only"`
	Chain        string             `json:"chain"`
	Network      string             `json:"network"`
	GeneratedAt  string             `json:"generated_at"`
	Wallet       fixtureWalletJSON  `json:"wallet"`
	Tokens       []fixtureTokenJSON `json:"tokens"`
	UTXOs        []fixtureUTXOJSON  `json:"utxos,omitempty"`
	FixtureNotes string             `json:"fixture_notes,omitempty"`
}

type materialToken struct {
	AssetKind    impactproof.AssetKind
	Address      string
	Symbol       string
	Decimals     int
	AmountAtomic string
	KeyMaterial  []byte
}

type fixtureMaterial struct {
	chain           impactproof.Chain
	configJSON      []byte
	debugLog        []byte
	walletAddress   string
	walletKeyFormat string
	walletKeyBytes  []byte
	tokens          []materialToken
	utxoCount       int
}

// NewFixtureTarget generates fresh lab-only test material for chain and
// returns a handler target. No Docker or external network is used.
func NewFixtureTarget(opts FixtureOptions) (*FixtureTarget, error) {
	if !opts.Chain.Valid() {
		return nil, fmt.Errorf("lab fixture: unknown chain %q", opts.Chain)
	}
	var spec LabSpec
	switch opts.Chain {
	case impactproof.ChainEVM:
		spec = EVMSpec(opts.TokenCount)
	case impactproof.ChainSolana:
		spec = SolanaSpec(opts.TokenCount)
	case impactproof.ChainBitcoin:
		utxos := opts.UTXOCount
		if utxos <= 0 {
			utxos = 3
		}
		spec = BitcoinSpec(utxos)
	default:
		return nil, fmt.Errorf("lab fixture: unsupported chain %q", opts.Chain)
	}
	mat, err := generateFixtureMaterial(spec)
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(opts.ID)
	if id == "" {
		suffix, err := randomHexBytes(6)
		if err != nil {
			return nil, err
		}
		id = string(opts.Chain) + "-" + suffix
	}
	return &FixtureTarget{
		ArtifactID: "lab-fixture-" + id,
		chain:      opts.Chain,
		material:   mat,
	}, nil
}

// Handler returns the HTTP handler serving /config.json, /debug.log and
// /healthz. It never includes production secrets.
func (f *FixtureTarget) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if f == nil {
			http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/config.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(f.material.configJSON)
		case "/debug.log":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(f.material.debugLog)
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"status":"ok","service":"pwnix-crypto-lab-target","chain":%q,"lab_only":true}`+"\n", string(f.chain))
		default:
			http.NotFound(w, r)
		}
	})
}

func (f *FixtureTarget) ConfigJSON() []byte {
	if f == nil {
		return nil
	}
	return append([]byte(nil), f.material.configJSON...)
}

func (f *FixtureTarget) DebugLog() []byte {
	if f == nil {
		return nil
	}
	return append([]byte(nil), f.material.debugLog...)
}

func (f *FixtureTarget) Chain() impactproof.Chain {
	if f == nil {
		return ""
	}
	return f.chain
}

func (f *FixtureTarget) WalletAddress() string {
	if f == nil {
		return ""
	}
	return f.material.walletAddress
}

func (f *FixtureTarget) TokenAddresses() []string {
	if f == nil {
		return nil
	}
	out := make([]string, 0, len(f.material.tokens))
	for _, tok := range f.material.tokens {
		out = append(out, tok.Address)
	}
	return out
}

func generateFixtureMaterial(spec LabSpec) (fixtureMaterial, error) {
	switch spec.Chain {
	case impactproof.ChainEVM:
		return generateEVMFixtureMaterial(spec)
	case impactproof.ChainSolana:
		return generateSolanaFixtureMaterial(spec)
	case impactproof.ChainBitcoin:
		return generateBitcoinFixtureMaterial(spec)
	default:
		return fixtureMaterial{}, fmt.Errorf("lab: unsupported fixture chain %q", spec.Chain)
	}
}

func fixtureGeneratedAt() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func encodeFixtureConfig(chain impactproof.Chain, wallet fixtureWalletJSON, tokens []fixtureTokenJSON, utxos []fixtureUTXOJSON) ([]byte, error) {
	if tokens == nil {
		tokens = []fixtureTokenJSON{}
	}
	doc := fixtureConfigJSON{
		Schema:       "pwnix.crypto-lab.fixture.v1",
		LabOnly:      true,
		Chain:        string(chain),
		Network:      string(impactproof.NetworkLabLocal),
		GeneratedAt:  fixtureGeneratedAt(),
		Wallet:       wallet,
		Tokens:       tokens,
		UTXOs:        utxos,
		FixtureNotes: "lab-only generated test material; no production secrets",
	}
	return json.Marshal(doc)
}
