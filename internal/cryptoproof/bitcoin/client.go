// Package bitcoin implements the Bitcoin wallet inspection adapter (UTXO sum,
// chain verification, fee estimate and WIF/address validation).
package bitcoin

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	defaultMaxCalls    = 200
	maxInspectionCalls = 1000
	keyFormatWIF       = "bitcoin_wif"
)

// Config configures the Bitcoin inspection adapter. ExpectedChain is one of
// regtest, test/testnet3/testnet4 or main. Network is optional and, when set,
// selects the effective network used by ValidateAddress/DeriveAddress;
// otherwise it is derived from ExpectedChain (default lab_local/regtest).
// BasicAuth injects HTTP Basic credentials for bitcoind RPC; credentials are
// sent only in the Authorization header (use HTTPS for non-lab networks) and
// never in URLs, snapshots or errors.
type Config struct {
	RPC              string
	ExpectedChain    string
	Network          impactproof.Network
	MainnetEnabled   bool
	BasicAuth        cryptoproof.BasicAuthFunc
	HTTPClient       *http.Client
	EndpointProvider cryptoproof.EndpointProvider
	RPCClient        cryptoproof.JSONRPC
	// Additive Task 7 verifier RPC and fee-rate configuration.
	VerifierEndpointProvider cryptoproof.EndpointProvider
	VerifierRPC              string
	VerifierRPCClient        cryptoproof.JSONRPC
	FeeRateSatPerVB          string
	// MainnetEnabledFunc optionally supplies per-engagement runtime mainnet
	// enablement instead of the static process default.
	MainnetEnabledFunc func(ctx context.Context, engagementID string) bool
	Timeout            time.Duration
	MaxCalls           int
	Now                func() time.Time
}

// Adapter implements impactproof.ChainAdapter for Bitcoin.
type Adapter struct {
	cfg       Config
	endpoints cryptoproof.EndpointProvider
	network   impactproof.Network
}

var _ impactproof.Inspector = (*Adapter)(nil)
var _ impactproof.ChainAdapter = (*Adapter)(nil)
var _ impactproof.TransactionVerifier = (*Adapter)(nil)

func New(cfg Config) (*Adapter, error) {
	if cfg.RPCClient == nil && cfg.EndpointProvider == nil && cfg.RPC == "" {
		return nil, fmt.Errorf("bitcoin: %w: rpc endpoint is required", cryptoproof.ErrRPCNotConfigured)
	}
	if cfg.Network != "" && !cfg.Network.Valid() {
		return nil, fmt.Errorf("bitcoin: unknown configured network %q", cfg.Network)
	}
	effective := cfg.Network
	if cfg.ExpectedChain != "" {
		normalized := normalizeBitcoinChain(cfg.ExpectedChain)
		if normalized == "" {
			return nil, fmt.Errorf("bitcoin: unknown expected chain %q", cfg.ExpectedChain)
		}
		chainNetwork := networkForBitcoinChain(normalized)
		if effective != "" && effective != chainNetwork {
			return nil, fmt.Errorf("bitcoin: configured network %s does not match expected chain %q", effective, cfg.ExpectedChain)
		}
		if effective == "" {
			effective = chainNetwork
		}
	}
	if effective == "" {
		effective = impactproof.NetworkLabLocal
	}
	cfg.ExpectedChain = strings.TrimSpace(cfg.ExpectedChain)
	var endpoints cryptoproof.EndpointProvider
	if cfg.EndpointProvider != nil {
		endpoints = cfg.EndpointProvider
	} else if cfg.RPC != "" {
		endpoints = cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{
			URL:           cfg.RPC,
			ExpectedChain: cfg.ExpectedChain,
			Ref:           "config",
		}}
	}
	return &Adapter{cfg: cfg, endpoints: endpoints, network: effective}, nil
}

func normalizeBitcoinChain(chain string) string {
	switch strings.ToLower(strings.TrimSpace(chain)) {
	case "regtest":
		return "regtest"
	case "test", "testnet", "testnet3", "testnet4":
		return "test"
	case "main", "mainnet":
		return "main"
	default:
		return ""
	}
}

func networkForBitcoinChain(normalized string) impactproof.Network {
	switch normalized {
	case "regtest":
		return impactproof.NetworkLabLocal
	case "test":
		return impactproof.NetworkTestnet
	case "main":
		return impactproof.NetworkMainnet
	default:
		return ""
	}
}

func (a *Adapter) Chain() impactproof.Chain { return impactproof.ChainBitcoin }

func (a *Adapter) Networks() []impactproof.Network {
	return []impactproof.Network{
		impactproof.NetworkLabLocal,
		impactproof.NetworkTestnet,
		impactproof.NetworkMainnet,
	}
}

func (a *Adapter) nowUTC() time.Time {
	if a != nil && a.cfg.Now != nil {
		return a.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *Adapter) resolveMaxCalls(requested int) (int, error) {
	maxCalls := requested
	if maxCalls == 0 && a != nil && a.cfg.MaxCalls > 0 {
		maxCalls = a.cfg.MaxCalls
	}
	if maxCalls == 0 {
		maxCalls = defaultMaxCalls
	}
	if maxCalls < 0 {
		return 0, fmt.Errorf("bitcoin: max_calls must be non-negative")
	}
	if maxCalls > maxInspectionCalls {
		return 0, fmt.Errorf("bitcoin: max_calls %d exceeds maximum %d", maxCalls, maxInspectionCalls)
	}
	return maxCalls, nil
}

func (a *Adapter) openRPC(ctx context.Context, req impactproof.InspectRequest) (cryptoproof.JSONRPC, func(), error) {
	if a.cfg.RPCClient != nil {
		return a.cfg.RPCClient, func() {}, nil
	}
	factory := &cryptoproof.Factory{Endpoints: a.endpoints, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now, BasicAuth: a.cfg.BasicAuth}
	rpc, err := factory.Client(cryptoproof.WithEngagementID(ctx, req.EngagementID), impactproof.ChainBitcoin, req.Network, cryptoproof.EndpointExecution)
	if err != nil {
		return nil, nil, err
	}
	return rpc, func() { _ = rpc.Close() }, nil
}

func (a *Adapter) endpointRef(rpc cryptoproof.JSONRPC) string {
	ref := cryptoproof.EndpointRef(rpc)
	if ref == "" {
		ref = "configured"
	}
	return ref
}

func btcEngagementIDFromContext(ctx context.Context) string {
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

// expectedChainForNetwork resolves the expected chain for the requested
// network. With an EndpointProvider configured, the per-engagement endpoint's
// expected_chain_id (Endpoint.ExpectedChain or ChainID) is authoritative and
// missing/mismatched configuration fails closed before any RPC call.
func (a *Adapter) expectedChainForNetwork(ctx context.Context, engagementID string, network impactproof.Network) (string, error) {
	if a == nil {
		return "", fmt.Errorf("bitcoin: adapter is not configured")
	}
	var expected string
	switch network {
	case impactproof.NetworkLabLocal:
		expected = "regtest"
	case impactproof.NetworkTestnet:
		expected = "test"
	case impactproof.NetworkMainnet:
		if !a.mainnetEnabled(ctx, engagementID) {
			return "", fmt.Errorf("bitcoin: mainnet is disabled by default; explicit enablement required")
		}
		expected = "main"
	default:
		return "", fmt.Errorf("bitcoin: unknown network %q", network)
	}
	if a.cfg.Network != "" && a.cfg.Network != network {
		return "", fmt.Errorf("bitcoin: configured network %s does not match requested network %s", a.cfg.Network, network)
	}
	if a.cfg.ExpectedChain != "" {
		normalized := normalizeBitcoinChain(a.cfg.ExpectedChain)
		if normalized == "" || normalized != expected {
			return "", fmt.Errorf("bitcoin: configured expected chain %q does not match requested network %s", a.cfg.ExpectedChain, network)
		}
	}
	if a.cfg.EndpointProvider != nil {
		ep, err := cryptoproof.ResolveProviderEndpoint(ctx, a.cfg.EndpointProvider, engagementID, impactproof.ChainBitcoin, network, cryptoproof.EndpointExecution)
		if err != nil {
			return "", err
		}
		raw := strings.TrimSpace(ep.ExpectedChain)
		if raw == "" {
			raw = strings.TrimSpace(ep.ChainID)
		}
		if raw == "" {
			return "", fmt.Errorf("bitcoin: %s endpoint expected_chain_id is not configured", network)
		}
		normalized := normalizeBitcoinChain(raw)
		if normalized == "" {
			return "", fmt.Errorf("bitcoin: endpoint expected_chain_id is invalid")
		}
		if normalized != expected {
			return "", fmt.Errorf("bitcoin: endpoint expected chain %q does not match requested network %s", raw, network)
		}
		return normalized, nil
	}
	return expected, nil
}
