// Package solana implements the Solana wallet inspection adapter (native SOL
// and SPL token accounts with truthful Token-2022/frozen skips).
package solana

import (
	"context"
	"errors"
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
	keyFormatSolana    = "solana_keypair"
)

// Config configures the Solana inspection adapter. ExpectedGenesis is
// required for every network: there is no default genesis or public RPC.
type Config struct {
	RPC              string
	ExpectedGenesis  string
	MainnetEnabled   bool
	TokenAllowlist   []string
	HTTPClient       *http.Client
	EndpointProvider cryptoproof.EndpointProvider
	RPCClient        cryptoproof.JSONRPC
	// Additive Task 7 verifier RPC configuration.
	VerifierEndpointProvider cryptoproof.EndpointProvider
	VerifierRPC              string
	VerifierRPCClient        cryptoproof.JSONRPC
	// MainnetEnabledFunc optionally supplies per-engagement runtime mainnet
	// enablement instead of the static process default.
	MainnetEnabledFunc func(ctx context.Context, engagementID string) bool
	Timeout            time.Duration
	MaxCalls           int
	Now                func() time.Time
}

// Adapter implements impactproof.ChainAdapter for Solana.
type Adapter struct {
	cfg       Config
	endpoints cryptoproof.EndpointProvider
}

var _ impactproof.Inspector = (*Adapter)(nil)
var _ impactproof.ChainAdapter = (*Adapter)(nil)
var _ impactproof.TransactionVerifier = (*Adapter)(nil)

func New(cfg Config) (*Adapter, error) {
	cfg.ExpectedGenesis = strings.TrimSpace(cfg.ExpectedGenesis)
	if cfg.ExpectedGenesis == "" && cfg.EndpointProvider == nil {
		return nil, fmt.Errorf("solana: expected genesis hash is required")
	}
	if cfg.RPCClient == nil && cfg.EndpointProvider == nil && cfg.RPC == "" {
		return nil, fmt.Errorf("solana: %w: rpc endpoint is required", cryptoproof.ErrRPCNotConfigured)
	}
	var endpoints cryptoproof.EndpointProvider
	if cfg.EndpointProvider != nil {
		endpoints = cfg.EndpointProvider
	} else if cfg.RPC != "" {
		endpoints = cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{
			URL:         cfg.RPC,
			GenesisHash: cfg.ExpectedGenesis,
			Ref:         "config",
		}}
	}
	return &Adapter{cfg: cfg, endpoints: endpoints}, nil
}

func (a *Adapter) Chain() impactproof.Chain { return impactproof.ChainSolana }

func (a *Adapter) Networks() []impactproof.Network {
	return []impactproof.Network{
		impactproof.NetworkLabLocal,
		impactproof.NetworkTestnet,
		impactproof.NetworkMainnet,
	}
}

func solanaEngagementIDFromContext(ctx context.Context) string {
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

// expectedGenesisFor resolves the expected Solana genesis hash for the
// requested network. When an EndpointProvider is configured it is authoritative
// and must carry a non-empty GenesisHash (or expected_chain_id via ChainID);
// missing configuration fails closed before any RPC call.
func (a *Adapter) expectedGenesisFor(ctx context.Context, engagementID string, network impactproof.Network) (string, error) {
	if a == nil {
		return "", errors.New("solana: adapter is not configured")
	}
	if a.cfg.EndpointProvider != nil {
		ep, err := cryptoproof.ResolveProviderEndpoint(ctx, a.cfg.EndpointProvider, engagementID, impactproof.ChainSolana, network, cryptoproof.EndpointExecution)
		if err != nil {
			return "", err
		}
		genesis := strings.TrimSpace(ep.GenesisHash)
		if genesis == "" {
			genesis = strings.TrimSpace(ep.ChainID)
		}
		if genesis == "" {
			return "", fmt.Errorf("solana: endpoint expected genesis hash is not configured for %s", network)
		}
		return genesis, nil
	}
	genesis := strings.TrimSpace(a.cfg.ExpectedGenesis)
	if genesis == "" {
		return "", fmt.Errorf("solana: expected genesis hash is required")
	}
	return genesis, nil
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
		return 0, fmt.Errorf("solana: max_calls must be non-negative")
	}
	if maxCalls > maxInspectionCalls {
		return 0, fmt.Errorf("solana: max_calls %d exceeds maximum %d", maxCalls, maxInspectionCalls)
	}
	return maxCalls, nil
}

func (a *Adapter) openRPC(ctx context.Context, req impactproof.InspectRequest) (cryptoproof.JSONRPC, func(), error) {
	if a.cfg.RPCClient != nil {
		return a.cfg.RPCClient, func() {}, nil
	}
	factory := &cryptoproof.Factory{Endpoints: a.endpoints, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
	rpc, err := factory.Client(cryptoproof.WithEngagementID(ctx, req.EngagementID), impactproof.ChainSolana, req.Network, cryptoproof.EndpointExecution)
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
