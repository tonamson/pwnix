// Package solana implements the Solana wallet inspection adapter (native SOL
// and SPL token accounts with truthful Token-2022/frozen skips).
package solana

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
	Timeout                  time.Duration
	MaxCalls                 int
	Now                      func() time.Time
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
	if cfg.ExpectedGenesis == "" {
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
