// Package evm implements the EVM wallet inspection adapter (native + ERC20
// balances, bounded Transfer log discovery and address derivation).
package evm

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	defaultMaxCalls    = 200
	maxInspectionCalls = 1000
	evmLabChainID      = 31337
	evmMainnetChainID  = 1
	keyFormatEVM       = "evm_private_key"
)

// Config configures the EVM inspection adapter. RPC is an explicitly
// configured endpoint URL (lab/test fixtures or operator configuration);
// EndpointProvider/HTTPClient allow the RPC factory and transport to be
// injected (M11 Tor later). RPCClient may be injected directly in tests.
type Config struct {
	RPC              string
	ChainID          int64
	MainnetEnabled   bool
	TokenAllowlist   []string
	AllowanceSpender string
	HTTPClient       *http.Client
	EndpointProvider cryptoproof.EndpointProvider
	RPCClient        cryptoproof.JSONRPC
	// Additive Task 7 verifier RPC configuration (distinct endpoint for
	// independent_rpc mode; absent on lab_local falls back to shared_node).
	VerifierEndpointProvider cryptoproof.EndpointProvider
	VerifierRPC              string
	VerifierRPCClient        cryptoproof.JSONRPC
	// MainnetEnabledFunc optionally supplies the per-engagement runtime mainnet
	// enablement (for example from the engagement crypto proof config) instead
	// of the static process default MainnetEnabled.
	MainnetEnabledFunc func(ctx context.Context, engagementID string) bool
	Timeout            time.Duration
	MaxCalls           int
	Now                func() time.Time
}

// Adapter implements impactproof.ChainAdapter for EVM chains.
type Adapter struct {
	cfg       Config
	endpoints cryptoproof.EndpointProvider
}

var _ impactproof.Inspector = (*Adapter)(nil)
var _ impactproof.ChainAdapter = (*Adapter)(nil)
var _ impactproof.TransactionVerifier = (*Adapter)(nil)

// New validates the configuration and returns an EVM adapter. No default
// public RPC or mainnet endpoint is ever supplied.
func New(cfg Config) (*Adapter, error) {
	if cfg.RPCClient == nil && cfg.EndpointProvider == nil && cfg.RPC == "" {
		return nil, fmt.Errorf("evm: %w: rpc endpoint is required", cryptoproof.ErrRPCNotConfigured)
	}
	if cfg.ChainID < 0 {
		return nil, fmt.Errorf("evm: chain_id must be non-negative")
	}
	if cfg.AllowanceSpender != "" {
		if _, err := normalizeAddress(cfg.AllowanceSpender); err != nil {
			return nil, fmt.Errorf("evm: invalid allowance spender: %w", err)
		}
	}
	var endpoints cryptoproof.EndpointProvider
	if cfg.EndpointProvider != nil {
		endpoints = cfg.EndpointProvider
	} else if cfg.RPC != "" {
		chainID := ""
		if cfg.ChainID > 0 {
			chainID = strconv.FormatInt(cfg.ChainID, 10)
		}
		endpoints = cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{
			URL:     cfg.RPC,
			ChainID: chainID,
			Ref:     "config",
		}}
	}
	return &Adapter{cfg: cfg, endpoints: endpoints}, nil
}

func (a *Adapter) Chain() impactproof.Chain { return impactproof.ChainEVM }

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
		return 0, fmt.Errorf("evm: max_calls must be non-negative")
	}
	if maxCalls > maxInspectionCalls {
		return 0, fmt.Errorf("evm: max_calls %d exceeds maximum %d", maxCalls, maxInspectionCalls)
	}
	return maxCalls, nil
}

func (a *Adapter) openRPC(ctx context.Context, req impactproof.InspectRequest) (cryptoproof.JSONRPC, func(), error) {
	if a.cfg.RPCClient != nil {
		return a.cfg.RPCClient, func() {}, nil
	}
	factory := &cryptoproof.Factory{Endpoints: a.endpoints, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
	rpc, err := factory.Client(cryptoproof.WithEngagementID(ctx, req.EngagementID), impactproof.ChainEVM, req.Network, cryptoproof.EndpointExecution)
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
