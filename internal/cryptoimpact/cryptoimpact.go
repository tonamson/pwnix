// Package cryptoimpact is the V5 crypto impact compatibility and integration
// entry point. The canonical V5 implementation remains in internal/impactproof
// (proof state machine, approvals, safety caps, sweep/execute/verify),
// internal/cryptoproof (EVM/Solana/Bitcoin adapters, RPC factory, signing),
// internal/cryptotools (tool registry) and internal/evidence (sealed target
// evidence, custody and audit). This package only exposes shared vocabularies
// and validation helpers so callers can use one V5 import without creating a
// duplicate engine, table or registry.
package cryptoimpact

import (
	"fmt"
	"sort"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

// Canonical V5 service and contract aliases (no duplicate implementation).
type (
	Service          = impactproof.Service
	Executor         = impactproof.Executor
	Chain            = impactproof.Chain
	Network          = impactproof.Network
	AssetKind        = impactproof.AssetKind
	Capability       = impactproof.Capability
	CapabilitySkip   = impactproof.CapabilitySkip
	InspectRequest   = impactproof.InspectRequest
	WalletSnapshot   = impactproof.WalletSnapshot
	TokenBalance     = impactproof.TokenBalance
	FeePolicy        = impactproof.FeePolicy
	PlanRequest      = impactproof.PlanRequest
	SweepPlan        = impactproof.SweepPlan
	Inspector        = impactproof.Inspector
	ChainAdapter     = impactproof.ChainAdapter
	RPCFactory       = cryptoproof.Factory
	EndpointProvider = cryptoproof.EndpointProvider
	Endpoint         = cryptoproof.Endpoint
	EndpointKind     = cryptoproof.EndpointKind
)

// Canonical V5 vocabularies.
const (
	ChainEVM     = impactproof.ChainEVM
	ChainSolana  = impactproof.ChainSolana
	ChainBitcoin = impactproof.ChainBitcoin

	NetworkLabLocal = impactproof.NetworkLabLocal
	NetworkTestnet  = impactproof.NetworkTestnet
	NetworkMainnet  = impactproof.NetworkMainnet

	AssetNative  = impactproof.AssetNative
	AssetERC20   = impactproof.AssetERC20
	AssetSPL     = impactproof.AssetSPL
	AssetBTCUTXO = impactproof.AssetBTCUTXO

	EndpointExecution = cryptoproof.EndpointExecution
	EndpointVerifier  = cryptoproof.EndpointVerifier
)

// SupportedChains returns the closed V5 chain vocabulary.
func SupportedChains() []Chain {
	return []Chain{ChainEVM, ChainSolana, ChainBitcoin}
}

// SupportedNetworks returns the closed V5 network vocabulary.
func SupportedNetworks() []Network {
	return []Network{NetworkLabLocal, NetworkTestnet, NetworkMainnet}
}

// DefaultNetwork is the V5 safe default. Live mainnet is never enabled by
// default and still requires operator-enabled configuration, a verified lab
// proof, bound destination and two-key approvals.
func DefaultNetwork() Network {
	return NetworkLabLocal
}

// MainnetEnabledByDefault reports the hard V5 safety default.
func MainnetEnabledByDefault() bool {
	return false
}

// ValidateChainNetwork validates a chain/network pair without enabling any
// network or supplying a default RPC endpoint.
func ValidateChainNetwork(chain Chain, network Network) error {
	if err := chain.Validate(); err != nil {
		return err
	}
	if err := network.Validate(); err != nil {
		return err
	}
	return nil
}

// ValidateCapabilities validates truthful capability rows and returns a sorted
// copy. A non-available capability must carry an exact reason; free-form or
// missing reasons fail closed.
func ValidateCapabilities(rows []Capability) ([]Capability, error) {
	out := make([]Capability, 0, len(rows))
	for i, row := range rows {
		if err := row.Validate(); err != nil {
			return nil, fmt.Errorf("cryptoimpact: capability %d: %w", i, err)
		}
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ValidateSkipReason applies the canonical fixed vocabulary for truthfully
// skipped crypto capabilities/assets. Free-form text is rejected.
func ValidateSkipReason(raw string) (string, string, bool) {
	return impactproof.NormalizeSkipReason(raw)
}

// ValidateInspectRequest validates a bounded wallet-inspection request.
func ValidateInspectRequest(req InspectRequest) error {
	return req.Validate()
}

// ValidateWalletSnapshot validates a wallet snapshot, including truthful
// skipped-asset reasons and non-secret RPC references.
func ValidateWalletSnapshot(snapshot WalletSnapshot) error {
	return snapshot.Validate()
}

// ValidatePlanRequest validates the public plan input fields that do not need
// a chain adapter (executor Plan performs the full adapter/nonce checks).
func ValidatePlanRequest(req PlanRequest) error {
	if err := ValidateChainNetwork(req.Chain, req.Network); err != nil {
		return err
	}
	if req.Snapshot.Chain != "" && req.Snapshot.Chain != req.Chain {
		return fmt.Errorf("cryptoimpact: snapshot chain %q does not match request chain %q", req.Snapshot.Chain, req.Chain)
	}
	if req.Snapshot.Network != "" && req.Snapshot.Network != req.Network {
		return fmt.Errorf("cryptoimpact: snapshot network %q does not match request network %q", req.Snapshot.Network, req.Network)
	}
	if err := ValidateWalletSnapshot(req.Snapshot); err != nil {
		return err
	}
	if _, err := impactproof.NormalizeFeePolicy(req.FeePolicy); err != nil {
		return err
	}
	return nil
}
