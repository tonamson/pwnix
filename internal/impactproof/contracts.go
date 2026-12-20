// Package impactproof owns the chain-agnostic crypto impact proof contracts.
// This file defines the Task 5 inspection half only: chain/network/asset
// vocabularies, wallet snapshot shapes, capability records and the Inspector
// interface. Task 7 adds Sweeper/ChainAdapter embedding Inspector without
// redefining these names.
package impactproof

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

var (
	// ErrChainUnsupported is returned when no adapter is registered for a
	// requested chain.
	ErrChainUnsupported = errors.New("impactproof: chain unsupported")
	// ErrInspectionIncomplete is returned when an RPC failure or call budget
	// exhaustion prevents a truthful complete wallet snapshot.
	ErrInspectionIncomplete = errors.New("impactproof: inspection_incomplete")
)

type Chain string

const (
	ChainEVM     Chain = "evm"
	ChainSolana  Chain = "solana"
	ChainBitcoin Chain = "bitcoin"
)

func (c Chain) Valid() bool {
	switch c {
	case ChainEVM, ChainSolana, ChainBitcoin:
		return true
	}
	return false
}

func (c Chain) Validate() error {
	if !c.Valid() {
		return fmt.Errorf("impactproof: unknown chain %q", c)
	}
	return nil
}

type Network string

const (
	NetworkLabLocal Network = "lab_local"
	NetworkTestnet  Network = "testnet"
	NetworkMainnet  Network = "mainnet"
)

func (n Network) Valid() bool {
	switch n {
	case NetworkLabLocal, NetworkTestnet, NetworkMainnet:
		return true
	}
	return false
}

func (n Network) Validate() error {
	if !n.Valid() {
		return fmt.Errorf("impactproof: unknown network %q", n)
	}
	return nil
}

type AssetKind string

const (
	AssetNative  AssetKind = "native"
	AssetERC20   AssetKind = "erc20"
	AssetSPL     AssetKind = "spl"
	AssetBTCUTXO AssetKind = "btc_utxo"
)

func (a AssetKind) Valid() bool {
	switch a {
	case AssetNative, AssetERC20, AssetSPL, AssetBTCUTXO:
		return true
	}
	return false
}

func (a AssetKind) Validate() error {
	if !a.Valid() {
		return fmt.Errorf("impactproof: unknown asset kind %q", a)
	}
	return nil
}

// TokenBalance is one fungible token holding discovered during inspection.
// BalanceAtomic, AllowanceAtomic (when present) and all amounts are base-10
// atomic integer strings; no floating point is permitted.
type TokenBalance struct {
	AssetKind       AssetKind `json:"asset_kind"`
	AssetID         string    `json:"asset_id"`
	Symbol          string    `json:"symbol"`
	Decimals        int       `json:"decimals"`
	BalanceAtomic   string    `json:"balance_atomic"`
	Owner           string    `json:"owner,omitempty"`
	AllowanceAtomic string    `json:"allowance_atomic,omitempty"`
}

var (
	atomicPattern     = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)
	maxUint256        = new(big.Int).Lsh(big.NewInt(1), 256)
	sha256RefPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	uintDecimalRegexp = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	feeRateRegexp     = regexp.MustCompile(`^(0|[1-9][0-9]{0,20})(\.[0-9]{1,18})?$`)
)

func validateAtomic(field, v string, required bool) error {
	if v == "" {
		if required {
			return fmt.Errorf("impactproof: %s is required", field)
		}
		return nil
	}
	if strings.HasPrefix(v, "-") {
		return fmt.Errorf("impactproof: %s must be a non-negative atomic integer", field)
	}
	if !atomicPattern.MatchString(v) {
		return fmt.Errorf("impactproof: %s must be a base-10 atomic integer", field)
	}
	n, ok := new(big.Int).SetString(v, 10)
	if !ok || n.Sign() < 0 || n.Cmp(maxUint256) >= 0 {
		return fmt.Errorf("impactproof: %s overflows uint256 atomic bounds", field)
	}
	return nil
}

func validateDecimals(field string, decimals int) error {
	if decimals < 0 || decimals > 36 {
		return fmt.Errorf("impactproof: %s must be between 0 and 36", field)
	}
	return nil
}

// Validate checks token balance invariants.
func (t TokenBalance) Validate() error {
	if err := t.AssetKind.Validate(); err != nil {
		return err
	}
	if t.AssetKind != AssetNative && strings.TrimSpace(t.AssetID) == "" {
		return fmt.Errorf("impactproof: token %s requires asset_id", t.AssetKind)
	}
	if len(t.AssetID) > 256 {
		return fmt.Errorf("impactproof: token asset_id exceeds maximum length")
	}
	if len(t.Symbol) > 64 {
		return fmt.Errorf("impactproof: token symbol exceeds maximum length")
	}
	if err := validateDecimals("token decimals", t.Decimals); err != nil {
		return err
	}
	if err := validateAtomic("token balance_atomic", t.BalanceAtomic, true); err != nil {
		return err
	}
	if len(t.Owner) > 256 {
		return fmt.Errorf("impactproof: token owner exceeds maximum length")
	}
	if err := validateAtomic("token allowance_atomic", t.AllowanceAtomic, false); err != nil {
		return err
	}
	return nil
}

func validateRPCRef(field, value string) error {
	if len(value) > 256 {
		return fmt.Errorf("impactproof: %s exceeds maximum length", field)
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return fmt.Errorf("impactproof: %s must be a non-secret reference, not a URL", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("impactproof: %s contains control characters", field)
		}
	}
	return nil
}

// Capability records a truthful chain/network capability status. Status is
// one of available, unavailable or skipped; non-available statuses must carry
// an exact reason.
type Capability struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

func (c Capability) Validate() error {
	if strings.TrimSpace(c.Name) == "" || len(c.Name) > 128 {
		return fmt.Errorf("impactproof: capability name is required and must be <= 128 bytes")
	}
	switch c.Status {
	case "available", "unavailable", "skipped":
	default:
		return fmt.Errorf("impactproof: unknown capability status %q", c.Status)
	}
	if len(c.Reason) > 512 {
		return fmt.Errorf("impactproof: capability reason exceeds maximum length")
	}
	if c.Status != "available" && strings.TrimSpace(c.Reason) == "" {
		return fmt.Errorf("impactproof: capability %s with status %s requires a reason", c.Name, c.Status)
	}
	return nil
}

// CapabilitySkip records a token/account/asset that could not be included in
// the snapshot, with an exact reason (for example
// "skipped:token2022_unsupported").
type CapabilitySkip struct {
	Capability string `json:"capability"`
	Reason     string `json:"reason"`
}

func (s CapabilitySkip) Validate() error {
	if strings.TrimSpace(s.Capability) == "" || len(s.Capability) > 128 {
		return fmt.Errorf("impactproof: capability skip name is required and must be <= 128 bytes")
	}
	if strings.TrimSpace(s.Reason) == "" || len(s.Reason) > 512 {
		return fmt.Errorf("impactproof: capability skip reason is required and must be <= 512 bytes")
	}
	return nil
}

// WalletSnapshot is a truthful, bounded inspection result. RPCRef is the
// non-secret endpoint reference, never a raw endpoint URL. RawResponseSHA256 is
// "sha256:" plus the hex digest of the canonical aggregated RPC responses.
// FeeRateSatPerVB is an optional Bitcoin fee estimate in sat/vB.
// RentExemptReserveAtomic is an optional Solana token-account rent-exempt
// reserve minimum in lamports (from getMinimumBalanceForRentExemption(165));
// sweep planning must preserve it when closing/creating token accounts.
type WalletSnapshot struct {
	Chain                   Chain            `json:"chain"`
	Network                 Network          `json:"network"`
	Address                 string           `json:"address"`
	NativeAtomic            string           `json:"native_atomic"`
	Tokens                  []TokenBalance   `json:"tokens"`
	Skipped                 []CapabilitySkip `json:"skipped,omitempty"`
	BlockHeight             string           `json:"block_height"`
	CapturedAt              time.Time        `json:"captured_at"`
	RawResponseSHA256       string           `json:"raw_response_sha256"`
	RPCRef                  string           `json:"rpc_ref,omitempty"`
	FeeRateSatPerVB         string           `json:"fee_rate_sat_per_vb,omitempty"`
	RentExemptReserveAtomic string           `json:"rent_exempt_reserve_atomic,omitempty"`
}

func (s WalletSnapshot) Validate() error {
	if err := s.Chain.Validate(); err != nil {
		return err
	}
	if err := s.Network.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(s.Address) == "" || len(s.Address) > 256 {
		return fmt.Errorf("impactproof: snapshot address is required and must be <= 256 bytes")
	}
	if err := validateAtomic("snapshot native_atomic", s.NativeAtomic, true); err != nil {
		return err
	}
	for i, token := range s.Tokens {
		if err := token.Validate(); err != nil {
			return fmt.Errorf("impactproof: snapshot token %d: %w", i, err)
		}
	}
	for i, skip := range s.Skipped {
		if err := skip.Validate(); err != nil {
			return fmt.Errorf("impactproof: snapshot skip %d: %w", i, err)
		}
	}
	if !uintDecimalRegexp.MatchString(s.BlockHeight) {
		return fmt.Errorf("impactproof: snapshot block_height must be a base-10 non-negative integer")
	}
	if s.CapturedAt.IsZero() {
		return fmt.Errorf("impactproof: snapshot captured_at is required")
	}
	if _, offset := s.CapturedAt.Zone(); offset != 0 {
		return fmt.Errorf("impactproof: snapshot captured_at must be UTC")
	}
	if !sha256RefPattern.MatchString(s.RawResponseSHA256) {
		return fmt.Errorf("impactproof: snapshot raw_response_sha256 must be sha256:<64 lowercase hex>")
	}
	if err := validateRPCRef("snapshot rpc_ref", s.RPCRef); err != nil {
		return err
	}
	if s.FeeRateSatPerVB != "" && !feeRateRegexp.MatchString(s.FeeRateSatPerVB) {
		return fmt.Errorf("impactproof: snapshot fee_rate_sat_per_vb must be a non-negative decimal string")
	}
	if err := validateAtomic("snapshot rent_exempt_reserve_atomic", s.RentExemptReserveAtomic, false); err != nil {
		return err
	}
	return nil
}

// InspectRequest is the bounded wallet inspection input. FromBlock/ToBlock are
// inclusive EVM log-scan bounds (0 means adapter default); MaxCalls bounds the
// number of JSON-RPC calls; Deadline bounds wall-clock time. RPCRef is an
// optional caller-requested endpoint reference hint; the resolved endpoint ref
// is always recorded in the returned snapshot.
type InspectRequest struct {
	EngagementID   string    `json:"engagement_id"`
	Address        string    `json:"address"`
	Chain          Chain     `json:"chain"`
	Network        Network   `json:"network"`
	TokenAllowlist []string  `json:"token_allowlist,omitempty"`
	FromBlock      int64     `json:"from_block,omitempty"`
	ToBlock        int64     `json:"to_block,omitempty"`
	MaxCalls       int       `json:"max_calls,omitempty"`
	Deadline       time.Time `json:"deadline,omitempty"`
	RPCRef         string    `json:"rpc_ref,omitempty"`
}

func (r InspectRequest) Validate() error {
	if err := r.Chain.Validate(); err != nil {
		return err
	}
	if err := r.Network.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(r.Address) == "" || len(r.Address) > 256 {
		return fmt.Errorf("impactproof: inspect address is required and must be <= 256 bytes")
	}
	if len(r.TokenAllowlist) > 1024 {
		return fmt.Errorf("impactproof: inspect token allowlist exceeds maximum length")
	}
	for _, token := range r.TokenAllowlist {
		if strings.TrimSpace(token) == "" || len(token) > 256 {
			return fmt.Errorf("impactproof: inspect token allowlist entries must be non-empty and <= 256 bytes")
		}
	}
	if r.FromBlock < 0 || r.ToBlock < 0 {
		return fmt.Errorf("impactproof: inspect block bounds must be non-negative")
	}
	if r.FromBlock > 0 && r.ToBlock > 0 && r.FromBlock > r.ToBlock {
		return fmt.Errorf("impactproof: inspect from_block must not exceed to_block")
	}
	if r.MaxCalls < 0 {
		return fmt.Errorf("impactproof: inspect max_calls must be non-negative")
	}
	if err := validateRPCRef("inspect rpc_ref", r.RPCRef); err != nil {
		return err
	}
	return nil
}

// KeyMaterial carries caller-supplied key material for address derivation.
// It is never persisted in snapshots or errors. Callers should call Zero after
// use.
type KeyMaterial struct {
	Format string `json:"format"`
	Bytes  []byte `json:"-"`
}

// Zero wipes the underlying key bytes.
func (k *KeyMaterial) Zero() {
	for i := range k.Bytes {
		k.Bytes[i] = 0
	}
}

// Inspector is the inspection half of the V5 chain adapter contract.
// Task 7's ChainAdapter embeds this interface and adds sweep/sign/broadcast.
type Inspector interface {
	Chain() Chain
	Networks() []Network
	ValidateAddress(string) error
	DeriveAddress(KeyMaterial) (string, error)
	Inspect(context.Context, InspectRequest) (WalletSnapshot, error)
	Capabilities() []Capability
}
