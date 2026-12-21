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

// NetworkAddressValidator is an optional ChainAdapter capability for adapters
// whose address rules depend on the requested network/engagement context (for
// example Bitcoin network prefixes). Callers prefer this over the static
// ValidateAddress method when implemented.
type NetworkAddressValidator interface {
	ValidateAddressForNetwork(ctx context.Context, network Network, address string) error
}

// NetworkKeyDeriver is an optional ChainAdapter capability for deriving an
// address using the requested network/engagement context.
type NetworkKeyDeriver interface {
	DeriveAddressForNetwork(ctx context.Context, network Network, material KeyMaterial) (string, error)
}

// --- Task 7 sweep/sign/broadcast/receipt/verifier contracts (additive) ---

var (
	// ErrTxConflict is returned on double-spend, changed signed bytes or a
	// conflicting tx hash. No broadcast occurs on conflict.
	ErrTxConflict = errors.New("impactproof: crypto_tx_conflict")
	// ErrIntentMismatch is returned when a plan/intent/signed payload does
	// not match the canonical intent or approved destination/asset/amount.
	ErrIntentMismatch = errors.New("impactproof: crypto_intent_mismatch")
	// ErrFeeCapExceeded is returned when a fee policy or actual fee exceeds a
	// configured cap.
	ErrFeeCapExceeded = errors.New("impactproof: crypto_fee_cap_exceeded")
	// ErrNonceConflict is returned when an EVM nonce or chain nonce slot is
	// already active for another transfer.
	ErrNonceConflict = errors.New("impactproof: crypto_nonce_conflict")
	// ErrSimulationFailed is returned when chain simulation fails; adapters
	// normally record a per-asset skip instead of aborting the whole sweep.
	ErrSimulationFailed = errors.New("impactproof: crypto_simulation_failed")
	// ErrVerifierRequired is returned when no independent verifier mode is
	// available for the requested network.
	ErrVerifierRequired = errors.New("impactproof: crypto_verifier_required")
	// ErrReceiptNotFound is returned when the chain has no receipt yet.
	ErrReceiptNotFound = errors.New("impactproof: receipt_not_found")
	// ErrBlockhashExpired is returned when a Solana recent blockhash is no
	// longer valid; the same intent may be re-signed as a new attempt.
	ErrBlockhashExpired = errors.New("impactproof: blockhash_expired")
	// ErrDryRun is returned when a dry-run/sign-only payload is broadcast.
	ErrDryRun = errors.New("impactproof: dry_run")
	// ErrDryRunBroadcast aliases ErrDryRun for callers using the longer name.
	ErrDryRunBroadcast = ErrDryRun
	// ErrArbitraryCall is returned when a decoder sees any call other than a
	// native transfer, fungible-token transfer, Solana ATA create/close or
	// Bitcoin UTXO spend.
	ErrArbitraryCall = errors.New("impactproof: arbitrary_call_rejected")
)

// Transfer status constants match domain.AssetTransferStatus values. They are
// untyped strings so comparisons against TransferState.Status remain direct.
const (
	TransferPlanned   = "planned"
	TransferSigned    = "signed"
	TransferBroadcast = "broadcast"
	TransferConfirmed = "confirmed"
	TransferFailed    = "failed"
	TransferSkipped   = "skipped"
	TransferReverted  = "reverted"
)

// Verification mode constants match domain.TxVerificationMode values.
const (
	VerificationModeIndependentRPC = "independent_rpc"
	VerificationModeSharedNode     = "shared_node"
	VerificationModeDecodeOnly     = "decode_only"
)

// FeePolicy is the chain-agnostic fee cap and reserve policy bound into the
// canonical transfer intent. MaxFeeAtomic and MaxPriorityFeeAtomic are per
// gas-unit (EVM) or per-signature (Solana) caps; MaxTotalFeeAtomic bounds the
// sum across the plan; MaxFeePercent defaults to 10 when zero; MaxSatPerVbyte
// defaults to 50 when zero. No USD conversion is used.
type FeePolicy struct {
	MaxFeeAtomic         string `json:"max_fee_atomic,omitempty"`
	MaxPriorityFeeAtomic string `json:"max_priority_fee_atomic,omitempty"`
	MaxTotalFeeAtomic    string `json:"max_total_fee_atomic,omitempty"`
	MaxFeePercent        int    `json:"max_fee_percent"`
	MaxSatPerVbyte       int    `json:"max_sat_per_vbyte"`
	ReserveAtomic        string `json:"reserve_atomic,omitempty"`
}

// AssetAmount is one transferable asset in a canonical transfer intent.
type AssetAmount struct {
	AssetKind    AssetKind `json:"asset_kind"`
	AssetID      string    `json:"asset_id"`
	AmountAtomic string    `json:"amount_atomic"`
	Decimals     int       `json:"decimals"`
}

// PlanItem is one planned asset sweep entry (including truthful skips).
type PlanItem struct {
	AssetKind           AssetKind `json:"asset_kind"`
	AssetID             string    `json:"asset_id"`
	Symbol              string    `json:"symbol,omitempty"`
	Decimals            int       `json:"decimals"`
	AmountAtomic        string    `json:"amount_atomic"`
	BalanceBeforeAtomic string    `json:"balance_before_atomic"`
	Transferable        bool      `json:"transferable"`
	SkipReason          string    `json:"skip_reason,omitempty"`
}

// TransferIntent is the canonical hash-bound transfer intent. Approvals bind
// IntentHash; transient nonce/blockhash values are not part of the intent.
type TransferIntent struct {
	EngagementID        string        `json:"engagement_id"`
	ProofRunID          string        `json:"proof_run_id"`
	Chain               Chain         `json:"chain"`
	Network             Network       `json:"network"`
	FromAddress         string        `json:"from_address"`
	ToAddress           string        `json:"to_address"`
	Assets              []AssetAmount `json:"assets"`
	NativeReserveAtomic string        `json:"native_reserve_atomic"`
	FeePolicy           FeePolicy     `json:"fee_policy"`
	TokenScopeHash      string        `json:"token_scope_hash"`
	CreatedAt           time.Time     `json:"created_at"`
}

// PlanRequest is the Executor.Plan input.
type PlanRequest struct {
	EngagementID   string         `json:"engagement_id"`
	ProofRunID     string         `json:"proof_run_id"`
	Chain          Chain          `json:"chain"`
	Network        Network        `json:"network"`
	From           string         `json:"from"`
	To             string         `json:"to"`
	Snapshot       WalletSnapshot `json:"snapshot"`
	FeePolicy      FeePolicy      `json:"fee_policy"`
	TokenAllowlist []string       `json:"token_allowlist,omitempty"`
	DryRun         bool           `json:"dry_run"`
}

// SweepRequest is the chain-adapter PlanSweep input.
type SweepRequest struct {
	PlanID       string         `json:"plan_id"`
	Intent       TransferIntent `json:"intent"`
	Snapshot     WalletSnapshot `json:"snapshot"`
	Destination  string         `json:"destination"`
	FeePolicy    FeePolicy      `json:"fee_policy"`
	MaxTransfers int            `json:"max_transfers"`
	DryRun       bool           `json:"dry_run"`
}

// SweepPlan is the persisted chain-agnostic plan returned by PlanSweep and
// Executor.Plan.
type SweepPlan struct {
	ID          string     `json:"id"`
	ProofRunID  string     `json:"proof_run_id"`
	Chain       Chain      `json:"chain"`
	Network     Network    `json:"network"`
	FromAddress string     `json:"from_address"`
	ToAddress   string     `json:"to_address"`
	Items       []PlanItem `json:"items"`
	IntentHash  string     `json:"intent_hash"`
	PlanHash    string     `json:"plan_hash"`
	FeePolicy   FeePolicy  `json:"fee_policy"`
	DryRun      bool       `json:"dry_run"`
}

// SignedTransaction carries signed raw transaction bytes and never private
// key material.
type SignedTransaction struct {
	Raw              []byte `json:"raw"`
	Hash             string `json:"hash"`
	NonceOrBlockhash string `json:"nonce_or_blockhash"`
	FeeAtomic        string `json:"fee_atomic"`
	IntentHash       string `json:"intent_hash"`
}

// TxHash is a chain transaction hash/signature/txid.
type TxHash string

// TxReceipt is a validated on-chain receipt. Status is "success" or
// "reverted"; adapters reject missing block number/hash/status/confirmations.
type TxReceipt struct {
	TxHash            TxHash `json:"tx_hash"`
	BlockNumber       int64  `json:"block_number"`
	BlockHash         string `json:"block_hash"`
	Confirmations     int    `json:"confirmations"`
	Status            string `json:"status"`
	FeeAtomic         string `json:"fee_atomic,omitempty"`
	RawResponseSHA256 string `json:"raw_response_sha256"`
}

// TransferState is the Executor-visible per-asset transfer state.
type TransferState struct {
	TransferID          string `json:"transfer_id"`
	Status              string `json:"status"`
	TxHash              string `json:"tx_hash"`
	RawSignedArtifactID string `json:"raw_signed_artifact_id"`
	Confirmations       int    `json:"confirmations"`
	SkipReason          string `json:"skip_reason,omitempty"`
}

// VerificationResult is the Executor.Verify result for a proof run.
type VerificationResult struct {
	ProofRunID string `json:"proof_run_id"`
	TransferID string `json:"transfer_id"`
	Status     string `json:"status"`
	Mode       string `json:"mode"`
	Reason     string `json:"reason,omitempty"`
	Verified   bool   `json:"verified"`
}

// Sweeper is the state-changing half of the chain adapter contract.
type Sweeper interface {
	PlanSweep(context.Context, SweepRequest) (SweepPlan, error)
	Sign(context.Context, SweepPlan, KeyMaterial) (SignedTransaction, error)
	Broadcast(context.Context, SignedTransaction) (TxHash, error)
	Receipt(context.Context, TxHash) (TxReceipt, error)
}

// ChainAdapter is the complete V5 chain adapter contract.
type ChainAdapter interface {
	Inspector
	Sweeper
}

// DecodedTransaction is the independent local decode of a signed raw
// transaction, used by signing validation and the verifier.
type DecodedTransaction struct {
	Chain            Chain     `json:"chain"`
	Hash             string    `json:"hash"`
	From             string    `json:"from"`
	To               string    `json:"to"`
	Destination      string    `json:"destination"`
	AssetKind        AssetKind `json:"asset_kind"`
	AssetID          string    `json:"asset_id"`
	AmountAtomic     string    `json:"amount_atomic"`
	FeeAtomic        string    `json:"fee_atomic,omitempty"`
	NonceOrBlockhash string    `json:"nonce_or_blockhash,omitempty"`
	Method           string    `json:"method"`
}

// VerifyTransactionRequest asks the adapter to fetch the tx receipt and
// before/after balance observations from its verifier RPC (or the shared lab
// node only when labelled shared_node).
type VerifyTransactionRequest struct {
	EngagementID string    `json:"engagement_id"`
	Chain        Chain     `json:"chain"`
	Network      Network   `json:"network"`
	FromAddress  string    `json:"from_address"`
	ToAddress    string    `json:"to_address"`
	AssetKind    AssetKind `json:"asset_kind"`
	AssetID      string    `json:"asset_id"`
	AmountAtomic string    `json:"amount_atomic"`
	TxHash       string    `json:"tx_hash"`
	Raw          []byte    `json:"-"`
}

// BalanceObservation is a post-tx balance read from the verifier RPC.
type BalanceObservation struct {
	Address       string    `json:"address"`
	AssetKind     AssetKind `json:"asset_kind"`
	AssetID       string    `json:"asset_id"`
	BalanceAtomic string    `json:"balance_atomic"`
}

// OnChainVerification is the verifier RPC's receipt and after-balance view.
type OnChainVerification struct {
	Receipt           TxReceipt            `json:"receipt"`
	AfterBalances     []BalanceObservation `json:"after_balances"`
	RawResponseSHA256 string               `json:"raw_response_sha256"`
}

// TransactionVerifier is implemented additively by chain adapters that can
// independently decode signed raw transactions and fetch on-chain evidence
// through a verifier RPC. The verifier mode is one of the verification mode
// constants above.
type TransactionVerifier interface {
	DecodeRawTransaction(ctx context.Context, network Network, raw []byte) (DecodedTransaction, error)
	VerifyTransaction(ctx context.Context, req VerifyTransactionRequest) (OnChainVerification, error)
	VerifierMode(ctx context.Context, network Network) string
}

// Validate checks a TxReceipt's schema, rejecting zero/default fabricated
// receipts (block 0, missing block hash/status/fee/confirmations, bad digest).
func (r TxReceipt) Validate() error {
	if strings.TrimSpace(string(r.TxHash)) == "" || len(r.TxHash) > 256 {
		return fmt.Errorf("impactproof: receipt tx_hash is required")
	}
	if r.BlockNumber <= 0 {
		return fmt.Errorf("impactproof: receipt block_number must be positive")
	}
	if strings.TrimSpace(r.BlockHash) == "" || r.BlockHash != strings.TrimSpace(r.BlockHash) || len(r.BlockHash) > 256 {
		return fmt.Errorf("impactproof: receipt block_hash is required")
	}
	for _, c := range r.BlockHash {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("impactproof: receipt block_hash contains control characters")
		}
	}
	if r.Status != "success" && r.Status != "reverted" {
		return fmt.Errorf("impactproof: receipt status must be success or reverted, got %q", r.Status)
	}
	if r.Confirmations <= 0 {
		return fmt.Errorf("impactproof: receipt confirmations must be positive")
	}
	if r.FeeAtomic != "" {
		if err := validateAtomic("receipt fee_atomic", r.FeeAtomic, false); err != nil {
			return err
		}
	}
	if !sha256RefPattern.MatchString(r.RawResponseSHA256) {
		return fmt.Errorf("impactproof: receipt raw_response_sha256 must be sha256:<64 lowercase hex>")
	}
	return nil
}

// Validate checks intent invariants and canonical atomic amounts.
func (ti TransferIntent) Validate() error {
	if strings.TrimSpace(ti.EngagementID) == "" || len(ti.EngagementID) > 128 {
		return fmt.Errorf("impactproof: intent engagement_id is required")
	}
	if strings.TrimSpace(ti.ProofRunID) == "" || len(ti.ProofRunID) > 128 {
		return fmt.Errorf("impactproof: intent proof_run_id is required")
	}
	if err := ti.Chain.Validate(); err != nil {
		return err
	}
	if err := ti.Network.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(ti.FromAddress) == "" || len(ti.FromAddress) > 256 {
		return fmt.Errorf("impactproof: intent from_address is required")
	}
	if strings.TrimSpace(ti.ToAddress) == "" || len(ti.ToAddress) > 256 {
		return fmt.Errorf("impactproof: intent to_address is required")
	}
	if len(ti.Assets) > 1024 {
		return fmt.Errorf("impactproof: intent assets exceed maximum length")
	}
	for i, asset := range ti.Assets {
		if err := asset.Validate(); err != nil {
			return fmt.Errorf("impactproof: intent asset %d: %w", i, err)
		}
	}
	if err := validateAtomic("intent native_reserve_atomic", ti.NativeReserveAtomic, false); err != nil {
		return err
	}
	if _, err := NormalizeFeePolicy(ti.FeePolicy); err != nil {
		return err
	}
	if ti.TokenScopeHash != "" && !sha256RefPattern.MatchString(ti.TokenScopeHash) {
		return fmt.Errorf("impactproof: intent token_scope_hash must be sha256:<64 lowercase hex>")
	}
	if ti.CreatedAt.IsZero() {
		return fmt.Errorf("impactproof: intent created_at is required")
	}
	if _, offset := ti.CreatedAt.Zone(); offset != 0 {
		return fmt.Errorf("impactproof: intent created_at must be UTC")
	}
	return nil
}

// Validate checks one asset amount.
func (a AssetAmount) Validate() error {
	if err := a.AssetKind.Validate(); err != nil {
		return err
	}
	if a.AssetKind != AssetNative && a.AssetKind != AssetBTCUTXO && strings.TrimSpace(a.AssetID) == "" {
		return fmt.Errorf("impactproof: asset amount %s requires asset_id", a.AssetKind)
	}
	if len(a.AssetID) > 256 {
		return fmt.Errorf("impactproof: asset_id exceeds maximum length")
	}
	if err := validateAtomic("asset amount_atomic", a.AmountAtomic, true); err != nil {
		return err
	}
	if err := validateDecimals("asset decimals", a.Decimals); err != nil {
		return err
	}
	return nil
}

// adapterContext carries engagement/network context into adapter Broadcast
// and Receipt calls whose method signatures only carry the signed tx/hash.
type adapterContextKey struct{}

// AdapterContext is non-secret routing context for adapter sweep calls.
type AdapterContext struct {
	EngagementID string
	Chain        Chain
	Network      Network
}

// WithAdapterContext attaches non-secret routing context.
func WithAdapterContext(ctx context.Context, ac AdapterContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, adapterContextKey{}, ac)
}

// AdapterContextFromContext extracts the routing context when present.
func AdapterContextFromContext(ctx context.Context) (AdapterContext, bool) {
	if ctx == nil {
		return AdapterContext{}, false
	}
	ac, ok := ctx.Value(adapterContextKey{}).(AdapterContext)
	return ac, ok
}
