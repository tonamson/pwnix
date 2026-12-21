package impactproof

import (
	"context"
	"regexp"
	"strings"

	"pwnix/internal/domain"
)

// V5 Task 10 neutral metric hooks, coverage sink contract and evidence
// payloads. U6 later supplies the real metrics registry; V5 only emits neutral
// low-cardinality labels (status/chain/network/format/asset kind/class/kind/
// reason/capability). Labels must never contain keys, addresses or raw target
// evidence values.

// Metrics is the neutral metrics sink used by engine jobs and crypto services.
type Metrics interface {
	CryptoProofRun(status, chain, network string)
	CryptoFinding(format, chain string)
	CryptoSweep(status, assetKind string)
	EvidenceCapture(class, kind string)
	MainnetBlocked(reason string)
	VerifierFailure()
	CapabilitySkip(capability string)
}

// NopMetrics is the default no-op Metrics implementation.
type NopMetrics struct{}

func (NopMetrics) CryptoProofRun(string, string, string) {}
func (NopMetrics) CryptoFinding(string, string)          {}
func (NopMetrics) CryptoSweep(string, string)            {}
func (NopMetrics) EvidenceCapture(string, string)        {}
func (NopMetrics) MainnetBlocked(string)                 {}
func (NopMetrics) VerifierFailure()                      {}
func (NopMetrics) CapabilitySkip(string)                 {}

// Goal constants for the two V3 impact goals whose execution semantics are
// owned by V5. The strings match the V3 impact ladder values exactly.
const (
	ImpactGoalSecretPrivateKeyFlagExfil   = "secret_private_key_flag_exfil"
	ImpactGoalCryptoWalletCompromiseSweep = "crypto_wallet_compromise_sweep"
)

// Additive aliases for crypto proof run statuses so callers that use the
// impactproof vocabulary (including plan snippets) do not need a second
// status enum. The canonical definition lives in internal/domain.
const (
	ProofRequested       domain.CryptoProofStatus = domain.ProofRequested
	ProofDiscovering     domain.CryptoProofStatus = domain.ProofDiscovering
	ProofPlanned         domain.CryptoProofStatus = domain.ProofPlanned
	ProofPreviewed       domain.CryptoProofStatus = domain.ProofPreviewed
	ProofApprovalPending domain.CryptoProofStatus = domain.ProofApprovalPending
	ProofApproved        domain.CryptoProofStatus = domain.ProofApproved
	ProofExecuting       domain.CryptoProofStatus = domain.ProofExecuting
	ProofBroadcast       domain.CryptoProofStatus = domain.ProofBroadcast
	ProofVerified        domain.CryptoProofStatus = domain.ProofVerified
	ProofFailed          domain.CryptoProofStatus = domain.ProofFailed
	ProofBlocked         domain.CryptoProofStatus = domain.ProofBlocked
	ProofSkipped         domain.CryptoProofStatus = domain.ProofSkipped
	ProofWaived          domain.CryptoProofStatus = domain.ProofWaived
)

// CoverageSink receives verifier-backed crypto impact goal updates. V5 never
// marks coverage verified from discovery alone; only trusted verifier/proof
// results may set verified or not_vulnerable.
type CoverageSink interface {
	RecordKeyEvidence(ctx context.Context, in KeyEvidence) error
	RecordSweepEvidence(ctx context.Context, in SweepEvidence) error
	RecordSkip(ctx context.Context, in SkipEvidence) error
}

// KeyEvidence describes validated key/seed/keystore/flag evidence for the
// secret_private_key_flag_exfil impact goal. Address is never used as a metric
// label; evidence references are capture/custody/artifact IDs, not raw values.
type KeyEvidence struct {
	EngagementID   string   `json:"engagement_id"`
	RunID          string   `json:"run_id,omitempty"`
	NodeID         string   `json:"node_id,omitempty"`
	ProofRunID     string   `json:"proof_run_id,omitempty"`
	CaptureID      string   `json:"capture_id,omitempty"`
	CaptureIDs     []string `json:"capture_ids,omitempty"`
	FindingID      string   `json:"finding_id,omitempty"`
	FindingIDs     []string `json:"finding_ids,omitempty"`
	EvidenceRefs   []string `json:"evidence_refs,omitempty"`
	Format         string   `json:"format,omitempty"`
	Chain          string   `json:"chain,omitempty"`
	Network        string   `json:"network,omitempty"`
	Address        string   `json:"address,omitempty"`
	Goal           string   `json:"goal,omitempty"`
	Status         string   `json:"status,omitempty"`
	Verified       bool     `json:"verified,omitempty"`
	VerifierStatus string   `json:"verifier_status,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// SweepEvidence describes all-token sweep verification (or truthful
// non-success) for the crypto_wallet_compromise_sweep impact goal.
type SweepEvidence struct {
	EngagementID   string   `json:"engagement_id"`
	RunID          string   `json:"run_id,omitempty"`
	NodeID         string   `json:"node_id,omitempty"`
	ProofRunID     string   `json:"proof_run_id,omitempty"`
	Goal           string   `json:"goal,omitempty"`
	Chain          string   `json:"chain,omitempty"`
	Network        string   `json:"network,omitempty"`
	AssetKind      string   `json:"asset_kind,omitempty"`
	Status         string   `json:"status,omitempty"`
	Verified       bool     `json:"verified,omitempty"`
	VerifierStatus string   `json:"verifier_status,omitempty"`
	ZeroBalance    bool     `json:"zero_balance,omitempty"`
	CaptureID      string   `json:"capture_id,omitempty"`
	CaptureIDs     []string `json:"capture_ids,omitempty"`
	TransferIDs    []string `json:"transfer_ids,omitempty"`
	TxHashes       []string `json:"tx_hashes,omitempty"`
	EvidenceRefs   []string `json:"evidence_refs,omitempty"`
	FindingIDs     []string `json:"finding_ids,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// SkipEvidence describes a truthful capability/unsupported skip for a crypto
// impact goal. Reason must be an exact V3 skip enum or one of the fixed
// allowlisted capability_unavailable:<code> / skipped:<code> values; free-form
// text is rejected so raw target values cannot leak into coverage metadata or
// audit events.
type SkipEvidence struct {
	EngagementID string   `json:"engagement_id"`
	RunID        string   `json:"run_id,omitempty"`
	NodeID       string   `json:"node_id,omitempty"`
	ProofRunID   string   `json:"proof_run_id,omitempty"`
	Goal         string   `json:"goal,omitempty"`
	Chain        string   `json:"chain,omitempty"`
	Network      string   `json:"network,omitempty"`
	Capability   string   `json:"capability,omitempty"`
	Reason       string   `json:"reason"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	FindingIDs   []string `json:"finding_ids,omitempty"`
}

// Fixed allowlisted skip codes. Unknown/free-form suffixes are rejected by
// NormalizeSkipReason so injected key/address text can never be persisted.
var cryptoCapabilitySkipCodes = map[string]struct{}{
	"anvil_image_unavailable":            {},
	"bitcoind_image_unavailable":         {},
	"capability_skip":                    {},
	"chain_unsupported":                  {},
	"cleanup_failed":                     {},
	"crypto_lab_disabled":                {},
	"crypto_service_unavailable":         {},
	"dind_unavailable":                   {},
	"estimatesmartfee":                   {},
	"fixture_image_unavailable":          {},
	"frida_unavailable":                  {},
	"hardhat_image_unavailable":          {},
	"image_unpinned":                     {},
	"image_unverified":                   {},
	"independent_rpc_unavailable":        {},
	"mainnet_disabled":                   {},
	"password_ref_provider_unavailable":  {},
	"provider_license_unverified":        {},
	"rea_provider_unavailable":           {},
	"rent_exempt_query_failed":           {},
	"rpc_capability_not_reported":        {},
	"rpc_not_configured":                 {},
	"scanner_unavailable":                {},
	"signer_unavailable":                 {},
	"solana_validator_image_unavailable": {},
	"token_enum_unavailable":             {},
	"unknown":                            {},
	"verifier_tool_image_unavailable":    {},
	"verifier_unavailable":               {},
	"wallet_dat_parser_unavailable":      {},
}

var cryptoUnsupportedSkipCodes = map[string]struct{}{
	"chain_unsupported":               {},
	"dust":                            {},
	"insufficient_funds":              {},
	"invalid_token_address":           {},
	"keystore_not_applicable":         {},
	"log_scan_truncated":              {},
	"mint_not_found":                  {},
	"no_observed_tech":                {},
	"non_bitcoin_asset":               {},
	"not_applicable_chain":            {},
	"rent_required":                   {},
	"token2022_unsupported":           {},
	"token_account_frozen":            {},
	"token_account_missing":           {},
	"token_account_state_unsupported": {},
	"token_account_uninitialized":     {},
	"token_program_unsupported":       {},
	"transfer_simulation_failed":      {},
	"unsupported_token_standard":      {},
	"wallet_dat_parser_unavailable":   {},
	"zero_balance":                    {},
}

var safeSkipCodePattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// NormalizeSkipReason validates a skip reason against the fixed crypto/V3
// allowlist and returns the V3 coverage skip enum plus a safe detail string.
// Free-form text, raw keys/addresses and unknown codes are rejected.
func NormalizeSkipReason(raw string) (v3Enum string, safeDetail string, ok bool) {
	r := strings.ToLower(strings.TrimSpace(raw))
	if r == "" || len(r) > 128 {
		return "", "", false
	}
	switch r {
	case "out_of_scope":
		return string(domain.SkipOutOfScope), r, true
	case "policy_denied":
		return string(domain.SkipPolicyDenied), r, true
	case "cap_blocked":
		return string(domain.SkipCapBlocked), r, true
	case "capability_unavailable":
		return string(domain.SkipCapabilityUnavailable), r, true
	case "owner_waived":
		return string(domain.SkipOwnerWaived), r, true
	}
	const capPrefix = "capability_unavailable:"
	const skippedPrefix = "skipped:"
	if strings.HasPrefix(r, capPrefix) {
		code := strings.TrimPrefix(r, capPrefix)
		if !safeSkipCodePattern.MatchString(code) {
			return "", "", false
		}
		if _, exists := cryptoCapabilitySkipCodes[code]; !exists {
			return "", "", false
		}
		return string(domain.SkipCapabilityUnavailable), capPrefix + code, true
	}
	if strings.HasPrefix(r, skippedPrefix) {
		code := strings.TrimPrefix(r, skippedPrefix)
		if !safeSkipCodePattern.MatchString(code) {
			return "", "", false
		}
		if _, exists := cryptoUnsupportedSkipCodes[code]; !exists {
			return "", "", false
		}
		return string(domain.SkipCapabilityUnavailable), skippedPrefix + code, true
	}
	return "", "", false
}

var unsafeMetricLabelPattern = regexp.MustCompile(`(?i)(0x[0-9a-f]{40,}|[0-9a-f]{64,}|[1-9A-HJ-NP-Za-km-z]{40,})`)

// SafeMetricLabel bounds a metric label and strips anything resembling a
// private key, wallet address, tx hash or raw secret token. Metric labels are
// always low-cardinality enums or short reasons.
func SafeMetricLabel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "unknown"
	}
	value = unsafeMetricLabelPattern.ReplaceAllString(value, "[redacted]")
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 128 {
			break
		}
	}
	out := b.String()
	if out == "" {
		return "unknown"
	}
	return out
}
