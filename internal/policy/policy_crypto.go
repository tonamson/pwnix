package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// V5 crypto impact proof policy pack, caps and step-up defaults (spec §10.2).
// All atomic amount/fee values are base-10 integer strings in the chain's
// native atomic unit; there is no USD conversion or floating point math.

const (
	cryptoChainEVM     = "evm"
	cryptoChainSolana  = "solana"
	cryptoChainBitcoin = "bitcoin"
	cryptoNetworkLab   = "lab_local"
	cryptoNetworkTest  = "testnet"
	cryptoNetworkMain  = "mainnet"
)

// ErrCryptoMainnetDisabled is returned when mainnet is disabled by default or
// its positive operator amount/fee caps are not configured.
var ErrCryptoMainnetDisabled = errors.New("policy: crypto mainnet disabled")

// CryptoFeeCap is one chain/network fee cap entry. Empty optional values mean
// the field is not capped (for example Solana optional priority fee cap).
type CryptoFeeCap struct {
	MaxFeeAtomic         string `json:"max_fee_atomic,omitempty"`
	MaxPriorityFeeAtomic string `json:"max_priority_fee_atomic,omitempty"`
	MaxTotalFeeAtomic    string `json:"max_total_fee_atomic,omitempty"`
	MaxFeePercent        int    `json:"max_fee_percent"`
	MaxSatPerVbyte       int    `json:"max_sat_per_vbyte"`
}

// CryptoCaps is the effective crypto impact proof cap set for an engagement.
// AmountCaps is keyed by network then chain (lab_local|testnet|mainnet ->
// evm|solana|bitcoin). FeeCaps is keyed by chain then network.
type CryptoCaps struct {
	MaxProofRunsPerDay  int                                `json:"max_proof_runs_per_day"`
	MaxFindingsPerProof int                                `json:"max_findings_per_proof"`
	MaxPlansPerDay      int                                `json:"max_plans_per_day"`
	MaxTransfersPerPlan int                                `json:"max_transfers_per_plan"`
	MaxRPCCallsPerRun   int                                `json:"max_rpc_calls_per_run"`
	MaxRunMinutes       int                                `json:"max_run_minutes"`
	MaxCaptureBytes     int64                              `json:"max_capture_bytes"`
	MaxRunEvidenceBytes int64                              `json:"max_run_evidence_bytes"`
	MaxDestinations     int                                `json:"max_destinations_per_engagement"`
	MaxChains           int                                `json:"max_chains"`
	AmountCaps          map[string]map[string]string       `json:"amount_caps"`
	FeeCaps             map[string]map[string]CryptoFeeCap `json:"fee_caps"`
}

// CryptoFeePolicy is the neutral fee policy subset checked against crypto fee
// caps (matches impactproof.FeePolicy without an import cycle).
type CryptoFeePolicy struct {
	MaxFeeAtomic         string `json:"max_fee_atomic,omitempty"`
	MaxPriorityFeeAtomic string `json:"max_priority_fee_atomic,omitempty"`
	MaxTotalFeeAtomic    string `json:"max_total_fee_atomic,omitempty"`
	MaxFeePercent        int    `json:"max_fee_percent"`
	MaxSatPerVbyte       int    `json:"max_sat_per_vbyte"`
}

// CryptoCapEvaluation carries the bounded counters, time and amount/fee values
// evaluated by EvaluateCryptoCaps before approval request, consume and execute.
type CryptoCapEvaluation struct {
	Caps                      CryptoCaps
	EngagementID              string
	ProofRunID                string
	Chain                     string
	Network                   string
	MainnetEnabled            bool
	Now                       time.Time
	ProofCreatedAt            time.Time
	ProofRunsToday            int
	FindingsForProof          int
	PlansToday                int
	TransfersForPlan          int
	RPCCallsForRun            int
	CaptureBytes              int64
	RunEvidenceBytes          int64
	DestinationsForEngagement int
	ChainsForRun              int
	NativeSweptAtomic         string
	TotalFeeAtomic            string
	FeePolicy                 CryptoFeePolicy
}

// CryptoCapExceededError reports an atomic/byte cap violation and matches
// ErrCapExceeded via errors.Is.
type CryptoCapExceededError struct {
	Metric string
	Limit  string
	Value  string
}

func (e *CryptoCapExceededError) Error() string {
	return fmt.Sprintf("crypto cap exceeded for %s: limit %s, value %s", e.Metric, e.Limit, e.Value)
}

func (e *CryptoCapExceededError) Unwrap() error { return ErrCapExceeded }

// DefaultStepUpClasses appends crypto_transfer to the existing binding
// default step-up classes without changing the existing values or order.
func DefaultStepUpClasses() []string {
	base := domain.DefaultStepUpClasses()
	return append(base, ApprovalClassCryptoTransfer)
}

// ValidPack reports whether pack is a known policy tool pack (includes V5
// crypto).
func ValidPack(pack string) bool {
	switch pack {
	case "apt", PackCVEResearch, PackCVEKnowledgeBase, PackWebMVP, PackReconExt,
		PackAPTInternal, PackWebPhase2, PackCuratedData, PackCloud, PackPhase3,
		PackMobile, PackDesktop, PackV4Platform, PackGameIAP, PackCrypto,
		PackCollection, PackExfiltration, PackDefenseImpairment,
		PackAttackValidation, PackImpact, PackInitialAccess, PackAPTCampaign,
		PackIdentity, PackKubernetes, PackEndpoint, PackCoverage, PackPartnerOps,
		PackAutonomousAPT:
		return true
	}
	return false
}

// IsCryptoApprovalClass reports whether class is one of the V5 crypto classes.
func IsCryptoApprovalClass(class string) bool {
	return class == ApprovalClassCryptoDiscovery || class == ApprovalClassCryptoTransfer
}

const (
	defaultCryptoProofRunsPerDay  = 20
	defaultCryptoFindingsPerProof = 200
	defaultCryptoPlansPerDay      = 50
	defaultCryptoTransfersPerPlan = 10
	defaultCryptoRPCCallsPerRun   = 1000
	defaultCryptoRunMinutes       = 30
	defaultCryptoCaptureBytes     = int64(8 << 20)
	defaultCryptoRunEvidenceBytes = int64(256 << 20)
	defaultCryptoDestinations     = 10
	defaultCryptoMaxChains        = 3
)

var cryptoAtomicPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)
var cryptoMaxAtomic = new(big.Int).Lsh(big.NewInt(1), 256)

// DefaultCryptoCaps returns the spec §10.2 defaults. Mainnet amount and fee
// caps are zero (disabled) until the operator configures positive caps and
// confirms mainnet enablement.
func DefaultCryptoCaps() CryptoCaps {
	tenPercent := func(s string) string {
		n, ok := new(big.Int).SetString(s, 10)
		if !ok {
			return "0"
		}
		return new(big.Int).Quo(n, big.NewInt(10)).String()
	}
	labEVMAmount := "100000000000000000000" // 100 ETH
	labSOLAmount := "1000000000000"         // 1000 SOL (9 decimals)
	labBTCAmount := "1000000000"            // 10 BTC (8 decimals)
	labEVMFee := "100000000000"             // 100 gwei per gas
	labEVMPriority := "10000000000"         // 10 gwei
	labEVMTotal := "100000000000000000"     // 0.1 ETH total
	labSOLFee := "5000"                     // lamports/signature
	labSOLTotal := "50000"                  // 10 transfers * 5000
	labBTCTotal := "100000000"              // 1 BTC absolute total

	return CryptoCaps{
		MaxProofRunsPerDay:  defaultCryptoProofRunsPerDay,
		MaxFindingsPerProof: defaultCryptoFindingsPerProof,
		MaxPlansPerDay:      defaultCryptoPlansPerDay,
		MaxTransfersPerPlan: defaultCryptoTransfersPerPlan,
		MaxRPCCallsPerRun:   defaultCryptoRPCCallsPerRun,
		MaxRunMinutes:       defaultCryptoRunMinutes,
		MaxCaptureBytes:     defaultCryptoCaptureBytes,
		MaxRunEvidenceBytes: defaultCryptoRunEvidenceBytes,
		MaxDestinations:     defaultCryptoDestinations,
		MaxChains:           defaultCryptoMaxChains,
		AmountCaps: map[string]map[string]string{
			cryptoNetworkLab: {
				cryptoChainEVM: labEVMAmount, cryptoChainSolana: labSOLAmount, cryptoChainBitcoin: labBTCAmount,
			},
			cryptoNetworkTest: {
				cryptoChainEVM: tenPercent(labEVMAmount), cryptoChainSolana: tenPercent(labSOLAmount), cryptoChainBitcoin: tenPercent(labBTCAmount),
			},
			cryptoNetworkMain: {
				cryptoChainEVM: "0", cryptoChainSolana: "0", cryptoChainBitcoin: "0",
			},
		},
		FeeCaps: map[string]map[string]CryptoFeeCap{
			cryptoChainEVM: {
				cryptoNetworkLab: {
					MaxFeeAtomic: labEVMFee, MaxPriorityFeeAtomic: labEVMPriority,
					MaxTotalFeeAtomic: labEVMTotal, MaxFeePercent: 10, MaxSatPerVbyte: 0,
				},
				cryptoNetworkTest: {
					MaxFeeAtomic: tenPercent(labEVMFee), MaxPriorityFeeAtomic: tenPercent(labEVMPriority),
					MaxTotalFeeAtomic: tenPercent(labEVMTotal), MaxFeePercent: 10, MaxSatPerVbyte: 0,
				},
				cryptoNetworkMain: {
					MaxFeeAtomic: "0", MaxPriorityFeeAtomic: "0",
					MaxTotalFeeAtomic: "0", MaxFeePercent: 10, MaxSatPerVbyte: 0,
				},
			},
			cryptoChainSolana: {
				cryptoNetworkLab: {
					MaxFeeAtomic: labSOLFee, MaxPriorityFeeAtomic: "",
					MaxTotalFeeAtomic: labSOLTotal, MaxFeePercent: 10, MaxSatPerVbyte: 0,
				},
				cryptoNetworkTest: {
					MaxFeeAtomic: tenPercent(labSOLFee), MaxPriorityFeeAtomic: "",
					MaxTotalFeeAtomic: tenPercent(labSOLTotal), MaxFeePercent: 10, MaxSatPerVbyte: 0,
				},
				cryptoNetworkMain: {
					MaxFeeAtomic: "0", MaxPriorityFeeAtomic: "0",
					MaxTotalFeeAtomic: "0", MaxFeePercent: 10, MaxSatPerVbyte: 0,
				},
			},
			cryptoChainBitcoin: {
				cryptoNetworkLab: {
					MaxFeeAtomic: "", MaxPriorityFeeAtomic: "",
					MaxTotalFeeAtomic: labBTCTotal, MaxFeePercent: 10, MaxSatPerVbyte: 50,
				},
				cryptoNetworkTest: {
					MaxFeeAtomic: "", MaxPriorityFeeAtomic: "",
					MaxTotalFeeAtomic: tenPercent(labBTCTotal), MaxFeePercent: 10, MaxSatPerVbyte: 5,
				},
				cryptoNetworkMain: {
					MaxFeeAtomic: "0", MaxPriorityFeeAtomic: "0",
					MaxTotalFeeAtomic: "0", MaxFeePercent: 10, MaxSatPerVbyte: 0,
				},
			},
		},
	}
}

type cryptoFeeCapWire struct {
	MaxFeeAtomic         *string `json:"max_fee_atomic"`
	MaxPriorityFeeAtomic *string `json:"max_priority_fee_atomic"`
	MaxTotalFeeAtomic    *string `json:"max_total_fee_atomic"`
	MaxFeePercent        *int    `json:"max_fee_percent"`
	MaxSatPerVbyte       *int    `json:"max_sat_per_vbyte"`
}

type cryptoCapsWire struct {
	MaxProofRunsPerDay  *int                                   `json:"max_proof_runs_per_day"`
	MaxFindingsPerProof *int                                   `json:"max_findings_per_proof"`
	MaxPlansPerDay      *int                                   `json:"max_plans_per_day"`
	MaxTransfersPerPlan *int                                   `json:"max_transfers_per_plan"`
	MaxRPCCallsPerRun   *int                                   `json:"max_rpc_calls_per_run"`
	MaxRunMinutes       *int                                   `json:"max_run_minutes"`
	MaxCaptureBytes     *int64                                 `json:"max_capture_bytes"`
	MaxRunEvidenceBytes *int64                                 `json:"max_run_evidence_bytes"`
	MaxDestinations     *int                                   `json:"max_destinations_per_engagement"`
	MaxChains           *int                                   `json:"max_chains"`
	AmountCaps          map[string]map[string]string           `json:"amount_caps"`
	FeeCaps             map[string]map[string]cryptoFeeCapWire `json:"fee_caps"`
}

func validCryptoChain(chain string) bool {
	return chain == cryptoChainEVM || chain == cryptoChainSolana || chain == cryptoChainBitcoin
}

func validCryptoNetwork(network string) bool {
	return network == cryptoNetworkLab || network == cryptoNetworkTest || network == cryptoNetworkMain
}

func parseCryptoAtomic(field, value string, required bool) (*big.Int, error) {
	if value == "" {
		if required {
			return nil, fmt.Errorf("%s is required", field)
		}
		return nil, nil
	}
	if strings.HasPrefix(value, "-") {
		return nil, fmt.Errorf("%s must be a non-negative atomic integer", field)
	}
	if !cryptoAtomicPattern.MatchString(value) {
		return nil, fmt.Errorf("%s must be a non-negative base-10 atomic integer", field)
	}
	n, ok := new(big.Int).SetString(value, 10)
	if !ok || n.Sign() < 0 || n.Cmp(cryptoMaxAtomic) >= 0 {
		return nil, fmt.Errorf("%s overflows uint256 atomic bounds", field)
	}
	return n, nil
}

func validateCryptoFeeCap(field string, cap CryptoFeeCap) error {
	for _, item := range []struct {
		name  string
		value string
	}{
		{"max_fee_atomic", cap.MaxFeeAtomic},
		{"max_priority_fee_atomic", cap.MaxPriorityFeeAtomic},
		{"max_total_fee_atomic", cap.MaxTotalFeeAtomic},
	} {
		if _, err := parseCryptoAtomic(field+"."+item.name, item.value, false); err != nil {
			return err
		}
	}
	if cap.MaxFeePercent < 0 || cap.MaxFeePercent > 100 {
		return fmt.Errorf("%s.max_fee_percent must be between 0 and 100", field)
	}
	if cap.MaxSatPerVbyte < 0 || cap.MaxSatPerVbyte > 100000 {
		return fmt.Errorf("%s.max_sat_per_vbyte must be non-negative and <= 100000", field)
	}
	return nil
}

// EffectiveCryptoCaps parses cfg.CapsJSON (strict unknown-field rejection over
// the defaults) and returns the effective crypto caps. Empty caps_json means
// defaults. Negative/overflowing atomic values, unknown chains/networks/fields
// and malformed JSON fail closed.
func EffectiveCryptoCaps(cfg domain.CryptoProofConfig) (CryptoCaps, error) {
	caps := DefaultCryptoCaps()
	raw := strings.TrimSpace(cfg.CapsJSON)
	if raw == "" || raw == "{}" {
		if err := validateEffectiveCryptoCaps(caps); err != nil {
			return CryptoCaps{}, err
		}
		return caps, nil
	}
	if !strings.HasPrefix(raw, "{") {
		return CryptoCaps{}, errors.New("crypto caps_json must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var wire cryptoCapsWire
	if err := dec.Decode(&wire); err != nil {
		return CryptoCaps{}, fmt.Errorf("crypto caps_json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return CryptoCaps{}, fmt.Errorf("crypto caps_json: %w", err)
	}
	applyInt := func(dst *int, src *int, field string) error {
		if src == nil {
			return nil
		}
		if *src < 0 {
			return fmt.Errorf("crypto caps_json: %s must not be negative", field)
		}
		if *src > 0 {
			*dst = *src
		}
		return nil
	}
	for _, item := range []struct {
		dst   *int
		src   *int
		field string
	}{
		{&caps.MaxProofRunsPerDay, wire.MaxProofRunsPerDay, "max_proof_runs_per_day"},
		{&caps.MaxFindingsPerProof, wire.MaxFindingsPerProof, "max_findings_per_proof"},
		{&caps.MaxPlansPerDay, wire.MaxPlansPerDay, "max_plans_per_day"},
		{&caps.MaxTransfersPerPlan, wire.MaxTransfersPerPlan, "max_transfers_per_plan"},
		{&caps.MaxRPCCallsPerRun, wire.MaxRPCCallsPerRun, "max_rpc_calls_per_run"},
		{&caps.MaxRunMinutes, wire.MaxRunMinutes, "max_run_minutes"},
		{&caps.MaxDestinations, wire.MaxDestinations, "max_destinations_per_engagement"},
		{&caps.MaxChains, wire.MaxChains, "max_chains"},
	} {
		if err := applyInt(item.dst, item.src, item.field); err != nil {
			return CryptoCaps{}, err
		}
	}
	for _, item := range []struct {
		dst   *int64
		src   *int64
		field string
	}{
		{&caps.MaxCaptureBytes, wire.MaxCaptureBytes, "max_capture_bytes"},
		{&caps.MaxRunEvidenceBytes, wire.MaxRunEvidenceBytes, "max_run_evidence_bytes"},
	} {
		if item.src == nil {
			continue
		}
		if *item.src < 0 {
			return CryptoCaps{}, fmt.Errorf("crypto caps_json: %s must not be negative", item.field)
		}
		if *item.src > 0 {
			*item.dst = *item.src
		}
	}
	for network, byChain := range wire.AmountCaps {
		if !validCryptoNetwork(network) {
			return CryptoCaps{}, fmt.Errorf("crypto caps_json: unknown network %q", network)
		}
		for chain, value := range byChain {
			if !validCryptoChain(chain) {
				return CryptoCaps{}, fmt.Errorf("crypto caps_json: unknown chain %q", chain)
			}
			if strings.TrimSpace(value) == "" {
				return CryptoCaps{}, fmt.Errorf("crypto caps_json: amount cap %s/%s must not be empty", network, chain)
			}
			if _, err := parseCryptoAtomic("amount cap "+network+"/"+chain, value, true); err != nil {
				return CryptoCaps{}, fmt.Errorf("crypto caps_json: %w", err)
			}
			caps.AmountCaps[network][chain] = value
		}
	}
	for chain, byNetwork := range wire.FeeCaps {
		if !validCryptoChain(chain) {
			return CryptoCaps{}, fmt.Errorf("crypto caps_json: unknown chain %q", chain)
		}
		for network, override := range byNetwork {
			if !validCryptoNetwork(network) {
				return CryptoCaps{}, fmt.Errorf("crypto caps_json: unknown network %q", network)
			}
			entry := caps.FeeCaps[chain][network]
			if override.MaxFeeAtomic != nil {
				entry.MaxFeeAtomic = *override.MaxFeeAtomic
			}
			if override.MaxPriorityFeeAtomic != nil {
				entry.MaxPriorityFeeAtomic = *override.MaxPriorityFeeAtomic
			}
			if override.MaxTotalFeeAtomic != nil {
				entry.MaxTotalFeeAtomic = *override.MaxTotalFeeAtomic
			}
			if override.MaxFeePercent != nil {
				entry.MaxFeePercent = *override.MaxFeePercent
			}
			if override.MaxSatPerVbyte != nil {
				entry.MaxSatPerVbyte = *override.MaxSatPerVbyte
			}
			caps.FeeCaps[chain][network] = entry
		}
	}
	if err := validateEffectiveCryptoCaps(caps); err != nil {
		return CryptoCaps{}, err
	}
	return caps, nil
}

func validateEffectiveCryptoCaps(caps CryptoCaps) error {
	for network := range map[string]bool{cryptoNetworkLab: true, cryptoNetworkTest: true, cryptoNetworkMain: true} {
		for _, chain := range []string{cryptoChainEVM, cryptoChainSolana, cryptoChainBitcoin} {
			value, ok := caps.AmountCaps[network][chain]
			if !ok {
				return fmt.Errorf("crypto caps: missing amount cap %s/%s", network, chain)
			}
			if _, err := parseCryptoAtomic("amount cap "+network+"/"+chain, value, true); err != nil {
				return fmt.Errorf("crypto caps: %w", err)
			}
		}
	}
	for _, chain := range []string{cryptoChainEVM, cryptoChainSolana, cryptoChainBitcoin} {
		for _, network := range []string{cryptoNetworkLab, cryptoNetworkTest, cryptoNetworkMain} {
			entry, ok := caps.FeeCaps[chain][network]
			if !ok {
				return fmt.Errorf("crypto caps: missing fee cap %s/%s", chain, network)
			}
			if err := validateCryptoFeeCap("fee cap "+chain+"/"+network, entry); err != nil {
				return fmt.Errorf("crypto caps: %w", err)
			}
		}
	}
	if caps.MaxProofRunsPerDay <= 0 || caps.MaxFindingsPerProof <= 0 || caps.MaxPlansPerDay <= 0 ||
		caps.MaxTransfersPerPlan <= 0 || caps.MaxRPCCallsPerRun <= 0 || caps.MaxRunMinutes <= 0 ||
		caps.MaxCaptureBytes <= 0 || caps.MaxRunEvidenceBytes <= 0 || caps.MaxDestinations <= 0 ||
		caps.MaxChains <= 0 {
		return errors.New("crypto caps: all count/time/byte limits must be positive")
	}
	return nil
}

// CheckCryptoMainnetCaps requires positive operator-configured mainnet amount
// and chain-appropriate fee caps. Mainnet defaults to zero and therefore fails
// closed until explicitly configured.
func CheckCryptoMainnetCaps(caps CryptoCaps, chain string) error {
	if !validCryptoChain(chain) {
		return fmt.Errorf("crypto caps: unknown chain %q", chain)
	}
	amountRaw, ok := caps.AmountCaps[cryptoNetworkMain][chain]
	if !ok {
		return fmt.Errorf("%w: missing mainnet amount cap for %s", ErrCryptoMainnetDisabled, chain)
	}
	amount, err := parseCryptoAtomic("mainnet amount cap", amountRaw, true)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCryptoMainnetDisabled, err)
	}
	if amount.Sign() <= 0 {
		return fmt.Errorf("%w: mainnet amount cap for %s must be positive", ErrCryptoMainnetDisabled, chain)
	}
	entry, ok := caps.FeeCaps[chain][cryptoNetworkMain]
	if !ok {
		return fmt.Errorf("%w: missing mainnet fee cap for %s", ErrCryptoMainnetDisabled, chain)
	}
	if err := validateCryptoFeeCap("mainnet fee cap "+chain, entry); err != nil {
		return fmt.Errorf("%w: %v", ErrCryptoMainnetDisabled, err)
	}
	switch chain {
	case cryptoChainEVM:
		maxFee, _ := parseCryptoAtomic("max_fee_atomic", entry.MaxFeeAtomic, false)
		maxTotal, _ := parseCryptoAtomic("max_total_fee_atomic", entry.MaxTotalFeeAtomic, false)
		if maxFee == nil || maxFee.Sign() <= 0 || maxTotal == nil || maxTotal.Sign() <= 0 {
			return fmt.Errorf("%w: mainnet evm fee caps must be positive", ErrCryptoMainnetDisabled)
		}
	case cryptoChainSolana:
		maxFee, _ := parseCryptoAtomic("max_fee_atomic", entry.MaxFeeAtomic, false)
		if maxFee == nil || maxFee.Sign() <= 0 {
			return fmt.Errorf("%w: mainnet solana fee cap must be positive", ErrCryptoMainnetDisabled)
		}
	case cryptoChainBitcoin:
		if entry.MaxSatPerVbyte <= 0 {
			return fmt.Errorf("%w: mainnet bitcoin fee rate cap must be positive", ErrCryptoMainnetDisabled)
		}
	}
	return nil
}

func cryptoIntCapError(metric string, limit, value int) error {
	return &CapExceededError{Metric: metric, Limit: limit, Value: value}
}

// EvaluateCryptoCaps enforces all per-engagement/per-proof/per-plan/per-run
// counters, deadline, byte budgets, amount and fee caps. It fails closed on
// unknown chain/network, malformed atomic values, disabled mainnet and every
// exceeded cap.
func EvaluateCryptoCaps(e CryptoCapEvaluation) error {
	caps := e.Caps
	if !validCryptoChain(e.Chain) {
		return fmt.Errorf("crypto caps: unknown chain %q", e.Chain)
	}
	if !validCryptoNetwork(e.Network) {
		return fmt.Errorf("crypto caps: unknown network %q", e.Network)
	}
	if err := validateEffectiveCryptoCaps(caps); err != nil {
		return err
	}
	checks := []struct {
		metric string
		limit  int
		value  int
	}{
		{"crypto_proof_runs_per_day", caps.MaxProofRunsPerDay, e.ProofRunsToday},
		{"crypto_findings_per_proof", caps.MaxFindingsPerProof, e.FindingsForProof},
		{"crypto_plans_per_day", caps.MaxPlansPerDay, e.PlansToday},
		{"crypto_transfers_per_plan", caps.MaxTransfersPerPlan, e.TransfersForPlan},
		{"crypto_rpc_calls_per_run", caps.MaxRPCCallsPerRun, e.RPCCallsForRun},
		{"crypto_destinations_per_engagement", caps.MaxDestinations, e.DestinationsForEngagement},
		{"crypto_chains_per_run", caps.MaxChains, e.ChainsForRun},
	}
	for _, c := range checks {
		if c.value < 0 {
			return fmt.Errorf("crypto caps: negative %s value", c.metric)
		}
		if c.value > c.limit {
			return cryptoIntCapError(c.metric, c.limit, c.value)
		}
	}
	if e.CaptureBytes < 0 {
		return errors.New("crypto caps: capture_bytes must not be negative")
	}
	if e.CaptureBytes > caps.MaxCaptureBytes {
		return &CryptoCapExceededError{Metric: "crypto_capture_bytes", Limit: fmt.Sprintf("%d", caps.MaxCaptureBytes), Value: fmt.Sprintf("%d", e.CaptureBytes)}
	}
	if e.RunEvidenceBytes < 0 {
		return errors.New("crypto caps: run_evidence_bytes must not be negative")
	}
	if e.RunEvidenceBytes > caps.MaxRunEvidenceBytes {
		return &CryptoCapExceededError{Metric: "crypto_run_evidence_bytes", Limit: fmt.Sprintf("%d", caps.MaxRunEvidenceBytes), Value: fmt.Sprintf("%d", e.RunEvidenceBytes)}
	}
	if !e.ProofCreatedAt.IsZero() {
		if e.Now.IsZero() {
			return errors.New("crypto caps: now is required for time cap evaluation")
		}
		deadline := e.ProofCreatedAt.Add(time.Duration(caps.MaxRunMinutes) * time.Minute)
		if e.Now.After(deadline) {
			return cryptoIntCapError("crypto_run_minutes", caps.MaxRunMinutes, caps.MaxRunMinutes+1)
		}
	}
	amountRaw, ok := caps.AmountCaps[e.Network][e.Chain]
	if !ok {
		return fmt.Errorf("crypto caps: missing amount cap %s/%s", e.Network, e.Chain)
	}
	amountCap, err := parseCryptoAtomic("amount cap", amountRaw, true)
	if err != nil {
		return fmt.Errorf("crypto caps: %w", err)
	}
	feeCap, ok := caps.FeeCaps[e.Chain][e.Network]
	if !ok {
		return fmt.Errorf("crypto caps: missing fee cap %s/%s", e.Chain, e.Network)
	}
	if e.Network == cryptoNetworkMain {
		if !e.MainnetEnabled {
			return fmt.Errorf("%w: mainnet is disabled for engagement", ErrCryptoMainnetDisabled)
		}
		if err := CheckCryptoMainnetCaps(caps, e.Chain); err != nil {
			return err
		}
	}
	nativeRaw := e.NativeSweptAtomic
	if strings.TrimSpace(nativeRaw) == "" {
		nativeRaw = "0"
	}
	swept, err := parseCryptoAtomic("native swept amount", nativeRaw, true)
	if err != nil {
		return fmt.Errorf("crypto caps: %w", err)
	}
	if amountCap.Sign() <= 0 && swept.Sign() > 0 {
		return &CryptoCapExceededError{Metric: "crypto_max_native_atomic", Limit: amountCap.String(), Value: swept.String()}
	}
	if swept.Cmp(amountCap) > 0 {
		return &CryptoCapExceededError{Metric: "crypto_max_native_atomic", Limit: amountCap.String(), Value: swept.String()}
	}
	return evaluateCryptoFeeCaps(e, feeCap, swept)
}

func evaluateCryptoFeeCaps(e CryptoCapEvaluation, feeCap CryptoFeeCap, swept *big.Int) error {
	p := e.FeePolicy
	for _, item := range []struct {
		name  string
		value string
	}{
		{"fee max_fee_atomic", p.MaxFeeAtomic},
		{"fee max_priority_fee_atomic", p.MaxPriorityFeeAtomic},
		{"fee max_total_fee_atomic", p.MaxTotalFeeAtomic},
	} {
		if _, err := parseCryptoAtomic(item.name, item.value, false); err != nil {
			return fmt.Errorf("crypto caps: %w", err)
		}
	}
	if p.MaxFeePercent < 0 || p.MaxFeePercent > 100 {
		return errors.New("crypto caps: fee max_fee_percent must be between 0 and 100")
	}
	if p.MaxSatPerVbyte < 0 {
		return errors.New("crypto caps: fee max_sat_per_vbyte must not be negative")
	}
	percent := p.MaxFeePercent
	if percent == 0 {
		percent = 10
	}
	feeCapPercent := feeCap.MaxFeePercent
	if feeCapPercent == 0 {
		feeCapPercent = 10
	}
	if percent > feeCapPercent {
		return cryptoIntCapError("crypto_max_fee_percent", feeCapPercent, percent)
	}
	checkPolicyCap := func(metric, policyValue, capValue string) error {
		if strings.TrimSpace(policyValue) == "" || strings.TrimSpace(capValue) == "" {
			return nil
		}
		pol, err := parseCryptoAtomic("fee policy "+metric, policyValue, true)
		if err != nil {
			return fmt.Errorf("crypto caps: %w", err)
		}
		cap, err := parseCryptoAtomic("fee cap "+metric, capValue, true)
		if err != nil {
			return fmt.Errorf("crypto caps: %w", err)
		}
		if pol.Cmp(cap) > 0 {
			return &CryptoCapExceededError{Metric: "crypto_" + metric, Limit: cap.String(), Value: pol.String()}
		}
		return nil
	}
	if err := checkPolicyCap("max_fee_atomic", p.MaxFeeAtomic, feeCap.MaxFeeAtomic); err != nil {
		return err
	}
	if err := checkPolicyCap("max_priority_fee_atomic", p.MaxPriorityFeeAtomic, feeCap.MaxPriorityFeeAtomic); err != nil {
		return err
	}
	if err := checkPolicyCap("max_total_fee_atomic", p.MaxTotalFeeAtomic, feeCap.MaxTotalFeeAtomic); err != nil {
		return err
	}
	if e.Chain == cryptoChainBitcoin && p.MaxSatPerVbyte > feeCap.MaxSatPerVbyte {
		return cryptoIntCapError("crypto_max_sat_per_vbyte", feeCap.MaxSatPerVbyte, p.MaxSatPerVbyte)
	}
	if strings.TrimSpace(e.TotalFeeAtomic) != "" {
		total, err := parseCryptoAtomic("total fee", e.TotalFeeAtomic, true)
		if err != nil {
			return fmt.Errorf("crypto caps: %w", err)
		}
		if strings.TrimSpace(feeCap.MaxTotalFeeAtomic) != "" {
			capTotal, err := parseCryptoAtomic("fee cap max_total_fee_atomic", feeCap.MaxTotalFeeAtomic, true)
			if err != nil {
				return fmt.Errorf("crypto caps: %w", err)
			}
			if total.Cmp(capTotal) > 0 {
				return &CryptoCapExceededError{Metric: "crypto_total_fee_atomic", Limit: capTotal.String(), Value: total.String()}
			}
		}
		if total.Sign() > 0 {
			if swept.Sign() <= 0 {
				return &CryptoCapExceededError{Metric: "crypto_fee_percent", Limit: "0", Value: total.String()}
			}
			lhs := new(big.Int).Mul(total, big.NewInt(100))
			rhs := new(big.Int).Mul(swept, big.NewInt(int64(feeCapPercent)))
			if lhs.Cmp(rhs) > 0 {
				return &CryptoCapExceededError{Metric: "crypto_fee_percent", Limit: fmt.Sprintf("%d%%", feeCapPercent), Value: total.String()}
			}
		}
	}
	return nil
}
