package impactproof

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// SourcePartnerFlag aliases the canonical domain key-source kind so callers
// can compare a created proof run's SourceKind directly against
// impactproof.SourcePartnerFlag.
const SourcePartnerFlag = domain.SourcePartnerFlag

var (
	// ErrPartnerFlagSourceRequired is returned when Service.PartnerFlags is nil.
	ErrPartnerFlagSourceRequired = errors.New("impactproof: partner flag source is not configured")
	// ErrPartnerFlagNotAssigned is returned when the supplied flag/evidence is
	// not part of the M11 partner operation returned by PartnerFlagSource.
	ErrPartnerFlagNotAssigned = errors.New("impactproof: partner flag is not assigned to the partner operation")
	// ErrPartnerFlagMismatch is returned when ref metadata, capture metadata,
	// assigned source metadata or finding linkage disagree.
	ErrPartnerFlagMismatch = errors.New("impactproof: partner flag metadata does not match evidence capture")
	// ErrPartnerFlagRawMismatch is returned when OpenPartnerFlag bytes do not
	// match the sealed capture plaintext hash/size.
	ErrPartnerFlagRawMismatch = errors.New("impactproof: partner flag raw bytes do not match evidence capture")
)

// PartnerFlagRef is the M11 PartnerFlagSource descriptor for one captured
// partner flag. It carries IDs/metadata only, never raw flag bytes.
type PartnerFlagRef struct {
	OperationID string `json:"operation_id"`
	FlagID      string `json:"flag_id"`
	EvidenceID  string `json:"evidence_id"`
	Format      string `json:"format"`
	Source      string `json:"source"`
	Fingerprint string `json:"fingerprint"`
}

// PartnerFlagSource is the M11 adapter boundary consumed by V5. M11 owns the
// assigned partner operation/flag storage and exposes only the flags bound to
// that operation; V5 never re-collects from the partner target. OpenPartnerFlag
// returns transient raw bytes which Callers/V5 validate against the sealed
// evidence capture and zero best-effort after use.
type PartnerFlagSource interface {
	ListPartnerFlags(ctx context.Context, engagementID, operationID string) ([]PartnerFlagRef, error)
	OpenPartnerFlag(ctx context.Context, flagID string) ([]byte, error)
}

var (
	partnerHexFingerprintPattern = regexp.MustCompile(`^[0-9a-f]{32}(?:[0-9a-f]{32})?$`)
	partnerEVMAddressPattern     = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
)

func zeroPartnerBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

func validatePartnerText(field, value string, max int) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > max {
		return fmt.Errorf("%w: %s is required and must be <= %d bytes", ErrPartnerFlagMismatch, field, max)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %s contains control characters", ErrPartnerFlagMismatch, field)
		}
	}
	return nil
}

func partnerEvidenceKindForFormat(format domain.KeyFormat) domain.EvidenceKind {
	switch format {
	case domain.KeyFormatEVMPrivateKey, domain.KeyFormatBIP32XPRV:
		return domain.EvidenceKindPrivateKey
	case domain.KeyFormatEVMKeystore, domain.KeyFormatBitcoinWalletDat:
		return domain.EvidenceKindKeystore
	case domain.KeyFormatBIP39Mnemonic:
		return domain.EvidenceKindMnemonic
	case domain.KeyFormatBitcoinWIF:
		return domain.EvidenceKindWIF
	case domain.KeyFormatSolanaKeypair:
		return domain.EvidenceKindSolanaKeypair
	case domain.KeyFormatCTFFlag, domain.KeyFormatProductFlag:
		return domain.EvidenceKindFlag
	case domain.KeyFormatGenericSecret:
		return domain.EvidenceKindCredential
	default:
		return ""
	}
}

func partnerChainForFormat(format domain.KeyFormat) (Chain, bool) {
	switch format {
	case domain.KeyFormatEVMPrivateKey, domain.KeyFormatEVMKeystore:
		return ChainEVM, true
	case domain.KeyFormatBitcoinWIF, domain.KeyFormatBitcoinWalletDat:
		return ChainBitcoin, true
	case domain.KeyFormatSolanaKeypair:
		return ChainSolana, true
	default:
		return "", false
	}
}

func partnerWalletFormat(format domain.KeyFormat) bool {
	switch format {
	case domain.KeyFormatEVMPrivateKey, domain.KeyFormatEVMKeystore,
		domain.KeyFormatBIP39Mnemonic, domain.KeyFormatBIP32XPRV,
		domain.KeyFormatBitcoinWIF, domain.KeyFormatSolanaKeypair,
		domain.KeyFormatBitcoinWalletDat:
		return true
	default:
		return false
	}
}

func partnerAddressValid(chain Chain, address string) bool {
	if address == "" || address != strings.TrimSpace(address) {
		return false
	}
	for _, r := range address {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	switch chain {
	case ChainEVM:
		return partnerEVMAddressPattern.MatchString(address)
	case ChainSolana, ChainBitcoin:
		return len(address) >= 26 && len(address) <= 128
	default:
		return false
	}
}

func samePartnerText(a, b string) bool {
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func samePartnerLower(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// CreateFromPartnerFlag adapts one assigned M11 partner flag onto the canonical
// V5 flow: it validates the M11 PartnerFlagSource assignment, verifies the raw
// flag bytes against the sealed target-evidence capture hash, creates/reuses an
// evidence-backed partner_flag finding, binds the operator-registered custody
// destination, and persists a requested proof run. It creates no transfer and
// no duplicate asset table/registry; subsequent preview/approval/execute uses
// the existing V5 Executor/Service and crypto_asset_transfers.
func (s *Service) CreateFromPartnerFlag(ctx context.Context, ref PartnerFlagRef, network Network) (domain.CryptoProofRun, error) {
	var zero domain.CryptoProofRun
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return zero, errors.New("impactproof: service store is not configured")
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if s.PartnerFlags == nil {
		return zero, ErrPartnerFlagSourceRequired
	}
	ev := s.evidenceService()
	if ev == nil {
		return zero, errors.New("impactproof: evidence service is not configured")
	}
	if err := network.Validate(); err != nil {
		return zero, err
	}

	ref.OperationID = strings.TrimSpace(ref.OperationID)
	ref.FlagID = strings.TrimSpace(ref.FlagID)
	ref.EvidenceID = strings.TrimSpace(ref.EvidenceID)
	ref.Format = strings.ToLower(strings.TrimSpace(ref.Format))
	ref.Source = strings.TrimSpace(ref.Source)
	ref.Fingerprint = strings.ToLower(strings.TrimSpace(ref.Fingerprint))
	for _, field := range []struct {
		name  string
		value string
		max   int
	}{
		{"operation_id", ref.OperationID, 128},
		{"flag_id", ref.FlagID, 128},
		{"evidence_id", ref.EvidenceID, 128},
		{"format", ref.Format, 64},
		{"source", ref.Source, 512},
		{"fingerprint", ref.Fingerprint, 64},
	} {
		if err := validatePartnerText(field.name, field.value, field.max); err != nil {
			return zero, err
		}
	}
	if !partnerHexFingerprintPattern.MatchString(ref.Fingerprint) {
		return zero, fmt.Errorf("%w: fingerprint must be 32 or 64 lowercase hex characters", ErrPartnerFlagMismatch)
	}
	format := domain.KeyFormat(ref.Format)
	if !format.Valid() || partnerEvidenceKindForFormat(format) == "" {
		return zero, fmt.Errorf("%w: unsupported partner flag format %q", ErrPartnerFlagMismatch, ref.Format)
	}

	st := s.Store
	cap, err := st.GetEvidenceCapture(ctx, ref.EvidenceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: evidence capture %s was not found", ErrPartnerFlagMismatch, ref.EvidenceID)
		}
		return zero, err
	}
	if cap.EngagementID == "" || cap.Class != domain.SecretClassTargetEvidence ||
		!cap.PurgedAt.IsZero() || !cap.RawReadable {
		return zero, fmt.Errorf("%w: capture %s is not readable target evidence", ErrPartnerFlagMismatch, ref.EvidenceID)
	}
	if !samePartnerText(cap.OperationID, ref.OperationID) {
		return zero, fmt.Errorf("%w: capture operation_id does not match partner operation", ErrPartnerFlagMismatch)
	}
	if !samePartnerLower(cap.Format, string(format)) {
		return zero, fmt.Errorf("%w: capture format does not match partner flag format", ErrPartnerFlagMismatch)
	}
	if !samePartnerText(cap.Source, ref.Source) {
		return zero, fmt.Errorf("%w: capture source does not match partner source", ErrPartnerFlagMismatch)
	}
	if strings.TrimSpace(cap.KeyFingerprint) != "" && !samePartnerLower(cap.KeyFingerprint, ref.Fingerprint) {
		return zero, fmt.Errorf("%w: capture fingerprint does not match partner flag fingerprint", ErrPartnerFlagMismatch)
	}
	expectedKind := partnerEvidenceKindForFormat(format)
	if domain.CanonicalCryptoEvidenceKind(cap.Kind) != expectedKind {
		return zero, fmt.Errorf("%w: capture evidence kind does not match partner flag format", ErrPartnerFlagMismatch)
	}
	chain := Chain(strings.TrimSpace(string(cap.Chain)))
	if fixedChain, ok := partnerChainForFormat(format); ok {
		if chain == "" {
			chain = fixedChain
		} else if chain != fixedChain {
			return zero, fmt.Errorf("%w: capture chain %s does not match format %s", ErrPartnerFlagMismatch, chain, format)
		}
	}
	if !chain.Valid() {
		return zero, fmt.Errorf("%w: %w: capture chain is required for format %s", ErrPartnerFlagMismatch, ErrChainUnsupported, format)
	}
	if partnerWalletFormat(format) {
		if !partnerAddressValid(chain, cap.Address) {
			return zero, fmt.Errorf("%w: capture address is invalid for chain %s", ErrPartnerFlagMismatch, chain)
		}
	} else if strings.TrimSpace(cap.Address) != "" && !partnerAddressValid(chain, cap.Address) {
		return zero, fmt.Errorf("%w: capture address is invalid for chain %s", ErrPartnerFlagMismatch, chain)
	}

	var cfg *domain.CryptoProofConfig
	cfgRow, cfgErr := st.GetCryptoProofConfig(ctx, cap.EngagementID)
	if cfgErr == nil {
		cfg = cfgRow
	} else if !errors.Is(cfgErr, store.ErrNotFound) {
		return zero, cfgErr
	}
	if network == NetworkMainnet {
		if cfg == nil || !cfg.MainnetEnabled {
			return zero, fmt.Errorf("%w: mainnet is disabled", ErrMainnetDisabled)
		}
	}

	assigned, err := s.PartnerFlags.ListPartnerFlags(ctx, cap.EngagementID, ref.OperationID)
	if err != nil {
		return zero, fmt.Errorf("impactproof: list partner flags for operation %s: %w", ref.OperationID, err)
	}
	matched := false
	for i := range assigned {
		got := assigned[i]
		if strings.TrimSpace(got.FlagID) != ref.FlagID || strings.TrimSpace(got.EvidenceID) != ref.EvidenceID {
			continue
		}
		matched = true
		if !samePartnerText(got.OperationID, ref.OperationID) ||
			!samePartnerLower(got.Format, ref.Format) ||
			!samePartnerText(got.Source, ref.Source) ||
			!samePartnerLower(got.Fingerprint, ref.Fingerprint) {
			return zero, fmt.Errorf("%w: flag %s metadata does not match assigned partner flag source", ErrPartnerFlagMismatch, ref.FlagID)
		}
		break
	}
	if !matched {
		return zero, fmt.Errorf("%w: flag %s is not assigned to operation %s", ErrPartnerFlagNotAssigned, ref.FlagID, ref.OperationID)
	}

	raw, err := s.PartnerFlags.OpenPartnerFlag(ctx, ref.FlagID)
	if err != nil {
		return zero, fmt.Errorf("impactproof: open partner flag %s: %w", ref.FlagID, err)
	}
	defer zeroPartnerBytes(raw)
	if len(raw) == 0 {
		return zero, fmt.Errorf("%w: partner flag raw bytes are empty", ErrPartnerFlagRawMismatch)
	}
	sum := sha256.Sum256(raw)
	rawRef := "sha256:" + hex.EncodeToString(sum[:])
	if rawRef != cap.PlaintextSHA256 || (cap.SizeBytes > 0 && int64(len(raw)) != cap.SizeBytes) {
		return zero, fmt.Errorf("%w: flag %s raw hash does not match capture %s", ErrPartnerFlagRawMismatch, ref.FlagID, cap.ID)
	}

	dst, err := s.partnerDestinationForChain(ctx, cap.EngagementID, chain)
	if err != nil {
		return zero, err
	}
	proofKind := domain.ProofLabSweep
	if network == NetworkMainnet {
		proofKind = domain.ProofLiveSweep
	}
	sourceRef := "partner:" + ref.OperationID + "/" + ref.FlagID
	if err := validatePartnerText("source_ref", sourceRef, 512); err != nil {
		return zero, err
	}

	// Idempotent: return an existing partner-flag proof for the same assigned
	// operation/flag/network/destination instead of creating a duplicate run.
	existingRuns, err := st.ListCryptoProofRuns(ctx, cap.EngagementID)
	if err != nil {
		return zero, err
	}
	for i := range existingRuns {
		p := existingRuns[i]
		if p.SourceKind == domain.SourcePartnerFlag && p.SourceRef == sourceRef &&
			p.Chain == domain.Chain(chain) && p.Network == domain.Network(network) &&
			p.Kind == proofKind && p.DestinationID == dst.ID {
			return p, nil
		}
	}

	findings, err := st.ListCryptoWalletFindings(ctx, cap.EngagementID)
	if err != nil {
		return zero, err
	}
	now := s.nowUTC()
	proofID := "proof_" + uuid.NewString()
	var finding domain.CryptoWalletFinding
	foundExisting := false
	for i := range findings {
		f := findings[i]
		if f.SourceRef != sourceRef {
			continue
		}
		if f.SourceKind != domain.SourcePartnerFlag || f.EvidenceID != cap.ID ||
			f.Format != format || f.Chain != domain.Chain(chain) ||
			f.Address != cap.Address || f.KeyFingerprint != ref.Fingerprint ||
			f.RawSHA256 != cap.PlaintextSHA256 || !f.Validated {
			return zero, fmt.Errorf("%w: existing partner finding %s does not match capture/ref", ErrPartnerFlagMismatch, f.ID)
		}
		finding = f
		foundExisting = true
		break
	}
	if !foundExisting {
		provenance, perr := json.Marshal(map[string]any{
			"operation_id":        ref.OperationID,
			"flag_id":             ref.FlagID,
			"evidence_capture_id": cap.ID,
			"partner_source":      ref.Source,
			"format":              string(format),
			"fingerprint":         ref.Fingerprint,
			"source_ref":          cap.SourceRef,
		})
		if perr != nil {
			return zero, fmt.Errorf("impactproof: encode partner finding provenance: %w", perr)
		}
		finding = domain.CryptoWalletFinding{
			ID:             "find_" + uuid.NewString(),
			EngagementID:   cap.EngagementID,
			ProofRunID:     proofID,
			NodeID:         cap.NodeID,
			EvidenceID:     cap.ID,
			SourceKind:     domain.SourcePartnerFlag,
			SourceRef:      sourceRef,
			ArtifactID:     cap.ArtifactID,
			Path:           cap.SourceRef,
			Line:           0,
			Format:         format,
			Chain:          domain.Chain(chain),
			Address:        cap.Address,
			KeyFingerprint: ref.Fingerprint,
			RawSHA256:      cap.PlaintextSHA256,
			MaskedPreview:  cap.MaskedPreview,
			Confidence:     1,
			Validated:      true,
			ProvenanceJSON: string(provenance),
			CreatedAt:      now,
		}
		if err := finding.Validate(); err != nil {
			return zero, fmt.Errorf("impactproof: invalid partner finding: %w", err)
		}
		if err := st.UpsertCryptoWalletFinding(ctx, finding); err != nil {
			return zero, mapStoreConflict(err)
		}
	}

	capsJSON := "{}"
	if cfg != nil {
		if trimmed := strings.TrimSpace(cfg.CapsJSON); trimmed != "" {
			capsJSON = trimmed
		}
	}
	resultJSON, err := json.Marshal(map[string]any{
		"operation_id": ref.OperationID,
		"flag_id":      ref.FlagID,
		"capture_id":   cap.ID,
		"evidence_id":  cap.ID,
		"finding_id":   finding.ID,
		"format":       string(format),
		"source_ref":   sourceRef,
		"destination":  dst.ID,
	})
	if err != nil {
		return zero, fmt.Errorf("impactproof: encode partner proof result: %w", err)
	}
	evidenceRefs, err := json.Marshal([]string{cap.ID})
	if err != nil {
		return zero, fmt.Errorf("impactproof: encode partner proof evidence refs: %w", err)
	}
	proof := domain.CryptoProofRun{
		ID:                 proofID,
		EngagementID:       cap.EngagementID,
		NodeID:             cap.NodeID,
		Kind:               proofKind,
		Status:             domain.ProofRequested,
		Chain:              domain.Chain(chain),
		Network:            domain.Network(network),
		SourceKind:         SourcePartnerFlag,
		SourceRef:          sourceRef,
		KeyFindingID:       finding.ID,
		WalletAddress:      finding.Address,
		DestinationID:      dst.ID,
		DestinationAddress: dst.Address,
		CapabilityJSON:     "{}",
		CapsJSON:           capsJSON,
		ResultJSON:         string(resultJSON),
		EvidenceRefsJSON:   string(evidenceRefs),
		CreatedBy:          s.actor(),
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := proof.Validate(); err != nil {
		return zero, fmt.Errorf("impactproof: invalid partner proof run: %w", err)
	}
	if err := st.CreateCryptoProofRun(ctx, proof); err != nil {
		return zero, mapStoreConflict(err)
	}
	if err := s.appendEvent(ctx, "crypto_m11_reuse", &proof, map[string]any{
		"operation_id": ref.OperationID,
		"flag_id":      ref.FlagID,
		"proof_run_id": proof.ID,
		"finding_id":   finding.ID,
		"capture_id":   cap.ID,
		"evidence_id":  cap.ID,
		"chain":        string(proof.Chain),
		"network":      string(proof.Network),
		"source_kind":  string(proof.SourceKind),
		"format":       string(format),
		"source_ref":   sourceRef,
		"destination":  dst.ID,
	}); err != nil {
		return proof, err
	}
	if loaded, lerr := st.GetCryptoProofRun(ctx, proof.ID); lerr == nil {
		return *loaded, nil
	}
	return proof, nil
}

func (s *Service) partnerDestinationForChain(ctx context.Context, engagementID string, chain Chain) (domain.CryptoDestination, error) {
	var zero domain.CryptoDestination
	if s == nil || s.Store == nil {
		return zero, errors.New("impactproof: service store is not configured")
	}
	if selected := strings.TrimSpace(s.PartnerDestinationID); selected != "" {
		dst, err := s.Store.GetCryptoDestination(ctx, selected)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return zero, fmt.Errorf("%w: destination %s is not registered", ErrDestinationNotRegistered, selected)
			}
			return zero, err
		}
		if dst.EngagementID != engagementID || dst.Chain != domain.Chain(chain) || !dst.RevokedAt.IsZero() {
			return zero, fmt.Errorf("%w: destination %s is not an active registered destination for this engagement/chain", ErrDestinationNotRegistered, selected)
		}
		return *dst, nil
	}
	destinations, err := s.Store.ListCryptoDestinations(ctx, engagementID)
	if err != nil {
		return zero, err
	}
	active := make([]domain.CryptoDestination, 0, len(destinations))
	for _, dst := range destinations {
		if dst.RevokedAt.IsZero() && dst.Chain == domain.Chain(chain) {
			active = append(active, dst)
		}
	}
	if len(active) == 0 {
		return zero, fmt.Errorf("%w: no active registered destination for chain %s", ErrDestinationNotRegistered, chain)
	}
	if len(active) > 1 {
		return zero, fmt.Errorf("%w: multiple active registered destinations for chain %s; operator must select one", ErrDestinationNotRegistered, chain)
	}
	return active[0], nil
}
