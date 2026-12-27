package partnerwiring

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
)

const partnerFlagSourceName = "partner_flag"

// PartnerFlagSource adapts M11 partner_flags/EvidenceVault captures to V5's
// impactproof.PartnerFlagSource boundary. It exposes only flags bound to the
// requested engagement/operation and lazily creates the matching V5
// target-evidence capture (recording its ID in flag provenance).
type PartnerFlagSource struct {
	Store      *store.Store
	EvidenceV5 *evidence.Service
	Now        func() time.Time
}

var _ impactproof.PartnerFlagSource = (*PartnerFlagSource)(nil)

func mapPartnerChain(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "evm", "ethereum", "eth":
		return string(impactproof.ChainEVM), true
	case "bitcoin", "btc":
		return string(impactproof.ChainBitcoin), true
	case "solana", "sol":
		return string(impactproof.ChainSolana), true
	default:
		return "", false
	}
}

// mapPartnerFlagFormat maps an M11 captured flag format to the V5 KeyFormat,
// canonical chain and evidence kind accepted by CreateFromPartnerFlag.
func mapPartnerFlagFormat(fl domain.FlagRecord) (format, chain string, kind domain.EvidenceKind, ok bool) {
	chain, chainOK := mapPartnerChain(fl.Chain)
	if !chainOK {
		return "", "", "", false
	}
	switch strings.ToLower(strings.TrimSpace(fl.Format)) {
	case "pem_private_key":
		return string(domain.KeyFormatEVMPrivateKey), chain, domain.EvidenceKindPrivateKey, chain == string(impactproof.ChainEVM)
	case "ethereum_keystore":
		return string(domain.KeyFormatEVMKeystore), chain, domain.EvidenceKindKeystore, chain == string(impactproof.ChainEVM)
	case "bitcoin_wallet":
		return string(domain.KeyFormatBitcoinWalletDat), chain, domain.EvidenceKindKeystore, chain == string(impactproof.ChainBitcoin)
	case "bip39_seed":
		return string(domain.KeyFormatBIP39Mnemonic), chain, domain.EvidenceKindMnemonic, true
	case "solana_keypair":
		return string(domain.KeyFormatSolanaKeypair), chain, domain.EvidenceKindSolanaKeypair, chain == string(impactproof.ChainSolana)
	default:
		return "", "", "", false
	}
}

func decodePartnerFlagRaw(fl domain.FlagRecord) ([]byte, error) {
	var raw []byte
	var err error
	switch strings.ToLower(strings.TrimSpace(fl.RawEncoding)) {
	case "", "utf8":
		raw = []byte(fl.RawValue)
	case "base64":
		raw, err = base64.StdEncoding.DecodeString(fl.RawValue)
	case "hex":
		raw, err = hex.DecodeString(fl.RawValue)
	default:
		return nil, fmt.Errorf("partnerwiring: unsupported flag raw encoding %q", fl.RawEncoding)
	}
	if err != nil {
		return nil, fmt.Errorf("partnerwiring: decode partner flag raw value: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("partnerwiring: partner flag raw value is empty")
	}
	sum := sha256.Sum256(raw)
	if strings.TrimSpace(fl.SHA256) != "" && hex.EncodeToString(sum[:]) != strings.ToLower(strings.TrimSpace(fl.SHA256)) {
		return nil, errors.New("partnerwiring: partner flag raw value hash mismatch")
	}
	return raw, nil
}

func flagProvenanceCaptureID(provenance string) string {
	if strings.TrimSpace(provenance) == "" {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal([]byte(provenance), &obj) != nil {
		return ""
	}
	if id, ok := obj["evidence_capture_id"].(string); ok {
		return strings.TrimSpace(id)
	}
	return ""
}

func mergeFlagProvenanceCaptureID(provenance, captureID string) string {
	obj := map[string]any{}
	if strings.TrimSpace(provenance) != "" {
		_ = json.Unmarshal([]byte(provenance), &obj)
	}
	if obj == nil {
		obj = map[string]any{}
	}
	obj["evidence_capture_id"] = captureID
	raw, err := json.Marshal(obj)
	if err != nil {
		return fmt.Sprintf(`{"evidence_capture_id":%q}`, captureID)
	}
	return string(raw)
}

func (s *PartnerFlagSource) ensureCapture(ctx context.Context, fl domain.FlagRecord) (domain.EvidenceCapture, error) {
	var zero domain.EvidenceCapture
	if s == nil || s.Store == nil {
		return zero, errors.New("partnerwiring: partner flag source store is not configured")
	}
	if fl.PurgedAt.IsZero() == false || !fl.Captured {
		return zero, errors.New("partnerwiring: partner flag is purged or not captured")
	}
	if id := flagProvenanceCaptureID(fl.ProvenanceJSON); id != "" {
		cap, err := s.Store.GetEvidenceCapture(ctx, id)
		if err == nil && cap.PurgedAt.IsZero() && cap.EngagementID == fl.EngagementID {
			return *cap, nil
		}
	}
	if s.EvidenceV5 == nil {
		return zero, errors.New("partnerwiring: V5 evidence service is not configured")
	}
	format, chain, kind, ok := mapPartnerFlagFormat(fl)
	if !ok {
		return zero, fmt.Errorf("partnerwiring: partner flag format %q/%q is not transferable", fl.Format, fl.Chain)
	}
	raw, err := decodePartnerFlagRaw(fl)
	if err != nil {
		return zero, err
	}
	op, err := s.Store.GetPartnerOperation(ctx, fl.OperationID)
	if err != nil {
		return zero, err
	}
	prov, _ := json.Marshal(map[string]any{
		"partner": partnerFlagSourceName, "operation_id": fl.OperationID, "flag_id": fl.ID,
	})
	cap, err := s.EvidenceV5.Capture(ctx, evidence.CaptureRequest{
		EngagementID: fl.EngagementID, RunID: op.RunID, NodeID: op.NodeID,
		OperationID: fl.OperationID, Class: domain.SecretClassTargetEvidence,
		Kind: kind, Format: format, Chain: chain, Address: fl.WalletAddress,
		Source: partnerFlagSourceName, SourceRef: "partner:" + fl.OperationID + "/" + fl.ID,
		Data: raw, ProvenanceJSON: prov,
		RequestExemptionScopes: []string{
			domain.EvidenceScopeVerifier, domain.EvidenceScopeReport, domain.EvidenceScopeUI,
		},
		CapturedBy: "operator", KeyFingerprint: fl.Fingerprint,
	})
	if err != nil {
		return zero, err
	}
	merged := mergeFlagProvenanceCaptureID(fl.ProvenanceJSON, cap.ID)
	if err := s.Store.UpdatePartnerFlagProvenance(ctx, fl.ID, merged); err != nil {
		return zero, err
	}
	return cap, nil
}

func (s *PartnerFlagSource) ListPartnerFlags(ctx context.Context, engagementID, operationID string) ([]impactproof.PartnerFlagRef, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partnerwiring: partner flag source store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	operationID = strings.TrimSpace(operationID)
	if engagementID == "" || operationID == "" {
		return nil, errors.New("partnerwiring: engagement_id and operation_id are required")
	}
	rows, err := s.Store.ListPartnerFlagsByOperation(ctx, operationID)
	if err != nil {
		return nil, err
	}
	refs := make([]impactproof.PartnerFlagRef, 0, len(rows))
	for _, fl := range rows {
		if fl.EngagementID != engagementID || !fl.PurgedAt.IsZero() || !fl.Captured {
			continue
		}
		format, _, _, ok := mapPartnerFlagFormat(fl)
		if !ok {
			continue
		}
		cap, err := s.ensureCapture(ctx, fl)
		if err != nil {
			return nil, err
		}
		refs = append(refs, impactproof.PartnerFlagRef{
			OperationID: operationID, FlagID: fl.ID, EvidenceID: cap.ID,
			Format: format, Source: cap.Source, Fingerprint: fl.Fingerprint,
		})
	}
	return refs, nil
}

func (s *PartnerFlagSource) OpenPartnerFlag(ctx context.Context, flagID string) ([]byte, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partnerwiring: partner flag source store is not configured")
	}
	fl, err := s.Store.GetPartnerFlag(ctx, strings.TrimSpace(flagID))
	if err != nil {
		return nil, err
	}
	if !fl.PurgedAt.IsZero() {
		return nil, errors.New("partnerwiring: partner flag is purged")
	}
	return decodePartnerFlagRaw(*fl)
}
