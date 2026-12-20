package impactproof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/store"
)

func validateCustodyMetadata(value any, depth int) error {
	if depth > 6 {
		return fmt.Errorf("%w: custody metadata nesting is too deep", ErrCustodyInvalid)
	}
	switch v := value.(type) {
	case nil, bool, float64, json.Number:
		return nil
	case int, int64, uint64:
		return nil
	case string:
		if len(v) > 512 {
			return fmt.Errorf("%w: custody metadata string value exceeds maximum length", ErrCustodyInvalid)
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%w: custody metadata contains control characters", ErrCustodyInvalid)
			}
		}
		return nil
	case []any:
		for _, item := range v {
			if err := validateCustodyMetadata(item, depth+1); err != nil {
				return err
			}
		}
		return nil
	case []string:
		for _, item := range v {
			if err := validateCustodyMetadata(item, depth+1); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		for key, item := range v {
			lower := strings.ToLower(key)
			for _, forbidden := range []string{"private", "secret", "raw", "mnemonic", "seed", "passphrase", "keypair", "wif"} {
				if strings.Contains(lower, forbidden) {
					return fmt.Errorf("%w: custody metadata field %q is not permitted", ErrCustodyInvalid, key)
				}
			}
			if err := validateCustodyMetadata(item, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: custody metadata contains unsupported value type", ErrCustodyInvalid)
	}
}

// AppendCustodyEntry appends a hash-chained custody entry for an evidence
// capture linked to a proof run/transfer and emits a crypto_custody_updated
// audit event with IDs/hashes only. Metadata rejects raw/secret key names.
func (s *Service) AppendCustodyEntry(ctx context.Context, proofID, captureID string, action domain.EvidenceCustodyAction, transferID, approvalID string, metadata map[string]any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	if !action.Valid() {
		return fmt.Errorf("%w: unknown custody action %q", ErrCustodyInvalid, action)
	}
	if strings.TrimSpace(captureID) == "" {
		return fmt.Errorf("%w: capture id is required", ErrCustodyInvalid)
	}
	proof, err := st.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: proof run %q not found", ErrCustodyInvalid, proofID)
		}
		return err
	}
	cap, err := st.GetEvidenceCapture(ctx, captureID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: evidence capture %q not found", ErrCustodyInvalid, captureID)
		}
		return err
	}
	if cap.EngagementID != proof.EngagementID {
		return fmt.Errorf("%w: evidence capture belongs to another engagement", ErrCustodyInvalid)
	}
	if !cap.PurgedAt.IsZero() && action != domain.EvidenceCustodyPurged && action != domain.EvidenceCustodyDestroyed {
		return fmt.Errorf("%w: evidence capture is purged", ErrCustodyInvalid)
	}
	meta := map[string]any{}
	for k, v := range metadata {
		meta[k] = v
	}
	meta["proof_run_id"] = proof.ID
	meta["intent_hash"] = proof.IntentHash
	meta["plan_hash"] = proof.PlanHash
	meta["engagement_id"] = proof.EngagementID
	if strings.TrimSpace(transferID) != "" {
		meta["transfer_id"] = transferID
	}
	if err := validateCustodyMetadata(meta, 0); err != nil {
		return err
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("%w: encode custody metadata: %v", ErrCustodyInvalid, err)
	}
	now := s.nowUTC()
	entry := domain.EvidenceCustodyEntry{
		EngagementID:   cap.EngagementID,
		CaptureID:      cap.ID,
		Action:         action,
		Actor:          s.actor(),
		ApprovalID:     strings.TrimSpace(approvalID),
		ArtifactID:     cap.ArtifactID,
		ArtifactSHA256: cap.CiphertextSHA256,
		MetadataJSON:   string(metaJSON),
		CreatedAt:      now,
	}
	if err := st.AppendEvidenceCustodyEntry(ctx, entry); err != nil {
		return fmt.Errorf("%w: append custody entry: %v", ErrCustodyInvalid, err)
	}
	if err := st.VerifyEvidenceCustodyChain(ctx, cap.ID); err != nil {
		return fmt.Errorf("%w: %v", ErrCustodyInvalid, err)
	}
	entries, lerr := st.ListEvidenceCustodyEntries(ctx, cap.ID)
	if lerr != nil {
		return lerr
	}
	custodyHash := ""
	if len(entries) > 0 {
		custodyHash = entries[len(entries)-1].Hash
	}
	payload := map[string]any{
		"proof_run_id":     proof.ID,
		"capture_id":       cap.ID,
		"action":           string(action),
		"artifact_id":      cap.ArtifactID,
		"artifact_sha256":  cap.CiphertextSHA256,
		"plaintext_sha256": cap.PlaintextSHA256,
		"custody_hash":     custodyHash,
		"entry_count":      len(entries),
	}
	if strings.TrimSpace(transferID) != "" {
		payload["transfer_id"] = strings.TrimSpace(transferID)
	}
	if strings.TrimSpace(approvalID) != "" {
		payload["approval_id"] = strings.TrimSpace(approvalID)
	}
	if err := s.appendEvent(ctx, "crypto_custody_updated", proof, payload); err != nil {
		return err
	}
	return nil
}

// VerifyCustody recomputes and verifies the complete hash chain for a capture.
func (s *Service) VerifyCustody(ctx context.Context, captureID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	if strings.TrimSpace(captureID) == "" {
		return fmt.Errorf("%w: capture id is required", ErrCustodyInvalid)
	}
	if _, err := st.GetEvidenceCapture(ctx, captureID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: evidence capture %q not found", ErrCustodyInvalid, captureID)
		}
		return err
	}
	if err := st.VerifyEvidenceCustodyChain(ctx, captureID); err != nil {
		return fmt.Errorf("%w: %v", ErrCustodyInvalid, err)
	}
	return nil
}

// ReadCustody returns the ordered custody chain after verifying it.
func (s *Service) ReadCustody(ctx context.Context, captureID string) ([]domain.EvidenceCustodyEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.VerifyCustody(ctx, captureID); err != nil {
		return nil, err
	}
	entries, err := s.Store.ListEvidenceCustodyEntries(ctx, captureID)
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func validRequiredExemptionScope(scope string) bool {
	switch scope {
	case domain.EvidenceScopeUI, domain.EvidenceScopeVerifier,
		domain.EvidenceScopeReport, domain.EvidenceScopeExport:
		return true
	}
	return false
}

// RequireEvidenceExemption fails closed unless the capture is active,
// raw-readable target evidence with a matching unrevoked/unexpired exemption
// for the exact scope and content hash.
func (s *Service) RequireEvidenceExemption(ctx context.Context, captureID, scope string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	if strings.TrimSpace(captureID) == "" {
		return fmt.Errorf("%w: %w: capture id is required", ErrCustodyExemptionRequired, evidence.ErrEvidenceScopeRequired)
	}
	if !validRequiredExemptionScope(scope) {
		return fmt.Errorf("%w: %w: scope %q is not grantable for raw evidence", ErrCustodyExemptionRequired, evidence.ErrEvidenceScopeRequired, scope)
	}
	cap, err := st.GetEvidenceCapture(ctx, captureID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: evidence capture %q not found", ErrCustodyExemptionRequired, evidence.ErrEvidenceScopeRequired, captureID)
		}
		return err
	}
	if !cap.PurgedAt.IsZero() || cap.Custody == domain.CustodyPurged || !cap.RawReadable {
		return fmt.Errorf("%w: %w: capture %s is purged or not raw readable", ErrCustodyExemptionRequired, evidence.ErrEvidencePurged, cap.ID)
	}
	if cap.Class != domain.SecretClassTargetEvidence {
		return fmt.Errorf("%w: %w: capture %s class %q requires promotion/target evidence", ErrCustodyExemptionRequired, evidence.ErrEvidenceScopeRequired, cap.ID, cap.Class)
	}
	now := s.nowUTC()
	ex, err := st.GetActiveEvidenceExemption(ctx, cap.ID, scope, cap.PlaintextSHA256, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: capture %s requires an active %s exemption", ErrCustodyExemptionRequired, evidence.ErrEvidenceScopeRequired, cap.ID, scope)
		}
		return err
	}
	if ex.CaptureID != cap.ID || ex.ArtifactID != cap.ArtifactID ||
		ex.ContentSHA256 != cap.PlaintextSHA256 || ex.Scope != scope || !ex.ActiveAt(now) {
		return fmt.Errorf("%w: %w: capture %s exemption binding mismatch", ErrCustodyExemptionRequired, evidence.ErrEvidenceScopeRequired, cap.ID)
	}
	return nil
}

// VerifyCustodyExemptions verifies the custody chain and active verifier
// exemption for the proof's linked key-finding capture and transfer evidence.
func (s *Service) VerifyCustodyExemptions(ctx context.Context, proofID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	proof, err := st.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	verifyCapture := func(captureID, scope string) error {
		captureID = strings.TrimSpace(captureID)
		if captureID == "" || seen[captureID] {
			return nil
		}
		seen[captureID] = true
		if err := s.VerifyCustody(ctx, captureID); err != nil {
			return err
		}
		return s.RequireEvidenceExemption(ctx, captureID, scope)
	}
	if strings.TrimSpace(proof.KeyFindingID) != "" {
		if finding, ferr := st.GetCryptoWalletFinding(ctx, proof.KeyFindingID); ferr == nil {
			if err := verifyCapture(finding.EvidenceID, domain.EvidenceScopeVerifier); err != nil {
				return err
			}
		}
	}
	if refs := strings.TrimSpace(proof.EvidenceRefsJSON); refs != "" && refs != "[]" {
		var ids []string
		if err := json.Unmarshal([]byte(refs), &ids); err != nil {
			return fmt.Errorf("%w: proof evidence_refs_json is malformed", ErrCustodyInvalid)
		}
		for _, id := range ids {
			if err := verifyCapture(id, domain.EvidenceScopeVerifier); err != nil {
				return err
			}
		}
	}
	transfers, err := st.ListCryptoTransfersByProofRun(ctx, proof.ID)
	if err != nil {
		return err
	}
	for _, t := range transfers {
		if strings.TrimSpace(t.EvidenceID) == "" {
			continue
		}
		if err := verifyCapture(t.EvidenceID, domain.EvidenceScopeVerifier); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) auditCustodyUpdated(ctx context.Context, proof *domain.CryptoProofRun, captureID, transferID string, action domain.EvidenceCustodyAction, txHash, artifactID string) error {
	if s == nil || s.Store == nil || proof == nil {
		return nil
	}
	payload := map[string]any{
		"proof_run_id": proof.ID,
		"capture_id":   captureID,
		"action":       string(action),
		"artifact_id":  artifactID,
		"intent_hash":  proof.IntentHash,
		"plan_hash":    proof.PlanHash,
	}
	if strings.TrimSpace(transferID) != "" {
		payload["transfer_id"] = transferID
	}
	if strings.TrimSpace(txHash) != "" {
		payload["tx_hash"] = txHash
	}
	if entries, err := s.Store.ListEvidenceCustodyEntries(ctx, captureID); err == nil && len(entries) > 0 {
		payload["custody_hash"] = entries[len(entries)-1].Hash
		payload["entry_count"] = len(entries)
	}
	return s.appendEvent(ctx, "crypto_custody_updated", proof, payload)
}
