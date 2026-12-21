package impactproof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/store"
)

var (
	custodyIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	custodyTokenPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_:-]{0,63}$`)
	custodyReasonPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$`)
	custodyHex64Pattern   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	custodyHashRefPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// custodyMetadataKeySpec is the strict allowlist of custody metadata fields.
// Only IDs, hashes, timestamps, modes, counts and flags are accepted; arbitrary
// notes/details or raw proof values are rejected fail-closed.
var custodyMetadataKeySpec = map[string]string{
	"proof_run_id":      "id",
	"engagement_id":     "id",
	"plan_id":           "id",
	"transfer_id":       "id",
	"capture_id":        "id",
	"evidence_id":       "id",
	"approval_id":       "id",
	"artifact_id":       "id",
	"intent_hash":       "derivedhash",
	"plan_hash":         "derivedhash",
	"artifact_sha256":   "derivedhash",
	"plaintext_sha256":  "derivedhash",
	"ciphertext_sha256": "derivedhash",
	"signing_mode":      "token",
	"mode":              "token",
	"action":            "token",
	"status":            "token",
	"reason":            "reason",
	"created_at":        "time",
	"updated_at":        "time",
	"block_number":      "int",
	"confirmations":     "int",
	"attempt":           "int",
	"entry_count":       "int",
	"dry_run":           "bool",
}

var allowedCustodyTokenValues = map[string]map[string]bool{
	"signing_mode": {
		"test": true, "live": true, "dry_run": true, "sign_only": true,
		"preview": true, "lab_local": true, "testnet": true, "mainnet": true,
	},
	"mode": {
		"test": true, "live": true, "dry_run": true, "sign_only": true,
		"preview": true, "lab_local": true, "testnet": true, "mainnet": true,
	},
	"action": {
		"captured": true, "sealed": true, "accessed": true, "exported": true,
		"signed": true, "broadcast": true, "transferred": true, "returned": true,
		"retained": true, "destroyed": true, "purged": true,
	},
	"status": {
		"planned": true, "signed": true, "broadcast": true, "confirmed": true,
		"failed": true, "skipped": true, "reverted": true,
	},
}

var allowedCustodyReasons = map[string]bool{
	"captured": true, "sealed": true, "signed": true, "broadcast": true,
	"transferred": true, "confirmed": true, "retained": true, "returned": true,
	"exported": true, "purged": true, "dry_run": true, "owner_approved": true,
	"approval_finalized": true, "lab_teardown": true, "attestation": true,
	"reconciliation": true, "test_reason": true,
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

func isBase58Charset(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '1' && r <= '9':
		case r >= 'A' && r <= 'H':
		case r >= 'J' && r <= 'N':
		case r >= 'P' && r <= 'Z':
		case r >= 'a' && r <= 'k':
		case r >= 'm' && r <= 'z':
		default:
			return false
		}
	}
	return true
}

func looksLikeWIF(s string) bool {
	if len(s) != 51 && len(s) != 52 {
		return false
	}
	switch s[0] {
	case '5', '9', 'K', 'L', 'c':
		return isBase58Charset(s)
	}
	return false
}

func hasMixedCase(s string) bool {
	upper, lower := false, false
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			upper = true
		}
		if r >= 'a' && r <= 'z' {
			lower = true
		}
	}
	return upper && lower
}

func (s *Service) scanCustodyMetadataString(key, value, captureSHA string, allowHashLike bool) error {
	if len(value) > 256 {
		return fmt.Errorf("%w: custody metadata field %q exceeds maximum length", ErrCustodyInvalid, key)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: custody metadata field %q contains control characters", ErrCustodyInvalid, key)
		}
	}
	if captureSHA != "" && sha256RefBytes([]byte(value)) == captureSHA {
		return fmt.Errorf("%w: custody metadata field %q contains raw evidence value", ErrCustodyInvalid, key)
	}
	if ev := s.evidenceService(); ev != nil {
		if ev.Redactor != nil {
			if ev.Redactor.ContainsExactSecret(value) || ev.Redactor.RedactString(value) != value {
				return fmt.Errorf("%w: custody metadata field %q contains an operator secret", ErrCustodyInvalid, key)
			}
		}
		if ev.Registry != nil && ev.Registry.RedactAll(value, nil) != value {
			return fmt.Errorf("%w: custody metadata field %q contains a registered target/operator secret", ErrCustodyInvalid, key)
		}
	}
	lower := strings.ToLower(value)
	if strings.Contains(lower, "private key") || strings.Contains(lower, "begin ") && strings.Contains(lower, "key") {
		return fmt.Errorf("%w: custody metadata field %q contains key material", ErrCustodyInvalid, key)
	}
	if strings.Count(strings.TrimSpace(value), " ") >= 7 {
		return fmt.Errorf("%w: custody metadata field %q contains a phrase/seed-like value", ErrCustodyInvalid, key)
	}
	if looksLikeWIF(value) {
		return fmt.Errorf("%w: custody metadata field %q contains WIF/key-like material", ErrCustodyInvalid, key)
	}
	if hasMixedCase(value) && len(value) >= 32 {
		return fmt.Errorf("%w: custody metadata field %q contains high-entropy/mixed-case key-like material", ErrCustodyInvalid, key)
	}
	if !allowHashLike {
		stripped := value
		if strings.HasPrefix(stripped, "0x") || strings.HasPrefix(stripped, "0X") {
			stripped = stripped[2:]
		}
		if len(stripped) >= 32 && isAllHex(stripped) {
			return fmt.Errorf("%w: custody metadata field %q contains raw key-like hex material", ErrCustodyInvalid, key)
		}
		if len(value) >= 40 && isBase58Charset(value) {
			return fmt.Errorf("%w: custody metadata field %q contains base58/key-like material", ErrCustodyInvalid, key)
		}
		if len(value) >= 64 {
			return fmt.Errorf("%w: custody metadata field %q contains high-entropy/key-like material", ErrCustodyInvalid, key)
		}
	}
	return nil
}

func (s *Service) validateCustodyIDField(ctx context.Context, key, value string, proof *domain.CryptoProofRun, cap *domain.EvidenceCapture, transferID, approvalID string) error {
	st := s.Store
	invalid := fmt.Errorf("%w: custody metadata field %q is not a server-known identifier", ErrCustodyInvalid, key)
	switch key {
	case "proof_run_id":
		if value != proof.ID {
			return invalid
		}
	case "engagement_id":
		if value != proof.EngagementID {
			return invalid
		}
	case "capture_id":
		if value != cap.ID {
			return invalid
		}
	case "plan_id":
		plans, err := st.ListCryptoSweepPlansByProofRun(ctx, proof.ID)
		if err != nil {
			return invalid
		}
		found := false
		for _, p := range plans {
			if p.ID == value && p.EngagementID == proof.EngagementID {
				found = true
				break
			}
		}
		if !found {
			return invalid
		}
	case "transfer_id":
		transfers, err := st.ListCryptoTransfersByProofRun(ctx, proof.ID)
		if err != nil {
			return invalid
		}
		found := false
		for _, t := range transfers {
			if t.ID == value && t.EngagementID == proof.EngagementID {
				found = true
				break
			}
		}
		if !found || (transferID != "" && value != strings.TrimSpace(transferID)) {
			return invalid
		}
	case "evidence_id":
		if value == cap.ID {
			return nil
		}
		if strings.TrimSpace(proof.KeyFindingID) != "" {
			if finding, err := st.GetCryptoWalletFinding(ctx, proof.KeyFindingID); err == nil &&
				finding.EngagementID == proof.EngagementID && finding.EvidenceID == value {
				return nil
			}
		}
		return invalid
	case "artifact_id":
		if value == cap.ArtifactID {
			return nil
		}
		if strings.TrimSpace(proof.KeyFindingID) != "" {
			if finding, err := st.GetCryptoWalletFinding(ctx, proof.KeyFindingID); err == nil &&
				finding.EngagementID == proof.EngagementID && finding.ArtifactID != "" && finding.ArtifactID == value {
				return nil
			}
		}
		return invalid
	case "approval_id":
		a, err := st.GetApproval(ctx, value)
		if err != nil || a.EngagementID != proof.EngagementID {
			return invalid
		}
		if strings.TrimSpace(approvalID) != "" && value != strings.TrimSpace(approvalID) {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}

func (s *Service) validateCustodyMetadata(ctx context.Context, metadata map[string]any, proof *domain.CryptoProofRun, cap *domain.EvidenceCapture, transferID, approvalID string) error {
	expectedHashes := map[string]string{
		"intent_hash":       proof.IntentHash,
		"plan_hash":         proof.PlanHash,
		"plaintext_sha256":  cap.PlaintextSHA256,
		"ciphertext_sha256": cap.CiphertextSHA256,
		"artifact_sha256":   cap.CiphertextSHA256,
	}
	captureSHA := cap.PlaintextSHA256
	for key, value := range metadata {
		spec, ok := custodyMetadataKeySpec[key]
		if !ok {
			return fmt.Errorf("%w: custody metadata field %q is not permitted", ErrCustodyInvalid, key)
		}
		switch spec {
		case "id":
			v, ok := value.(string)
			if !ok || !custodyIDPattern.MatchString(v) {
				return fmt.Errorf("%w: custody metadata field %q must be a safe identifier", ErrCustodyInvalid, key)
			}
			if err := s.validateCustodyIDField(ctx, key, v, proof, cap, transferID, approvalID); err != nil {
				return err
			}
			if err := s.scanCustodyMetadataString(key, v, captureSHA, false); err != nil {
				return err
			}
		case "derivedhash":
			v, ok := value.(string)
			if !ok {
				return fmt.Errorf("%w: custody metadata field %q must be a server-derived hash string", ErrCustodyInvalid, key)
			}
			expected, ok := expectedHashes[key]
			if !ok || expected == "" || v != expected {
				return fmt.Errorf("%w: custody metadata field %q must match the server-derived hash", ErrCustodyInvalid, key)
			}
			valid := custodyHashRefPattern.MatchString(v) || custodyHex64Pattern.MatchString(v)
			if !valid {
				return fmt.Errorf("%w: custody metadata field %q must be sha256:<64 hex> or 64 hex", ErrCustodyInvalid, key)
			}
			if err := s.scanCustodyMetadataString(key, v, captureSHA, true); err != nil {
				return err
			}
		case "token":
			v, ok := value.(string)
			if !ok || !custodyTokenPattern.MatchString(v) || !allowedCustodyTokenValues[key][v] {
				return fmt.Errorf("%w: custody metadata field %q must be an allowlisted token for that field", ErrCustodyInvalid, key)
			}
			if err := s.scanCustodyMetadataString(key, v, captureSHA, false); err != nil {
				return err
			}
		case "reason":
			v, ok := value.(string)
			if !ok || !custodyReasonPattern.MatchString(v) || !allowedCustodyReasons[v] {
				return fmt.Errorf("%w: custody metadata field %q must be an allowlisted reason", ErrCustodyInvalid, key)
			}
			if err := s.scanCustodyMetadataString(key, v, captureSHA, false); err != nil {
				return err
			}
		case "time":
			v, ok := value.(string)
			if !ok {
				return fmt.Errorf("%w: custody metadata field %q must be an RFC3339 timestamp", ErrCustodyInvalid, key)
			}
			if _, err := time.Parse(time.RFC3339Nano, v); err != nil {
				return fmt.Errorf("%w: custody metadata field %q must be an RFC3339 timestamp", ErrCustodyInvalid, key)
			}
			if err := s.scanCustodyMetadataString(key, v, captureSHA, false); err != nil {
				return err
			}
		case "int":
			switch tv := value.(type) {
			case int, int64, uint64:
			case json.Number:
				if _, err := tv.Int64(); err != nil {
					return fmt.Errorf("%w: custody metadata field %q must be an integer", ErrCustodyInvalid, key)
				}
			default:
				return fmt.Errorf("%w: custody metadata field %q must be an integer", ErrCustodyInvalid, key)
			}
		case "bool":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%w: custody metadata field %q must be a boolean", ErrCustodyInvalid, key)
			}
		default:
			return fmt.Errorf("%w: custody metadata field %q has unsupported schema", ErrCustodyInvalid, key)
		}
	}
	return nil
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
	transferID = strings.TrimSpace(transferID)
	approvalID = strings.TrimSpace(approvalID)
	if transferID != "" {
		transfers, terr := st.ListCryptoTransfersByProofRun(ctx, proof.ID)
		if terr != nil {
			return fmt.Errorf("%w: load proof transfers: %v", ErrCustodyInvalid, terr)
		}
		found := false
		for _, tr := range transfers {
			if tr.ID == transferID && tr.EngagementID == proof.EngagementID {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: transfer_id is not a server-known transfer for this proof", ErrCustodyInvalid)
		}
	}
	if approvalID != "" {
		a, aerr := st.GetApproval(ctx, approvalID)
		if aerr != nil || a.EngagementID != proof.EngagementID {
			return fmt.Errorf("%w: approval_id is not a server-known approval for this engagement", ErrCustodyInvalid)
		}
	}
	meta := map[string]any{}
	for k, v := range metadata {
		meta[k] = v
	}
	// Validate caller-supplied values before adding server-owned linkage keys so
	// a caller cannot smuggle raw material under a key later overwritten.
	if err := s.validateCustodyMetadata(ctx, meta, proof, cap, transferID, approvalID); err != nil {
		return err
	}
	meta["proof_run_id"] = proof.ID
	if strings.TrimSpace(proof.IntentHash) != "" {
		meta["intent_hash"] = proof.IntentHash
	}
	if strings.TrimSpace(proof.PlanHash) != "" {
		meta["plan_hash"] = proof.PlanHash
	}
	meta["engagement_id"] = proof.EngagementID
	if transferID != "" {
		meta["transfer_id"] = transferID
	}
	if err := s.validateCustodyMetadata(ctx, meta, proof, cap, transferID, approvalID); err != nil {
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
		ApprovalID:     approvalID,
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
// Missing/dangling/wrong-engagement findings, empty evidence linkage, DB
// errors and missing exemptions fail closed.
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
		return fmt.Errorf("%w: load proof run: %v", ErrCustodyInvalid, err)
	}
	seen := map[string]bool{}
	verifyCapture := func(captureID, scope string) error {
		captureID = strings.TrimSpace(captureID)
		if captureID == "" {
			return fmt.Errorf("%w: empty evidence capture linkage", ErrCustodyInvalid)
		}
		if seen[captureID] {
			return nil
		}
		seen[captureID] = true
		if err := s.VerifyCustody(ctx, captureID); err != nil {
			return err
		}
		return s.RequireEvidenceExemption(ctx, captureID, scope)
	}
	if strings.TrimSpace(proof.KeyFindingID) == "" {
		return fmt.Errorf("%w: proof has no key finding", ErrCustodyInvalid)
	}
	finding, ferr := st.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
	if ferr != nil {
		return fmt.Errorf("%w: load key finding: %v", ErrCustodyInvalid, ferr)
	}
	if finding.EngagementID != proof.EngagementID {
		return fmt.Errorf("%w: key finding belongs to another engagement", ErrCustodyInvalid)
	}
	if strings.TrimSpace(finding.EvidenceID) == "" {
		return fmt.Errorf("%w: key finding has no evidence capture linkage", ErrCustodyInvalid)
	}
	if err := verifyCapture(finding.EvidenceID, domain.EvidenceScopeVerifier); err != nil {
		return err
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
		return fmt.Errorf("%w: list transfers: %v", ErrCustodyInvalid, err)
	}
	for _, t := range transfers {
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
