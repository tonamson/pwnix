package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// V5 authorized target evidence service constants and event kinds.
const (
	SealedEvidenceMediaType = "application/vnd.pwnix.evidence+sealed"
	maxEvidenceCaptureBytes = int64(8 << 20)

	EventCryptoEvidenceCaptured = "crypto_evidence_captured"
	EventCryptoEvidenceRevealed = "crypto_evidence_revealed"
	EventCryptoEvidencePurged   = "crypto_evidence_purged"
	EventCryptoEvidencePromoted = "crypto_evidence_promoted"
	EventOperatorSecretInTarget = "operator_secret_in_target"
	EventCryptoCustodyUpdated   = "crypto_custody_updated"
)

// Service is the V5 authorized target evidence capture/read/purge service.
// It extends the existing V4 evidence package additively; V4 Store/Capture/
// OpenRaw/ScopeCaptureBinder/Exemptor/AppendixSource stay unchanged.
type Service struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Sealer    *secrets.Sealer
	Verify    *verify.Service
	Redactor  *vault.Redactor
	Registry  *Registry
	Now       func() time.Time
	NewID     func() string
}

// CaptureRequest is the caller-supplied input for capturing one authorized
// target or lab-seed evidence value.
type CaptureRequest struct {
	EngagementID           string
	RunID                  string
	NodeID                 string
	FindingID              string
	LabID                  string
	OperationID            string
	Class                  domain.SecretClass
	Kind                   domain.EvidenceKind
	Format                 string
	Chain                  string
	Address                string
	Source                 string
	SourceRef              string
	Data                   []byte
	ProvenanceJSON         json.RawMessage
	RequestExemptionScopes []string
	RetentionDays          int
	CapturedBy             string
}

var registryInitMu sync.Mutex

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) nextID() string {
	if s != nil && s.NewID != nil {
		if id := strings.TrimSpace(s.NewID()); id != "" {
			return id
		}
	}
	return "cap_" + uuid.NewString()
}

func sha256Ref(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *Service) ensureRegistry() *Registry {
	if s == nil {
		return nil
	}
	registryInitMu.Lock()
	if s.Registry == nil {
		s.Registry = NewRegistry(s.Store, s.Redactor)
	}
	reg := s.Registry
	registryInitMu.Unlock()
	rememberStoreRuntime(s.Store, s.Artifacts, s.Sealer, s.Now)
	reg.bindRuntime(s.Store, s.Artifacts, s.Sealer, s.Redactor, s.Now)
	return reg
}

func maskedPreview(kind domain.EvidenceKind, data []byte) string {
	prefix := string(domain.CanonicalCryptoEvidenceKind(kind))
	if len(data) <= 8 {
		return prefix + ":…"
	}
	suffix := "…"
	if utf8.Valid(data) {
		var runes []rune
		for _, r := range string(data) {
			if unicode.IsPrint(r) {
				runes = append(runes, r)
			} else {
				runes = nil
				break
			}
		}
		if len(runes) > 0 {
			start := len(runes) - 4
			if start < 0 {
				start = 0
			}
			suffix = "…" + string(runes[start:])
		}
	}
	if suffix == "…" {
		tail := data[len(data)-2:]
		suffix = "…" + hex.EncodeToString(tail)
	}
	preview := prefix + ":" + suffix
	if len(preview) > 256 {
		preview = preview[:256]
	}
	return preview
}

// appendCustody records one hash-chained custody entry.
func (s *Service) appendCustody(ctx context.Context, cap domain.EvidenceCapture, action domain.EvidenceCustodyAction, actor, artifactID, artifactSHA256 string, metadata map[string]any) error {
	meta := "{}"
	if len(metadata) > 0 {
		data, err := json.Marshal(metadata)
		if err != nil {
			return fmt.Errorf("evidence: encode custody metadata: %w", err)
		}
		meta = string(data)
	}
	return s.Store.AppendEvidenceCustodyEntry(ctx, domain.EvidenceCustodyEntry{
		EngagementID:   cap.EngagementID,
		CaptureID:      cap.ID,
		Action:         action,
		Actor:          actor,
		ArtifactID:     artifactID,
		ArtifactSHA256: artifactSHA256,
		MetadataJSON:   meta,
		CreatedAt:      s.nowUTC(),
	})
}

// appendEvent appends a hash-chained audit/security event. Callers pass only
// IDs, hashes and counts; raw evidence bytes never enter event payloads.
func (s *Service) appendEvent(ctx context.Context, kind, actorID, runID, nodeID string, payload map[string]any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("evidence: encode event payload: %w", err)
	}
	if s.Redactor != nil {
		data = []byte(s.Redactor.RedactString(string(data)))
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		r := runID
		runPtr = &r
	}
	if strings.TrimSpace(actorID) == "" {
		actorID = "operator"
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: string(data),
		RunID:       runPtr,
		Ts:          s.nowUTC(),
	})
	if err != nil {
		return fmt.Errorf("evidence: append %s event: %w", kind, err)
	}
	return nil
}

// decryptCaptureArtifact reads the sealed artifact, verifies ciphertext hash,
// decrypts in memory, and verifies plaintext hash/size against the capture
// metadata. Errors never include raw bytes.
func decryptCaptureArtifact(ctx context.Context, art *artifacts.Store, sealer *secrets.Sealer, cap domain.EvidenceCapture) ([]byte, error) {
	if art == nil || sealer == nil {
		return nil, errors.New("evidence: artifact store or sealer is not configured")
	}
	if strings.TrimSpace(cap.ArtifactID) == "" {
		return nil, fmt.Errorf("%w: capture %s has no sealed artifact", ErrEvidenceHashMismatch, cap.ID)
	}
	limit := maxEvidenceCaptureBytes + (1 << 20)
	ciphertext, rec, err := art.Read(ctx, cap.ArtifactID, limit)
	if err != nil {
		return nil, fmt.Errorf("evidence: read sealed artifact for capture %s: %w", cap.ID, err)
	}
	if rec != nil && rec.MediaType != "" && rec.MediaType != SealedEvidenceMediaType {
		return nil, fmt.Errorf("%w: sealed artifact media type mismatch for capture %s", ErrEvidenceHashMismatch, cap.ID)
	}
	gotCipherHash := sha256Ref(ciphertext)
	if gotCipherHash != cap.CiphertextSHA256 {
		return nil, fmt.Errorf("%w: ciphertext hash mismatch for capture %s", ErrEvidenceHashMismatch, cap.ID)
	}
	plaintext, err := sealer.Open(ciphertext)
	zeroBytes(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: sealed artifact decryption failed for capture %s", ErrEvidenceHashMismatch, cap.ID)
	}
	if sha256Ref(plaintext) != cap.PlaintextSHA256 {
		zeroBytes(plaintext)
		return nil, fmt.Errorf("%w: plaintext hash mismatch for capture %s", ErrEvidenceHashMismatch, cap.ID)
	}
	if cap.SizeBytes >= 0 && int64(len(plaintext)) != cap.SizeBytes {
		zeroBytes(plaintext)
		return nil, fmt.Errorf("%w: plaintext size mismatch for capture %s", ErrEvidenceHashMismatch, cap.ID)
	}
	return plaintext, nil
}

// Capture validates, operator-secret scans, seals, persists, audits and
// registers one authorized target proof value. SecretClassOperator is always
// rejected before any artifact or row is created. Lab seeds are captured
// masked and are not raw-readable until promoted.
func (s *Service) Capture(ctx context.Context, in CaptureRequest) (domain.EvidenceCapture, error) {
	var zero domain.EvidenceCapture
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Sealer == nil || s.Verify == nil {
		return zero, errors.New("evidence: service store/artifacts/sealer/verify are not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if in.Class == domain.SecretClassOperator {
		return zero, fmt.Errorf("%w: operator-class secrets are never captured as evidence", ErrOperatorClassNotCapturable)
	}
	if in.Class == "" || !in.Class.Valid() {
		return zero, fmt.Errorf("evidence: explicit secret class is required (got %q)", in.Class)
	}
	if s.Redactor == nil {
		return zero, errors.New("evidence: operator secret redactor is not configured")
	}
	capturedBy := strings.TrimSpace(in.CapturedBy)
	if capturedBy == "" {
		capturedBy = "operator"
	}
	if err := validateActor(capturedBy); err != nil {
		return zero, err
	}
	if len(in.Data) == 0 {
		return zero, errors.New("evidence: capture data is required")
	}
	if int64(len(in.Data)) > maxEvidenceCaptureBytes {
		return zero, fmt.Errorf("evidence_too_large: capture is %d bytes, limit is %d", len(in.Data), maxEvidenceCaptureBytes)
	}
	if strings.TrimSpace(in.EngagementID) == "" {
		return zero, fmt.Errorf("%w: engagement_id is required", ErrEvidenceScopeRequired)
	}
	if _, err := s.Store.GetEngagement(ctx, in.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: engagement %q is not authorized for evidence capture", ErrEvidenceScopeRequired, in.EngagementID)
		}
		return zero, err
	}
	if strings.TrimSpace(in.FindingID) != "" {
		finding, err := s.Store.GetFinding(ctx, in.FindingID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return zero, fmt.Errorf("%w: finding %q is not bound to engagement %q", ErrEvidenceScopeRequired, in.FindingID, in.EngagementID)
			}
			return zero, err
		}
		if finding.EngagementID != in.EngagementID {
			return zero, fmt.Errorf("%w: finding %q belongs to another engagement", ErrEvidenceScopeRequired, in.FindingID)
		}
	}
	kind := domain.CanonicalCryptoEvidenceKind(in.Kind)
	if kind == "" || !kind.ValidCryptoEvidenceKind() {
		return zero, fmt.Errorf("evidence: unsupported evidence kind %q", in.Kind)
	}
	format := strings.TrimSpace(in.Format)
	if format == "" {
		format = string(domain.KeyFormatGenericSecret)
	}
	scopes, err := normalizeRequestedScopes(in.RequestExemptionScopes)
	if err != nil {
		return zero, err
	}
	if in.Class == domain.SecretClassLabSeed {
		// Lab seeds are captured masked and never receive exemptions,
		// regardless of requested scopes.
		scopes = nil
	}
	now := s.nowUTC()
	retentionUntil, err := ComputeRetentionUntil(now, in.RetentionDays, false)
	if err != nil {
		return zero, err
	}
	provenance := strings.TrimSpace(string(in.ProvenanceJSON))
	if provenance == "" {
		provenance = "{}"
	}
	policy := "evidence_raw:read"
	rawReadable := true
	if in.Class == domain.SecretClassLabSeed {
		policy = "masked"
		rawReadable = false
	}
	preview := maskedPreview(kind, in.Data)

	// Validate all metadata/class/format rules before operator scanning and
	// sealing so invalid requests fail closed with no side effects.
	preflight := domain.EvidenceCapture{
		ID: "cap_preflight", EngagementID: in.EngagementID, RunID: in.RunID,
		NodeID: in.NodeID, FindingID: in.FindingID, LabID: in.LabID,
		OperationID: in.OperationID, Class: in.Class, OriginClass: in.Class,
		Kind: kind, Format: format, Chain: domain.Chain(in.Chain),
		Address: in.Address, Source: in.Source, SourceRef: in.SourceRef,
		MediaType: SealedEvidenceMediaType, Encoding: "raw",
		StorageRef: "artifact:pending", KeyVersion: s.Sealer.KeyVersion(),
		PlaintextSHA256:  "sha256:" + strings.Repeat("a", 64),
		CiphertextSHA256: "sha256:" + strings.Repeat("b", 64),
		SizeBytes:        int64(len(in.Data)), MaskedPreview: preview,
		RawReadable: rawReadable, ProvenanceJSON: provenance,
		Custody: domain.CustodyCaptured, AccessPolicy: policy,
		Exempt:         in.Class == domain.SecretClassTargetEvidence,
		RetentionUntil: retentionUntil, CapturedBy: capturedBy,
		CapturedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if err := preflight.Validate(); err != nil {
		return zero, err
	}
	if in.Class == domain.SecretClassLabSeed {
		// Lab seeds carry origin_class=lab_seed and must stay masked/non-exempt.
		preflight.Exempt = false
		if err := preflight.Validate(); err != nil {
			return zero, err
		}
	}

	// Operator-secret scan runs before sealing. Only a security event with
	// secret hash/type is written; no artifact/evidence row and no raw value.
	rawString := string(in.Data)
	if s.Redactor.ContainsExactSecret(rawString) {
		hashes := make([]string, 0, 2)
		seen := map[string]struct{}{}
		for _, span := range s.Redactor.ExactSecretSpans(rawString) {
			if span[0] < 0 || span[1] > len(rawString) || span[1] <= span[0] {
				continue
			}
			h := sha256Ref([]byte(rawString[span[0]:span[1]]))
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				hashes = append(hashes, h)
			}
		}
		if len(hashes) == 0 {
			// Fallback: hash the full payload (never store the value itself).
			hashes = append(hashes, sha256Ref(in.Data))
		}
		sort.Strings(hashes)
		payload := map[string]any{
			"engagement_id": in.EngagementID,
			"secret_type":   "operator_secret",
			"secret_hash":   hashes[0],
			"secret_hashes": hashes,
			"class":         string(in.Class),
			"kind":          string(kind),
			"format":        format,
		}
		eventErr := s.appendEvent(ctx, EventOperatorSecretInTarget, capturedBy, in.RunID, in.NodeID, payload)
		denial := fmt.Errorf("%w: operator secret detected in target bytes; rotate the affected secret", ErrOperatorSecretInTarget)
		if eventErr != nil {
			return zero, errors.Join(denial, eventErr)
		}
		return zero, denial
	}

	plain := append([]byte(nil), in.Data...)
	defer zeroBytes(plain)
	plainRef := sha256Ref(plain)
	sealed, err := s.Sealer.Seal(plain)
	if err != nil {
		return zero, fmt.Errorf("evidence: seal target evidence: %w", err)
	}
	defer zeroBytes(sealed)
	cipherRef := sha256Ref(sealed)
	capID := s.nextID()
	artifact, err := s.Artifacts.Put(ctx, in.RunID, "evidence_capture:"+capID, domain.ArtifactGenerated, SealedEvidenceMediaType, sealed)
	if err != nil {
		return zero, fmt.Errorf("evidence: store sealed artifact: %w", err)
	}
	cleanupArtifact := func() {
		_, _ = s.Artifacts.DeleteIfUnreferenced(context.Background(), artifact.ID)
		rec, gerr := s.Store.GetArtifact(context.Background(), artifact.ID)
		if gerr == nil {
			_ = s.Artifacts.RemoveArtifactFile(*rec)
		}
	}

	cap := preflight
	cap.ID = capID
	cap.ArtifactID = artifact.ID
	cap.StorageRef = "artifact:" + artifact.ID
	cap.PlaintextSHA256 = plainRef
	cap.CiphertextSHA256 = cipherRef
	cap.Exempt = cap.Class == domain.SecretClassTargetEvidence
	if cap.Class == domain.SecretClassLabSeed {
		cap.AccessPolicy = "masked"
		cap.Exempt = false
	}
	if err := cap.Validate(); err != nil {
		cleanupArtifact()
		return zero, err
	}
	if err := s.Store.CreateEvidenceCapture(ctx, cap); err != nil {
		cleanupArtifact()
		return zero, err
	}
	for _, scope := range scopes {
		ex := domain.EvidenceExemption{
			ID:            "ex_" + uuid.NewString(),
			CaptureID:     cap.ID,
			ArtifactID:    cap.ArtifactID,
			ContentSHA256: cap.PlaintextSHA256,
			Scope:         scope,
			Reason:        "requested at capture",
			ApprovedBy:    capturedBy,
			ApprovedAt:    now,
			CreatedAt:     now,
		}
		if err := s.Store.CreateEvidenceExemption(ctx, ex); err != nil {
			return zero, err
		}
	}

	reg := s.ensureRegistry()
	if cap.Class == domain.SecretClassTargetEvidence {
		if err := reg.Add(cap.ID, cap.Class, in.Data, scopes); err != nil {
			return zero, err
		}
	} else {
		reg.AddMasked(cap.ID, in.Data)
	}

	if err := s.appendCustody(ctx, cap, domain.EvidenceCustodyCaptured, capturedBy, cap.ArtifactID, cap.CiphertextSHA256, map[string]any{
		"class": string(cap.Class), "origin_class": string(cap.OriginClass),
		"kind": string(cap.Kind), "format": cap.Format, "source": cap.Source,
	}); err != nil {
		return zero, err
	}
	if err := s.appendCustody(ctx, cap, domain.EvidenceCustodySealed, capturedBy, cap.ArtifactID, cap.CiphertextSHA256, map[string]any{
		"media_type": cap.MediaType, "key_version": cap.KeyVersion,
	}); err != nil {
		return zero, err
	}

	evidenceProv := map[string]any{
		"evidence_capture_id": cap.ID,
		"class":               string(cap.Class),
		"origin_class":        string(cap.OriginClass),
		"kind":                string(cap.Kind),
		"format":              cap.Format,
		"source":              cap.Source,
		"source_ref":          cap.SourceRef,
		"chain":               string(cap.Chain),
		"address":             cap.Address,
		"masked_preview":      cap.MaskedPreview,
		"plaintext_sha256":    cap.PlaintextSHA256,
		"ciphertext_sha256":   cap.CiphertextSHA256,
		"media_type":          cap.MediaType,
	}
	evidenceProvJSON, err := json.Marshal(evidenceProv)
	if err != nil {
		return zero, fmt.Errorf("evidence: encode evidence provenance: %w", err)
	}
	if _, err := s.Verify.AddEvidence(ctx, domain.Evidence{
		EngagementID:   cap.EngagementID,
		RunID:          cap.RunID,
		FindingID:      cap.FindingID,
		Kind:           domain.EvidenceKindArtifact,
		Title:          "sealed evidence capture " + cap.ID,
		ArtifactID:     cap.ArtifactID,
		SHA256:         strings.TrimPrefix(cap.CiphertextSHA256, "sha256:"),
		ProvenanceJSON: string(evidenceProvJSON),
		Trust:          domain.EvidenceTrustDerived,
		CreatedAt:      now,
	}); err != nil {
		return zero, fmt.Errorf("evidence: add evidence metadata: %w", err)
	}

	eventPayload := map[string]any{
		"capture_id":        cap.ID,
		"engagement_id":     cap.EngagementID,
		"artifact_id":       cap.ArtifactID,
		"plaintext_sha256":  cap.PlaintextSHA256,
		"ciphertext_sha256": cap.CiphertextSHA256,
		"size_bytes":        cap.SizeBytes,
		"exemption_count":   len(scopes),
		"custody_count":     2,
	}
	if err := s.appendEvent(ctx, EventCryptoEvidenceCaptured, capturedBy, cap.RunID, cap.NodeID, eventPayload); err != nil {
		return zero, err
	}
	if loaded, err := s.Store.GetEvidenceCapture(ctx, cap.ID); err == nil {
		return *loaded, nil
	}
	return cap, nil
}

// OpenRaw loads a capture, requires an active exemption matching capture,
// artifact and content hash for the purpose's scope, decrypts in memory,
// verifies hashes, audits the read and returns the plaintext. Purged,
// unpromoted lab seed, missing-scope, expired/revoked and hash-mismatched
// requests fail closed with no raw bytes in errors/audit.
func (s *Service) OpenRaw(ctx context.Context, captureID string, actor Actor, purpose Purpose) ([]byte, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Sealer == nil {
		return nil, errors.New("evidence: service store/artifacts/sealer are not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	actorName, err := s.actorName(actor)
	if err != nil {
		return nil, err
	}
	cap, err := s.Store.GetEvidenceCapture(ctx, captureID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("evidence: capture %q was not found: %w", captureID, err)
		}
		return nil, err
	}
	auditDeny := func(reason string, denial error) ([]byte, error) {
		auditErr := s.recordEvidenceAccess(ctx, cap.ID, actorName, domain.EvidenceAccessRawRead, "read_raw", purpose, false, reason, cap.PlaintextSHA256)
		if auditErr != nil {
			return nil, errors.Join(denial, fmt.Errorf("evidence: audit denied access: %w", auditErr))
		}
		return nil, denial
	}
	if !cap.PurgedAt.IsZero() || cap.Custody == domain.CustodyPurged {
		return auditDeny("purged", fmt.Errorf("%w: capture %s", ErrEvidencePurged, cap.ID))
	}
	if cap.Class == domain.SecretClassLabSeed {
		return auditDeny("lab_seed_not_promoted", fmt.Errorf("%w: capture %s", ErrLabSeedNotPromoted, cap.ID))
	}
	if cap.Class != domain.SecretClassTargetEvidence {
		return auditDeny("class_not_readable", fmt.Errorf("%w: capture class %q is not readable", ErrEvidenceScopeRequired, cap.Class))
	}
	if !cap.RawReadable {
		return auditDeny("purged", fmt.Errorf("%w: capture %s raw evidence is no longer readable", ErrEvidencePurged, cap.ID))
	}
	scope, ok := ScopeForPurpose(purpose)
	if !ok {
		return auditDeny("invalid_purpose", fmt.Errorf("%w: purpose %q is not a valid raw evidence purpose", ErrEvidenceScopeRequired, purpose))
	}
	now := s.nowUTC()
	ex, err := s.Store.GetActiveEvidenceExemption(ctx, cap.ID, scope, cap.PlaintextSHA256, now)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		reason := "scope_required"
		hashMismatch := false
		artifactMismatch := false
		revoked := false
		expired := false
		sameContent := false
		rows, lerr := s.Store.ListEvidenceExemptions(ctx, cap.ID)
		if lerr == nil {
			for _, row := range rows {
				if row.Scope != scope {
					continue
				}
				if row.ContentSHA256 == cap.PlaintextSHA256 {
					sameContent = true
					if row.ArtifactID != "" && row.ArtifactID != cap.ArtifactID {
						artifactMismatch = true
					}
					if !row.RevokedAt.IsZero() {
						revoked = true
					}
					if !row.ExpiresAt.IsZero() && !now.Before(row.ExpiresAt) {
						expired = true
					}
				} else if row.ContentSHA256 != "" {
					hashMismatch = true
				}
			}
		}
		switch {
		case artifactMismatch:
			return auditDeny("exemption_artifact_mismatch", fmt.Errorf("%w: exemption artifact binding does not match capture %s", ErrEvidenceHashMismatch, cap.ID))
		case hashMismatch && !sameContent:
			return auditDeny("exemption_hash_mismatch", fmt.Errorf("%w: exemption content hash does not match capture %s", ErrEvidenceHashMismatch, cap.ID))
		case revoked:
			reason = "exemption_revoked"
		case expired:
			reason = "exemption_expired"
		}
		return auditDeny(reason, fmt.Errorf("%w: capture %s requires an active %s exemption", ErrEvidenceScopeRequired, cap.ID, scope))
	}
	if ex.ArtifactID != "" && ex.ArtifactID != cap.ArtifactID {
		return auditDeny("exemption_artifact_mismatch", fmt.Errorf("%w: exemption artifact binding does not match capture %s", ErrEvidenceHashMismatch, cap.ID))
	}
	plaintext, err := decryptCaptureArtifact(ctx, s.Artifacts, s.Sealer, *cap)
	if err != nil {
		if errors.Is(err, ErrEvidenceHashMismatch) {
			return auditDeny("hash_mismatch", err)
		}
		return auditDeny("artifact_unavailable", err)
	}
	if err := s.appendCustody(ctx, *cap, domain.EvidenceCustodyAccessed, actorName, cap.ArtifactID, cap.CiphertextSHA256, map[string]any{
		"purpose": string(purpose), "scope": scope, "actor": actorName,
	}); err != nil {
		zeroBytes(plaintext)
		return nil, err
	}
	if err := s.recordEvidenceAccess(ctx, cap.ID, actorName, domain.EvidenceAccessRawRead, "read_raw", purpose, true, "authorized raw evidence read", cap.PlaintextSHA256); err != nil {
		zeroBytes(plaintext)
		return nil, err
	}
	if err := s.appendEvent(ctx, EventCryptoEvidenceRevealed, actorName, cap.RunID, cap.NodeID, map[string]any{
		"capture_id": cap.ID, "engagement_id": cap.EngagementID,
		"purpose": string(purpose), "scope": scope,
		"plaintext_sha256": cap.PlaintextSHA256, "artifact_id": cap.ArtifactID,
		"class": string(cap.Class), "kind": string(cap.Kind),
	}); err != nil {
		zeroBytes(plaintext)
		return nil, err
	}
	return plaintext, nil
}

// PromoteLabSeed promotes a masked lab_seed capture to target_evidence while
// preserving origin_class=lab_seed. Promotion records the operator action and
// provenance marker, decrypts the sealed artifact for the registry (masked
// lab seeds are never registered), appends a custody promotion entry and
// emits an audit event. Promotion itself is the operator approval for the
// class change; raw access still requires an explicit scoped exemption.
func (s *Service) PromoteLabSeed(ctx context.Context, captureID, actor, reason string) (domain.EvidenceCapture, error) {
	var zero domain.EvidenceCapture
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Sealer == nil {
		return zero, errors.New("evidence: service store/artifacts/sealer are not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if strings.TrimSpace(actor) == "" {
		return zero, errors.New("evidence: promotion requires an operator actor")
	}
	if err := validateActor(actor); err != nil {
		return zero, err
	}
	if strings.TrimSpace(reason) == "" {
		return zero, errors.New("evidence: promotion requires a reason")
	}
	cap, err := s.Store.GetEvidenceCapture(ctx, captureID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("evidence: capture %q was not found: %w", captureID, err)
		}
		return zero, err
	}
	if !cap.PurgedAt.IsZero() || cap.Custody == domain.CustodyPurged {
		return zero, fmt.Errorf("%w: capture %s", ErrEvidencePurged, cap.ID)
	}
	if cap.Class != domain.SecretClassLabSeed || cap.OriginClass != domain.SecretClassLabSeed {
		return zero, fmt.Errorf("evidence: capture %s is not an unpromoted lab_seed capture (class=%s origin=%s)", cap.ID, cap.Class, cap.OriginClass)
	}
	if strings.TrimSpace(cap.Source) == "" && strings.TrimSpace(cap.LabID) == "" {
		return zero, errors.New("evidence: lab seed promotion requires lab provenance")
	}
	provObj := map[string]any{}
	if strings.TrimSpace(cap.ProvenanceJSON) != "" {
		if err := json.Unmarshal([]byte(cap.ProvenanceJSON), &provObj); err != nil {
			provObj = map[string]any{}
		}
	}
	now := s.nowUTC()
	provObj[domain.LabSeedPromotionProvenanceKey] = true
	provObj["promoted_from"] = "lab_seed"
	provObj["promoted_by"] = actor
	provObj["promotion_reason"] = s.safeReason(reason)
	provObj["promoted_at"] = now.Format(time.RFC3339Nano)
	if cap.LabID != "" {
		provObj["lab_id"] = cap.LabID
	}
	if cap.Source != "" {
		provObj["origin_source"] = cap.Source
	}
	provJSON, err := json.Marshal(provObj)
	if err != nil {
		return zero, fmt.Errorf("evidence: encode promotion provenance: %w", err)
	}
	raw, err := decryptCaptureArtifact(ctx, s.Artifacts, s.Sealer, *cap)
	if err != nil {
		return zero, err
	}
	defer zeroBytes(raw)
	if err := s.Store.UpdateEvidenceCapturePromotion(ctx, cap.ID, string(provJSON), now); err != nil {
		return zero, err
	}
	promoted, err := s.Store.GetEvidenceCapture(ctx, cap.ID)
	if err != nil {
		return zero, err
	}
	if err := promoted.Validate(); err != nil {
		return zero, err
	}
	scopes := make([]string, 0, 2)
	seen := map[string]struct{}{}
	if exemptions, lerr := s.Store.ListEvidenceExemptions(ctx, promoted.ID); lerr == nil {
		for _, ex := range exemptions {
			if !ex.ActiveAt(now) || !isAllowedExemptionScope(ex.Scope) {
				continue
			}
			if ex.ContentSHA256 != promoted.PlaintextSHA256 {
				continue
			}
			if ex.ArtifactID != "" && ex.ArtifactID != promoted.ArtifactID {
				continue
			}
			if _, ok := seen[ex.Scope]; !ok {
				seen[ex.Scope] = struct{}{}
				scopes = append(scopes, ex.Scope)
			}
		}
	}
	sort.Strings(scopes)
	reg := s.ensureRegistry()
	if err := reg.Add(promoted.ID, domain.SecretClassTargetEvidence, raw, scopes); err != nil {
		return zero, err
	}
	if err := s.appendCustody(ctx, *promoted, domain.EvidenceCustodyRetained, actor, promoted.ArtifactID, promoted.CiphertextSHA256, map[string]any{
		"event": "lab_seed_promoted", "from_class": string(domain.SecretClassLabSeed),
		"to_class":     string(domain.SecretClassTargetEvidence),
		"origin_class": string(promoted.OriginClass),
		"reason":       s.safeReason(reason),
	}); err != nil {
		return zero, err
	}
	if err := s.appendEvent(ctx, EventCryptoEvidencePromoted, actor, promoted.RunID, promoted.NodeID, map[string]any{
		"capture_id": promoted.ID, "engagement_id": promoted.EngagementID,
		"class": string(promoted.Class), "origin_class": string(promoted.OriginClass),
		"artifact_id": promoted.ArtifactID, "plaintext_sha256": promoted.PlaintextSHA256,
		"ciphertext_sha256": promoted.CiphertextSHA256, "origin_source": promoted.Source,
		"exemption_count": len(scopes),
	}); err != nil {
		return zero, err
	}
	if err := s.appendEvent(ctx, EventCryptoCustodyUpdated, actor, promoted.RunID, promoted.NodeID, map[string]any{
		"capture_id": promoted.ID, "engagement_id": promoted.EngagementID,
		"action": string(domain.EvidenceCustodyRetained), "event": "lab_seed_promoted",
		"artifact_id": promoted.ArtifactID, "plaintext_sha256": promoted.PlaintextSHA256,
	}); err != nil {
		return zero, err
	}
	return *promoted, nil
}

// GrantExemption creates an explicit operator-approved scoped exemption for
// target evidence (never for unpromoted lab seeds or prompt scope), updates
// the registry, and audits the grant.
func (s *Service) GrantExemption(ctx context.Context, captureID, scope, actor, reason string, expiresAt time.Time) (domain.EvidenceExemption, error) {
	var zero domain.EvidenceExemption
	if s == nil || s.Store == nil {
		return zero, errors.New("evidence: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateActor(actor); err != nil {
		return zero, err
	}
	if strings.TrimSpace(reason) == "" {
		return zero, errors.New("evidence: exemption requires a reason")
	}
	if !isAllowedExemptionScope(scope) {
		return zero, fmt.Errorf("%w: scope %q cannot be granted through this path", ErrEvidenceScopeRequired, scope)
	}
	cap, err := s.Store.GetEvidenceCapture(ctx, captureID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("evidence: capture %q was not found: %w", captureID, err)
		}
		return zero, err
	}
	if !cap.PurgedAt.IsZero() || cap.Custody == domain.CustodyPurged {
		return zero, fmt.Errorf("%w: capture %s", ErrEvidencePurged, cap.ID)
	}
	if cap.Class == domain.SecretClassLabSeed {
		return zero, fmt.Errorf("%w: lab seed capture %s must be promoted before an exemption", ErrLabSeedNotPromoted, cap.ID)
	}
	if cap.Class != domain.SecretClassTargetEvidence {
		return zero, fmt.Errorf("%w: capture %s is not target evidence", ErrEvidenceScopeRequired, cap.ID)
	}
	now := s.nowUTC()
	ex := domain.EvidenceExemption{
		ID:            "ex_" + uuid.NewString(),
		CaptureID:     cap.ID,
		ArtifactID:    cap.ArtifactID,
		ContentSHA256: cap.PlaintextSHA256,
		Scope:         scope,
		Reason:        s.safeReason(reason),
		ApprovedBy:    actor,
		ApprovedAt:    now,
		CreatedAt:     now,
	}
	if !expiresAt.IsZero() {
		ex.ExpiresAt = expiresAt.UTC()
	}
	if err := s.Store.CreateEvidenceExemption(ctx, ex); err != nil {
		return zero, err
	}
	reg := s.ensureRegistry()
	reg.setExemptionScope(cap.ID, scope, ex.ExpiresAt)
	if err := s.recordEvidenceAccess(ctx, cap.ID, actor, domain.EvidenceAccessRetain, "exemption_grant", "", true, "exemption granted: "+scope, cap.PlaintextSHA256); err != nil {
		return zero, err
	}
	_ = s.appendEvent(ctx, EventCryptoCustodyUpdated, actor, cap.RunID, cap.NodeID, map[string]any{
		"capture_id": cap.ID, "engagement_id": cap.EngagementID,
		"action": "exemption_grant", "scope": scope,
		"plaintext_sha256": cap.PlaintextSHA256, "exemption_id": ex.ID,
	})
	return ex, nil
}

// Purge deletes the sealed artifact ciphertext, clears raw readability, sets
// purged_at, revokes exemptions, keeps metadata/hashes/custody/access audit,
// removes the registry entry, records custody 'purged' and appends a counts-
// only event. Captures referenced by an open finding cannot be purged until
// the finding is rejected/closed.
func (s *Service) Purge(ctx context.Context, captureID, actor, reason string) error {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return errors.New("evidence: service store/artifacts are not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateActor(actor); err != nil {
		return err
	}
	if strings.TrimSpace(reason) == "" {
		return errors.New("evidence: purge requires a reason")
	}
	cap, err := s.Store.GetEvidenceCapture(ctx, captureID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("evidence: capture %q was not found: %w", captureID, err)
		}
		return err
	}
	if !cap.PurgedAt.IsZero() || cap.Custody == domain.CustodyPurged {
		return fmt.Errorf("%w: capture %s", ErrEvidencePurged, cap.ID)
	}
	if strings.TrimSpace(cap.FindingID) != "" {
		finding, ferr := s.Store.GetFinding(ctx, cap.FindingID)
		if ferr == nil && finding.Status != domain.FindingStatusRejected {
			return fmt.Errorf("evidence: purge refused: capture %s is referenced by open finding %s", cap.ID, cap.FindingID)
		}
		if ferr != nil && !errors.Is(ferr, store.ErrNotFound) {
			return ferr
		}
	}
	artifactDeleted := false
	if strings.TrimSpace(cap.ArtifactID) != "" {
		deleted, derr := s.Artifacts.DeleteIfUnreferenced(ctx, cap.ArtifactID)
		if derr != nil {
			return fmt.Errorf("evidence: delete sealed artifact ciphertext: %w", derr)
		}
		artifactDeleted = deleted
		if !deleted {
			rec, gerr := s.Store.GetArtifact(ctx, cap.ArtifactID)
			if gerr == nil {
				if rerr := s.Artifacts.RemoveArtifactFile(*rec); rerr != nil {
					return fmt.Errorf("evidence: remove sealed artifact file: %w", rerr)
				}
			} else if !errors.Is(gerr, store.ErrNotFound) {
				return gerr
			}
		}
	}
	now := s.nowUTC()
	if err := s.Store.UpdateEvidenceCapturePurge(ctx, cap.ID, now); err != nil {
		return err
	}
	revokedCount := 0
	if exemptions, lerr := s.Store.ListEvidenceExemptions(ctx, cap.ID); lerr == nil {
		for _, ex := range exemptions {
			if !ex.RevokedAt.IsZero() {
				continue
			}
			if rerr := s.Store.RevokeEvidenceExemption(ctx, ex.ID, now); rerr != nil {
				if errors.Is(rerr, store.ErrConflict) || errors.Is(rerr, store.ErrNotFound) {
					continue
				}
				return rerr
			}
			revokedCount++
		}
	}
	reg := s.ensureRegistry()
	reg.Remove(cap.ID)
	revised := *cap
	revised.Custody = domain.CustodyPurged
	revised.RawReadable = false
	revised.PurgedAt = now
	if err := s.appendCustody(ctx, revised, domain.EvidenceCustodyPurged, actor, cap.ArtifactID, cap.CiphertextSHA256, map[string]any{
		"reason": s.safeReason(reason), "artifact_id": cap.ArtifactID,
		"artifact_deleted": artifactDeleted,
	}); err != nil {
		return err
	}
	if err := s.recordEvidenceAccess(ctx, cap.ID, actor, domain.EvidenceAccessPurge, "purge", "", true, s.safeReason(reason), cap.PlaintextSHA256); err != nil {
		return err
	}
	counts := map[string]any{
		"captures_purged":    1,
		"artifacts_deleted":  0,
		"exemptions_revoked": revokedCount,
	}
	if artifactDeleted {
		counts["artifacts_deleted"] = 1
	}
	if err := s.appendEvent(ctx, EventCryptoEvidencePurged, actor, cap.RunID, cap.NodeID, map[string]any{
		"capture_id": cap.ID, "engagement_id": cap.EngagementID,
		"artifact_id": cap.ArtifactID, "plaintext_sha256": cap.PlaintextSHA256,
		"ciphertext_sha256": cap.CiphertextSHA256, "counts": counts,
	}); err != nil {
		return err
	}
	return nil
}

// Reader returns a verified raw-reading helper bound to this service.
func (s *Service) Reader() *Reader {
	return NewReader(s)
}
