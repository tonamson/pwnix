// Package evidence implements authorized target evidence capture, encrypted
// blob storage, custody transitions, scoped raw-evidence exemption and report
// appendices for V4.
//
// Plaintext target proof is encrypted with AES-256-GCM through
// secrets.Sealer before being written atomically to a 0700/0600 blob file.
// SQLite stores metadata, hashes, storage references, key versions, custody
// state and audit rows only; plaintext and ciphertext bytes never enter the
// database.
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const (
	dirPerm                  = 0o700
	filePerm                 = 0o600
	defaultMaxItemBytes      = int64(512) << 20 // 512 MiB per spec section 7.2
	defaultMaxCampaignBytes  = int64(8) << 30   // 8 GiB per campaign/engagement
	defaultRetentionDays     = 90
	maxRetentionDays         = 365
	maxCaptureSourceBytes    = 4096
	maxBindingIDBytes        = 256
	evidenceBlobSubdir       = "blobs"
	evidenceCaptureAuditRole = "evidence_capture"
)

var errBlobOutsideDir = errors.New("evidence: blob path is outside evidence directory")

// Store captures and serves authorized target evidence.
type Store struct {
	Records          *store.Store
	Sealer           *secrets.Sealer
	Dir              string
	MaxItemBytes     int64
	MaxCampaignBytes int64
	Now              func() time.Time

	// mu serializes capture campaign-cap accounting and purge/custody moves
	// within a Store instance.
	mu sync.Mutex
}

// Capture is the caller-supplied input for capturing one raw target proof
// value. ScopeRef and ApprovalID bind the capture to the engagement scope and
// approval; SecretClassOperator is always rejected.
type Capture struct {
	EngagementID  string
	RunID         string
	NodeID        string
	FindingID     string
	ArtifactID    string
	CaptureSource string
	ScopeRef      string
	ApprovalID    string
	Class         domain.SecretClass
	Kind          domain.EvidenceKind
	Encoding      string
	Raw           []byte
}

func (s *Store) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) maxItemBytes() int64 {
	if s == nil || s.MaxItemBytes <= 0 {
		return defaultMaxItemBytes
	}
	return s.MaxItemBytes
}

func (s *Store) maxCampaignBytes() int64 {
	if s == nil || s.MaxCampaignBytes <= 0 {
		return defaultMaxCampaignBytes
	}
	return s.MaxCampaignBytes
}

func (s *Store) ready() error {
	if s == nil || s.Records == nil {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence store is not configured")
	}
	if s.Sealer == nil {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence sealer is not configured")
	}
	if strings.TrimSpace(s.Dir) == "" {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence directory is not configured")
	}
	return nil
}

func validateBinding(engagementID, scopeRef, approvalID string) error {
	for _, field := range []struct {
		name  string
		value string
	}{
		{"engagement_id", engagementID},
		{"scope_ref", scopeRef},
		{"approval_id", approvalID},
	} {
		v := field.value
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence requires %s binding", field.name)
		}
		if len(v) > maxBindingIDBytes || trimmed != v || !utf8.ValidString(v) || strings.Contains(v, "*") {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence %s binding is invalid", field.name)
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence %s binding contains a control character", field.name)
			}
		}
	}
	return nil
}

func validateEvidenceEncoding(encoding string) error {
	if strings.TrimSpace(encoding) == "" || len(encoding) > 64 || !utf8.ValidString(encoding) {
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence encoding is invalid")
	}
	for _, r := range encoding {
		if r < 0x20 || r == 0x7f {
			return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence encoding contains a control character")
		}
	}
	return nil
}

func validateActor(actor string) error {
	trimmed := strings.TrimSpace(actor)
	if trimmed == "" || actor != trimmed || len(actor) > 255 || !utf8.ValidString(actor) || strings.Contains(actor, "*") {
		return platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence access requires an authorized actor")
	}
	for _, r := range actor {
		if r < 0x20 || r == 0x7f {
			return platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence actor contains a control character")
		}
	}
	return nil
}

func auditRequestHash(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Capture encrypts raw authorized target proof and persists metadata, hashes,
// custody and audit only. SecretClassOperator is rejected before any blob or
// row is created.
func (s *Store) Capture(ctx context.Context, c Capture) (domain.TargetEvidence, error) {
	var zero domain.TargetEvidence
	if s == nil {
		return zero, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence store is not configured")
	}
	if c.Class == domain.SecretClassOperator {
		return zero, platform.Errorf(platform.CodeOperatorSecretDetected, "operator secrets are never captured as target evidence")
	}
	if err := s.ready(); err != nil {
		return zero, err
	}
	if !c.Class.Valid() {
		return zero, fmt.Errorf("evidence: unknown secret class %q", c.Class)
	}
	if err := validateBinding(c.EngagementID, c.ScopeRef, c.ApprovalID); err != nil {
		return zero, err
	}
	if _, err := s.Records.GetEngagement(ctx, c.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "engagement %q is not authorized for evidence capture", c.EngagementID)
		}
		return zero, err
	}
	if strings.TrimSpace(c.FindingID) != "" {
		finding, err := s.Records.GetFinding(ctx, c.FindingID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return zero, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "finding %q is not bound to engagement %q", c.FindingID, c.EngagementID)
			}
			return zero, err
		}
		if finding.EngagementID != c.EngagementID {
			return zero, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "finding %q belongs to another engagement", c.FindingID)
		}
	}
	if !c.Kind.ValidTargetEvidenceKind() {
		return zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "unsupported target evidence kind %q", c.Kind)
	}
	encoding := c.Encoding
	if strings.TrimSpace(encoding) == "" {
		encoding = "raw"
	}
	if err := validateEvidenceEncoding(encoding); err != nil {
		return zero, err
	}
	if len(c.Raw) == 0 {
		return zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "raw target evidence is required")
	}
	if err := validateText(c.CaptureSource, maxCaptureSourceBytes); err != nil {
		return zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "capture source is invalid: %v", err)
	}
	size := int64(len(c.Raw))
	maxItem := s.maxItemBytes()
	if size > maxItem {
		return zero, platform.Errorf(platform.CodeTargetEvidenceTooLarge, "target evidence item %d bytes exceeds limit %d", size, maxItem)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.Records.ListTargetEvidence(ctx, c.EngagementID)
	if err != nil {
		return zero, err
	}
	var used int64
	for _, ev := range existing {
		if ev.Custody != domain.CustodyPurged {
			used += ev.SizeBytes
		}
	}
	maxCampaign := s.maxCampaignBytes()
	if used+size > maxCampaign {
		return zero, platform.Errorf(platform.CodeTargetEvidenceTooLarge, "campaign target evidence %d bytes exceeds limit %d", used+size, maxCampaign)
	}

	plainSum := sha256.Sum256(c.Raw)
	plaintextRef := "sha256:" + hex.EncodeToString(plainSum[:])
	sealed, err := s.Sealer.Seal(c.Raw)
	if err != nil {
		return zero, fmt.Errorf("evidence: encrypt target evidence: %w", err)
	}
	cipherSum := sha256.Sum256(sealed)
	ciphertextRef := "sha256:" + hex.EncodeToString(cipherSum[:])

	id := "ev_" + uuid.NewString()
	storageRef, blobPath, err := writeBlobAtomic(s.Dir, id, sealed)
	if err != nil {
		return zero, err
	}
	cleanupBlob := func() {
		_ = os.Remove(blobPath)
	}

	now := s.now()
	ev := domain.TargetEvidence{
		ID:               id,
		EngagementID:     c.EngagementID,
		RunID:            c.RunID,
		NodeID:           c.NodeID,
		FindingID:        c.FindingID,
		ArtifactID:       c.ArtifactID,
		SecretClass:      c.Class,
		Kind:             c.Kind,
		Encoding:         encoding,
		PlaintextSHA256:  plaintextRef,
		CiphertextSHA256: ciphertextRef,
		StorageRef:       storageRef,
		KeyVersion:       s.Sealer.KeyVersion(),
		SizeBytes:        size,
		CaptureSource:    c.CaptureSource,
		Custody:          domain.CustodyCaptured,
		RetentionUntil:   now.AddDate(0, 0, defaultRetentionDays),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if c.Class == domain.SecretClassLabSeed {
		ev.AccessPolicy = "masked"
		ev.Exempt = false
	} else {
		ev.AccessPolicy = "evidence_raw:read"
		ev.Exempt = true
	}
	created, err := s.Records.CreateTargetEvidence(ctx, ev)
	if err != nil {
		cleanupBlob()
		return zero, err
	}
	audit := domain.EvidenceAccessLog{
		EvidenceID:  created.ID,
		Actor:       evidenceCaptureAuditRole,
		Action:      domain.EvidenceAccessCapture,
		RequestHash: auditRequestHash("capture", c.EngagementID, c.ScopeRef, c.ApprovalID, created.ID, plaintextRef),
		CreatedAt:   now,
	}
	if err := s.Records.RecordEvidenceAccess(ctx, audit); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = s.Records.DB().ExecContext(cleanupCtx, `DELETE FROM target_evidence WHERE id=?`, created.ID)
		cleanupBlob()
		return zero, err
	}
	return created, nil
}

func validateText(v string, max int) error {
	if len(v) > max || !utf8.ValidString(v) {
		return fmt.Errorf("invalid text")
	}
	for _, r := range v {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid control character")
		}
	}
	return nil
}

// OpenRaw decrypts and returns raw target evidence after verifying ciphertext
// and plaintext hashes. Every successful raw read appends a raw_read audit row
// for the actor. Lab seeds are masked and are not raw-readable through this
// target evidence reader.
func (s *Store) OpenRaw(ctx context.Context, id, actor string) (io.ReadCloser, domain.TargetEvidence, error) {
	var zero domain.TargetEvidence
	if err := validateActor(actor); err != nil {
		return nil, zero, err
	}
	if err := s.ready(); err != nil {
		return nil, zero, err
	}
	if strings.TrimSpace(id) == "" {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence id is required")
	}
	ev, err := s.Records.GetTargetEvidence(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", id)
		}
		return nil, zero, err
	}
	if ev.SecretClass == domain.SecretClassLabSeed {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "lab seed evidence is masked and not raw-readable")
	}
	if ev.Custody == domain.CustodyPurged || strings.TrimSpace(ev.StorageRef) == "" || strings.TrimSpace(ev.KeyVersion) == "" {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "raw target evidence is not available")
	}
	blobPath, err := resolveBlobPath(s.Dir, ev.StorageRef)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence blob is missing")
		}
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "target evidence blob path is invalid: %v", err)
	}
	sealed, err := os.ReadFile(blobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence blob is missing")
		}
		return nil, zero, fmt.Errorf("evidence: read target evidence blob: %w", err)
	}
	cipherSum := sha256.Sum256(sealed)
	if "sha256:"+hex.EncodeToString(cipherSum[:]) != ev.CiphertextSHA256 {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence ciphertext failed integrity verification")
	}
	plaintext, err := s.Sealer.Open(sealed)
	if err != nil {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence could not be decrypted")
	}
	plainSum := sha256.Sum256(plaintext)
	if "sha256:"+hex.EncodeToString(plainSum[:]) != ev.PlaintextSHA256 {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence plaintext failed integrity verification")
	}
	audit := domain.EvidenceAccessLog{
		EvidenceID:  ev.ID,
		Actor:       actor,
		Action:      domain.EvidenceAccessRawRead,
		RequestHash: auditRequestHash("raw_read", ev.ID, ev.PlaintextSHA256),
		CreatedAt:   s.now(),
	}
	if err := s.Records.RecordEvidenceAccess(ctx, audit); err != nil {
		return nil, zero, err
	}
	return io.NopCloser(bytes.NewReader(plaintext)), *ev, nil
}

func writeBlobAtomic(dir, id string, ciphertext []byte) (storageRef, finalPath string, err error) {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, `/\`) {
		return "", "", fmt.Errorf("evidence: invalid blob id")
	}
	rootAbs, err := filepath.Abs(dir)
	if err != nil {
		return "", "", fmt.Errorf("evidence: resolve directory: %w", err)
	}
	if err := os.MkdirAll(rootAbs, dirPerm); err != nil {
		return "", "", fmt.Errorf("evidence: create directory: %w", err)
	}
	if err := os.Chmod(rootAbs, dirPerm); err != nil {
		return "", "", fmt.Errorf("evidence: set directory permissions: %w", err)
	}
	blobsDir := filepath.Join(rootAbs, evidenceBlobSubdir)
	if err := os.MkdirAll(blobsDir, dirPerm); err != nil {
		return "", "", fmt.Errorf("evidence: create blob directory: %w", err)
	}
	if err := os.Chmod(blobsDir, dirPerm); err != nil {
		return "", "", fmt.Errorf("evidence: set blob directory permissions: %w", err)
	}
	tmp, err := os.CreateTemp(blobsDir, ".blob-*")
	if err != nil {
		return "", "", fmt.Errorf("evidence: create temp blob: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", "", fmt.Errorf("evidence: set blob permissions: %w", err)
	}
	if _, err := tmp.Write(ciphertext); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", "", fmt.Errorf("evidence: write blob: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", "", fmt.Errorf("evidence: sync blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", "", fmt.Errorf("evidence: close blob: %w", err)
	}
	finalName := id + ".bin"
	finalPath = filepath.Join(blobsDir, finalName)
	if err := os.Rename(tmpName, finalPath); err != nil {
		cleanup()
		return "", "", fmt.Errorf("evidence: move blob into place: %w", err)
	}
	if err := os.Chmod(finalPath, filePerm); err != nil {
		_ = os.Remove(finalPath)
		return "", "", fmt.Errorf("evidence: set final blob permissions: %w", err)
	}
	return evidenceBlobSubdir + "/" + finalName, finalPath, nil
}

// resolveBlobPath resolves a stored storage_ref inside Dir, rejecting absolute
// paths, traversal and symlink escapes.
func resolveBlobPath(dir, storageRef string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("evidence: directory is required")
	}
	if strings.TrimSpace(storageRef) == "" || strings.ContainsRune(storageRef, 0) {
		return "", fmt.Errorf("evidence: storage ref is invalid")
	}
	rootAbs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("evidence: resolve directory: %w", err)
	}
	rootAbs = filepath.Clean(rootAbs)
	ref := filepath.FromSlash(storageRef)
	if filepath.IsAbs(ref) {
		return "", errBlobOutsideDir
	}
	target := filepath.Clean(filepath.Join(rootAbs, ref))
	if err := ensureInside(rootAbs, target); err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", err
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	if err := ensureInside(realRoot, realTarget); err != nil {
		return "", fmt.Errorf("%w: %q", errBlobOutsideDir, storageRef)
	}
	return realTarget, nil
}

func ensureInside(rootAbs, pAbs string) error {
	rel, err := filepath.Rel(rootAbs, pAbs)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errBlobOutsideDir
	}
	return nil
}
