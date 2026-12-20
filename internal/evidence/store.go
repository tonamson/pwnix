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
	"pwnix/internal/vault"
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

// CaptureBinder is an optional hook for the API/EvidenceBinder layer to
// validate ScopeRef, ApprovalID and ArtifactID against live U1 approval, scope
// rule and artifact ownership tables before capture. Store itself validates
// syntactic binding, engagement existence and finding ownership; it does not
// require approval/scope/artifact rows because the plan's evidence contract
// accepts opaque binding references and is tested without seeded approval rows.
// A nil Binder leaves that layer responsibility to the caller.
type CaptureBinder interface {
	ValidateCaptureBinding(ctx context.Context, c Capture) error
}

// Store captures and serves authorized target evidence.
//
// OperatorSecrets (or its Base alias) is an optional redactor carrying known
// exact operator secret values (vault/provider/Telegram/bridge). When
// configured, Capture rejects raw values containing any exact operator secret
// with operator_secret_detected before any blob or row is written. When nil,
// exact-secret detection is not available in Capture (class/binding/hash
// enforcement still applies); the report appendix still requires Base and
// fails closed if a captured value contains a known exact operator secret.
//
// Retention note: Capture records RetentionUntil as now + 90 days; automated
// expiry enforcement/reaping after engagement close or report export is owned
// by the API/retention worker, and purge remains explicit/approval-gated.
type Store struct {
	Records          *store.Store
	Sealer           *secrets.Sealer
	Dir              string
	MaxItemBytes     int64
	MaxCampaignBytes int64
	Now              func() time.Time

	// Optional additive V4 hardening fields (plan fields above are unchanged).
	OperatorSecrets *vault.Redactor
	Base            *vault.Redactor
	Binder          CaptureBinder
	Exempt          Exemptor

	// mu serializes capture campaign-cap accounting and purge/custody moves
	// within a Store instance.
	mu sync.Mutex
}

func (s *Store) operatorRedactors() []*vault.Redactor {
	if s == nil {
		return nil
	}
	var out []*vault.Redactor
	if s.OperatorSecrets != nil {
		out = append(out, s.OperatorSecrets)
	}
	if s.Base != nil && s.Base != s.OperatorSecrets {
		out = append(out, s.Base)
	}
	return out
}

func (s *Store) containsOperatorSecret(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	needle := string(raw)
	for _, r := range s.operatorRedactors() {
		if r.ContainsExactSecret(needle) {
			return true
		}
	}
	return false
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
	if s.containsOperatorSecret(c.Raw) {
		return zero, platform.Errorf(platform.CodeOperatorSecretDetected, "raw target evidence contains a known operator secret")
	}
	if s.Binder != nil {
		if err := s.Binder.ValidateCaptureBinding(ctx, c); err != nil {
			if platform.Code(err) != "" {
				return zero, err
			}
			return zero, platform.Wrap(platform.CodeTargetEvidenceScopeDenied, err, "capture binding validation failed")
		}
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
	audit := domain.EvidenceAccessLog{
		EvidenceID:  id,
		Actor:       evidenceCaptureAuditRole,
		Action:      domain.EvidenceAccessCapture,
		RequestHash: auditRequestHash("capture", c.EngagementID, c.ScopeRef, c.ApprovalID, id, plaintextRef),
		CreatedAt:   now,
	}
	created, err := s.Records.CreateTargetEvidenceWithAccess(ctx, ev, audit)
	if err != nil {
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
	if s.Sealer.KeyVersion() == "" || ev.KeyVersion != s.Sealer.KeyVersion() {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence key version is unavailable")
	}
	blobPath, err := resolveBlobPath(s.Dir, ev.StorageRef)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence blob is missing")
		}
		if errors.Is(err, errBlobOutsideDir) {
			return nil, zero, platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "target evidence blob path is outside the evidence directory")
		}
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "target evidence blob path is invalid: %v", err)
	}
	info, err := os.Lstat(blobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence blob is missing")
		}
		return nil, zero, fmt.Errorf("evidence: inspect target evidence blob: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, zero, platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "target evidence blob path is not a regular file")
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

// prepareBlobDir validates the real evidence root and blob subdirectory before
// any temp file is created. A symlinked or non-directory blobs path is rejected
// fail-closed with target_evidence_unauthorized and the resolved blob directory
// must stay inside the resolved evidence root.
func prepareBlobDir(dir string) (rootReal, blobsReal string, err error) {
	rootAbs, err := filepath.Abs(dir)
	if err != nil {
		return "", "", fmt.Errorf("evidence: resolve directory: %w", err)
	}
	info, lerr := os.Lstat(rootAbs)
	if lerr != nil {
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", "", fmt.Errorf("evidence: inspect directory: %w", lerr)
		}
		if err := os.MkdirAll(rootAbs, dirPerm); err != nil {
			return "", "", fmt.Errorf("evidence: create directory: %w", err)
		}
		info, lerr = os.Lstat(rootAbs)
		if lerr != nil {
			return "", "", fmt.Errorf("evidence: inspect directory: %w", lerr)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", "", platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence directory must be a real directory")
	}
	rootReal, err = filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", "", fmt.Errorf("evidence: resolve directory symlinks: %w", err)
	}
	if err := os.Chmod(rootReal, dirPerm); err != nil {
		return "", "", fmt.Errorf("evidence: set directory permissions: %w", err)
	}
	blobsPath := filepath.Join(rootAbs, evidenceBlobSubdir)
	binfo, lerr := os.Lstat(blobsPath)
	if lerr != nil {
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", "", fmt.Errorf("evidence: inspect blob directory: %w", lerr)
		}
		if err := os.Mkdir(blobsPath, dirPerm); err != nil && !errors.Is(err, os.ErrExist) {
			return "", "", fmt.Errorf("evidence: create blob directory: %w", err)
		}
		binfo, lerr = os.Lstat(blobsPath)
		if lerr != nil {
			return "", "", fmt.Errorf("evidence: inspect blob directory: %w", lerr)
		}
	}
	if binfo.Mode()&os.ModeSymlink != 0 {
		return "", "", platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence blob directory must not be a symlink")
	}
	if !binfo.IsDir() {
		return "", "", platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence blob path is not a directory")
	}
	blobsReal, err = filepath.EvalSymlinks(blobsPath)
	if err != nil {
		return "", "", fmt.Errorf("evidence: resolve blob directory symlinks: %w", err)
	}
	if err := ensureInside(rootReal, blobsReal); err != nil {
		return "", "", platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence blob directory escapes the evidence directory")
	}
	if err := os.Chmod(blobsReal, dirPerm); err != nil {
		return "", "", fmt.Errorf("evidence: set blob directory permissions: %w", err)
	}
	return rootReal, blobsReal, nil
}

func writeBlobAtomic(dir, id string, ciphertext []byte) (storageRef, finalPath string, err error) {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, `/\`) {
		return "", "", platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "invalid evidence blob id")
	}
	_, blobsReal, err := prepareBlobDir(dir)
	if err != nil {
		return "", "", err
	}
	tmp, err := os.CreateTemp(blobsReal, ".blob-*")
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
	finalPath = filepath.Join(blobsReal, finalName)
	if err := ensureInside(blobsReal, finalPath); err != nil {
		cleanup()
		return "", "", platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence blob path escapes the blob directory")
	}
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
