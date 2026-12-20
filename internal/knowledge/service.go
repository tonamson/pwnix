// Package knowledge implements the V2 U7 knowledge lake service: redacted
// ingest into the encrypted capture blob store with FTS5 indexing, plus
// metadata/content reads and kind listing. Content is always sanitized before
// any blob, DB row, FTS entry or audit event is written; the service never
// logs content or secrets.
package knowledge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

const (
	eventKindKnowledgeItemAdded        = "knowledge_item_added"
	eventKindKnowledgeItemDeleted      = "knowledge_item_deleted"
	eventKindKnowledgeItemTrustChanged = "knowledge_item_trust_changed"
	eventActorIDKnowledge              = "knowledge"
	defaultKnowledgeMediaType          = "text/plain"
	maxMediaTypeBytes                  = 255
	// maxProvenanceJSONBytes mirrors domain.maxTrajectoryJSON (64 KiB).
	maxProvenanceJSONBytes = 64 * 1024
	knowledgeTimeLayout    = "2006-01-02T15:04:05.000000000Z"
	knowledgeMaxTrustNote  = 500

	knowledgeDefaultListLimit = 20
	knowledgeMaxListLimit     = 100
)

const knowledgeItemCols = `id, kind, title, content_artifact_id, sha256, provenance_json, license_note, trust, source_ref, version, visibility, created_at, updated_at`

// IngestInput is one knowledge-lake ingest request.
//
// Kind and Trust use the domain enums; Trust's zero value normalizes to
// untrusted and Version's zero value normalizes to 1, matching the
// domain/store defaults (Version maps to domain.KnowledgeItem.Version, an int
// >= 1, rather than the free-form string sketched in the plan). ProvenanceJSON
// must be a JSON object and blank normalizes to "{}". MediaType defaults to
// "text/plain" when blank. Visibility defaults to "published"; the distiller
// passes "provisional" so rows stay hidden until publish. All metadata strings
// and the content are redacted before any write; content is truncated at the
// BlobStore limit and the sanitized stored bytes are what gets hashed and
// indexed.
type IngestInput struct {
	Kind           domain.KnowledgeKind
	Title          string
	Content        []byte
	MediaType      string
	ProvenanceJSON string
	LicenseNote    string
	Trust          domain.KnowledgeTrust
	SourceRef      string
	Version        int
	Visibility     string
}

// Service ingests, searches and reads knowledge lake items. Store, Blobs and
// Redactor are required; a nil Redactor fails closed with
// trajectory.ErrRedactorRequired and writes nothing. Now defaults to
// time.Now().UTC() when nil.
type Service struct {
	Store    *store.Store
	Blobs    *trajectory.BlobStore
	Redactor *vault.Redactor
	Now      func() time.Time

	// mu serializes ingest writes and failure compensation so a failed write
	// never deletes a blob or row owned by a concurrent ingest.
	mu sync.Mutex
}

type knowledgeItemAddedPayload struct {
	Title string `json:"title"`
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func checkKnowledgeContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("knowledge: context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func parseKnowledgeTime(raw string) time.Time {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}
	}
	t, err := time.Parse(knowledgeTimeLayout, raw)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// storedContent mirrors trajectory.BlobStore.Put's truncation so the service
// can validate and hash the exact stored plaintext before writing the blob.
func storedContent(redacted []byte, maxBytes int64) ([]byte, bool) {
	if maxBytes <= 0 {
		maxBytes = trajectory.DefaultMaxBlobBytes
	}
	if int64(len(redacted)) <= maxBytes {
		out := append([]byte(nil), redacted...)
		if out == nil {
			out = []byte{}
		}
		return out, false
	}
	out := make([]byte, 0, int(maxBytes)+len(trajectory.TruncationMarker))
	out = append(out, redacted[:int(maxBytes)]...)
	out = append(out, trajectory.TruncationMarker...)
	return out, true
}

func sanitizeMetadata(redactor *vault.Redactor, field, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	out, err := trajectory.SanitizeForCapture(redactor, []byte(value))
	if err != nil {
		return "", fmt.Errorf("knowledge: redact %s: %w", field, err)
	}
	return string(out), nil
}

func sanitizeProvenance(redactor *vault.Redactor, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}", nil
	}
	if len(trimmed) > maxProvenanceJSONBytes {
		return "", fmt.Errorf("knowledge: provenance_json exceeds %d bytes", maxProvenanceJSONBytes)
	}
	if !json.Valid([]byte(trimmed)) || trimmed[0] != '{' {
		return "", errors.New("knowledge: provenance_json must be a JSON object")
	}
	out, err := trajectory.SanitizeForCapture(redactor, []byte(trimmed))
	if err != nil {
		return "", fmt.Errorf("knowledge: redact provenance_json: %w", err)
	}
	sanitized := strings.TrimSpace(string(out))
	if sanitized == "" || sanitized[0] != '{' || !json.Valid([]byte(sanitized)) {
		return "", errors.New("knowledge: provenance_json is not a valid JSON object after redaction")
	}
	return sanitized, nil
}

// Ingest redacts the content and metadata, stores the sanitized content in the
// encrypted blob store (objects/<sha256>), creates the knowledge_items row and
// its FTS entry atomically via store.CreateKnowledgeItem, then appends the
// run-less knowledge_item_added event with the redacted title only. On any
// failure after the blob was written, a blob that did not exist before this
// call is removed and, on event failure, the row+FTS entry are rolled back so
// no orphan row/FTS entry remains. An encrypted blob that already existed
// (shared content-addressed artifact) is never deleted.
func (s *Service) Ingest(ctx context.Context, in IngestInput) (domain.KnowledgeItem, error) {
	var zero domain.KnowledgeItem
	if s == nil || s.Store == nil {
		return zero, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return zero, err
	}
	if s.Redactor == nil {
		return zero, fmt.Errorf("knowledge: redact content: %w", trajectory.ErrRedactorRequired)
	}
	if s.Blobs == nil {
		return zero, errors.New("knowledge: blob store is required")
	}
	if strings.TrimSpace(s.Blobs.Dir) == "" || strings.ContainsRune(s.Blobs.Dir, 0) {
		return zero, errors.New("knowledge: blob store dir is required")
	}
	if s.Blobs.Sealer == nil {
		return zero, errors.New("knowledge: blob sealer is required")
	}

	if !in.Kind.Valid() {
		return zero, fmt.Errorf("knowledge: unknown kind %q", in.Kind)
	}
	if strings.TrimSpace(in.Title) == "" {
		return zero, errors.New("knowledge: title is required")
	}
	version := in.Version
	if version == 0 {
		version = 1
	}
	if version < 1 {
		return zero, fmt.Errorf("knowledge: version must be >= 1")
	}
	trust := in.Trust.Effective()
	if !trust.Valid() {
		return zero, fmt.Errorf("knowledge: unknown trust %q", trust)
	}
	visibility := domain.NormalizeKnowledgeVisibility(in.Visibility)
	if !domain.KnowledgeVisibilityValid(visibility) {
		return zero, fmt.Errorf("knowledge: unknown visibility %q", in.Visibility)
	}

	if strings.ContainsAny(in.MediaType, "\x00\r\n") {
		return zero, errors.New("knowledge: media_type contains control characters")
	}
	mediaType := strings.TrimSpace(in.MediaType)
	if mediaType == "" {
		mediaType = defaultKnowledgeMediaType
	}
	if len(mediaType) > maxMediaTypeBytes {
		return zero, fmt.Errorf("knowledge: media_type exceeds %d bytes", maxMediaTypeBytes)
	}

	redactedContent, err := trajectory.SanitizeForCapture(s.Redactor, in.Content)
	if err != nil {
		return zero, fmt.Errorf("knowledge: redact content: %w", err)
	}
	stored, truncated := storedContent(redactedContent, s.Blobs.MaxBytes)

	title, err := sanitizeMetadata(s.Redactor, "title", in.Title)
	if err != nil {
		return zero, err
	}
	provenance, err := sanitizeProvenance(s.Redactor, in.ProvenanceJSON)
	if err != nil {
		return zero, err
	}
	license, err := sanitizeMetadata(s.Redactor, "license_note", in.LicenseNote)
	if err != nil {
		return zero, err
	}
	sourceRef, err := sanitizeMetadata(s.Redactor, "source_ref", in.SourceRef)
	if err != nil {
		return zero, err
	}

	now := s.nowUTC()
	item := domain.KnowledgeItem{
		ID:             uuid.NewString(),
		Kind:           in.Kind,
		Title:          title,
		ProvenanceJSON: provenance,
		LicenseNote:    license,
		Trust:          trust,
		SourceRef:      sourceRef,
		Version:        version,
		Visibility:     visibility,
		CreatedAt:      now,
		UpdatedAt:      now,
		Content:        string(stored),
	}
	// Validate metadata, content size/encoding and field bounds before writing
	// any blob or row (ContentArtifactID/SHA256 are filled after Put).
	if err := item.Validate(); err != nil {
		return zero, fmt.Errorf("knowledge: invalid item: %w", err)
	}

	sum := sha256.Sum256(stored)
	artifactID := hex.EncodeToString(sum[:])
	blobPath := filepath.Join(s.Blobs.Dir, "objects", artifactID)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkKnowledgeContext(ctx); err != nil {
		return zero, err
	}

	existedBefore := false
	if _, statErr := os.Stat(blobPath); statErr == nil {
		existedBefore = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return zero, fmt.Errorf("knowledge: stat content blob: %w", statErr)
	}

	ref, err := s.Blobs.Put(ctx, redactedContent, mediaType)
	if err != nil {
		if !existedBefore {
			_ = s.Blobs.Delete(artifactID)
		}
		return zero, fmt.Errorf("knowledge: store content blob: %w", err)
	}
	if ref.ID != artifactID || ref.SHA256 != artifactID || ref.Size != len(stored) || ref.Truncated != truncated {
		if !existedBefore {
			_ = s.Blobs.Delete(artifactID)
		}
		return zero, errors.New("knowledge: content blob metadata mismatch")
	}
	item.ContentArtifactID = ref.ID
	item.SHA256 = ref.SHA256

	if err := s.Store.CreateKnowledgeItem(ctx, item); err != nil {
		cleanupErr := s.cleanupNewBlob(existedBefore, artifactID)
		err = fmt.Errorf("knowledge: create knowledge item: %w", err)
		if cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return zero, err
	}

	payload, err := json.Marshal(knowledgeItemAddedPayload{Title: item.Title})
	if err != nil {
		rollbackErr := s.rollbackKnowledgeItem(ctx, item.ID)
		cleanupErr := error(nil)
		if rollbackErr == nil {
			cleanupErr = s.cleanupNewBlob(existedBefore, artifactID)
		}
		err = fmt.Errorf("knowledge: encode event payload: %w", err)
		if rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("knowledge: rollback item: %w", rollbackErr))
		}
		if cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return zero, err
	}
	ev := domain.Event{
		Ts:          now,
		Kind:        eventKindKnowledgeItemAdded,
		ActorType:   domain.EventActorSystem,
		ActorID:     eventActorIDKnowledge,
		PayloadJSON: string(payload),
	}
	if _, err := s.Store.AppendEvent(ctx, ev); err != nil {
		rollbackErr := s.rollbackKnowledgeItem(ctx, item.ID)
		cleanupErr := error(nil)
		if rollbackErr == nil {
			cleanupErr = s.cleanupNewBlob(existedBefore, artifactID)
		}
		joined := fmt.Errorf("knowledge: append event: %w", err)
		if rollbackErr != nil {
			joined = errors.Join(joined, fmt.Errorf("knowledge: rollback item: %w", rollbackErr))
		}
		if cleanupErr != nil {
			joined = errors.Join(joined, cleanupErr)
		}
		return zero, joined
	}

	// The knowledge_items row stores only the artifact reference; Content is
	// FTS-only index text, so the returned metadata mirrors a store read.
	item.Content = ""
	return item, nil
}

func (s *Service) cleanupNewBlob(existedBefore bool, artifactID string) error {
	if existedBefore {
		return nil
	}
	if err := s.Blobs.Delete(artifactID); err != nil {
		return fmt.Errorf("knowledge: cleanup blob: %w", err)
	}
	return nil
}

// rollbackKnowledgeItem removes the just-inserted knowledge_items row and its
// FTS entry in one transaction. It uses a detached, bounded context so cleanup
// still runs when the ingest context was canceled.
func (s *Service) rollbackKnowledgeItem(ctx context.Context, id string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	tx, err := s.Store.DB().BeginTx(cleanupCtx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(cleanupCtx, `DELETE FROM knowledge_items_fts WHERE rowid = (SELECT rowid FROM knowledge_items WHERE id=?)`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(cleanupCtx, `DELETE FROM knowledge_items WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// Search runs the store's sanitized FTS5 search (operators/quotes stripped,
// empty query returns an empty slice, limit defaults to 20 and caps at 100).
func (s *Service) Search(ctx context.Context, query string, limit int) ([]domain.KnowledgeItem, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return nil, err
	}
	items, err := s.Store.SearchKnowledgeItemsFTS(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("knowledge: search: %w", err)
	}
	if items == nil {
		items = []domain.KnowledgeItem{}
	}
	return items, nil
}

// SearchByKind is Search restricted to one valid knowledge kind. Provisional
// (unpublished distiller) rows are excluded by the store query.
func (s *Service) SearchByKind(ctx context.Context, query, kind string, limit int) ([]domain.KnowledgeItem, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return nil, err
	}
	k := domain.KnowledgeKind(kind)
	if !k.Valid() {
		return nil, fmt.Errorf("knowledge: unknown kind %q", kind)
	}
	items, err := s.Store.SearchKnowledgeItemsFTSByKind(ctx, query, string(k), limit)
	if err != nil {
		return nil, fmt.Errorf("knowledge: search by kind: %w", err)
	}
	if items == nil {
		items = []domain.KnowledgeItem{}
	}
	return items, nil
}

// Delete removes one knowledge item and its FTS entry atomically. It operates
// by ID regardless of visibility so provisional orphan cleanup works. The
// encrypted content-addressed blob is retained because it may be shared. A
// knowledge_item_deleted audit event carries only the item ID. The row
// deletion is committed before that append: if the event append fails, Delete
// returns the audit error and the deletion is already committed; a retry
// returns store.ErrNotFound, so callers must surface the unaudited cleanup.
func (s *Service) Delete(ctx context.Context, id string) error {
	if s == nil || s.Store == nil {
		return errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return store.ErrNotFound
	}
	if err := s.Store.DeleteKnowledgeItem(ctx, id); err != nil {
		return fmt.Errorf("knowledge: delete item: %w", err)
	}
	payload, err := json.Marshal(knowledgeItemDeletedPayload{ID: id})
	if err != nil {
		return fmt.Errorf("knowledge: encode delete event: %w", err)
	}
	if _, err := s.Store.AppendEvent(ctx, domain.Event{
		Ts:          s.nowUTC(),
		Kind:        eventKindKnowledgeItemDeleted,
		ActorType:   domain.EventActorSystem,
		ActorID:     eventActorIDKnowledge,
		PayloadJSON: string(payload),
	}); err != nil {
		return fmt.Errorf("knowledge: append delete event: %w", err)
	}
	return nil
}

type knowledgeItemDeletedPayload struct {
	ID string `json:"id"`
}

type knowledgeTrustChangedPayload struct {
	ID   string                `json:"id"`
	From domain.KnowledgeTrust `json:"from"`
	To   domain.KnowledgeTrust `json:"to"`
}

// UpdateTrust promotes one knowledge item's trust monotonically
// (untrusted -> derived -> verified). A non-empty note is required for every
// promotion; equal/downgrade/unknown targets are rejected. The item is updated
// by ID regardless of visibility, then knowledge_item_trust_changed is
// appended with IDs/trust only (never the note or content). The trust update
// commits before the append: if the append fails, the returned item already
// carries the new trust and the error reports the unaudited promotion; because
// equal targets are rejected, callers must not blindly retry the same target
// but surface the returned item plus the audit failure.
func (s *Service) UpdateTrust(ctx context.Context, id string, trust domain.KnowledgeTrust, note string) (domain.KnowledgeItem, error) {
	var zero domain.KnowledgeItem
	if s == nil || s.Store == nil {
		return zero, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return zero, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return zero, store.ErrNotFound
	}
	target := trust.Effective()
	if !target.Valid() {
		return zero, fmt.Errorf("knowledge: unknown trust %q", trust)
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return zero, errors.New("knowledge: trust promotion note is required")
	}
	if utf8.RuneCountInString(note) > knowledgeMaxTrustNote {
		return zero, fmt.Errorf("knowledge: trust note exceeds %d characters", knowledgeMaxTrustNote)
	}
	now := s.nowUTC()
	previous, err := s.Store.GetKnowledgeItem(ctx, id)
	if err != nil {
		return zero, fmt.Errorf("knowledge: update trust: %w", err)
	}
	item, err := s.Store.UpdateKnowledgeItemTrust(ctx, id, target, now)
	if err != nil {
		return zero, fmt.Errorf("knowledge: update trust: %w", err)
	}
	payload, err := json.Marshal(knowledgeTrustChangedPayload{ID: item.ID, From: previous.Trust, To: target})
	if err != nil {
		return item, fmt.Errorf("knowledge: encode trust event: %w", err)
	}
	ev := domain.Event{
		Ts:          now,
		Kind:        eventKindKnowledgeItemTrustChanged,
		ActorType:   domain.EventActorSystem,
		ActorID:     eventActorIDKnowledge,
		PayloadJSON: string(payload),
	}
	if _, err := s.Store.AppendEvent(ctx, ev); err != nil {
		return item, fmt.Errorf("knowledge: append trust event: %w", err)
	}
	return item, nil
}

// TrustProvenancePatch is the bounded provenance written alongside a lake
// trust promotion or idempotent verified-provenance repair. VerifiedBy is
// operator or ai_verifier; VerificationID is required only for ai_verifier and
// is a ver_* token. Notes and content never enter provenance.
type TrustProvenancePatch struct {
	VerifiedBy     domain.VerifiedBy
	VerificationID string
	VerifiedAt     time.Time
}

var knowledgeVerificationIDRe = regexp.MustCompile(`^ver_[A-Za-z0-9_-]{1,120}$`)

type knowledgeTrustChangedProvenancePayload struct {
	ID             string                `json:"id"`
	From           domain.KnowledgeTrust `json:"from"`
	To             domain.KnowledgeTrust `json:"to"`
	VerifiedBy     string                `json:"verified_by,omitempty"`
	VerificationID string                `json:"verification_id,omitempty"`
}

func validateTrustProvenancePatch(trust domain.KnowledgeTrust, patch TrustProvenancePatch, now time.Time) (domain.VerifiedBy, string, time.Time, error) {
	target := trust.Effective()
	if target != domain.KnowledgeTrustVerified {
		if patch.VerifiedBy != "" || patch.VerificationID != "" || !patch.VerifiedAt.IsZero() {
			return "", "", time.Time{}, errors.New("knowledge: trust provenance is only valid for verified trust")
		}
		return "", "", time.Time{}, nil
	}
	switch patch.VerifiedBy {
	case domain.VerifiedByOperator:
		if strings.TrimSpace(patch.VerificationID) != "" {
			return "", "", time.Time{}, errors.New("knowledge: operator provenance must not carry a verification id")
		}
	case domain.VerifiedByAIVerifier:
		id := strings.TrimSpace(patch.VerificationID)
		if !knowledgeVerificationIDRe.MatchString(id) {
			return "", "", time.Time{}, errors.New("knowledge: ai_verifier provenance requires a ver_* verification id")
		}
		patch.VerificationID = id
	default:
		return "", "", time.Time{}, fmt.Errorf("knowledge: invalid trust provenance verified_by %q", patch.VerifiedBy)
	}
	verifiedAt := patch.VerifiedAt
	if verifiedAt.IsZero() {
		verifiedAt = now
	}
	return patch.VerifiedBy, patch.VerificationID, verifiedAt.UTC(), nil
}

func sanitizeMergedTrustProvenance(redactor *vault.Redactor, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' || !json.Valid([]byte(trimmed)) {
		return "", errors.New("knowledge: provenance_json must be a JSON object")
	}
	if len(trimmed) > maxProvenanceJSONBytes {
		return "", fmt.Errorf("knowledge: provenance_json exceeds %d bytes", maxProvenanceJSONBytes)
	}
	if redactor == nil {
		// D1's read/promote-only rtd wiring has no model-output redactor; the
		// trust provenance patch contains only fixed enum/timestamp/value fields
		// and preserves already-sanitized lake metadata. Model-output paths
		// still require a non-nil redactor before reaching this merge.
		return trimmed, nil
	}
	return sanitizeProvenance(redactor, trimmed)
}

func mergeTrustProvenance(redactor *vault.Redactor, existing string, verifiedBy domain.VerifiedBy, verificationID string, verifiedAt time.Time) (string, error) {
	if verifiedBy == "" {
		return sanitizeMergedTrustProvenance(redactor, existing)
	}
	base := map[string]json.RawMessage{}
	trimmed := strings.TrimSpace(existing)
	if trimmed != "" {
		if trimmed[0] != '{' || !json.Valid([]byte(trimmed)) {
			return "", errors.New("knowledge: existing provenance_json is not a JSON object")
		}
		if err := json.Unmarshal([]byte(trimmed), &base); err != nil {
			return "", errors.New("knowledge: existing provenance_json is not a JSON object")
		}
	}
	set := func(key string, value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		base[key] = raw
		return nil
	}
	if err := set("verified_by", string(verifiedBy)); err != nil {
		return "", err
	}
	if err := set("verified_at", verifiedAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return "", err
	}
	if verifiedBy == domain.VerifiedByAIVerifier {
		if err := set("verification_id", verificationID); err != nil {
			return "", err
		}
	} else {
		delete(base, "verification_id")
	}
	raw, err := json.Marshal(base)
	if err != nil {
		return "", fmt.Errorf("knowledge: encode provenance: %w", err)
	}
	return sanitizeMergedTrustProvenance(redactor, string(raw))
}

func trustProvenancePatchPresent(raw string, verifiedBy domain.VerifiedBy, verificationID string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return false
	}
	var gotBy string
	if value, ok := obj["verified_by"]; !ok || json.Unmarshal(value, &gotBy) != nil || gotBy != string(verifiedBy) {
		return false
	}
	var gotAt string
	if value, ok := obj["verified_at"]; !ok || json.Unmarshal(value, &gotAt) != nil || strings.TrimSpace(gotAt) == "" {
		return false
	}
	var gotID string
	if value, ok := obj["verification_id"]; ok {
		if err := json.Unmarshal(value, &gotID); err != nil {
			return false
		}
	}
	if verifiedBy == domain.VerifiedByAIVerifier {
		return gotID == verificationID
	}
	return gotID == ""
}

// UpdateTrustWithProvenance promotes one knowledge item's trust monotonically
// like UpdateTrust, additionally merging the bounded verified_by/verified_at
// (and ai_verifier verification_id) provenance patch into provenance_json and
// the FTS provenance metadata in one immediate store transaction. The
// knowledge_item_trust_changed event contains only id/from/to/verified_by and
// optional verification_id; the note and content never enter events.
func (s *Service) UpdateTrustWithProvenance(ctx context.Context, id string, trust domain.KnowledgeTrust, note string, patch TrustProvenancePatch) (domain.KnowledgeItem, error) {
	var zero domain.KnowledgeItem
	if s == nil || s.Store == nil {
		return zero, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return zero, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return zero, store.ErrNotFound
	}
	target := trust.Effective()
	if !target.Valid() {
		return zero, fmt.Errorf("knowledge: unknown trust %q", trust)
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return zero, errors.New("knowledge: trust promotion note is required")
	}
	if utf8.RuneCountInString(note) > knowledgeMaxTrustNote {
		return zero, fmt.Errorf("knowledge: trust note exceeds %d characters", knowledgeMaxTrustNote)
	}
	now := s.nowUTC()
	verifiedBy, verificationID, verifiedAt, err := validateTrustProvenancePatch(target, patch, now)
	if err != nil {
		return zero, err
	}
	previous, err := s.Store.GetKnowledgeItem(ctx, id)
	if err != nil {
		return zero, fmt.Errorf("knowledge: update trust: %w", err)
	}
	merged, err := mergeTrustProvenance(s.Redactor, previous.ProvenanceJSON, verifiedBy, verificationID, verifiedAt)
	if err != nil {
		return zero, fmt.Errorf("knowledge: merge provenance: %w", err)
	}
	item, err := s.Store.UpdateKnowledgeItemTrustWithProvenance(ctx, id, target, merged, now)
	if err != nil {
		return zero, fmt.Errorf("knowledge: update trust: %w", err)
	}
	payload, err := json.Marshal(knowledgeTrustChangedProvenancePayload{
		ID:             item.ID,
		From:           previous.Trust,
		To:             target,
		VerifiedBy:     string(verifiedBy),
		VerificationID: verificationID,
	})
	if err != nil {
		return item, fmt.Errorf("knowledge: encode trust event: %w", err)
	}
	ev := domain.Event{
		Ts:          now,
		Kind:        eventKindKnowledgeItemTrustChanged,
		ActorType:   domain.EventActorSystem,
		ActorID:     eventActorIDKnowledge,
		PayloadJSON: string(payload),
	}
	if _, err := s.Store.AppendEvent(ctx, ev); err != nil {
		return item, fmt.Errorf("knowledge: append trust event: %w", err)
	}
	return item, nil
}

// EnsureVerifiedProvenance repairs provenance on an already verified lake row
// (for example a retry/legacy row with missing verified_by/verification_id) in
// place without changing trust and without appending a duplicate
// knowledge_item_trust_changed event. When the requested bounded patch is
// already present the row is returned unchanged; derived/untrusted rows are
// rejected so repair can never downgrade or promote trust.
func (s *Service) EnsureVerifiedProvenance(ctx context.Context, id string, patch TrustProvenancePatch) (domain.KnowledgeItem, error) {
	var zero domain.KnowledgeItem
	if s == nil || s.Store == nil {
		return zero, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return zero, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return zero, store.ErrNotFound
	}
	now := s.nowUTC()
	verifiedBy, verificationID, verifiedAt, err := validateTrustProvenancePatch(domain.KnowledgeTrustVerified, patch, now)
	if err != nil {
		return zero, err
	}
	item, err := s.Store.GetKnowledgeItem(ctx, id)
	if err != nil {
		return zero, fmt.Errorf("knowledge: ensure provenance: %w", err)
	}
	if item.Trust != domain.KnowledgeTrustVerified {
		return zero, fmt.Errorf("%w: knowledge item %s trust is %s, not verified", store.ErrConflict, id, item.Trust)
	}
	if trustProvenancePatchPresent(item.ProvenanceJSON, verifiedBy, verificationID) {
		return *item, nil
	}
	merged, err := mergeTrustProvenance(s.Redactor, item.ProvenanceJSON, verifiedBy, verificationID, verifiedAt)
	if err != nil {
		return zero, fmt.Errorf("knowledge: merge provenance: %w", err)
	}
	updated, err := s.Store.UpdateKnowledgeItemProvenance(ctx, id, merged, now)
	if err != nil {
		return zero, fmt.Errorf("knowledge: ensure provenance: %w", err)
	}
	return updated, nil
}

// Get returns the item metadata and its decrypted, redacted content blob. It
// verifies that the stored artifact reference and sha256 agree with the blob
// decrypted/authenticated by BlobStore.Get.
func (s *Service) Get(ctx context.Context, id string) (domain.KnowledgeItem, []byte, error) {
	var zero domain.KnowledgeItem
	if s == nil || s.Store == nil {
		return zero, nil, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return zero, nil, err
	}
	if s.Blobs == nil {
		return zero, nil, errors.New("knowledge: blob store is required")
	}
	if strings.TrimSpace(id) == "" {
		return zero, nil, store.ErrNotFound
	}
	item, err := s.Store.GetKnowledgeItem(ctx, id)
	if err != nil {
		return zero, nil, fmt.Errorf("knowledge: get item: %w", err)
	}
	if item.Visibility != domain.KnowledgeVisibilityPublished {
		return zero, nil, store.ErrNotFound
	}
	if item.ContentArtifactID == "" {
		return zero, nil, fmt.Errorf("knowledge: item %s has no content artifact", item.ID)
	}
	if item.SHA256 != "" && !strings.EqualFold(item.SHA256, item.ContentArtifactID) {
		return zero, nil, fmt.Errorf("knowledge: item %s content artifact does not match stored sha256", item.ID)
	}
	content, err := s.Blobs.Get(ctx, item.ContentArtifactID)
	if err != nil {
		return zero, nil, fmt.Errorf("knowledge: read content blob: %w", err)
	}
	sum := sha256.Sum256(content)
	gotHash := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHash, item.ContentArtifactID) || (item.SHA256 != "" && !strings.EqualFold(item.SHA256, gotHash)) {
		return zero, nil, fmt.Errorf("knowledge: item %s content blob hash mismatch", item.ID)
	}
	out := *item
	out.Content = ""
	return out, content, nil
}

// ListByKind lists knowledge item metadata for one valid kind in deterministic
// created_at, id order. Limit <= 0 defaults to 20 and values above 100 cap at
// 100, matching Search's bounds. Content is not loaded (blobs are read via Get).
func (s *Service) ListByKind(ctx context.Context, kind string, limit int) ([]domain.KnowledgeItem, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("knowledge: store is required")
	}
	if err := checkKnowledgeContext(ctx); err != nil {
		return nil, err
	}
	k := domain.KnowledgeKind(kind)
	if !k.Valid() {
		return nil, fmt.Errorf("knowledge: unknown kind %q", kind)
	}
	if limit <= 0 {
		limit = knowledgeDefaultListLimit
	}
	if limit > knowledgeMaxListLimit {
		limit = knowledgeMaxListLimit
	}
	rows, err := s.Store.DB().QueryContext(ctx,
		`SELECT `+knowledgeItemCols+` FROM knowledge_items WHERE kind=? AND visibility=? ORDER BY created_at, id LIMIT ?`,
		string(k), domain.KnowledgeVisibilityPublished, limit)
	if err != nil {
		return nil, fmt.Errorf("knowledge: list by kind: %w", err)
	}
	defer rows.Close()
	out := []domain.KnowledgeItem{}
	for rows.Next() {
		var item domain.KnowledgeItem
		var kindStr, trustStr, visibility, createdAt, updatedAt string
		if err := rows.Scan(&item.ID, &kindStr, &item.Title, &item.ContentArtifactID,
			&item.SHA256, &item.ProvenanceJSON, &item.LicenseNote, &trustStr,
			&item.SourceRef, &item.Version, &visibility, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("knowledge: list by kind scan: %w", err)
		}
		item.Kind = domain.KnowledgeKind(kindStr)
		if !item.Kind.Valid() {
			return nil, fmt.Errorf("knowledge: stored item %s has invalid kind %q", item.ID, kindStr)
		}
		item.Trust = domain.KnowledgeTrust(trustStr).Effective()
		if !item.Trust.Valid() {
			return nil, fmt.Errorf("knowledge: stored item %s has invalid trust %q", item.ID, trustStr)
		}
		item.Visibility = domain.NormalizeKnowledgeVisibility(visibility)
		if !domain.KnowledgeVisibilityValid(item.Visibility) {
			return nil, fmt.Errorf("knowledge: stored item %s has invalid visibility %q", item.ID, visibility)
		}
		item.CreatedAt = parseKnowledgeTime(createdAt)
		item.UpdatedAt = parseKnowledgeTime(updatedAt)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("knowledge: list by kind: %w", err)
	}
	return out, nil
}
