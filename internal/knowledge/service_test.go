package knowledge_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/knowledge"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

type knowledgeHarness struct {
	st       *store.Store
	dbPath   string
	baseDir  string
	blobsDir string
	blobs    *trajectory.BlobStore
	sealer   *secrets.Sealer
	redactor *vault.Redactor
	now      time.Time
	svc      *knowledge.Service
}

func newKnowledgeHarness(t *testing.T) *knowledgeHarness {
	t.Helper()
	ctx := context.Background()
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "knowledge.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	blobsDir := filepath.Join(baseDir, "blobs")
	blobs := &trajectory.BlobStore{Dir: blobsDir, Sealer: sealer}
	redactor := vault.NewRedactor()
	redactor.AddSecret("Sup3rSecret!")

	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	h := &knowledgeHarness{
		st:       st,
		dbPath:   dbPath,
		baseDir:  baseDir,
		blobsDir: blobsDir,
		blobs:    blobs,
		sealer:   sealer,
		redactor: redactor,
		now:      now,
	}
	h.svc = &knowledge.Service{
		Store:    st,
		Blobs:    blobs,
		Redactor: redactor,
		Now:      func() time.Time { return h.now },
	}
	return h
}

func knowledgeCount(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n))
	return n
}

func knowledgeBlobFiles(t *testing.T, blobsDir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(blobsDir, "objects"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	var files []string
	for _, entry := range entries {
		if !entry.IsDir() {
			files = append(files, entry.Name())
		}
	}
	return files
}

func assertKnowledgeNothingWritten(t *testing.T, h *knowledgeHarness) {
	t.Helper()
	require.Equal(t, 0, knowledgeCount(t, h.st, "knowledge_items"))
	require.Equal(t, 0, knowledgeCount(t, h.st, "knowledge_items_fts"))
	require.Equal(t, 0, knowledgeCount(t, h.st, "events"))
	require.Empty(t, knowledgeBlobFiles(t, h.blobsDir))
}

func assertNoForbiddenBytes(t *testing.T, dbPath, blobsDir string, forbidden []string) {
	t.Helper()
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, value := range forbidden {
			require.NotContains(t, string(data), value, "plaintext %q leaked in %s", value, path)
		}
	}
	entries, err := os.ReadDir(filepath.Join(blobsDir, "objects"))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	require.NoError(t, err)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(blobsDir, "objects", entry.Name())
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.True(t, bytes.HasPrefix(raw, []byte("RTENC1")))
		for _, value := range forbidden {
			require.NotContains(t, string(raw), value, "plaintext %q leaked in blob %s", value, path)
		}
	}
}

func validKnowledgeInput() knowledge.IngestInput {
	return knowledge.IngestInput{
		Kind:           domain.KnowledgeKindKBTTP,
		Title:          "Kerberoasting TTP",
		Content:        []byte("Kerberoasting: request SPN service tickets and crack them offline with hashcat."),
		MediaType:      "text/plain",
		ProvenanceJSON: `{"source":"hacktricks","url":"https://example.test/kerberos"}`,
		LicenseNote:    "CC-BY-SA-4.0",
		Trust:          domain.KnowledgeTrustDerived,
		SourceRef:      "hacktricks/kerberos",
		Version:        1,
	}
}

func TestKnowledgeIngestRedactsAndSearches(t *testing.T) {
	ctx := context.Background()
	h := newKnowledgeHarness(t)
	forbidden := []string{
		"Sup3rSecret!", "sk-1234567890abcdef", "hunter2", "a@b.com",
		"analyst@example.com", "sid=abc123",
	}
	in := knowledge.IngestInput{
		Kind:           domain.KnowledgeKindKBTTP,
		Title:          "Kerberoasting TTP Sup3rSecret! analyst@example.com",
		Content:        []byte("Kerberoasting: request SPN service tickets then crack offline with hashcat.\nAuthorization: Bearer sk-1234567890abcdef\npassword=hunter2\nSup3rSecret!\ncontact a@b.com\nCookie: sid=abc123\ntarget 10.0.0.5"),
		MediaType:      "text/markdown",
		ProvenanceJSON: `{"source":"hacktricks","url":"https://example.test/kerberos","tool":"impacket"}`,
		LicenseNote:    "CC-BY-SA-4.0",
		Trust:          domain.KnowledgeTrustDerived,
		SourceRef:      "hacktricks/kerberos",
		Version:        2,
	}

	item, err := h.svc.Ingest(ctx, in)
	require.NoError(t, err)

	// Deterministic metadata, UUID, timestamps and provenance/license round-trip.
	parsedID, err := uuid.Parse(item.ID)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(4), parsedID.Version())
	require.Equal(t, domain.KnowledgeKindKBTTP, item.Kind)
	require.Equal(t, domain.KnowledgeTrustDerived, item.Trust)
	require.Equal(t, 2, item.Version)
	require.Equal(t, in.ProvenanceJSON, item.ProvenanceJSON)
	require.Equal(t, "CC-BY-SA-4.0", item.LicenseNote)
	require.Equal(t, "hacktricks/kerberos", item.SourceRef)
	require.True(t, item.CreatedAt.Equal(h.now))
	require.True(t, item.UpdatedAt.Equal(h.now))
	require.Equal(t, time.UTC, item.CreatedAt.Location())
	require.Empty(t, item.Content, "ingest returns metadata only; content is retrieved via Get")

	// Title is redacted before persistence/event emission.
	require.Contains(t, item.Title, "Kerberoasting")
	require.Contains(t, item.Title, "[REDACTED]")
	require.NotContains(t, item.Title, "Sup3rSecret!")
	require.NotContains(t, item.Title, "analyst@example.com")

	// Content artifact is a content-addressed encrypted blob at the documented layout.
	require.Len(t, item.ContentArtifactID, 64)
	require.Equal(t, item.ContentArtifactID, item.SHA256)
	blobPath := filepath.Join(h.blobsDir, "objects", item.ContentArtifactID)
	rawBlob, err := os.ReadFile(blobPath)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(rawBlob, []byte("RTENC1")))
	fileInfo, err := os.Stat(blobPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm())
	dirInfo, err := os.Stat(filepath.Join(h.blobsDir, "objects"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())

	// Get returns the decrypted redacted content and metadata.
	got, contentBytes, err := h.svc.Get(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, item.ID, got.ID)
	require.Equal(t, item.Kind, got.Kind)
	require.Equal(t, item.Title, got.Title)
	require.Equal(t, item.ContentArtifactID, got.ContentArtifactID)
	require.Equal(t, item.SHA256, got.SHA256)
	require.Equal(t, item.ProvenanceJSON, got.ProvenanceJSON)
	require.Equal(t, item.LicenseNote, got.LicenseNote)
	require.Equal(t, item.Trust, got.Trust)
	require.Equal(t, item.SourceRef, got.SourceRef)
	require.Equal(t, item.Version, got.Version)
	require.True(t, got.CreatedAt.Equal(h.now))
	require.True(t, got.UpdatedAt.Equal(h.now))
	require.Empty(t, got.Content)
	contentText := string(contentBytes)
	require.Contains(t, contentText, "Kerberoasting")
	require.Contains(t, contentText, "hashcat")
	require.Contains(t, contentText, "[REDACTED]")
	require.Contains(t, contentText, "10.0.0.5", "IPv4 targets are preserved")
	for _, secret := range forbidden {
		require.NotContains(t, contentText, secret)
	}
	sum := sha256.Sum256(contentBytes)
	require.Equal(t, hex.EncodeToString(sum[:]), item.ContentArtifactID)
	require.Equal(t, item.SHA256, hex.EncodeToString(sum[:]))

	// The metadata row never stores the index text and keeps redacted metadata.
	storedItem, err := h.st.GetKnowledgeItem(ctx, item.ID)
	require.NoError(t, err)
	require.Empty(t, storedItem.Content)
	require.Equal(t, item.ProvenanceJSON, storedItem.ProvenanceJSON)
	require.Equal(t, "CC-BY-SA-4.0", storedItem.LicenseNote)
	require.Equal(t, 2, storedItem.Version)

	// FTS search matches both title and sanitized content.
	hits, err := h.svc.Search(ctx, "Kerberoast", 5)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, item.ID, hits[0].ID)
	require.Equal(t, item.Title, hits[0].Title)
	require.Equal(t, item.ProvenanceJSON, hits[0].ProvenanceJSON)
	require.Empty(t, hits[0].Content)
	hits, err = h.svc.Search(ctx, "hashcat", 5)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, item.ID, hits[0].ID)

	// Event: run-less knowledge_item_added with redacted title only.
	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, events, 1)
	ev := events[0]
	require.Equal(t, "knowledge_item_added", ev.Kind)
	require.Nil(t, ev.RunID)
	require.Equal(t, domain.EventActorSystem, ev.ActorType)
	require.True(t, ev.Ts.Equal(h.now))
	for _, secret := range forbidden {
		require.NotContains(t, ev.PayloadJSON, secret)
	}
	require.NotContains(t, ev.PayloadJSON, "hashcat")
	require.NotContains(t, ev.PayloadJSON, "request SPN")
	var payload map[string]string
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	require.Len(t, payload, 1, "event payload carries only the redacted title")
	require.Equal(t, item.Title, payload["title"])
	require.NoError(t, h.st.VerifyEventChain(ctx))

	// No plaintext secret/email/password/cookie bytes in DB or encrypted blobs.
	assertNoForbiddenBytes(t, h.dbPath, h.blobsDir, forbidden)
}

func TestKnowledgeIngestValidationAndFailClosed(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name         string
		mutate       func(*knowledge.IngestInput)
		nilRedactor  bool
		wantRedactor bool
	}{
		{name: "empty kind", mutate: func(in *knowledge.IngestInput) { in.Kind = "" }},
		{name: "unknown kind", mutate: func(in *knowledge.IngestInput) { in.Kind = "bogus" }},
		{name: "empty title", mutate: func(in *knowledge.IngestInput) { in.Title = "" }},
		{name: "whitespace title", mutate: func(in *knowledge.IngestInput) { in.Title = " \t " }},
		{name: "unknown trust", mutate: func(in *knowledge.IngestInput) { in.Trust = "bogus" }},
		{name: "negative version", mutate: func(in *knowledge.IngestInput) { in.Version = -1 }},
		{name: "invalid provenance JSON", mutate: func(in *knowledge.IngestInput) { in.ProvenanceJSON = "not-json" }},
		{name: "array provenance JSON", mutate: func(in *knowledge.IngestInput) { in.ProvenanceJSON = "[1,2,3]" }},
		{name: "oversized content", mutate: func(in *knowledge.IngestInput) {
			in.Content = bytes.Repeat([]byte("A"), (1<<20)+1)
		}},
		{name: "media type control chars", mutate: func(in *knowledge.IngestInput) { in.MediaType = "text/plain\r\n" }},
		{name: "control char in title", mutate: func(in *knowledge.IngestInput) { in.Title = "bad\x00title" }},
		{name: "nil redactor", nilRedactor: true, wantRedactor: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newKnowledgeHarness(t)
			svc := &knowledge.Service{Store: h.st, Blobs: h.blobs, Redactor: h.redactor, Now: h.svc.Now}
			if tc.nilRedactor {
				svc.Redactor = nil
			}
			in := validKnowledgeInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			_, err := svc.Ingest(ctx, in)
			require.Error(t, err)
			if tc.wantRedactor {
				require.ErrorIs(t, err, trajectory.ErrRedactorRequired)
			}
			assertKnowledgeNothingWritten(t, h)
		})
	}

	t.Run("nil context and canceled context", func(t *testing.T) {
		h := newKnowledgeHarness(t)
		_, err := h.svc.Ingest(nil, validKnowledgeInput())
		require.Error(t, err)
		assertKnowledgeNothingWritten(t, h)

		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = h.svc.Ingest(canceled, validKnowledgeInput())
		require.ErrorIs(t, err, context.Canceled)
		assertKnowledgeNothingWritten(t, h)
	})

	t.Run("nil dependencies", func(t *testing.T) {
		h := newKnowledgeHarness(t)
		var nilSvc *knowledge.Service
		_, err := nilSvc.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)

		noStore := &knowledge.Service{Blobs: h.blobs, Redactor: h.redactor}
		_, err = noStore.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)

		noBlobs := &knowledge.Service{Store: h.st, Redactor: h.redactor}
		_, err = noBlobs.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)

		noSealer := &knowledge.Service{Store: h.st, Blobs: &trajectory.BlobStore{Dir: h.blobsDir}, Redactor: h.redactor}
		_, err = noSealer.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)

		assertKnowledgeNothingWritten(t, h)
	})
}

func TestKnowledgeIngestRedactsMetadataProvenanceAndLicense(t *testing.T) {
	ctx := context.Background()
	h := newKnowledgeHarness(t)
	forbidden := []string{"Sup3rSecret!", "sk-1234567890abcdef", "ops@example.com", "legal@example.com", "owner@example.com"}
	in := knowledge.IngestInput{
		Kind:           domain.KnowledgeKindPlaybook,
		Title:          "Run a@b.com with Sup3rSecret!",
		Content:        []byte("Kerberoast with Authorization: Bearer sk-1234567890abcdef"),
		MediaType:      "", // defaults to text/plain
		ProvenanceJSON: `{"source":"curator","contact":"ops@example.com","token":"Sup3rSecret!"}`,
		LicenseNote:    "internal Sup3rSecret! contact legal@example.com",
		Trust:          domain.KnowledgeTrustVerified,
		SourceRef:      "run/123?token=Sup3rSecret! mail owner@example.com",
		Version:        3,
	}

	item, err := h.svc.Ingest(ctx, in)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, item.Trust)
	require.Equal(t, 3, item.Version)
	require.Contains(t, item.Title, "[REDACTED]")
	require.Contains(t, item.ProvenanceJSON, "[REDACTED]")
	require.Contains(t, item.LicenseNote, "[REDACTED]")
	require.Contains(t, item.SourceRef, "[REDACTED]")
	for _, field := range []string{item.Title, item.ProvenanceJSON, item.LicenseNote, item.SourceRef} {
		for _, secret := range forbidden {
			require.NotContains(t, field, secret)
		}
	}
	require.NotContains(t, item.Title, "a@b.com")
	var provenance map[string]any
	require.NoError(t, json.Unmarshal([]byte(item.ProvenanceJSON), &provenance))
	require.Equal(t, "curator", provenance["source"])
	require.Contains(t, provenance["contact"], "[REDACTED]")

	got, content, err := h.svc.Get(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, item.ProvenanceJSON, got.ProvenanceJSON)
	require.Equal(t, item.LicenseNote, got.LicenseNote)
	require.Equal(t, item.SourceRef, got.SourceRef)
	for _, secret := range forbidden {
		require.NotContains(t, string(content), secret)
	}
	require.NotContains(t, string(content), "sk-1234567890abcdef")

	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, events, 1)
	for _, secret := range forbidden {
		require.NotContains(t, events[0].PayloadJSON, secret)
	}
	require.NotContains(t, events[0].PayloadJSON, "sk-1234567890abcdef")
	require.NotContains(t, events[0].PayloadJSON, "Kerberoast with")
	assertNoForbiddenBytes(t, h.dbPath, h.blobsDir, forbidden)
}

func TestKnowledgeIngestTruncationAndDuplicateContent(t *testing.T) {
	ctx := context.Background()
	h := newKnowledgeHarness(t)
	h.blobs.MaxBytes = 64

	content := []byte(strings.Repeat("alpha ", 20) + "uniquetail Sup3rSecret! mail dup@example.com")
	in := knowledge.IngestInput{
		Kind:           domain.KnowledgeKindTechniqueNote,
		Title:          "Truncated TTP",
		Content:        content,
		MediaType:      "text/plain",
		ProvenanceJSON: `{"source":"test"}`,
		LicenseNote:    "MIT",
		Trust:          domain.KnowledgeTrustDerived,
		Version:        1,
	}
	item, err := h.svc.Ingest(ctx, in)
	require.NoError(t, err)
	_, stored, err := h.svc.Get(ctx, item.ID)
	require.NoError(t, err)
	require.Len(t, stored, 64+len(trajectory.TruncationMarker))
	require.True(t, bytes.HasSuffix(stored, []byte(trajectory.TruncationMarker)))
	forbidden := []string{"Sup3rSecret!", "dup@example.com"}
	for _, secret := range forbidden {
		require.NotContains(t, string(stored), secret)
	}
	sum := sha256.Sum256(stored)
	require.Equal(t, hex.EncodeToString(sum[:]), item.ContentArtifactID)
	require.Equal(t, item.ContentArtifactID, item.SHA256)
	hits, err := h.svc.Search(ctx, "alpha", 5)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	hits, err = h.svc.Search(ctx, "uniquetail", 5)
	require.NoError(t, err)
	require.Empty(t, hits, "only stored (truncated) redacted content is indexed")

	// Duplicate content is allowed (no unique SHA constraint): separate items
	// share the content-addressed blob and each emits its own audit event.
	duplicate := in
	duplicate.Title = "Truncated TTP copy"
	duplicate.Version = 2
	second, err := h.svc.Ingest(ctx, duplicate)
	require.NoError(t, err)
	require.NotEqual(t, item.ID, second.ID)
	require.Equal(t, item.ID, uuid.MustParse(item.ID).String())
	require.Equal(t, item.ContentArtifactID, second.ContentArtifactID)
	require.Equal(t, item.SHA256, second.SHA256)
	require.Equal(t, 2, knowledgeCount(t, h.st, "knowledge_items"))
	require.Equal(t, 2, knowledgeCount(t, h.st, "knowledge_items_fts"))
	require.Equal(t, 2, knowledgeCount(t, h.st, "events"))
	require.Len(t, knowledgeBlobFiles(t, h.blobsDir), 1, "content-addressed blob is deduplicated")
	hits, err = h.svc.Search(ctx, "alpha", 5)
	require.NoError(t, err)
	require.Len(t, hits, 2)
	for _, id := range []string{item.ID, second.ID} {
		got, gotContent, err := h.svc.Get(ctx, id)
		require.NoError(t, err)
		require.Equal(t, item.ContentArtifactID, got.ContentArtifactID)
		require.Equal(t, stored, gotContent)
	}
	require.NoError(t, h.st.VerifyEventChain(ctx))
	assertNoForbiddenBytes(t, h.dbPath, h.blobsDir, forbidden)
}

func TestKnowledgeIngestRollbackOnBlobDBAndEventFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("blob failure leaves no row fts event or blob", func(t *testing.T) {
		h := newKnowledgeHarness(t)
		h.svc.Blobs = &trajectory.BlobStore{Dir: h.blobsDir} // nil sealer
		_, err := h.svc.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)
		assertKnowledgeNothingWritten(t, h)
	})

	t.Run("DB failure rolls back item and fts and removes new blob", func(t *testing.T) {
		h := newKnowledgeHarness(t)
		_, err := h.st.DB().Exec(`CREATE TRIGGER fail_knowledge_insert BEFORE INSERT ON knowledge_items BEGIN SELECT RAISE(ABORT, 'knowledge insert boom'); END`)
		require.NoError(t, err)
		_, err = h.svc.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)
		require.Contains(t, err.Error(), "create knowledge item")
		assertKnowledgeNothingWritten(t, h)
	})

	t.Run("FTS insert failure rolls back knowledge item", func(t *testing.T) {
		h := newKnowledgeHarness(t)
		_, err := h.st.DB().Exec(`DROP TABLE knowledge_items_fts`)
		require.NoError(t, err)
		_, err = h.svc.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)
		require.Equal(t, 0, knowledgeCount(t, h.st, "knowledge_items"))
		require.Equal(t, 0, knowledgeCount(t, h.st, "events"))
		require.Empty(t, knowledgeBlobFiles(t, h.blobsDir))
	})

	t.Run("event append failure rolls back row fts and new blob", func(t *testing.T) {
		h := newKnowledgeHarness(t)
		_, err := h.st.DB().Exec(`CREATE TRIGGER fail_knowledge_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'event boom'); END`)
		require.NoError(t, err)
		_, err = h.svc.Ingest(ctx, validKnowledgeInput())
		require.Error(t, err)
		require.Contains(t, err.Error(), "append event")
		assertKnowledgeNothingWritten(t, h)

		_, err = h.st.DB().Exec(`DROP TRIGGER fail_knowledge_event`)
		require.NoError(t, err)
		item, err := h.svc.Ingest(ctx, validKnowledgeInput())
		require.NoError(t, err)
		require.Equal(t, 1, knowledgeCount(t, h.st, "knowledge_items"))
		require.Equal(t, 1, knowledgeCount(t, h.st, "knowledge_items_fts"))
		require.Equal(t, 1, knowledgeCount(t, h.st, "events"))
		require.Len(t, knowledgeBlobFiles(t, h.blobsDir), 1)
		_, _, err = h.svc.Get(ctx, item.ID)
		require.NoError(t, err)
		require.NoError(t, h.st.VerifyEventChain(ctx))
	})

	t.Run("event failure preserves pre-existing item and shared blob", func(t *testing.T) {
		h := newKnowledgeHarness(t)
		first, err := h.svc.Ingest(ctx, validKnowledgeInput())
		require.NoError(t, err)
		_, err = h.st.DB().Exec(`CREATE TRIGGER fail_knowledge_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'event boom'); END`)
		require.NoError(t, err)

		secondInput := validKnowledgeInput()
		secondInput.Title = "Kerberoasting duplicate"
		_, err = h.svc.Ingest(ctx, secondInput)
		require.Error(t, err)
		require.Equal(t, 1, knowledgeCount(t, h.st, "knowledge_items"))
		require.Equal(t, 1, knowledgeCount(t, h.st, "knowledge_items_fts"))
		require.Equal(t, 1, knowledgeCount(t, h.st, "events"))
		require.Len(t, knowledgeBlobFiles(t, h.blobsDir), 1)
		got, content, err := h.svc.Get(ctx, first.ID)
		require.NoError(t, err)
		require.Equal(t, first.ID, got.ID)
		require.Contains(t, string(content), "Kerberoasting")
		hits, err := h.svc.Search(ctx, "Kerberoast", 5)
		require.NoError(t, err)
		require.Len(t, hits, 1)
	})
}

func TestKnowledgeSearchListAndGetSafety(t *testing.T) {
	ctx := context.Background()
	h := newKnowledgeHarness(t)

	ingest := func(title, content string, kind domain.KnowledgeKind, minute int) domain.KnowledgeItem {
		h.now = time.Date(2026, 12, 19, 10, minute, 0, 0, time.UTC)
		item, err := h.svc.Ingest(ctx, knowledge.IngestInput{
			Kind:           kind,
			Title:          title,
			Content:        []byte(content),
			ProvenanceJSON: `{"source":"test"}`,
			LicenseNote:    "MIT",
			Trust:          domain.KnowledgeTrustUntrusted,
			Version:        1,
		})
		require.NoError(t, err)
		return item
	}
	ttp1 := ingest("Kerberoasting one", "offline TGS cracking with hashcat", domain.KnowledgeKindKBTTP, 1)
	ttp2 := ingest("Kerberoasting two", "SPN service ticket request", domain.KnowledgeKindKBTTP, 2)
	cve := ingest("CVE-2026-0001", "widget RCE bytecode cache", domain.KnowledgeKindKBCVE, 3)
	note := ingest("Operator note", "roasting checklist and cleanup", domain.KnowledgeKindOperatorNote, 4)

	// Empty/sanitized-empty queries return an empty, non-nil slice.
	for _, query := range []string{"", "   ", "***", `"'"`} {
		hits, err := h.svc.Search(ctx, query, 5)
		require.NoError(t, err)
		require.NotNil(t, hits)
		require.Empty(t, hits)
	}

	// Malicious FTS syntax is sanitized and never breaks MATCH.
	for _, query := range []string{
		`"unterminated`, `AND OR NEAR(`, `title:Kerberoasting`, `kerberoast" OR "1"="1`,
		`content:secret*`, `-danger`, `()`, `\x00`, strings.Repeat("a", 4096),
	} {
		_, err := h.svc.Search(ctx, query, 5)
		require.NoError(t, err, "query %q must not break FTS", query)
	}

	// Prefix search, default limit (<=0) and cap (>100) behavior.
	hits, err := h.svc.Search(ctx, "Kerberoast", 0)
	require.NoError(t, err)
	require.Len(t, hits, 2)
	hits, err = h.svc.Search(ctx, "Kerberoast", 1)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Contains(t, []string{ttp1.ID, ttp2.ID}, hits[0].ID)
	hits, err = h.svc.Search(ctx, "Kerberoast", 1000)
	require.NoError(t, err)
	require.Len(t, hits, 2)
	hits, err = h.svc.Search(ctx, "cache", 5)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, cve.ID, hits[0].ID)

	// ListByKind validates kind, returns deterministic order and bounds limit.
	listed, err := h.svc.ListByKind(ctx, string(domain.KnowledgeKindKBTTP), 0)
	require.NoError(t, err)
	require.Len(t, listed, 2)
	require.Equal(t, []string{ttp1.ID, ttp2.ID}, []string{listed[0].ID, listed[1].ID})
	require.Empty(t, listed[0].Content)
	listed, err = h.svc.ListByKind(ctx, string(domain.KnowledgeKindKBTTP), 1)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Equal(t, ttp1.ID, listed[0].ID)
	listed, err = h.svc.ListByKind(ctx, string(domain.KnowledgeKindKBTTP), 1000)
	require.NoError(t, err)
	require.Len(t, listed, 2)
	listed, err = h.svc.ListByKind(ctx, string(domain.KnowledgeKindPlaybook), 10)
	require.NoError(t, err)
	require.NotNil(t, listed)
	require.Empty(t, listed)
	listed, err = h.svc.ListByKind(ctx, string(domain.KnowledgeKindOperatorNote), 10)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Equal(t, note.ID, listed[0].ID)
	for _, badKind := range []string{"", "bogus"} {
		_, err = h.svc.ListByKind(ctx, badKind, 5)
		require.Error(t, err)
	}

	// Get/List missing rows, invalid context, and nil dependencies fail cleanly.
	_, _, err = h.svc.Get(ctx, uuid.NewString())
	require.ErrorIs(t, err, store.ErrNotFound)
	_, _, err = h.svc.Get(ctx, "")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = h.svc.Search(nil, "Kerberoast", 5)
	require.Error(t, err)
	_, err = h.svc.ListByKind(ctx, "bogus", 5)
	require.Error(t, err)
	_, err = h.svc.ListByKind(nil, string(domain.KnowledgeKindKBTTP), 5)
	require.Error(t, err)
	var nilSvc *knowledge.Service
	_, _, err = nilSvc.Get(ctx, ttp1.ID)
	require.Error(t, err)
	_, err = nilSvc.Search(ctx, "Kerberoast", 5)
	require.Error(t, err)
	_, err = nilSvc.ListByKind(ctx, "kb_ttp", 5)
	require.Error(t, err)

	// Corrupt blob fails Get closed.
	blobPath := filepath.Join(h.blobsDir, "objects", ttp1.ContentArtifactID)
	raw, err := os.ReadFile(blobPath)
	require.NoError(t, err)
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0xff
	require.NoError(t, os.WriteFile(blobPath, tampered, 0o600))
	_, _, err = h.svc.Get(ctx, ttp1.ID)
	require.Error(t, err)
	require.True(t, errors.Is(err, trajectory.ErrBlobCorrupt) || strings.Contains(err.Error(), "corrupt"), "err = %v", err)

	// Row/blob validation: mismatched sha, missing blob and empty artifact ref.
	mismatched := domain.KnowledgeItem{
		ID:                uuid.NewString(),
		Kind:              domain.KnowledgeKindKBTTP,
		Title:             "Mismatched hash",
		ContentArtifactID: ttp2.ContentArtifactID,
		SHA256:            strings.Repeat("0", 64),
		ProvenanceJSON:    `{"source":"test"}`,
		LicenseNote:       "MIT",
		Trust:             domain.KnowledgeTrustDerived,
		Version:           1,
		Content:           "mismatch",
	}
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, mismatched))
	_, _, err = h.svc.Get(ctx, mismatched.ID)
	require.Error(t, err)

	missingBlob := domain.KnowledgeItem{
		ID:                uuid.NewString(),
		Kind:              domain.KnowledgeKindKBTTP,
		Title:             "Missing blob",
		ContentArtifactID: strings.Repeat("a", 64),
		SHA256:            strings.Repeat("a", 64),
		ProvenanceJSON:    `{"source":"test"}`,
		LicenseNote:       "MIT",
		Trust:             domain.KnowledgeTrustDerived,
		Version:           1,
		Content:           "missing",
	}
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, missingBlob))
	_, _, err = h.svc.Get(ctx, missingBlob.ID)
	require.Error(t, err)
	require.True(t, errors.Is(err, os.ErrNotExist), "err = %v", err)

	noArtifact := domain.KnowledgeItem{
		ID:             uuid.NewString(),
		Kind:           domain.KnowledgeKindKBTTP,
		Title:          "No artifact",
		ProvenanceJSON: `{"source":"test"}`,
		LicenseNote:    "MIT",
		Trust:          domain.KnowledgeTrustDerived,
		Version:        1,
		Content:        "empty artifact",
	}
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, noArtifact))
	_, _, err = h.svc.Get(ctx, noArtifact.ID)
	require.Error(t, err)
}

func TestKnowledgeDeleteSearchByKindAndTrust(t *testing.T) {
	ctx := context.Background()
	h := newKnowledgeHarness(t)

	ingest := func(title, content string, kind domain.KnowledgeKind, visibility string, minute int) domain.KnowledgeItem {
		h.now = time.Date(2026, 12, 19, 10, minute, 0, 0, time.UTC)
		item, err := h.svc.Ingest(ctx, knowledge.IngestInput{
			Kind:           kind,
			Title:          title,
			Content:        []byte(content),
			ProvenanceJSON: `{"source":"test"}`,
			LicenseNote:    "MIT",
			Trust:          domain.KnowledgeTrustUntrusted,
			SourceRef:      "test/" + title,
			Version:        1,
			Visibility:     visibility,
		})
		require.NoError(t, err)
		return item
	}
	prov := ingest("Widget provisional note", "widget provisional marker", domain.KnowledgeKindTechniqueNote, domain.KnowledgeVisibilityProvisional, 1)
	pubNote := ingest("Widget published note", "widget published note marker", domain.KnowledgeKindTechniqueNote, "", 2)
	pubCVE := ingest("CVE-2026-7777", "widget published cve marker", domain.KnowledgeKindKBCVE, domain.KnowledgeVisibilityPublished, 3)

	require.Equal(t, domain.KnowledgeVisibilityProvisional, prov.Visibility)
	require.Equal(t, domain.KnowledgeVisibilityPublished, pubNote.Visibility)
	require.Equal(t, domain.KnowledgeVisibilityPublished, pubCVE.Visibility)

	// Provisional rows are hidden from every default retrieval path.
	hits, err := h.svc.Search(ctx, "widget", 10)
	require.NoError(t, err)
	require.Len(t, hits, 2)
	for _, hit := range hits {
		require.NotEqual(t, prov.ID, hit.ID)
	}
	hits, err = h.svc.SearchByKind(ctx, "widget", string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, pubNote.ID, hits[0].ID)
	_, err = h.svc.SearchByKind(ctx, "widget", "not-a-kind", 10)
	require.Error(t, err)
	listed, err := h.svc.ListByKind(ctx, string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Equal(t, pubNote.ID, listed[0].ID)
	_, _, err = h.svc.Get(ctx, prov.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	rawProv, err := h.st.GetKnowledgeItem(ctx, prov.ID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityProvisional, rawProv.Visibility)

	// Trust promotion works by ID regardless of visibility and is monotonic.
	_, err = h.svc.UpdateTrust(ctx, prov.ID, domain.KnowledgeTrustDerived, "  ")
	require.Error(t, err)
	_, err = h.svc.UpdateTrust(ctx, prov.ID, "superuser", "reviewed")
	require.Error(t, err)
	promoted, err := h.svc.UpdateTrust(ctx, prov.ID, domain.KnowledgeTrustDerived, "operator reviewed evidence")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustDerived, promoted.Trust)
	_, err = h.svc.UpdateTrust(ctx, prov.ID, domain.KnowledgeTrustUntrusted, "downgrade attempt")
	require.Error(t, err)
	_, err = h.svc.UpdateTrust(ctx, "missing", domain.KnowledgeTrustVerified, "reviewed")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, _, err = h.svc.Get(ctx, prov.ID)
	require.ErrorIs(t, err, store.ErrNotFound, "trust does not publish a provisional row")
	promoted, err = h.svc.UpdateTrust(ctx, prov.ID, domain.KnowledgeTrustVerified, "lab replay confirmed")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Trust)

	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	trustEvents := 0
	for _, ev := range events {
		if ev.Kind != "knowledge_item_trust_changed" {
			continue
		}
		trustEvents++
		require.Equal(t, ev.ActorID, "knowledge")
		require.NotContains(t, ev.PayloadJSON, "operator reviewed evidence")
		require.NotContains(t, ev.PayloadJSON, "lab replay confirmed")
		require.NotContains(t, ev.PayloadJSON, "widget")
		var payload map[string]string
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Len(t, payload, 3)
		require.Equal(t, prov.ID, payload["id"])
		require.Contains(t, []string{"untrusted", "derived"}, payload["from"])
		require.Contains(t, []string{"derived", "verified"}, payload["to"])
	}
	require.Equal(t, 2, trustEvents)
	require.NoError(t, h.st.VerifyEventChain(ctx))

	// Delete works by ID for provisional rows, removes row+FTS, keeps the blob.
	provBlob := prov.ContentArtifactID
	require.NoError(t, h.svc.Delete(ctx, prov.ID))
	require.ErrorIs(t, h.svc.Delete(ctx, prov.ID), store.ErrNotFound)
	_, err = h.st.GetKnowledgeItem(ctx, prov.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	hits, err = h.svc.Search(ctx, "provisional", 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	require.FileExists(t, filepath.Join(h.blobsDir, "objects", provBlob))

	// Delete a published row too; blob is shared/retained and FTS no longer hits.
	require.NoError(t, h.svc.Delete(ctx, pubNote.ID))
	hits, err = h.svc.Search(ctx, "published note", 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	require.FileExists(t, filepath.Join(h.blobsDir, "objects", pubNote.ContentArtifactID))

	// Each committed deletion is audited with the ID only (a missing retry is
	// not an audited deletion).
	events, err = h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	deleted := map[string]bool{}
	for _, ev := range events {
		if ev.Kind != "knowledge_item_deleted" {
			continue
		}
		require.Equal(t, "knowledge", ev.ActorID)
		require.NotContains(t, ev.PayloadJSON, "Widget")
		require.NotContains(t, ev.PayloadJSON, "widget")
		var payload map[string]string
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Len(t, payload, 1)
		deleted[payload["id"]] = true
	}
	require.Equal(t, map[string]bool{prov.ID: true, pubNote.ID: true}, deleted)
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

func TestKnowledgeUpdateTrustNoteRuneBounds(t *testing.T) {
	ctx := context.Background()
	h := newKnowledgeHarness(t)
	item, err := h.svc.Ingest(ctx, knowledge.IngestInput{
		Kind:           domain.KnowledgeKindTechniqueNote,
		Title:          "Rune bound trust note",
		Content:        []byte("rune bound trust note content"),
		ProvenanceJSON: `{"source":"test"}`,
		LicenseNote:    "MIT",
		Trust:          domain.KnowledgeTrustUntrusted,
		SourceRef:      "test/rune-bound-trust-note",
		Version:        1,
		Visibility:     domain.KnowledgeVisibilityProvisional,
	})
	require.NoError(t, err)

	// The trust note cap is 500 Unicode code points, not UTF-8 bytes: 501
	// accented runes (1002 bytes) must fail, while 500 runes after trimming
	// (1000 bytes) must pass even though the byte length exceeds 500.
	_, err = h.svc.UpdateTrust(ctx, item.ID, domain.KnowledgeTrustDerived, strings.Repeat("é", 501))
	require.Error(t, err)
	require.ErrorContains(t, err, "500 characters")
	require.NotContains(t, err.Error(), "bytes")
	unpromoted, err := h.st.GetKnowledgeItem(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustUntrusted, unpromoted.Trust)

	promoted, err := h.svc.UpdateTrust(ctx, item.ID, domain.KnowledgeTrustDerived,
		"  "+strings.Repeat("é", 500)+"  ")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustDerived, promoted.Trust)

	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	trustEvents := 0
	for _, ev := range events {
		if ev.Kind != "knowledge_item_trust_changed" {
			continue
		}
		trustEvents++
		require.NotContains(t, ev.PayloadJSON, "é", "trust note must stay out of the audit trail")
	}
	require.Equal(t, 1, trustEvents)
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

func knowledgeTrustEventCount(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='knowledge_item_trust_changed'`).Scan(&n))
	return n
}

func TestKnowledgeTrustProvenanceUpdateAndEnsure(t *testing.T) {
	ctx := context.Background()
	h := newKnowledgeHarness(t)
	verID := "ver_12345678-1234-1234-1234-123456789012"

	ingest := func(title string) domain.KnowledgeItem {
		item, err := h.svc.Ingest(ctx, knowledge.IngestInput{
			Kind:           domain.KnowledgeKindTechniqueNote,
			Title:          title,
			Content:        []byte(title + " content"),
			ProvenanceJSON: `{"source":"nvd","cve_id":"CVE-2026-1500"}`,
			LicenseNote:    "MIT",
			Trust:          domain.KnowledgeTrustDerived,
			SourceRef:      "test/" + title,
			Version:        1,
			Visibility:     domain.KnowledgeVisibilityPublished,
		})
		require.NoError(t, err)
		return item
	}

	operatorItem := ingest("operator provenance provenance")
	operatorPromoted, err := h.svc.UpdateTrustWithProvenance(ctx, operatorItem.ID, domain.KnowledgeTrustVerified,
		"operator reviewed the evidence", knowledge.TrustProvenancePatch{
			VerifiedBy: domain.VerifiedByOperator,
			VerifiedAt: h.now,
		})
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, operatorPromoted.Trust)
	var prov map[string]any
	require.NoError(t, json.Unmarshal([]byte(operatorPromoted.ProvenanceJSON), &prov))
	require.Equal(t, "nvd", prov["source"])
	require.Equal(t, "CVE-2026-1500", prov["cve_id"])
	require.Equal(t, "operator", prov["verified_by"])
	require.NotEmpty(t, prov["verified_at"])
	_, hasVerificationID := prov["verification_id"]
	require.False(t, hasVerificationID, "operator provenance carries no verification id")

	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	var operatorEvent map[string]any
	for _, ev := range events {
		if ev.Kind == "knowledge_item_trust_changed" {
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &operatorEvent))
			require.Equal(t, operatorItem.ID, operatorEvent["id"])
			require.Equal(t, "derived", operatorEvent["from"])
			require.Equal(t, "verified", operatorEvent["to"])
			require.Equal(t, "operator", operatorEvent["verified_by"])
			require.NotContains(t, ev.PayloadJSON, "operator reviewed the evidence")
			_, hasEventVerificationID := operatorEvent["verification_id"]
			require.False(t, hasEventVerificationID)
		}
	}
	require.NotNil(t, operatorEvent)
	require.Equal(t, 1, knowledgeTrustEventCount(t, h.st))

	aiItem := ingest("ai provenance provenance")
	aiPromoted, err := h.svc.UpdateTrustWithProvenance(ctx, aiItem.ID, domain.KnowledgeTrustVerified,
		"internal ai verifier note", knowledge.TrustProvenancePatch{
			VerifiedBy:     domain.VerifiedByAIVerifier,
			VerificationID: verID,
			VerifiedAt:     h.now,
		})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(aiPromoted.ProvenanceJSON), &prov))
	require.Equal(t, "ai_verifier", prov["verified_by"])
	require.Equal(t, verID, prov["verification_id"])
	require.NotEmpty(t, prov["verified_at"])
	events, err = h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	var aiEvent map[string]any
	for _, ev := range events {
		if ev.Kind != "knowledge_item_trust_changed" {
			continue
		}
		var p map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
		if p["id"] == aiItem.ID {
			aiEvent = p
			require.NotContains(t, ev.PayloadJSON, "internal ai verifier note")
		}
	}
	require.NotNil(t, aiEvent)
	require.Equal(t, "ai_verifier", aiEvent["verified_by"])
	require.Equal(t, verID, aiEvent["verification_id"])
	require.Equal(t, 2, knowledgeTrustEventCount(t, h.st))

	// Invalid patches fail closed before mutating trust.
	_, err = h.svc.UpdateTrustWithProvenance(ctx, operatorItem.ID, domain.KnowledgeTrustVerified,
		"bad verification id", knowledge.TrustProvenancePatch{
			VerifiedBy:     domain.VerifiedByAIVerifier,
			VerificationID: "not-a-verification-id",
			VerifiedAt:     h.now,
		})
	require.Error(t, err)
	_, err = h.svc.UpdateTrustWithProvenance(ctx, aiItem.ID, domain.KnowledgeTrustVerified,
		"operator patch with verification id", knowledge.TrustProvenancePatch{
			VerifiedBy:     domain.VerifiedByOperator,
			VerificationID: verID,
			VerifiedAt:     h.now,
		})
	require.Error(t, err)
	_, err = h.svc.UpdateTrustWithProvenance(ctx, aiItem.ID, domain.KnowledgeTrustVerified,
		strings.Repeat("é", 501), knowledge.TrustProvenancePatch{
			VerifiedBy:     domain.VerifiedByAIVerifier,
			VerificationID: verID,
			VerifiedAt:     h.now,
		})
	require.Error(t, err)

	// Repair on an already verified row whose legacy provenance lacks the
	// verification fields: provenance is updated, trust stays verified and no
	// duplicate trust event is written.
	legacyItem := ingest("legacy provenance provenance")
	legacyPromoted, err := h.svc.UpdateTrustWithProvenance(ctx, legacyItem.ID, domain.KnowledgeTrustVerified,
		"operator verified legacy row", knowledge.TrustProvenancePatch{
			VerifiedBy: domain.VerifiedByOperator,
			VerifiedAt: h.now,
		})
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, legacyPromoted.Trust)
	_, err = h.st.UpdateKnowledgeItemProvenance(ctx, legacyItem.ID, `{"source":"legacy"}`, h.now)
	require.NoError(t, err)
	eventsBefore := knowledgeTrustEventCount(t, h.st)
	repaired, err := h.svc.EnsureVerifiedProvenance(ctx, legacyItem.ID, knowledge.TrustProvenancePatch{
		VerifiedBy:     domain.VerifiedByAIVerifier,
		VerificationID: verID,
		VerifiedAt:     h.now.Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, repaired.Trust)
	require.NoError(t, json.Unmarshal([]byte(repaired.ProvenanceJSON), &prov))
	require.Equal(t, "legacy", prov["source"])
	require.Equal(t, "ai_verifier", prov["verified_by"])
	require.Equal(t, verID, prov["verification_id"])
	require.NotEmpty(t, prov["verified_at"])
	require.Equal(t, eventsBefore, knowledgeTrustEventCount(t, h.st), "repair must not append a duplicate trust event")

	// A second Ensure with the same patch is an idempotent no-op.
	again, err := h.svc.EnsureVerifiedProvenance(ctx, legacyItem.ID, knowledge.TrustProvenancePatch{
		VerifiedBy:     domain.VerifiedByAIVerifier,
		VerificationID: verID,
		VerifiedAt:     h.now.Add(2 * time.Hour),
	})
	require.NoError(t, err)
	require.Equal(t, repaired.ProvenanceJSON, again.ProvenanceJSON, "already-present patch must not rewrite verified_at")
	require.Equal(t, eventsBefore, knowledgeTrustEventCount(t, h.st))

	// Ensure never downgrades or modifies a derived row.
	derived := ingest("still derived provenance")
	_, err = h.svc.EnsureVerifiedProvenance(ctx, derived.ID, knowledge.TrustProvenancePatch{
		VerifiedBy: domain.VerifiedByOperator,
		VerifiedAt: h.now,
	})
	require.Error(t, err)
	unchanged, err := h.st.GetKnowledgeItem(ctx, derived.ID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustDerived, unchanged.Trust)
	require.NotContains(t, unchanged.ProvenanceJSON, "verified_by")

	require.NoError(t, h.st.VerifyEventChain(ctx))
}
