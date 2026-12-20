package distill

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/knowledge"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

const lakeTestSecret = "Sup3rSecret!"

type lakeHarness struct {
	st       *store.Store
	dbPath   string
	blobsDir string
	blobs    *trajectory.BlobStore
	svc      *knowledge.Service
	lake     *LakeIngestor
	now      time.Time
}

func newLakeHarness(t *testing.T) *lakeHarness {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	dbPath := filepath.Join(base, "lake.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	blobsDir := filepath.Join(base, "blobs")
	blobs := &trajectory.BlobStore{Dir: blobsDir, Sealer: sealer}
	redactor := vault.NewRedactor()
	redactor.AddSecret(lakeTestSecret)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	svc := &knowledge.Service{
		Store: st, Blobs: blobs, Redactor: redactor,
		Now: func() time.Time { return now },
	}
	return &lakeHarness{
		st: st, dbPath: dbPath, blobsDir: blobsDir, blobs: blobs, svc: svc,
		lake: &LakeIngestor{Knowledge: svc, Now: func() time.Time { return now }},
		now:  now,
	}
}

func (h *lakeHarness) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	require.NoError(t, h.st.DB().QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n))
	return n
}

func testDistillDoc(version int) domain.DistillDoc {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	cveID := "CVE-2024-1234"
	return domain.DistillDoc{
		ID:                          "kdoc_testv" + string(rune('0'+version)),
		CVEID:                       cveID,
		Status:                      domain.DistillStatusPending,
		Version:                     version,
		SourceHash:                  strings.Repeat("a", 64),
		Model:                       "deepseek-v4.1-flash",
		PromptVersion:               domain.DistillPromptVersionV1,
		SchemaVersion:               domain.DistillSchemaVersion,
		ProviderProfileID:           "profile-main",
		Trust:                       domain.KnowledgeTrustDerived,
		LicenseNote:                 "CC-BY-4.0",
		ContentHash:                 strings.Repeat("b", 64),
		Title:                       "Widget command injection",
		VulnClass:                   "command_injection",
		CWEJSON:                     `["CWE-78"]`,
		CAPECJSON:                   `["CAPEC-88"]`,
		RootCause:                   "The widget parser passes untrusted input to the shell. token " + lakeTestSecret,
		AffectedComponent:           "widget parser",
		PreconditionsJSON:           `["network access","authenticated user"]`,
		AttackPrimitive:             "shell metacharacter injection",
		DataFlow:                    "HTTP request -> parser -> shell",
		ExploitationMethodologyJSON: `["send a crafted request","observe command output"]`,
		MethodologyText:             "send a crafted request\nobserve command output",
		ConstraintsJSON:             `["no WAF"]`,
		FailureModesJSON:            `["shell escapes the input"]`,
		Detection:                   "command output anomalies",
		Remediation:                 "avoid shell execution",
		ReferencesJSON:              `[{"url":"https://example.test/advisory","title":"Vendor advisory","sha256":"` + strings.Repeat("c", 64) + `"}]`,
		FutureTargetHypothesesJSON:  `["similar parsers"]`,
		UnresolvedGapsJSON:          `["patch diff unavailable"]`,
		SourcesJSON:                 `[{"artifact_id":"art-1","sha256":"` + strings.Repeat("c", 64) + `"}]`,
		ProvenanceJSON:              `{"source":"nvd","url":"https://nvd.test/CVE-2024-1234"}`,
		DocJSON:                     `{}`,
		Confidence:                  0.82,
		CreatedAt:                   now,
		UpdatedAt:                   now,
	}
}

func testAttackIdea(doc domain.DistillDoc, version int) domain.AttackIdea {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	return domain.AttackIdea{
		ID:                     "idea_testv" + string(rune('0'+version)),
		DocID:                  doc.ID,
		CVEID:                  doc.CVEID,
		VulnClass:              doc.VulnClass,
		Title:                  "Shell metacharacter injection in parser",
		PatternType:            "command_injection",
		AppliesWhenJSON:        `["user-controlled parser input"]`,
		AppliesWhenText:        "user-controlled parser input",
		TargetCluesJSON:        `["widget parser"]`,
		TargetCluesText:        "widget parser",
		SourceCodeSignalsJSON:  `["exec.Command with user input"]`,
		SourceCodeSignalsText:  "exec.Command with user input",
		GrepHeuristicsJSON:     `["exec.Command"]`,
		GrepHeuristicsText:     "exec.Command",
		AttackHypothesis:       "A crafted parameter reaches a shell and yields command execution.",
		SuggestedProbesJSON:    `[{"tool":"curl","intent":"send metacharacters","expected_signal":"command output","risk":"low"}]`,
		CitationsJSON:          `[{"url":"https://example.test/advisory","title":"Vendor advisory","sha256":"` + strings.Repeat("c", 64) + `"}]`,
		ToolsJSON:              `["curl"]`,
		ToolsCSV:               ",curl,",
		CWEJSON:                `["CWE-78"]`,
		CWECSV:                 ",CWE-78,",
		CAPECJSON:              `["CAPEC-88"]`,
		CAPECCSV:               ",CAPEC-88,",
		AttackTechniqueIDsJSON: `["T1059"]`,
		AttackTechniqueIDsCSV:  ",T1059,",
		Confidence:             0.77,
		Trust:                  domain.KnowledgeTrustDerived,
		ContentHash:            strings.Repeat("d", 64),
		ProvenanceJSON:         `{"source":"distill"}`,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
}

func publishIDs(t *testing.T, lake *LakeIngestor, docID string, ideaIDs map[string]string) []string {
	t.Helper()
	ids := []string{docID}
	for _, id := range ideaIDs {
		ids = append(ids, id)
	}
	require.NoError(t, lake.Knowledge.Store.PublishKnowledgeItems(context.Background(), ids))
	return ids
}

func TestDistillIngestAndReplace(t *testing.T) {
	ctx := context.Background()
	h := newLakeHarness(t)
	doc := testDistillDoc(1)
	idea := testAttackIdea(doc, 1)
	idea2 := testAttackIdea(doc, 1)
	idea2.ID = "idea_testv1b"
	idea2.Title = "Widget path traversal in export"
	idea2.GrepHeuristicsJSON = `["filepath.Join"]`
	idea2.GrepHeuristicsText = "filepath.Join"
	idea2.SourceCodeSignalsJSON = `["os.Open with export path"]`
	idea2.SourceCodeSignalsText = "os.Open with export path"
	idea2.AttackHypothesis = "A crafted export name escapes the widget export directory."
	idea2.ContentHash = strings.Repeat("e", 64)
	ideas := []domain.AttackIdea{idea, idea2}

	docID, ideaIDs, err := h.lake.IngestDocAndIdeas(ctx, doc, ideas)
	require.NoError(t, err)
	require.NotEmpty(t, docID)
	require.Len(t, ideaIDs, 2)
	require.Contains(t, ideaIDs, idea.ID)
	require.Contains(t, ideaIDs, idea2.ID)
	require.NotEmpty(t, ideaIDs[idea.ID])
	require.NotEmpty(t, ideaIDs[idea2.ID])
	require.NotEqual(t, ideaIDs[idea.ID], ideaIDs[idea2.ID])

	docRow, err := h.st.GetKnowledgeItem(ctx, docID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeKindKBCVE, docRow.Kind)
	require.Equal(t, "CVE-2024-1234: Widget command injection (distilled knowledge v1)", docRow.Title)
	require.Equal(t, "cve_distill:CVE-2024-1234:v1", docRow.SourceRef)
	require.Equal(t, domain.KnowledgeTrustDerived, docRow.Trust)
	require.Equal(t, domain.KnowledgeVisibilityProvisional, docRow.Visibility)
	require.Equal(t, 1, docRow.Version)
	require.Equal(t, "CC-BY-4.0", docRow.LicenseNote)
	require.Contains(t, docRow.ProvenanceJSON, `"cve_id":"CVE-2024-1234"`)
	require.Contains(t, docRow.ProvenanceJSON, `"doc_id":"kdoc_testv1"`)
	require.Contains(t, docRow.ProvenanceJSON, `"source_hash":"`+strings.Repeat("a", 64)+`"`)
	require.Contains(t, docRow.ProvenanceJSON, `"content_hash":"`+strings.Repeat("b", 64)+`"`)
	require.Contains(t, docRow.ProvenanceJSON, `"source":"nvd"`)

	ideaRow, err := h.st.GetKnowledgeItem(ctx, ideaIDs[idea.ID])
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeKindTechniqueNote, ideaRow.Kind)
	require.Equal(t, "attack_idea:idea_testv1", ideaRow.SourceRef)
	require.Equal(t, domain.KnowledgeTrustDerived, ideaRow.Trust)
	require.Equal(t, domain.KnowledgeVisibilityProvisional, ideaRow.Visibility)
	require.Equal(t, 1, ideaRow.Version)
	require.Contains(t, ideaRow.ProvenanceJSON, `"idea_id":"idea_testv1"`)
	require.Contains(t, ideaRow.ProvenanceJSON, `"doc_id":"kdoc_testv1"`)
	ideaRow2, err := h.st.GetKnowledgeItem(ctx, ideaIDs[idea2.ID])
	require.NoError(t, err)
	require.Equal(t, "attack_idea:idea_testv1b", ideaRow2.SourceRef)
	require.Contains(t, ideaRow2.ProvenanceJSON, `"idea_id":"idea_testv1b"`)
	require.Contains(t, ideaRow2.ProvenanceJSON, `"content_hash":"`+strings.Repeat("e", 64)+`"`)

	// Provisional: every default retrieval path hides the rows.
	_, _, err = h.svc.Get(ctx, docID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, _, err = h.svc.Get(ctx, ideaIDs[idea.ID])
	require.ErrorIs(t, err, store.ErrNotFound)
	_, _, err = h.svc.Get(ctx, ideaIDs[idea2.ID])
	require.ErrorIs(t, err, store.ErrNotFound)
	hits, err := h.svc.Search(ctx, "widget", 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	listed, err := h.svc.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Empty(t, listed)

	// Publish flips both rows atomically; retrieval and content are then live.
	publishIDs(t, h.lake, docID, ideaIDs)
	publishedDoc, content, err := h.svc.Get(ctx, docID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityPublished, publishedDoc.Visibility)
	text := string(content)
	require.Contains(t, text, "Widget command injection")
	require.Contains(t, text, "widget parser")
	require.Contains(t, text, "send a crafted request")
	require.Contains(t, text, "Vendor advisory")
	require.Contains(t, text, "CWE-78")
	require.Contains(t, text, "CAPEC-88")
	require.NotContains(t, text, lakeTestSecret)
	dbBytes, err := os.ReadFile(h.dbPath)
	require.NoError(t, err)
	require.NotContains(t, string(dbBytes), lakeTestSecret)

	publishedIdea, ideaContent, err := h.svc.Get(ctx, ideaIDs[idea.ID])
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeKindTechniqueNote, publishedIdea.Kind)
	ideaText := string(ideaContent)
	require.Contains(t, ideaText, "Shell metacharacter injection in parser")
	require.Contains(t, ideaText, "exec.Command with user input")
	require.Contains(t, ideaText, "send metacharacters")
	require.Contains(t, ideaText, "Vendor advisory")
	require.Contains(t, ideaText, "CWE-78")
	_, ideaContent2, err := h.svc.Get(ctx, ideaIDs[idea2.ID])
	require.NoError(t, err)
	require.Contains(t, string(ideaContent2), "Widget path traversal in export")
	require.Contains(t, string(ideaContent2), "filepath.Join")

	hits, err = h.svc.SearchByKind(ctx, "widget", string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, docID, hits[0].ID)
	hits, err = h.svc.SearchByKind(ctx, "exec.Command", string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	hits, err = h.svc.SearchByKind(ctx, "exec.Command", string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, ideaIDs[idea.ID], hits[0].ID)

	// Promotion requires a published corpus and a note; promotions are audited.
	doc.KnowledgeItemID = docID
	idea.KnowledgeItemID = ideaIDs[idea.ID]
	idea2.KnowledgeItemID = ideaIDs[idea2.ID]
	ideas = []domain.AttackIdea{idea, idea2}
	require.Error(t, h.lake.PromoteLakeTrust(ctx, doc, ideas, "  "))
	require.NoError(t, h.lake.PromoteLakeTrust(ctx, doc, ideas, "operator verified against advisory"))
	docAfter, err := h.st.GetKnowledgeItem(ctx, docID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, docAfter.Trust)
	require.Contains(t, docAfter.ProvenanceJSON, `"verified_by":"operator"`)
	require.NotContains(t, docAfter.ProvenanceJSON, "verification_id")
	ideaAfter, err := h.st.GetKnowledgeItem(ctx, ideaIDs[idea.ID])
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, ideaAfter.Trust)
	require.Contains(t, ideaAfter.ProvenanceJSON, `"verified_by":"operator"`)
	require.NotContains(t, ideaAfter.ProvenanceJSON, "verification_id")
	ideaAfter2, err := h.st.GetKnowledgeItem(ctx, ideaIDs[idea2.ID])
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, ideaAfter2.Trust)
	require.NoError(t, h.lake.PromoteLakeTrust(ctx, doc, ideas, "idempotent retry"))

	// Replace: v2 is provisional while v1 is live, then old lake rows are
	// deleted by ID and their encrypted blobs stay content-addressed.
	docV2 := testDistillDoc(2)
	ideaV2 := testAttackIdea(docV2, 2)
	docIDv2, ideaIDsv2, err := h.lake.IngestDocAndIdeas(ctx, docV2, []domain.AttackIdea{ideaV2})
	require.NoError(t, err)
	_, _, err = h.svc.Get(ctx, docIDv2)
	require.ErrorIs(t, err, store.ErrNotFound)
	oldDoc, _, err := h.svc.Get(ctx, docID)
	require.NoError(t, err, "v1 stays visible until replaced")
	require.Equal(t, 5, h.count(t, "knowledge_items"))

	require.NoError(t, h.lake.DeleteLakeItems(ctx, doc, ideas))
	_, err = h.st.GetKnowledgeItem(ctx, docID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = h.st.GetKnowledgeItem(ctx, ideaIDs[idea.ID])
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = h.st.GetKnowledgeItem(ctx, ideaIDs[idea2.ID])
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NoError(t, h.lake.DeleteLakeItems(ctx, doc, ideas), "delete is idempotent")
	require.FileExists(t, filepath.Join(h.blobsDir, "objects", oldDoc.ContentArtifactID))
	require.Equal(t, 2, h.count(t, "knowledge_items"))
	newDocRow, err := h.st.GetKnowledgeItem(ctx, docIDv2)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityProvisional, newDocRow.Visibility)
	_, ok := ideaIDsv2[ideaV2.ID]
	require.True(t, ok)
}

func TestProvisionalOrphansHiddenAfterCrashOrPublishFailure(t *testing.T) {
	ctx := context.Background()
	h := newLakeHarness(t)
	doc := testDistillDoc(1)
	idea := testAttackIdea(doc, 1)

	docID, ideaIDs, err := h.lake.IngestDocAndIdeas(ctx, doc, []domain.AttackIdea{idea})
	require.NoError(t, err)
	doc.KnowledgeItemID = docID
	idea.KnowledgeItemID = ideaIDs[idea.ID]

	// A publish that hits a missing row rolls back every visibility flip: the
	// real rows remain provisional and invisible even though the doc is ready.
	err = h.st.PublishKnowledgeItems(ctx, []string{docID, ideaIDs[idea.ID], "missing-row"})
	require.ErrorIs(t, err, store.ErrNotFound)
	for _, id := range []string{docID, ideaIDs[idea.ID]} {
		row, err := h.st.GetKnowledgeItem(ctx, id)
		require.NoError(t, err)
		require.Equal(t, domain.KnowledgeVisibilityProvisional, row.Visibility)
	}
	_, _, err = h.svc.Get(ctx, docID)
	require.ErrorIs(t, err, store.ErrNotFound)
	hits, err := h.svc.Search(ctx, "widget", 10)
	require.NoError(t, err)
	require.Empty(t, hits)

	// Promotion must not expose a provisional row.
	require.ErrorContains(t, h.lake.PromoteLakeTrust(ctx, doc, []domain.AttackIdea{idea}, "reviewed"), "not published")

	// Crash cleanup: the orphan is addressable by ID and removable even while
	// hidden; its blob remains for other rows.
	blobID := func() string {
		row, err := h.st.GetKnowledgeItem(ctx, docID)
		require.NoError(t, err)
		return row.ContentArtifactID
	}()
	require.NoError(t, h.lake.DeleteLakeItems(ctx, doc, []domain.AttackIdea{idea}))
	require.Equal(t, 0, h.count(t, "knowledge_items"))
	require.FileExists(t, filepath.Join(h.blobsDir, "objects", blobID))
	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	cleaned := map[string]bool{}
	for _, ev := range events {
		if ev.Kind != "knowledge_item_deleted" {
			continue
		}
		var payload map[string]string
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Len(t, payload, 1)
		cleaned[payload["id"]] = true
	}
	require.Equal(t, map[string]bool{docID: true, ideaIDs[idea.ID]: true}, cleaned)
	require.NoError(t, h.st.VerifyEventChain(ctx))

	// A failure after the document row was ingested rolls the document back,
	// so a retry cannot accumulate hidden orphans.
	_, err = h.st.DB().Exec(`CREATE TRIGGER fail_idea_knowledge BEFORE INSERT ON knowledge_items
		WHEN new.kind='technique_note' BEGIN SELECT RAISE(ABORT, 'idea ingest blocked'); END`)
	require.NoError(t, err)
	_, _, err = h.lake.IngestDocAndIdeas(ctx, doc, []domain.AttackIdea{idea})
	require.ErrorContains(t, err, "idea ingest blocked")
	require.Equal(t, 0, h.count(t, "knowledge_items"))
	_, err = h.st.DB().Exec(`DROP TRIGGER fail_idea_knowledge`)
	require.NoError(t, err)

	// Provenance and license are mandatory at the lake boundary.
	noProvenance := doc
	noProvenance.ID = "kdoc_noprov"
	noProvenance.ProvenanceJSON = ""
	_, _, err = h.lake.IngestDocAndIdeas(ctx, noProvenance, nil)
	require.ErrorContains(t, err, "provenance")
	noLicense := doc
	noLicense.ID = "kdoc_nolicense"
	noLicense.LicenseNote = ""
	_, _, err = h.lake.IngestDocAndIdeas(ctx, noLicense, nil)
	require.ErrorContains(t, err, "license")

	// A successful publish then leaves no hidden row behind.
	finalDoc := testDistillDoc(2)
	finalIdea := testAttackIdea(finalDoc, 2)
	finalDocID, finalIdeaIDs, err := h.lake.IngestDocAndIdeas(ctx, finalDoc, []domain.AttackIdea{finalIdea})
	require.NoError(t, err)
	publishIDs(t, h.lake, finalDocID, finalIdeaIDs)
	row, err := h.st.GetKnowledgeItem(ctx, finalDocID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityPublished, row.Visibility)
	require.Equal(t, 2, h.count(t, "knowledge_items"))
	require.Equal(t, 2, h.count(t, "knowledge_items_fts"))
}

func TestLakeIngestRejectsDuplicateIdeaIDs(t *testing.T) {
	ctx := context.Background()
	h := newLakeHarness(t)
	doc := testDistillDoc(1)
	idea := testAttackIdea(doc, 1)
	_, _, err := h.lake.IngestDocAndIdeas(ctx, doc, []domain.AttackIdea{idea, idea})
	require.ErrorContains(t, err, "duplicate attack idea id")
	require.Equal(t, 0, h.count(t, "knowledge_items"))
}

func TestLakeIngestRequiresService(t *testing.T) {
	var lake LakeIngestor
	_, _, err := lake.IngestDocAndIdeas(context.Background(), testDistillDoc(1), nil)
	require.ErrorContains(t, err, "knowledge service")
}

func TestLakeIngestAcceptsReadyDocBeforePublish(t *testing.T) {
	ctx := context.Background()
	h := newLakeHarness(t)
	doc := testDistillDoc(1)
	doc.Status = domain.DistillStatusReady
	idea := testAttackIdea(doc, 1)
	docID, ideaIDs, err := h.lake.IngestDocAndIdeas(ctx, doc, []domain.AttackIdea{idea})
	require.NoError(t, err)
	row, err := h.st.GetKnowledgeItem(ctx, docID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityProvisional, row.Visibility)
	require.Equal(t, "CVE-2024-1234: Widget command injection (distilled knowledge v1)", row.Title)
	require.Equal(t, map[string]string{idea.ID: ideaIDs[idea.ID]}, ideaIDs)

	mismatch := idea
	mismatch.ID = "idea_othercve"
	mismatch.CVEID = "CVE-2025-9999"
	_, _, err = h.lake.IngestDocAndIdeas(ctx, testDistillDoc(2), []domain.AttackIdea{mismatch})
	require.ErrorContains(t, err, "does not belong")
}

func TestLakeSweepProvisionalOrphansAudited(t *testing.T) {
	ctx := context.Background()
	h := newLakeHarness(t)
	makeItem := func(id, visibility string, createdAt time.Time) domain.KnowledgeItem {
		return domain.KnowledgeItem{
			ID:             id,
			Kind:           domain.KnowledgeKindTechniqueNote,
			Title:          "sweep " + id,
			ProvenanceJSON: `{"source":"test"}`,
			LicenseNote:    "MIT",
			Trust:          domain.KnowledgeTrustDerived,
			SourceRef:      "attack_idea:" + id,
			Version:        1,
			Visibility:     visibility,
			CreatedAt:      createdAt,
			UpdatedAt:      createdAt,
			Content:        "sweep marker " + id,
		}
	}
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, makeItem("k-old1", domain.KnowledgeVisibilityProvisional, h.now.Add(-72*time.Hour))))
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, makeItem("k-old2", domain.KnowledgeVisibilityProvisional, h.now.Add(-48*time.Hour))))
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, makeItem("k-fresh", domain.KnowledgeVisibilityProvisional, h.now.Add(-time.Hour))))
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, makeItem("k-pub", domain.KnowledgeVisibilityPublished, h.now.Add(-72*time.Hour))))

	deleted, err := h.lake.SweepProvisionalOrphans(ctx, h.now.Add(-24*time.Hour), 10)
	require.NoError(t, err)
	require.Equal(t, 2, deleted)
	require.Equal(t, 2, h.count(t, "knowledge_items"))
	for _, id := range []string{"k-old1", "k-old2"} {
		_, err := h.st.GetKnowledgeItem(ctx, id)
		require.ErrorIs(t, err, store.ErrNotFound)
	}
	for _, id := range []string{"k-fresh", "k-pub"} {
		_, err := h.st.GetKnowledgeItem(ctx, id)
		require.NoError(t, err)
	}
	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	swept := map[string]bool{}
	for _, ev := range events {
		if ev.Kind != "knowledge_item_deleted" {
			continue
		}
		var payload map[string]string
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Len(t, payload, 1)
		swept[payload["id"]] = true
	}
	require.Equal(t, map[string]bool{"k-old1": true, "k-old2": true}, swept)
	require.NoError(t, h.st.VerifyEventChain(ctx))
	_, err = h.lake.SweepProvisionalOrphans(ctx, time.Time{}, 10)
	require.ErrorContains(t, err, "cutoff")
}
