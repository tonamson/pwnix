package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

const (
	distillTestHashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	distillTestHashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func seedDistillCVE(t *testing.T, st *Store, cveID string, status domain.KBStatus) {
	t.Helper()
	_, err := st.DB().Exec(`INSERT INTO kb_cves (id, cve_id, title, status, updated_at, created_at)
		VALUES (?,?,?,?,?,?)`, "kb_"+cveID, cveID, "test "+cveID, string(status),
		formatTime(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)),
		formatTime(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)))
	require.NoError(t, err)
}

func seedDistillKnowledgeItem(t *testing.T, st *Store, id, kind, trust, visibility string) {
	t.Helper()
	now := formatTime(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC))
	_, err := st.DB().Exec(`INSERT INTO knowledge_items
		(id, kind, title, trust, created_at, updated_at, visibility) VALUES (?,?,?,?,?,?,?)`,
		id, kind, "item "+id, trust, now, now, visibility)
	require.NoError(t, err)
}

func distillReadyDoc(cveID, docID, knowledgeID string) domain.DistillDoc {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	return domain.DistillDoc{
		ID:                          docID,
		CVEID:                       cveID,
		Status:                      domain.DistillStatusReady,
		Version:                     1,
		SourceHash:                  distillTestHashA,
		Model:                       "claude-sonnet-4",
		PromptVersion:               domain.DistillPromptVersionV1,
		SchemaVersion:               domain.DistillSchemaVersion,
		ProviderProfileID:           "p1",
		Trust:                       domain.KnowledgeTrustDerived,
		ContentHash:                 distillTestHashB,
		KnowledgeItemID:             knowledgeID,
		Title:                       "Path traversal in file download",
		VulnClass:                   "path traversal",
		CWEJSON:                     `["CWE-22"]`,
		CAPECJSON:                   `["CAPEC-1"]`,
		RootCause:                   "user-controlled filename reaches filepath.Join",
		AffectedComponent:           "download handler",
		PreconditionsJSON:           `["authenticated user"]`,
		AttackPrimitive:             "encoded traversal",
		DataFlow:                    "request parameter to filesystem",
		ExploitationMethodologyJSON: `["parse the filename","reach the sink"]`,
		ConstraintsJSON:             `["download root exists"]`,
		FailureModesJSON:            `["sanitized basename"]`,
		Detection:                   "flag ../ in filename",
		Remediation:                 "canonicalize and confine paths",
		ReferencesJSON:              `[{"url":"https://example.com/advisory","title":"Advisory"}]`,
		FutureTargetHypothesesJSON:  `["other upload endpoints"]`,
		UnresolvedGapsJSON:          `["auth bypass not tested"]`,
		SourcesJSON:                 `[{"url":"https://example.com/advisory"}]`,
		ProvenanceJSON:              `{"distill":"test"}`,
		DocJSON:                     `{"schema_version":"1","cve_id":"` + cveID + `"}`,
		Confidence:                  0.8,
		CreatedAt:                   now,
		UpdatedAt:                   now,
	}
}

func distillIdea(doc domain.DistillDoc, id, knowledgeID, title, pattern string) domain.AttackIdea {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	return domain.AttackIdea{
		ID:                     id,
		DocID:                  doc.ID,
		CVEID:                  doc.CVEID,
		VulnClass:              doc.VulnClass,
		Title:                  title,
		PatternType:            pattern,
		AppliesWhenJSON:        `["file parameter"]`,
		TargetCluesJSON:        `["download endpoint"]`,
		SourceCodeSignalsJSON:  `["filepath.Join"]`,
		GrepHeuristicsJSON:     `["filepath.Join("]`,
		AttackHypothesis:       "A traversal can escape the download root.",
		SuggestedProbesJSON:    `[{"tool":"http_probe","intent":"send ../","expected_signal":"root file","risk":"medium"}]`,
		ToolsJSON:              `["http_probe","nmap"]`,
		CWEJSON:                `["CWE-22"]`,
		CAPECJSON:              `["CAPEC-1"]`,
		AttackTechniqueIDsJSON: `["T1190"]`,
		Confidence:             0.7,
		Trust:                  domain.KnowledgeTrustDerived,
		ContentHash:            distillTestHashB,
		KnowledgeItemID:        knowledgeID,
		ProvenanceJSON:         `{"distill":"test"}`,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
}

func TestDistillMigrationUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 17))
	now := formatTime(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC))
	_, err := db.Exec(`INSERT INTO knowledge_items (id,kind,title,trust,created_at,updated_at)
		VALUES ('ki_existing','kb_cve','existing','derived',?,?)`, now, now)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{
		"cve_distill_settings", "cve_distill_docs", "cve_attack_ideas", "cve_distill_runs",
		"cve_distill_docs_fts", "cve_attack_ideas_fts",
	} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	for _, trigger := range []string{
		"cve_distill_docs_ai", "cve_distill_docs_ad", "cve_distill_docs_au",
		"cve_attack_ideas_ai", "cve_attack_ideas_ad", "cve_attack_ideas_au",
	} {
		require.True(t, objectExists(t, db, "trigger", trigger), "missing trigger %s", trigger)
	}
	require.True(t, tableColumns(t, db, "knowledge_items")["visibility"])
	require.True(t, objectExists(t, db, "index", "idx_knowledge_items_visibility"))
	var settingsCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM cve_distill_settings`).Scan(&settingsCount))
	require.Equal(t, 1, settingsCount)
	var existingVisibility string
	require.NoError(t, db.QueryRow(`SELECT visibility FROM knowledge_items WHERE id='ki_existing'`).Scan(&existingVisibility))
	require.Equal(t, "published", existingVisibility, "Up must backfill existing rows as published")

	// visibility contract: provisional is accepted, anything else is rejected.
	_, err = db.Exec(`INSERT INTO knowledge_items (id,kind,title,trust,created_at,updated_at,visibility)
		VALUES ('ki_prov','kb_cve','t','derived',?,?,'provisional')`, now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO knowledge_items (id,kind,title,trust,created_at,updated_at,visibility)
		VALUES ('ki_bad','kb_cve','t','derived',?,?,'public')`, now, now)
	require.Error(t, err)

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 17))
	for _, table := range []string{
		"cve_distill_settings", "cve_distill_docs", "cve_attack_ideas", "cve_distill_runs",
		"cve_distill_docs_fts", "cve_attack_ideas_fts",
	} {
		require.False(t, tableExists(t, db, table), "table %s survived Down", table)
	}
	require.False(t, tableColumns(t, db, "knowledge_items")["visibility"], "visibility survived Down")
	require.False(t, objectExists(t, db, "index", "idx_knowledge_items_visibility"), "visibility index survived Down")

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "cve_distill_docs"))
	require.True(t, tableColumns(t, db, "knowledge_items")["visibility"])
	require.True(t, objectExists(t, db, "index", "idx_knowledge_items_visibility"))
}

func TestDistillSettingsDefaultsAndValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	got, err := st.GetDistillSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, got.ID)
	require.False(t, got.Enabled)
	require.Equal(t, domain.DistillPromptVersionV1, got.PromptVersion)
	require.Equal(t, domain.DistillDefaultMaxOutput, got.MaxOutputTokens)
	require.Equal(t, domain.DistillDefaultMaxBacklog, got.MaxBacklog)
	require.Equal(t, domain.DistillDefaultBatchSize, got.BatchSize)
	require.Equal(t, domain.DistillDefaultAttempts, got.MaxAttempts)
	require.True(t, got.UpdatedAt.IsZero())

	settings := *got
	settings.Enabled = true
	settings.ProviderProfileID = "p1"
	settings.Model = "claude-sonnet-4"
	settings.MaxOutputTokens = 8192
	settings.TokenBudgetPerRun = 50000
	settings.BatchSize = 3
	settings.UpdatedBy = "tester"
	require.NoError(t, st.UpsertDistillSettings(ctx, settings))
	got, err = st.GetDistillSettings(ctx)
	require.NoError(t, err)
	require.True(t, got.Enabled)
	require.Equal(t, "p1", got.ProviderProfileID)
	require.Equal(t, "claude-sonnet-4", got.Model)
	require.Equal(t, 8192, got.MaxOutputTokens)
	require.Equal(t, 50000, got.TokenBudgetPerRun)
	require.Equal(t, 3, got.BatchSize)
	require.Equal(t, "tester", got.UpdatedBy)
	require.False(t, got.UpdatedAt.IsZero())

	// Pause/last-run are runtime state: editable upserts must preserve them.
	lastRun := time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC)
	require.NoError(t, st.SetDistillSettingsPaused(ctx, true, lastRun, "pauser"))
	require.NoError(t, st.UpdateDistillSettingsLastRun(ctx, lastRun))
	editable := *got
	editable.Model = "claude-opus-4"
	editable.Paused = false
	editable.LastRunAt = time.Time{}
	require.NoError(t, st.UpsertDistillSettings(ctx, editable))
	got, err = st.GetDistillSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, "claude-opus-4", got.Model)
	require.True(t, got.Paused, "editable upsert must not clear paused")
	require.True(t, lastRun.Equal(got.LastRunAt), "editable upsert must not clear last_run_at")
	require.Error(t, st.UpdateDistillSettingsLastRun(ctx, time.Time{}))

	bad := settings
	bad.MaxOutputTokens = 1
	require.ErrorContains(t, st.UpsertDistillSettings(ctx, bad), "max_output_tokens")
	bad = settings
	bad.MaxAttempts = 9
	require.ErrorContains(t, st.UpsertDistillSettings(ctx, bad), "max_attempts")
	bad = settings
	bad.ProviderProfileID = ""
	require.ErrorContains(t, st.UpsertDistillSettings(ctx, bad), "provider_profile_id")
}

func TestDistillDocsIdeasRunsCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-1234", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea_1", "technique_note", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea_2", "technique_note", "derived", "provisional")

	pending := domain.DistillDoc{
		ID: "kdoc_crud", CVEID: "CVE-2025-1234", Status: domain.DistillStatusPending,
		Version: 1, SchemaVersion: domain.DistillSchemaVersion, Trust: domain.KnowledgeTrustDerived,
		PromptVersion: domain.DistillPromptVersionV1,
	}
	require.NoError(t, st.UpdateDistillDocState(ctx, pending))
	got, err := st.GetDistillDocByCVE(ctx, "CVE-2025-1234")
	require.NoError(t, err)
	require.Equal(t, "kdoc_crud", got.ID)
	require.Equal(t, domain.DistillStatusPending, got.Status)
	require.Equal(t, 1, got.Version)
	byID, err := st.GetDistillDocByID(ctx, "kdoc_crud")
	require.NoError(t, err)
	require.Equal(t, "CVE-2025-1234", byID.CVEID)

	doc := distillReadyDoc("CVE-2025-1234", "kdoc_crud", "ki_doc")
	ideas := []domain.AttackIdea{
		distillIdea(doc, "idea_1", "ki_idea_1", "Encoded traversal", "path_traversal"),
		distillIdea(doc, "idea_2", "ki_idea_2", "Absolute path escape", "path_traversal"),
	}
	require.NoError(t, st.PublishDistillDoc(ctx, doc, ideas))

	got, err = st.GetDistillDocByCVE(ctx, "cve-2025-1234")
	require.NoError(t, err)
	require.Equal(t, domain.DistillStatusReady, got.Status)
	require.Equal(t, 1, got.Version)
	require.Contains(t, got.Title, "Path traversal")
	require.Equal(t, domain.KnowledgeTrustDerived, got.Trust.Effective())
	require.Equal(t, "parse the filename\nreach the sink", got.MethodologyText)
	require.Equal(t, distillTestHashB, got.ContentHash)

	gotIdeas, err := st.ListAttackIdeasByDoc(ctx, "kdoc_crud")
	require.NoError(t, err)
	require.Len(t, gotIdeas, 2)
	require.Equal(t, ",http_probe,nmap,", gotIdeas[0].ToolsCSV)
	require.Equal(t, "http_probe\nnmap", gotIdeas[0].ToolsText)
	require.Equal(t, ",CWE-22,", gotIdeas[0].CWECSV)
	require.Equal(t, ",CAPEC-1,", gotIdeas[0].CAPECCSV)
	require.Equal(t, ",T1190,", gotIdeas[0].AttackTechniqueIDsCSV)
	idea, err := st.GetAttackIdea(ctx, "idea_1")
	require.NoError(t, err)
	require.Equal(t, "Encoded traversal", idea.Title)

	var visibility string
	require.NoError(t, st.DB().QueryRow(`SELECT visibility FROM knowledge_items WHERE id='ki_doc'`).Scan(&visibility))
	require.Equal(t, "published", visibility)
	require.NoError(t, st.DB().QueryRow(`SELECT visibility FROM knowledge_items WHERE id='ki_idea_1'`).Scan(&visibility))
	require.Equal(t, "published", visibility)

	docs, total, err := st.ListDistillDocs(ctx, domain.DistillDocFilter{Status: "ready"})
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, docs, 1)
	docs, total, err = st.ListDistillDocs(ctx, domain.DistillDocFilter{Trust: "derived", CVEID: "CVE-2025-1234"})
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, docs, 1)
	_, _, err = st.ListDistillDocs(ctx, domain.DistillDocFilter{Status: "bogus"})
	require.Error(t, err)
	_, _, err = st.ListDistillDocs(ctx, domain.DistillDocFilter{Offset: -1})
	require.Error(t, err)

	counts, err := st.CountDistillDocsByStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, counts[domain.DistillStatusReady])
	require.Equal(t, 0, counts[domain.DistillStatusFailed])

	// State updates preserve published content columns.
	state := *got
	state.Status = domain.DistillStatusStale
	state.Attempts = 2
	state.LastError = "provider timeout"
	require.NoError(t, st.UpdateDistillDocState(ctx, state))
	got, err = st.GetDistillDocByCVE(ctx, "CVE-2025-1234")
	require.NoError(t, err)
	require.Equal(t, domain.DistillStatusStale, got.Status)
	require.Equal(t, 2, got.Attempts)
	require.Equal(t, "provider timeout", got.LastError)
	require.Equal(t, doc.Title, got.Title)
	require.Equal(t, doc.ContentHash, got.ContentHash)

	run := domain.DistillRun{
		ID: "drun_1", Trigger: domain.DistillTriggerManual, RequestedBy: "tester",
		Status: domain.DistillRunQueued, CVEIDsJSON: `["CVE-2025-1234"]`,
		PromptVersion: domain.DistillPromptVersionV1, Model: "claude-sonnet-4",
	}
	require.NoError(t, st.CreateDistillRun(ctx, run))
	gotRun, err := st.GetDistillRun(ctx, "drun_1")
	require.NoError(t, err)
	require.Equal(t, domain.DistillRunQueued, gotRun.Status)
	require.False(t, gotRun.CreatedAt.IsZero())
	gotRun.Status = domain.DistillRunCompleted
	gotRun.DocsCompiled = 1
	gotRun.DocsSkipped = 0
	gotRun.TokensInput = 100
	gotRun.TokensOutput = 50
	gotRun.CompletedAt = time.Now().UTC()
	require.NoError(t, st.UpdateDistillRun(ctx, *gotRun))
	gotRun, err = st.GetDistillRun(ctx, "drun_1")
	require.NoError(t, err)
	require.Equal(t, domain.DistillRunCompleted, gotRun.Status)
	require.Equal(t, int64(100), gotRun.TokensInput)
	runs, total, err := st.ListDistillRuns(ctx, 10, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, runs, 1)

	stats, err := st.DistillCorpusStats(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, stats.Stale)
	require.NotNil(t, stats.LastRun)
	require.Equal(t, "drun_1", stats.LastRun.ID)
}

func TestDistillPublishAtomicAndVisibilityRollback(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-2000", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_a", "technique_note", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_b", "technique_note", "derived", "provisional")

	doc := distillReadyDoc("CVE-2025-2000", "kdoc_atomic", "ki_doc")
	ideas := []domain.AttackIdea{
		distillIdea(doc, "idea_a", "ki_a", "Atomic A", "path_traversal"),
		distillIdea(doc, "idea_b", "ki_b", "Atomic B", "path_traversal"),
	}
	require.NoError(t, st.PublishDistillDoc(ctx, doc, ideas))
	old, err := st.GetDistillDocByCVE(ctx, "CVE-2025-2000")
	require.NoError(t, err)
	require.Equal(t, 1, old.Version)

	// Reset two items to provisional so a partial flip would be observable.
	_, err = st.DB().Exec(`UPDATE knowledge_items SET visibility='provisional' WHERE id IN ('ki_doc','ki_a')`)
	require.NoError(t, err)

	failingDoc := distillReadyDoc("CVE-2025-2000", "kdoc_atomic", "ki_doc")
	failingDoc.Version = 2
	failingDoc.Title = "Mutated title"
	failingDoc.ContentHash = distillTestHashA
	failingIdeas := []domain.AttackIdea{
		distillIdea(failingDoc, "idea_a", "ki_a", "Mutated A", "path_traversal"),
		distillIdea(failingDoc, "idea_b", "ki_missing", "Mutated B", "path_traversal"),
	}
	err = st.PublishDistillDoc(ctx, failingDoc, failingIdeas)
	require.Error(t, err)
	require.Contains(t, err.Error(), "was not flipped")

	old, err = st.GetDistillDocByCVE(ctx, "CVE-2025-2000")
	require.NoError(t, err)
	require.Equal(t, 1, old.Version)
	require.Equal(t, doc.Title, old.Title)
	oldIdeas, err := st.ListAttackIdeasByDoc(ctx, "kdoc_atomic")
	require.NoError(t, err)
	require.Len(t, oldIdeas, 2)
	require.Equal(t, "Atomic A", oldIdeas[0].Title)
	var visibility string
	require.NoError(t, st.DB().QueryRow(`SELECT visibility FROM knowledge_items WHERE id='ki_doc'`).Scan(&visibility))
	require.Equal(t, "provisional", visibility)
	require.NoError(t, st.DB().QueryRow(`SELECT visibility FROM knowledge_items WHERE id='ki_a'`).Scan(&visibility))
	require.Equal(t, "provisional", visibility)

	// A successful republish increments the version and replaces ideas.
	nextDoc := distillReadyDoc("CVE-2025-2000", "kdoc_atomic", "ki_doc")
	nextDoc.Title = "Second version"
	nextDoc.ContentHash = strings.Repeat("c", 64)
	nextIdeas := []domain.AttackIdea{distillIdea(nextDoc, "idea_c", "ki_b", "Replacement", "path_traversal")}
	require.NoError(t, st.PublishDistillDoc(ctx, nextDoc, nextIdeas))
	old, err = st.GetDistillDocByCVE(ctx, "CVE-2025-2000")
	require.NoError(t, err)
	require.Equal(t, 2, old.Version)
	require.Equal(t, "Second version", old.Title)
	oldIdeas, err = st.ListAttackIdeasByDoc(ctx, "kdoc_atomic")
	require.NoError(t, err)
	require.Len(t, oldIdeas, 1)
	require.Equal(t, "Replacement", oldIdeas[0].Title)
	require.NoError(t, st.DB().QueryRow(`SELECT visibility FROM knowledge_items WHERE id='ki_doc'`).Scan(&visibility))
	require.Equal(t, "published", visibility)
}

func TestDistillFTSTriggersUpdateDeleteAndRebuild(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-3000", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea", "technique_note", "derived", "provisional")

	doc := distillReadyDoc("CVE-2025-3000", "kdoc_fts", "ki_doc")
	doc.Title = "Zoldtitle traversal needle"
	ideas := []domain.AttackIdea{distillIdea(doc, "idea_fts", "ki_idea", "Traversal needle idea", "path_traversal")}
	require.NoError(t, st.PublishDistillDoc(ctx, doc, ideas))

	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"needle"`))
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"traversal"`))
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"http_probe"`))

	var title, methodology string
	require.NoError(t, st.DB().QueryRow(`SELECT title, methodology_text FROM cve_distill_docs_fts
		WHERE cve_distill_docs_fts MATCH ?`, `"needle"`).Scan(&title, &methodology))
	require.Equal(t, "Zoldtitle traversal needle", title)
	require.Equal(t, "parse the filename\nreach the sink", methodology)

	// UPDATE trigger: old terms disappear, new persisted columns are indexed.
	_, err := st.DB().Exec(`UPDATE cve_distill_docs SET title='Rotated document needle',
		methodology_text='rebuilt document text' WHERE id='kdoc_fts'`)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"zoldtitle"`))
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"rotated"`))
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"rebuilt"`))
	_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET title='Rotated idea',
		tools_text='curl', tools_csv=',curl,' WHERE id='idea_fts'`)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"http_probe"`))
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"curl"`))

	// Rebuild command repopulates from the external content tables.
	_, err = st.DB().Exec(`INSERT INTO cve_distill_docs_fts(cve_distill_docs_fts) VALUES('rebuild')`)
	require.NoError(t, err)
	_, err = st.DB().Exec(`INSERT INTO cve_attack_ideas_fts(cve_attack_ideas_fts) VALUES('rebuild')`)
	require.NoError(t, err)
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"rotated"`))
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"rotated"`))
	var docsBase, docsIndex, ideasBase, ideasIndex int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs`).Scan(&docsBase))
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs_fts`).Scan(&docsIndex))
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_attack_ideas`).Scan(&ideasBase))
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_attack_ideas_fts`).Scan(&ideasIndex))
	require.Equal(t, docsBase, docsIndex, "docs FTS row-count parity after rebuild")
	require.Equal(t, ideasBase, ideasIndex, "ideas FTS row-count parity after rebuild")

	// DELETE trigger removes the indexed row.
	_, err = st.DB().Exec(`DELETE FROM cve_attack_ideas WHERE id='idea_fts'`)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"rotated"`))

	require.NoError(t, st.DeleteDistillDoc(ctx, "CVE-2025-3000"))
	require.Equal(t, 0, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"rotated"`))
	require.ErrorIs(t, st.DeleteDistillDoc(ctx, "CVE-2025-3000"), ErrNotFound)
}

func TestDistillSearchFiltersRankingAndSanitization(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-4000", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2025-4001", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc_1", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea_1", "technique_note", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_doc_2", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea_2", "technique_note", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea_untrusted", "technique_note", "untrusted", "provisional")

	doc1 := distillReadyDoc("CVE-2025-4000", "kdoc_s1", "ki_doc_1")
	doc1.Title = "Unicode café traversal 远程"
	idea1 := distillIdea(doc1, "idea_s1", "ki_idea_1", "Path traversal probe", "path_traversal")
	idea1.CWEJSON = `["CWE-22"]`
	idea1.AttackTechniqueIDsJSON = `["T1000"]`
	idea1.TargetCluesJSON = `["远程 café endpoint"]`
	require.NoError(t, st.PublishDistillDoc(ctx, doc1, []domain.AttackIdea{idea1}))

	doc2 := distillReadyDoc("CVE-2025-4001", "kdoc_s2", "ki_doc_2")
	doc2.Title = "SQL injection primitive"
	doc2.VulnClass = "sql injection"
	idea2 := distillIdea(doc2, "idea_s2", "ki_idea_2", "Union based extraction", "sql_injection")
	idea2.AttackHypothesis = "A union query can extract rows."
	idea2.CWEJSON = `["CWE-89"]`
	idea2.ToolsJSON = `["curl"]`
	idea2.AttackTechniqueIDsJSON = `["T1190"]`
	unt := distillIdea(doc2, "idea_untrusted", "ki_idea_untrusted", "Untrusted traversal note", "path_traversal")
	unt.Trust = domain.KnowledgeTrustUntrusted
	require.NoError(t, st.PublishDistillDoc(ctx, doc2, []domain.AttackIdea{idea2, unt}))

	// kb_ttps provides the tactic -> technique mapping.
	now := formatTime(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC))
	_, err := st.DB().Exec(`INSERT INTO kb_ttps (id, technique_id, tactic, platform, name, created_at, updated_at)
		VALUES ('ttp1','T1190','initial-access','linux','Exploit public app',?,?)`, now, now)
	require.NoError(t, err)

	hits, err := st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "traversal"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s1", hits[0].Idea.ID)
	require.Equal(t, 1, hits[0].DocVersion)
	require.Equal(t, distillTestHashB, hits[0].DocContentHash)
	require.NotEmpty(t, hits[0].DocProvenanceJSON)
	require.Contains(t, []string{"high", "medium", "low"}, hits[0].Applicability)

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "traversal", CVEID: "CVE-2025-4001"})
	require.NoError(t, err)
	require.Empty(t, hits, "untrusted idea must be excluded")

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{CWE: "89"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s2", hits[0].Idea.ID)

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Tool: "curl"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s2", hits[0].Idea.ID)

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{VulnClass: "SQL Injection"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s2", hits[0].Idea.ID)

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Tactic: "initial-access"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s2", hits[0].Idea.ID)

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{PatternType: "path_traversal"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s1", hits[0].Idea.ID)
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{PatternType: "SQL_INJECTION"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s2", hits[0].Idea.ID)

	for _, whitespace := range []domain.AttackIdeaQuery{
		{CVEID: " "}, {VulnClass: " "}, {PatternType: " "}, {CWE: " "}, {Tool: " "}, {Tactic: " "},
	} {
		hits, err = st.SearchAttackIdeas(ctx, whitespace)
		require.NoError(t, err)
		require.Empty(t, hits, "whitespace filter %+v must not broaden", whitespace)
	}

	// Injection-shaped text stays bound FTS data and never broadens results.
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "CVE-2025-4000 OR 1=1"})
	require.NoError(t, err)
	require.Empty(t, hits)
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "traversal OR 1=1"})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s1", hits[0].Idea.ID, "injection tokens stay data; no tautology broadening")

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{TargetContext: "远程", Stack: []string{"probe"}})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "idea_s1", hits[0].Idea.ID)

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "cafe"})
	require.NoError(t, err)
	require.Len(t, hits, 1, "remove_diacritics should match café")

	// Hostile/empty input never reaches MATCH as syntax.
	for _, query := range []string{`"`, `*`, `AND`, `NEAR/3`, `foo -- bar`,
		"CVE-2025-4000 OR 1=1", string([]byte{0xff, 0xfe}), "\u202e\u2066", strings.Repeat("word ", 5000)} {
		_, err := st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: query})
		require.NoError(t, err, "query %q", query)
	}
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: `"`})
	require.NoError(t, err)
	require.Empty(t, hits)
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{})
	require.NoError(t, err)
	require.Empty(t, hits)

	// Failed docs are not searchable; stale docs are.
	state := doc1
	state.Status = domain.DistillStatusFailed
	require.NoError(t, st.UpdateDistillDocState(ctx, state))
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "traversal"})
	require.NoError(t, err)
	require.Empty(t, hits)
	state.Status = domain.DistillStatusStale
	require.NoError(t, st.UpdateDistillDocState(ctx, state))
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "traversal"})
	require.NoError(t, err)
	require.Len(t, hits, 1)

	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{CVEID: "CVE-2025-4000", Offset: -5, Limit: 500})
	require.NoError(t, err)
	require.Len(t, hits, 1)
}

func TestDistillCandidatesCatalogStatsAndQueue(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-5000", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2025-5001", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2025-5002", domain.KBStatusPending)
	for _, id := range []string{"ki_doc_c", "ki_idea_c"} {
		seedDistillKnowledgeItem(t, st, id, "technique_note", "derived", "provisional")
	}

	candidates, err := st.ListDistillCandidateCVEs(ctx, 10)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"CVE-2025-5000", "CVE-2025-5001"}, candidates)

	doc := distillReadyDoc("CVE-2025-5000", "kdoc_c", "ki_doc_c")
	require.NoError(t, st.PublishDistillDoc(ctx, doc,
		[]domain.AttackIdea{distillIdea(doc, "idea_c", "ki_idea_c", "Candidate idea", "path_traversal")}))
	candidates, err = st.ListDistillCandidateCVEs(ctx, 10)
	require.NoError(t, err)
	require.Equal(t, []string{"CVE-2025-5001"}, candidates)

	// Stale docs are candidates; recently failed docs back off.
	state := doc
	state.Status = domain.DistillStatusStale
	state.UpdatedAt = time.Now().UTC()
	require.NoError(t, st.UpdateDistillDocState(ctx, state))
	candidates, err = st.ListDistillCandidateCVEs(ctx, 10)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"CVE-2025-5000", "CVE-2025-5001"}, candidates)

	state.Status = domain.DistillStatusFailed
	state.Attempts = 2
	state.UpdatedAt = time.Now().UTC()
	require.NoError(t, st.UpdateDistillDocState(ctx, state))
	candidates, err = st.ListDistillCandidateCVEs(ctx, 10)
	require.NoError(t, err)
	require.Equal(t, []string{"CVE-2025-5001"}, candidates)
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET updated_at=? WHERE cve_id='CVE-2025-5000'`,
		formatTime(time.Now().UTC().Add(-24*time.Hour)))
	require.NoError(t, err)
	candidates, err = st.ListDistillCandidateCVEs(ctx, 10)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"CVE-2025-5000", "CVE-2025-5001"}, candidates)

	// Old prompt versions force a recompile.
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET status='ready', prompt_version='distill_v0' WHERE cve_id='CVE-2025-5000'`)
	require.NoError(t, err)
	candidates, err = st.ListDistillCandidateCVEs(ctx, 10)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"CVE-2025-5000", "CVE-2025-5001"}, candidates)

	now := formatTime(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC))
	_, err = st.DB().Exec(`INSERT INTO kb_ttps (id, technique_id, tactic, platform, name, created_at, updated_at)
		VALUES ('ttp1','T1190','initial-access','linux','Exploit public app',?,?)`, now, now)
	require.NoError(t, err)
	ids, err := st.KBTTPTechniqueIDs(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"T1190"}, ids)

	_, err = st.DB().Exec(`INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at)
		VALUES ('job1','cve_distill','{}','queued',?,?,?)`, now, now, now)
	require.NoError(t, err)
	_, err = st.DB().Exec(`INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at)
		VALUES ('job2','cve_distill','{}','completed',?,?,?)`, now, now, now)
	require.NoError(t, err)
	active, err := st.ListActiveJobsByKind(ctx, "cve_distill")
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, "job1", active[0].ID)
	stats, err := st.DistillCorpusStats(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, stats.QueueActive)
	require.Equal(t, 1, stats.Ready)
}

func TestDistillStoreErrors(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	_, err := st.GetDistillDocByCVE(ctx, "CVE-2025-9999")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetDistillDocByID(ctx, "kdoc_missing")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetAttackIdea(ctx, "idea_missing")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetDistillRun(ctx, "drun_missing")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteDistillDoc(ctx, "CVE-2025-9999"), ErrNotFound)
	require.ErrorIs(t, st.UpdateDistillRun(ctx, domain.DistillRun{ID: "drun_missing",
		Trigger: domain.DistillTriggerManual, Status: domain.DistillRunQueued}), ErrNotFound)

	// A doc insert without its KB parent fails on the FK rather than silently
	// creating an orphan.
	doc := distillReadyDoc("CVE-2025-9999", "kdoc_orphan", "ki_missing")
	err = st.PublishDistillDoc(ctx, doc, nil)
	require.Error(t, err)
	var count int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs`).Scan(&count))
	require.Zero(t, count)
}

func TestDistillSearchLimitCapAndOffset(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-6000", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	doc := distillReadyDoc("CVE-2025-6000", "kdoc_limit", "ki_doc")
	ideas := make([]domain.AttackIdea, 0, 25)
	for i := 0; i < 25; i++ {
		lakeID := fmt.Sprintf("ki_idea_%02d", i)
		seedDistillKnowledgeItem(t, st, lakeID, "technique_note", "derived", "provisional")
		idea := distillIdea(doc, fmt.Sprintf("idea_%02d", i), lakeID,
			fmt.Sprintf("Needle probe %02d", i), "path_traversal")
		idea.Confidence = 0.5 + float64(i)/100
		ideas = append(ideas, idea)
	}
	require.NoError(t, st.PublishDistillDoc(ctx, doc, ideas))

	hits, err := st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "needle", Limit: 500})
	require.NoError(t, err)
	require.Len(t, hits, 20, "limit is capped at 20")
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "needle", Limit: 5, Offset: 20})
	require.NoError(t, err)
	require.Len(t, hits, 5)
	hits, err = st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "needle", Offset: 20000})
	require.NoError(t, err)
	require.Empty(t, hits, "offset is capped")
}

func TestDistillFTSQueryBoundedTo16Terms(t *testing.T) {
	terms := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		terms = append(terms, fmt.Sprintf("token%02d", i))
	}
	q := buildDistillFTSQuery(strings.Join(terms, " "))
	require.Equal(t, 16, strings.Count(q, `"`)/2, "query must be bounded to 16 quoted terms")
	require.Contains(t, q, `"token00"`)
	require.NotContains(t, q, `"token16"`)
}

func TestDistillPublishAlwaysDerivesFlattenedColumns(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-7000", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea", "technique_note", "derived", "provisional")

	doc := distillReadyDoc("CVE-2025-7000", "kdoc_derived", "ki_doc")
	doc.MethodologyText = "stale methodology text"
	idea := distillIdea(doc, "idea_derived", "ki_idea", "Derived columns", "path_traversal")
	idea.CWEJSON = `[]`
	idea.CWECSV = ",CWE-999,"
	idea.CWEText = "stale cwe text"
	idea.AppliesWhenJSON = `[]`
	idea.AppliesWhenText = "stale applies text"
	require.ErrorContains(t, idea.Validate(), "must be empty", "domain rejects caller flattened CSV without JSON source")

	require.NoError(t, st.PublishDistillDoc(ctx, doc, []domain.AttackIdea{idea}))
	got, err := st.GetDistillDocByCVE(ctx, "CVE-2025-7000")
	require.NoError(t, err)
	require.Equal(t, "parse the filename\nreach the sink", got.MethodologyText)
	gotIdea, err := st.GetAttackIdea(ctx, "idea_derived")
	require.NoError(t, err)
	require.Empty(t, gotIdea.CWECSV)
	require.Empty(t, gotIdea.CWEText)
	require.Empty(t, gotIdea.AppliesWhenText)
	hits, err := st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{CWE: "CWE-999"})
	require.NoError(t, err)
	require.Empty(t, hits, "stale caller CSV must never become a filter match")
}

func TestDistillPublishRequiresIdeaLakeRows(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-7100", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea", "technique_note", "derived", "provisional")

	doc := distillReadyDoc("CVE-2025-7100", "kdoc_require", "ki_doc")
	idea := distillIdea(doc, "idea_require", "ki_idea", "Requires lake", "path_traversal")

	noLake := idea
	noLake.ID = "idea_no_lake"
	noLake.KnowledgeItemID = ""
	require.ErrorContains(t, st.PublishDistillDoc(ctx, doc, []domain.AttackIdea{noLake}), "knowledge item id")
	var count int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs`).Scan(&count))
	require.Zero(t, count)

	noHash := idea
	noHash.ID = "idea_no_hash"
	noHash.ContentHash = ""
	require.ErrorContains(t, st.PublishDistillDoc(ctx, doc, []domain.AttackIdea{noHash}), "content hash")
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs`).Scan(&count))
	require.Zero(t, count)

	require.NoError(t, st.PublishDistillDoc(ctx, doc, []domain.AttackIdea{idea}))
	old, err := st.GetDistillDocByCVE(ctx, "CVE-2025-7100")
	require.NoError(t, err)
	require.Equal(t, 1, old.Version)
	badDoc := doc
	badDoc.Title = "mutated"
	badIdea := distillIdea(badDoc, "idea_require_2", "ki_idea", "Mutated", "path_traversal")
	badIdea.KnowledgeItemID = ""
	require.ErrorContains(t, st.PublishDistillDoc(ctx, badDoc, []domain.AttackIdea{badIdea}), "knowledge item id")
	old, err = st.GetDistillDocByCVE(ctx, "CVE-2025-7100")
	require.NoError(t, err)
	require.Equal(t, 1, old.Version)
	require.Equal(t, doc.Title, old.Title)
}

func TestDistillPublishVersionAndIdentityHardening(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-7200", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea", "technique_note", "derived", "provisional")

	doc := distillReadyDoc("CVE-2025-7200", "kdoc_orig", "ki_doc")
	idea := distillIdea(doc, "idea_v1", "ki_idea", "Version one", "path_traversal")
	require.NoError(t, st.PublishDistillDoc(ctx, doc, []domain.AttackIdea{idea}))

	second := distillReadyDoc("CVE-2025-7200", "", "ki_doc")
	second.Version = 9
	second.Title = "Version two"
	require.NoError(t, st.PublishDistillDoc(ctx, second,
		[]domain.AttackIdea{distillIdea(doc, "idea_v2", "ki_idea", "Version two", "path_traversal")}))
	got, err := st.GetDistillDocByCVE(ctx, "CVE-2025-7200")
	require.NoError(t, err)
	require.Equal(t, "kdoc_orig", got.ID, "omitted ID must preserve the existing document identity")
	require.Equal(t, 2, got.Version, "caller version jumps are ignored; republish increments by one")

	third := distillReadyDoc("CVE-2025-7200", "kdoc_renamed", "ki_doc")
	third.Version = 1
	third.Title = "Version three"
	require.ErrorIs(t, st.PublishDistillDoc(ctx, third,
		[]domain.AttackIdea{distillIdea(third, "idea_v3", "ki_idea", "Version three", "path_traversal")}), ErrConflict)
	got, err = st.GetDistillDocByCVE(ctx, "CVE-2025-7200")
	require.NoError(t, err)
	require.Equal(t, "kdoc_orig", got.ID)
	require.Equal(t, 2, got.Version)
	require.Equal(t, "Version two", got.Title)

	fourth := distillReadyDoc("CVE-2025-7200", "", "ki_doc")
	fourth.Title = "Version three"
	require.NoError(t, st.PublishDistillDoc(ctx, fourth,
		[]domain.AttackIdea{distillIdea(fourth, "idea_v4", "ki_idea", "Version three", "path_traversal")}))
	got, err = st.GetDistillDocByCVE(ctx, "CVE-2025-7200")
	require.NoError(t, err)
	require.Equal(t, "kdoc_orig", got.ID)
	require.Equal(t, 3, got.Version)
}

func TestDistillUpdateStateRejectsReadyAndPreservesVersion(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-7300", domain.KBStatusReady)

	ready := domain.DistillDoc{
		ID: "kdoc_ready_state", CVEID: "CVE-2025-7300", Status: domain.DistillStatusReady,
		Version: 1, SchemaVersion: domain.DistillSchemaVersion, Trust: domain.KnowledgeTrustDerived,
		ContentHash: distillTestHashA, KnowledgeItemID: "ki_any",
	}
	require.ErrorContains(t, st.UpdateDistillDocState(ctx, ready), "PublishDistillDoc")
	var count int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs`).Scan(&count))
	require.Zero(t, count)

	pending := domain.DistillDoc{
		ID: "kdoc_state", CVEID: "CVE-2025-7300", Status: domain.DistillStatusPending,
		Version: 1, SchemaVersion: domain.DistillSchemaVersion, Trust: domain.KnowledgeTrustDerived,
		Title: strings.Repeat("x", 400), VulnClass: "must not be persisted",
		SourceHash: "not-a-hash", Model: "must-not-persist", PromptVersion: domain.DistillPromptVersionV1,
		ContentHash: "not-a-hash", CWEJSON: `{"not":"an array"}`,
		KnowledgeItemID: "ki_state", MethodologyText: "must not be persisted",
	}
	require.NoError(t, st.UpdateDistillDocState(ctx, pending))
	got, err := st.GetDistillDocByCVE(ctx, "CVE-2025-7300")
	require.NoError(t, err)
	require.Equal(t, "kdoc_state", got.ID)
	require.Empty(t, got.Title, "state-only insert must not persist content fields")
	require.Empty(t, got.VulnClass)
	require.Empty(t, got.SourceHash)
	require.Empty(t, got.Model)
	require.Empty(t, got.PromptVersion)
	require.Empty(t, got.ContentHash)
	require.Equal(t, "ki_state", got.KnowledgeItemID, "state inserts keep the knowledge link")
	require.Empty(t, got.MethodologyText)
	require.Equal(t, domain.KnowledgeTrustDerived, got.Trust)
	require.Equal(t, domain.DistillSchemaVersion, got.SchemaVersion)

	state := *got
	state.ID = "kdoc_other"
	state.Status = domain.DistillStatusFailed
	state.Version = 9
	state.Title = strings.Repeat("y", 400)
	state.SourceHash = "still-not-a-hash"
	state.Model = "must-not-be-written"
	state.Attempts = 2
	state.LastError = "provider timeout"
	require.NoError(t, st.UpdateDistillDocState(ctx, state))
	got, err = st.GetDistillDocByCVE(ctx, "CVE-2025-7300")
	require.NoError(t, err)
	require.Equal(t, "kdoc_state", got.ID, "explicit different IDs must not rename the state row")
	require.Equal(t, 1, got.Version, "state-only updates must preserve version")
	require.Equal(t, domain.DistillStatusFailed, got.Status)
	require.Equal(t, 2, got.Attempts)
	require.Equal(t, "provider timeout", got.LastError)
	require.Equal(t, "ki_state", got.KnowledgeItemID)
	require.Empty(t, got.Title)
	require.Empty(t, got.SourceHash)
	require.Empty(t, got.Model)
}

func TestDistillDeleteDocCascadesIdeasAndFTS(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-7400", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea_1", "technique_note", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_idea_2", "technique_note", "derived", "provisional")

	doc := distillReadyDoc("CVE-2025-7400", "kdoc_cascade", "ki_doc")
	doc.Title = "cascadeuniquedoc"
	ideas := []domain.AttackIdea{
		distillIdea(doc, "idea_cascade_1", "ki_idea_1", "cascadeuniqueidea", "path_traversal"),
		distillIdea(doc, "idea_cascade_2", "ki_idea_2", "cascadeuniqueidea2", "path_traversal"),
	}
	require.NoError(t, st.PublishDistillDoc(ctx, doc, ideas))
	require.Equal(t, 1, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"cascadeuniquedoc"`))
	require.Equal(t, 2, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"cascadeuniqueidea"*`))

	require.NoError(t, st.DeleteDistillDoc(ctx, "CVE-2025-7400"))
	var count int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_attack_ideas`).Scan(&count))
	require.Zero(t, count)
	require.Equal(t, 0, ftsCount(t, st.DB(), "cve_distill_docs_fts", `"cascadeuniquedoc"`))
	require.Equal(t, 0, ftsCount(t, st.DB(), "cve_attack_ideas_fts", `"cascadeuniqueidea"`))
}

func TestDistillPublishRejectsDuplicateIdeaLakeIDs(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2025-7500", domain.KBStatusReady)
	seedDistillKnowledgeItem(t, st, "ki_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_shared", "technique_note", "derived", "provisional")

	doc := distillReadyDoc("CVE-2025-7500", "kdoc_dup_lake", "ki_doc")
	ideas := []domain.AttackIdea{
		distillIdea(doc, "idea_dup_a", "ki_shared", "Duplicate A", "path_traversal"),
		distillIdea(doc, "idea_dup_b", "ki_shared", "Duplicate B", "path_traversal"),
	}
	require.ErrorContains(t, st.PublishDistillDoc(ctx, doc, ideas), "share knowledge item")

	docLake := distillReadyDoc("CVE-2025-7500", "kdoc_dup_doc", "ki_doc")
	docIdea := distillIdea(docLake, "idea_dup_doc", "ki_doc", "Doc and idea share", "path_traversal")
	require.ErrorContains(t, st.PublishDistillDoc(ctx, docLake, []domain.AttackIdea{docIdea}), "share knowledge item")

	var docs, ideaRows int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs`).Scan(&docs))
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM cve_attack_ideas`).Scan(&ideaRows))
	require.Zero(t, docs)
	require.Zero(t, ideaRows)
}
