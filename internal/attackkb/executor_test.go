package attackkb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func newAttackStore(t *testing.T) (*store.Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st, ctx
}

func seedLakeItem(t *testing.T, st *store.Store, id, kind, trust, visibility string) {
	t.Helper()
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC).Format("2006-01-02T15:04:05.000000000Z")
	_, err := st.DB().Exec(`INSERT INTO knowledge_items
		(id, kind, title, trust, created_at, updated_at, visibility) VALUES (?,?,?,?,?,?,?)`,
		id, kind, "item "+id, trust, now, now, visibility)
	require.NoError(t, err)
}

type corpusOptions struct {
	title       string
	vulnClass   string
	pattern     string
	confidence  float64
	tool        string
	tactic      string
	ideaCount   int
	big         bool
	secret      bool
	noCitations bool
}

func publishCorpus(t *testing.T, st *store.Store, cve, suffix string, opts corpusOptions) (string, []string) {
	t.Helper()
	ctx := context.Background()
	if opts.title == "" {
		opts.title = "Path traversal in archive extraction " + cve
	}
	if opts.vulnClass == "" {
		opts.vulnClass = "path traversal"
	}
	if opts.pattern == "" {
		opts.pattern = "path_traversal"
	}
	if opts.confidence == 0 {
		opts.confidence = 0.82
	}
	if opts.tool == "" {
		opts.tool = "http_fetch"
	}
	if opts.ideaCount == 0 {
		opts.ideaCount = 1
	}
	docID := "kdoc_" + suffix
	docLake := "ki_doc_" + suffix
	seedLakeItem(t, st, docLake, "kb_cve", "derived", "provisional")
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	_, err := st.DB().Exec(`INSERT INTO kb_cves (id, cve_id, title, status, updated_at, created_at)
		VALUES (?,?,?,?,?,?)`, "kb_"+cve, cve, "test "+cve, string(domain.KBStatusReady),
		now.Format("2006-01-02T15:04:05.000000000Z"), now.Format("2006-01-02T15:04:05.000000000Z"))
	require.NoError(t, err)
	doc := domain.DistillDoc{
		ID:                          docID,
		CVEID:                       cve,
		Status:                      domain.DistillStatusReady,
		Version:                     1,
		SourceHash:                  strings.Repeat("a", 64),
		Model:                       "test-model",
		PromptVersion:               domain.DistillPromptVersionV1,
		SchemaVersion:               domain.DistillSchemaVersion,
		ProviderProfileID:           "test-provider",
		Trust:                       domain.KnowledgeTrustDerived,
		LicenseNote:                 "test license",
		ContentHash:                 strings.Repeat("b", 64),
		KnowledgeItemID:             docLake,
		Title:                       opts.title,
		VulnClass:                   opts.vulnClass,
		CWEJSON:                     `["CWE-22"]`,
		CAPECJSON:                   `["CAPEC-126"]`,
		RootCause:                   "entry names are joined without cleaning",
		AffectedComponent:           "archive extractor",
		PreconditionsJSON:           `["authenticated user"]`,
		AttackPrimitive:             "encoded traversal",
		DataFlow:                    "request parameter to filesystem",
		ExploitationMethodologyJSON: `["upload a crafted archive"]`,
		ConstraintsJSON:             `["download root exists"]`,
		FailureModesJSON:            `["sanitized basename"]`,
		Detection:                   "flag ../ in entry names",
		Remediation:                 "canonicalize and confine paths",
		ReferencesJSON:              `[{"title":"Advisory","url":"https://example.test/advisory"}]`,
		FutureTargetHypothesesJSON:  `["other upload endpoints"]`,
		UnresolvedGapsJSON:          `["auth bypass not tested"]`,
		SourcesJSON:                 `[{"url":"https://example.test/source"}]`,
		ProvenanceJSON:              `{"provider_profile_id":"test-provider","model":"test-model","prompt_version":"distill_v1","schema_version":"1"}`,
		DocJSON:                     `{"schema_version":"1","cve_id":"` + cve + `","title":"` + opts.title + `"}`,
		Confidence:                  opts.confidence,
		CreatedAt:                   now,
		UpdatedAt:                   now,
		CompletedAt:                 now,
	}
	ideas := make([]domain.AttackIdea, 0, opts.ideaCount)
	ideaIDs := make([]string, 0, opts.ideaCount)
	for i := 0; i < opts.ideaCount; i++ {
		ideaID := fmt.Sprintf("idea_%s-%02d", suffix, i)
		ideaIDs = append(ideaIDs, ideaID)
		ideaLake := fmt.Sprintf("ki_idea_%s_%02d", suffix, i)
		seedLakeItem(t, st, ideaLake, "technique_note", "derived", "provisional")
		applies := `["archive or file extraction accepts attacker-controlled names"]`
		clues := `["uploads ZIP/TAR","extracts to web root"]`
		signals := `["archive/zip.OpenReader followed by os.Create with entry.Name"]`
		grep := `["zip.OpenReader","filepath.Join","..%2f"]`
		if opts.big {
			var big []string
			for j := 0; j < 10; j++ {
				big = append(big, strings.Repeat("x", 450)+fmt.Sprintf("-%d", j))
			}
			encoded, err := json.Marshal(big)
			require.NoError(t, err)
			applies = string(encoded)
			clues = string(encoded)
			signals = string(encoded)
			grep = string(encoded)
		}
		hypothesis := "If entry names are joined without cleaning, a crafted archive can write outside the extraction root."
		if opts.secret {
			hypothesis += " password=supersecret"
		}
		idea := domain.AttackIdea{
			ID:                     ideaID,
			DocID:                  docID,
			CVEID:                  cve,
			VulnClass:              opts.vulnClass,
			Title:                  fmt.Sprintf("Path traversal probe %s %d", cve, i),
			PatternType:            opts.pattern,
			AppliesWhenJSON:        applies,
			TargetCluesJSON:        clues,
			SourceCodeSignalsJSON:  signals,
			GrepHeuristicsJSON:     grep,
			AttackHypothesis:       hypothesis,
			SuggestedProbesJSON:    `[{"tool":"http_fetch","intent":"Identify upload/extract endpoints","expected_signal":"multipart upload with archive accepted","risk":"low"}]`,
			CitationsJSON:          `[{"title":"Advisory","url":"https://example.test/advisory"}]`,
			ToolsJSON:              `["` + opts.tool + `"]`,
			CWEJSON:                `["CWE-22"]`,
			CAPECJSON:              `["CAPEC-126"]`,
			AttackTechniqueIDsJSON: `["T1190"]`,
			Confidence:             opts.confidence,
			Trust:                  domain.KnowledgeTrustDerived,
			ContentHash:            strings.Repeat("b", 64),
			KnowledgeItemID:        ideaLake,
			CreatedAt:              now,
			UpdatedAt:              now,
		}
		ideas = append(ideas, idea)
	}
	if opts.noCitations {
		doc.ReferencesJSON = `[]`
		for i := range ideas {
			ideas[i].CitationsJSON = `[]`
		}
	}
	require.NoError(t, st.PublishDistillDoc(ctx, doc, ideas))
	if opts.tactic != "" {
		_, err := st.DB().Exec(`INSERT INTO kb_ttps
			(id, technique_id, tactic, name, trust, content_hash, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?)`,
			"ttp-"+suffix, "T1190", opts.tactic, "Exploit Public-Facing Application",
			"verified", strings.Repeat("a", 64),
			now.Format("2006-01-02T15:04:05.000000000Z"), now.Format("2006-01-02T15:04:05.000000000Z"))
		require.NoError(t, err)
	}
	refreshHashes(t, st, docID)
	return docID, ideaIDs
}

func refreshHashes(t *testing.T, st *store.Store, docID string) {
	t.Helper()
	ctx := context.Background()
	doc, err := st.GetDistillDocByID(ctx, docID)
	require.NoError(t, err)
	for _, idea := range doc.Ideas {
		hash := ContentHashForIdeaWithDoc(idea, *doc)
		require.Len(t, hash, 64)
		_, err := st.DB().Exec(`UPDATE cve_attack_ideas SET content_hash=? WHERE id=?`, hash, idea.ID)
		require.NoError(t, err)
	}
	doc, err = st.GetDistillDocByID(ctx, docID)
	require.NoError(t, err)
	hash := ContentHashForDoc(*doc)
	require.Len(t, hash, 64)
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET content_hash=? WHERE id=?`, hash, docID)
	require.NoError(t, err)
}

func TestAttackKBSearchFiltersRankingAndCaps(t *testing.T) {
	st, ctx := newAttackStore(t)
	ex := New(st)

	_, traversalIDEA := publishCorpus(t, st, "CVE-2025-7001", "d1-7001", corpusOptions{
		tool: "http_fetch", tactic: "initial-access", confidence: 0.82,
	})
	_, weakIDEA := publishCorpus(t, st, "CVE-2025-7002", "d1-7002", corpusOptions{
		title: "Path traversal weak candidate", confidence: 0.45,
		tool: "curl", vulnClass: "file disclosure",
	})
	_, lowIDEA := publishCorpus(t, st, "CVE-2025-7003", "d1-7003", corpusOptions{
		title: "Path traversal low confidence", confidence: 0.20,
		tool: "curl", vulnClass: "file disclosure",
	})
	_, sqlIDEA := publishCorpus(t, st, "CVE-2025-7004", "d1-7004", corpusOptions{
		title: "SQL injection in search", vulnClass: "sql injection",
		pattern: "sql_injection", confidence: 0.9, tool: "http_fetch",
	})
	failedDoc, _ := publishCorpus(t, st, "CVE-2025-7005", "d1-7005", corpusOptions{
		title: "Path traversal failed candidate", confidence: 0.9,
	})
	require.NoError(t, st.UpdateDistillDocState(ctx, domain.DistillDoc{
		ID: failedDoc, CVEID: "CVE-2025-7005", Status: domain.DistillStatusFailed,
		Version: 1, Trust: domain.KnowledgeTrustDerived,
	}))

	res, err := ex.Search(ctx, SearchQuery{Query: "traversal", Limit: 20})
	require.NoError(t, err)
	require.NotEmpty(t, res.Items)
	applicability := map[string]string{}
	byID := map[string]Item{}
	for _, item := range res.Items {
		require.NotEqual(t, failedDoc, item.DocID)
		require.NotEqual(t, "untrusted", item.Trust)
		applicability[item.ID] = item.Applicability
		byID[item.ID] = item
	}
	require.GreaterOrEqual(t, len(res.Items), 3)
	require.Equal(t, "medium", applicability[traversalIDEA[0]], "query only at high confidence is medium")
	require.Equal(t, "medium", applicability[weakIDEA[0]])
	require.Equal(t, "low", applicability[lowIDEA[0]])
	first := byID[traversalIDEA[0]]
	require.Equal(t, []string{"CVE-2025-7001"}, first.CVEIDs)
	require.Equal(t, []string{"CWE-22"}, first.CWE)
	require.Equal(t, []string{"CAPEC-126"}, first.CAPEC)
	require.Equal(t, []string{"T1190"}, first.AttackTechniqueIDs)
	require.Len(t, first.SuggestedProbes, 1)
	require.Equal(t, "http_fetch", first.SuggestedProbes[0].Tool)
	require.Len(t, first.Citations, 1)
	require.Equal(t, "https://example.test/advisory", first.Citations[0].URL)
	require.Equal(t, "test-provider", first.Provenance.ProviderProfileID)
	require.Equal(t, "test-model", first.Provenance.Model)
	require.NotEmpty(t, first.ContentHash)

	// Exact structural filters.
	for name, q := range map[string]SearchQuery{
		"cve":        {CVEID: "CVE-2025-7001", Limit: 20},
		"cwe":        {CWE: "CWE-22", Limit: 20},
		"tool":       {Tool: "http_fetch", Limit: 20},
		"tactic":     {Tactic: "initial-access", Limit: 20},
		"vuln_class": {VulnClass: "path traversal", Limit: 20},
		"cve_high":   {CVEID: "CVE-2025-7001", Limit: 20},
	} {
		hits, err := ex.Search(ctx, q)
		require.NoError(t, err, name)
		require.NotEmpty(t, hits.Items, name)
		if name == "cve" || name == "cve_high" {
			require.Equal(t, "high", hits.Items[0].Applicability, "exact structural match + confidence >= .7 is high")
		}
	}
	hits, err := ex.Search(ctx, SearchQuery{VulnClass: "sql injection", Limit: 20})
	require.NoError(t, err)
	require.Len(t, hits.Items, 1)
	require.Equal(t, sqlIDEA[0], hits.Items[0].ID)

	// Whitespace-only and injection-shaped text stay bounded data.
	for _, q := range []string{"   ", "OR", "*", "\"", "'", "traversal OR 1=1", "CVE-2025-7001 OR 1=1"} {
		hits, err := ex.Search(ctx, SearchQuery{Query: q, Limit: 20})
		require.NoError(t, err, q)
		for _, item := range hits.Items {
			require.NotEqual(t, failedDoc, item.DocID)
		}
	}
	empty, err := ex.Search(ctx, SearchQuery{Query: "   "})
	require.NoError(t, err)
	require.Empty(t, empty.Items)

	// Limit and 64 KiB output caps drop whole items and never cut JSON.
	for i := 0; i < 8; i++ {
		publishCorpus(t, st, fmt.Sprintf("CVE-2025-71%02d", i), fmt.Sprintf("d1-71%02d", i), corpusOptions{
			title: fmt.Sprintf("Path traversal bulk candidate %d", i),
			big:   true, confidence: 0.8,
		})
	}
	bulk, err := ex.Search(ctx, SearchQuery{Query: "traversal", Limit: 20})
	require.NoError(t, err)
	require.LessOrEqual(t, len(bulk.Items), MaxItems)
	require.GreaterOrEqual(t, len(bulk.Items), 12)

	out, err := ex.Execute(ctx, Request{
		ToolName: ToolKnowledgeAttackSearch,
		Args:     json.RawMessage(`{"query":"traversal","limit":20}`),
	})
	require.NoError(t, err)
	require.LessOrEqual(t, len(out.Output), MaxOutputBytes)
	require.True(t, json.Valid([]byte(out.Output)))
	var page struct {
		SchemaVersion string            `json:"schema_version"`
		Items         []json.RawMessage `json:"items"`
		Truncated     bool              `json:"truncated"`
		Untrusted     bool              `json:"untrusted"`
		NoSecrets     bool              `json:"no_secrets"`
		Trust         string            `json:"trust"`
	}
	require.NoError(t, json.Unmarshal([]byte(out.Output), &page))
	require.Equal(t, SchemaVersion, page.SchemaVersion)
	require.True(t, page.Truncated)
	require.True(t, page.Untrusted)
	require.True(t, page.NoSecrets)
	require.Equal(t, "derived", page.Trust)
	require.LessOrEqual(t, len(page.Items), MaxItems)

	_, _ = weakIDEA, lowIDEA
}

func TestAttackKBGetIntegrity(t *testing.T) {
	st, ctx := newAttackStore(t)
	ex := New(st)
	docID, ideaIDs := publishCorpus(t, st, "CVE-2025-8001", "d1-8001x", corpusOptions{
		secret: true, confidence: 0.88,
	})
	ideaID := ideaIDs[0]

	idea, err := ex.Get(ctx, ideaID, false)
	require.NoError(t, err)
	require.Equal(t, "idea", idea.Kind)
	require.NotNil(t, idea.Idea)
	require.Nil(t, idea.Doc)
	require.Empty(t, idea.Ideas)
	require.Equal(t, ideaID, idea.Idea.ID)
	require.Equal(t, docID, idea.Idea.DocID)
	require.Equal(t, "derived", idea.Idea.Trust)
	require.Empty(t, idea.Idea.VerifiedBy)
	require.Empty(t, idea.Provenance.VerifiedBy)
	require.Equal(t, 1, idea.Version)
	require.NotEmpty(t, idea.ContentHash)
	require.NotNil(t, idea.Provenance)
	require.Equal(t, "CVE-2025-8001", idea.Provenance.CVEID)
	require.Len(t, idea.Citations, 1)
	require.NotContains(t, idea.Idea.AttackHypothesis, "supersecret")

	withDoc, err := ex.Get(ctx, ideaID, true)
	require.NoError(t, err)
	require.NotNil(t, withDoc.Doc)
	require.Equal(t, "CVE-2025-8001", withDoc.Doc.CVEID)
	require.Equal(t, "Path traversal in archive extraction CVE-2025-8001", withDoc.Doc.Title)
	require.NotEmpty(t, withDoc.Doc.DocJSON)
	require.Len(t, withDoc.Doc.References, 1)

	doc, err := ex.Get(ctx, docID, false)
	require.NoError(t, err)
	require.Equal(t, "doc", doc.Kind)
	require.NotNil(t, doc.Doc)
	require.Nil(t, doc.Idea)
	require.Len(t, doc.Ideas, 1)
	require.Equal(t, ideaID, doc.Ideas[0].ID)
	require.Empty(t, doc.Doc.VerifiedBy)
	require.Empty(t, doc.Doc.Provenance.VerifiedBy)
	require.NotEmpty(t, doc.ContentHash)

	out, err := ex.Execute(ctx, Request{
		ToolName: ToolKnowledgeAttackGet,
		Args:     json.RawMessage(`{"id":"` + ideaID + `","include_doc":true}`),
	})
	require.NoError(t, err)
	require.LessOrEqual(t, len(out.Output), MaxOutputBytes)
	require.True(t, json.Valid([]byte(out.Output)))
	require.NotContains(t, out.Output, "supersecret")
	var getBody struct {
		SchemaVersion string `json:"schema_version"`
		Untrusted     bool   `json:"untrusted"`
		NoSecrets     bool   `json:"no_secrets"`
		Doc           any    `json:"doc"`
		Idea          any    `json:"idea"`
	}
	require.NoError(t, json.Unmarshal([]byte(out.Output), &getBody))
	require.Equal(t, SchemaVersion, getBody.SchemaVersion)
	require.True(t, getBody.Untrusted)
	require.True(t, getBody.NoSecrets)
	require.NotNil(t, getBody.Doc)
	require.NotNil(t, getBody.Idea)

	// Unknown IDs are not_found.
	for _, id := range []string{"idea_missing0001", "kdoc_missing0001"} {
		_, err := ex.Get(ctx, id, false)
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrNotFound), id)
		var toolErr *ToolError
		require.True(t, errors.As(err, &toolErr))
		require.Equal(t, "not_found", toolErr.Code)
	}
	_, err = ex.Get(ctx, "missing_12345678", false)
	require.True(t, errors.Is(err, ErrInvalid))

	// Tampered idea hash fails closed.
	_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET content_hash=? WHERE id=?`, strings.Repeat("c", 64), ideaID)
	require.NoError(t, err)
	_, err = ex.Get(ctx, ideaID, false)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrIntegrity))
	var integrityErr *ToolError
	require.True(t, errors.As(err, &integrityErr))
	require.Equal(t, "integrity_error", integrityErr.Code)

	// Restore, then tamper served idea fields with the stored hash unchanged.
	refreshHashes(t, st, docID)
	_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET suggested_probes_json=? WHERE id=?`,
		`[{"tool":"curl","intent":"tampered","expected_signal":"tampered","risk":"high"}]`, ideaID)
	require.NoError(t, err)
	_, err = ex.Get(ctx, ideaID, false)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrIntegrity), "suggested_probes tamper must fail integrity")

	_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET applies_when_json=? WHERE id=?`,
		`["tampered precondition"]`, ideaID)
	require.NoError(t, err)
	_, err = ex.Get(ctx, ideaID, false)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrIntegrity), "applies_when tamper must fail integrity")
	refreshHashes(t, st, docID)

	// Restore and tamper the doc hash.

	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET content_hash=? WHERE id=?`, strings.Repeat("d", 64), docID)
	require.NoError(t, err)
	_, err = ex.Get(ctx, docID, false)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrIntegrity))

	// Flattened doc columns must match the DocJSON snapshot.
	refreshHashes(t, st, docID)
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET title=? WHERE id=?`, "tampered title", docID)
	require.NoError(t, err)
	_, err = ex.Get(ctx, docID, false)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrIntegrity), "flattened doc title tamper must fail integrity")
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET title=? WHERE id=?`,
		"Path traversal in archive extraction CVE-2025-8001", docID)
	require.NoError(t, err)
	refreshHashes(t, st, docID)

	// Non-ready documents are not found (never served partially).
	refreshHashes(t, st, docID)
	require.NoError(t, st.UpdateDistillDocState(ctx, domain.DistillDoc{
		ID: docID, CVEID: "CVE-2025-8001", Status: domain.DistillStatusRunning,
		Version: 1, Trust: domain.KnowledgeTrustDerived,
	}))
	_, err = ex.Get(ctx, docID, false)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrNotFound))
	_, err = ex.Get(ctx, ideaID, false)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrNotFound))
}

func TestAttackKBExecuteValidatesAndSurvivesNastyArgs(t *testing.T) {
	st, ctx := newAttackStore(t)
	ex := New(st)
	for _, args := range []string{
		`{}`,
		`{"query":""}`,
		`{"query":"x","limit":99}`,
		`{"query":"x","unknown":1}`,
		`{"cve_id":"not-a-cve"}`,
		`null`,
		`[]`,
		`{"query":"x"} trailing`,
	} {
		_, err := ex.Execute(ctx, Request{ToolName: ToolKnowledgeAttackSearch, Args: json.RawMessage(args)})
		require.Error(t, err, args)
		require.True(t, errors.Is(err, ErrInvalid), args)
	}
	_, err := ex.Execute(ctx, Request{ToolName: ToolKnowledgeAttackGet, Args: json.RawMessage(`{"id":"idea_12345678"}`)})
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrNotFound))

	var nilExec *Default
	_, err = nilExec.Execute(ctx, Request{ToolName: ToolKnowledgeAttackSearch, Args: json.RawMessage(`{"query":"x"}`)})
	require.True(t, errors.Is(err, ErrUnavailable))

	out, err := ex.Execute(ctx, Request{ToolName: ToolKnowledgeAttackSearch, Args: json.RawMessage(`{"query":"no-such-corpus-term"}`)})
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(out.Output)))
	require.Contains(t, out.Output, `"items":[]`)
}

func TestAttackKBGetEmptyCitationsEncodeArrays(t *testing.T) {
	st, ctx := newAttackStore(t)
	ex := New(st)
	docID, ideaIDs := publishCorpus(t, st, "CVE-2025-8101", "d1-8101x", corpusOptions{
		noCitations: true, confidence: 0.7,
	})
	idea, err := ex.Get(ctx, ideaIDs[0], false)
	require.NoError(t, err)
	require.NotNil(t, idea.Citations)
	require.Empty(t, idea.Citations)
	require.NotNil(t, idea.Ideas)

	doc, err := ex.Get(ctx, docID, false)
	require.NoError(t, err)
	require.NotNil(t, doc.Citations)
	require.Empty(t, doc.Citations)
	require.NotNil(t, doc.Ideas)

	out, err := ex.Execute(ctx, Request{
		ToolName: ToolKnowledgeAttackGet,
		Args:     json.RawMessage(`{"id":"` + ideaIDs[0] + `"}`),
	})
	require.NoError(t, err)
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(out.Output), &raw))
	require.JSONEq(t, `[]`, string(raw["citations"]))
	require.JSONEq(t, `[]`, string(raw["ideas"]))

	out, err = ex.Execute(ctx, Request{
		ToolName: ToolKnowledgeAttackGet,
		Args:     json.RawMessage(`{"id":"` + docID + `"}`),
	})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(out.Output), &raw))
	require.JSONEq(t, `[]`, string(raw["citations"]))
}

func TestAttackKBAuditRoleScopedHashOnly(t *testing.T) {
	st, ctx := newAttackStore(t)
	_, ideaIDs := publishCorpus(t, st, "CVE-2025-7777", "audit", corpusOptions{ideaCount: 1, tool: "nuclei"})
	ex := New(st)

	runID := "run-audit"
	_, err := ex.Execute(ctx, Request{
		ToolName:     ToolKnowledgeAttackSearch,
		Args:         json.RawMessage(`{"query":"path traversal","cve_id":"CVE-2025-7777","limit":1}`),
		Role:         "planner",
		RunID:        runID,
		NodeID:       "node-audit",
		EngagementID: "eng-audit",
	})
	require.NoError(t, err)
	events, err := st.ListEvents(ctx, &runID, 0, 100)
	require.NoError(t, err)
	var searchEvent *domain.Event
	for i := range events {
		if events[i].Kind == "knowledge_attack_tool" {
			searchEvent = &events[i]
			break
		}
	}
	require.NotNil(t, searchEvent)
	require.Equal(t, "node-audit", searchEvent.NodeID)
	assertNotContainsRawQuery(t, searchEvent.PayloadJSON)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(searchEvent.PayloadJSON), &payload))
	require.Equal(t, ToolKnowledgeAttackSearch, payload["tool_name"])
	require.Equal(t, "planner", payload["role"])
	require.Equal(t, runID, payload["run_id"])
	require.Equal(t, "node-audit", payload["node_id"])
	require.Equal(t, "eng-audit", payload["engagement_id"])
	require.Equal(t, "ok", payload["status"])
	require.EqualValues(t, 1, payload["result_count"])
	require.NotEmpty(t, payload["args_sha256"])
	require.NotEmpty(t, payload["query_sha256"])
	require.NotEqual(t, "path traversal", payload["query_sha256"])
	filters, ok := payload["filters"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "CVE-2025-7777", filters["cve_id"])
	require.NotNil(t, payload["duration_ms"])

	runID = ""
	_, err = ex.Execute(ctx, Request{
		ToolName:     ToolKnowledgeAttackGet,
		Args:         json.RawMessage(`{"id":"` + ideaIDs[0] + `"}`),
		Role:         "supervisor",
		EngagementID: "eng-audit",
		ThreadID:     "thread-audit",
	})
	require.NoError(t, err)
	events, err = st.ListEvents(ctx, nil, 0, 200)
	require.NoError(t, err)
	var supervisorEvent *domain.Event
	for i := range events {
		var p map[string]any
		if events[i].Kind != "knowledge_attack_tool" || json.Unmarshal([]byte(events[i].PayloadJSON), &p) != nil {
			continue
		}
		if p["role"] == "supervisor" {
			supervisorEvent = &events[i]
			break
		}
	}
	require.NotNil(t, supervisorEvent)
	require.Nil(t, supervisorEvent.RunID)
	require.NoError(t, json.Unmarshal([]byte(supervisorEvent.PayloadJSON), &payload))
	require.Equal(t, "supervisor", payload["role"])
	require.Equal(t, "eng-audit", payload["engagement_id"])
	require.Equal(t, "thread-audit", payload["thread_id"])
	require.EqualValues(t, 1, payload["result_count"])
	require.NotEmpty(t, payload["args_sha256"])
}

func assertNotContainsRawQuery(t *testing.T, payload string) {
	t.Helper()
	require.NotContains(t, payload, "path traversal")
	require.NotContains(t, payload, `"query":`)
}
