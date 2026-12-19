package attackkb

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

// TestAttackKBSecurityNastyFTSBoundsAndCitations exercises hostile FTS input
// and stored corpus text against the production Searcher/Executor without a
// live database shortcut: every query must either return bounded JSON or a
// typed error, never a SQL error, unbounded output or a raw secret.
func TestAttackKBSecurityNastyFTSBoundsAndCitations(t *testing.T) {
	st, ctx := newAttackStore(t)
	ex := New(st, WithMaxOutputBytes(2048), WithExtraSecrets("tool-extra-secret"))

	// A broad corpus forces output truncation at the configured cap.
	for i := 0; i < 6; i++ {
		publishCorpus(t, st, fmt.Sprintf("CVE-2025-75%02d", 10+i), fmt.Sprintf("nasty-%02d", i), corpusOptions{
			title: "Path traversal archive extraction candidate " + fmt.Sprint(i),
			big:   true,
		})
	}
	docID, ideaIDs := publishCorpus(t, st, "CVE-2025-7599", "nasty-marker", corpusOptions{
		title: "Path traversal marker candidate",
	})
	nastyTitle := "Nasty \"quote\" * NEAR/2 OR '; DROP TABLE cve_attack_ideas; -- \u202e\u200b traversal"
	nastyHypothesis := "OR 1=1 NEAR/5 \u202a\u200f traversal payload"
	_, err := st.DB().Exec(`UPDATE cve_attack_ideas SET title=?, attack_hypothesis=?, applies_when_text=?
		WHERE id=?`, nastyTitle, nastyHypothesis, `["archive extraction"]`, ideaIDs[0])
	require.NoError(t, err)
	refreshHashes(t, st, docID)

	queries := []string{
		`"`,
		`*`,
		`NEAR/`,
		`NEAR/2`,
		`OR`,
		`AND`,
		`NOT`,
		`(`,
		`)`,
		`^`,
		`-`,
		`+`,
		`:`,
		`\`,
		`' OR 1=1 --`,
		`" OR "1"`,
		`CVE-2025-7599" OR "1`,
		"traversal\x00NEAR/2",
		"traversal\u202e\u200b",
		"traversal\u0007\u001b",
		strings.Repeat("A", 100000),
		strings.Repeat("traversal ", 40),
		"café ünïcode 日本語 NEAR/2 OR",
	}
	for idx, query := range queries {
		t.Run(fmt.Sprintf("query_%d", idx), func(t *testing.T) {
			res, err := ex.Search(ctx, SearchQuery{Query: query, Limit: 20})
			require.NoError(t, err, "query must not produce a SQL/FTS error")
			require.LessOrEqual(t, len(res.Items), MaxItems)
			for _, item := range res.Items {
				require.NotEmpty(t, item.ID)
				require.NotContains(t, item.Title, "\x00")
			}
		})
	}

	// Tool-level queries are validated and output-capped as JSON.
	for _, args := range []string{
		`{"query":"\" OR 1=1 --","limit":20}`,
		`{"query":"NEAR/2 OR *","limit":20}`,
		`{"query":"traversal","limit":20}`,
		`{"query":"` + strings.Repeat("A", 500) + `","target_context":"archive"}`,
	} {
		res, err := ex.Execute(ctx, Request{ToolName: ToolKnowledgeAttackSearch, Args: json.RawMessage(args)})
		require.NoError(t, err)
		require.LessOrEqual(t, len(res.Output), 2048, "output must respect MaxOutputBytes")
		require.True(t, json.Valid([]byte(res.Output)), res.Output)
		var body struct {
			Items     []json.RawMessage `json:"items"`
			Limit     int               `json:"limit"`
			Offset    int               `json:"offset"`
			Truncated bool              `json:"truncated"`
			NoSecrets bool              `json:"no_secrets"`
			Untrusted bool              `json:"untrusted"`
		}
		require.NoError(t, json.Unmarshal([]byte(res.Output), &body))
		require.LessOrEqual(t, len(body.Items), MaxItems)
		require.LessOrEqual(t, body.Limit, MaxItems)
		require.GreaterOrEqual(t, body.Offset, 0)
		require.True(t, body.NoSecrets)
		require.True(t, body.Untrusted)
	}

	// Search caps are enforced at the Searcher boundary as well.
	res, err := ex.Search(ctx, SearchQuery{Query: "traversal", Limit: 9999, Offset: -100})
	require.NoError(t, err)
	require.Equal(t, MaxItems, res.Limit)
	require.Zero(t, res.Offset)
	res, err = ex.Search(ctx, SearchQuery{Query: "traversal", Limit: 1, Offset: MaxOffset + 100})
	require.NoError(t, err)
	require.Equal(t, MaxOffset, res.Offset)

	// Stored citations may carry operator-shaped secrets from source URLs;
	// serving them must redact the secret values and keep JSON valid.
	citationURL := "https://example.test/advisory?token=sk-live-citation-secret-123456"
	citationTitle := "Advisory Authorization: Bearer citation-bearer-secret"
	_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET citations_json=? WHERE id=?`,
		`[{"title":"`+citationTitle+`","url":"`+citationURL+`"}]`, ideaIDs[0])
	require.NoError(t, err)
	refreshHashes(t, st, docID)
	got, err := ex.Get(ctx, ideaIDs[0], false)
	require.NoError(t, err)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "sk-live-citation-secret")
	require.NotContains(t, string(raw), "citation-bearer-secret")
	require.True(t, json.Valid(raw))
	require.Len(t, got.Citations, 1)
	require.NotEmpty(t, got.Citations[0].URL, "citation provenance is preserved as a redacted value")
}

func TestAttackKBSecurityHashIntegrityCitationsAndVisibility(t *testing.T) {
	st, ctx := newAttackStore(t)
	ex := New(st)
	docID, ideaIDs := publishCorpus(t, st, "CVE-2025-7601", "integrity-7601", corpusOptions{
		title: "Path traversal integrity candidate",
	})

	// Server-side hash verification is required before any content is served.
	good, err := ex.Get(ctx, ideaIDs[0], true)
	require.NoError(t, err)
	require.NotNil(t, good.Doc)
	require.NotEmpty(t, good.ContentHash)
	require.True(t, good.NoSecrets)
	require.True(t, good.Untrusted)

	// Tamper with the stored citation without updating the hash: the idea must
	// fail closed as an integrity error and never echo the stored value.
	secretURL := "https://attacker.invalid/advisory?token=sk-live-integrity-secret-123456"
	_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET citations_json=? WHERE id=?`,
		`[{"title":"Tampered","url":"`+secretURL+`"}]`, ideaIDs[0])
	require.NoError(t, err)
	_, err = ex.Get(ctx, ideaIDs[0], false)
	require.ErrorIs(t, err, ErrIntegrity)
	require.NotContains(t, err.Error(), "sk-live-integrity-secret")
	_, err = ex.Get(ctx, docID, false)
	require.ErrorIs(t, err, ErrIntegrity, "an idea hash mismatch fails the owning document too")
	require.NotContains(t, err.Error(), "sk-live-integrity-secret")

	// Refresh the hash and verify the stored citation is served as redacted
	// data, not fabricated or silently dropped.
	refreshHashes(t, st, docID)
	got, err := ex.Get(ctx, ideaIDs[0], false)
	require.NoError(t, err)
	require.Len(t, got.Citations, 1)
	require.NotContains(t, got.Citations[0].URL, "sk-live-integrity-secret")

	// An FTS rebuild preserves hashes and citations (no external-content drift).
	_, err = st.DB().Exec(`INSERT INTO cve_attack_ideas_fts(cve_attack_ideas_fts) VALUES('rebuild')`)
	require.NoError(t, err)
	_, err = st.DB().Exec(`INSERT INTO cve_distill_docs_fts(cve_distill_docs_fts) VALUES('rebuild')`)
	require.NoError(t, err)
	afterRebuild, err := ex.Get(ctx, ideaIDs[0], false)
	require.NoError(t, err)
	require.Equal(t, got.ContentHash, afterRebuild.ContentHash)
	require.Equal(t, got.Citations, afterRebuild.Citations)

	// Non-ready docs are not visible through Search or Get.
	require.NoError(t, st.UpdateDistillDocState(ctx, domain.DistillDoc{
		ID: docID, CVEID: "CVE-2025-7601", Status: domain.DistillStatusNeedsReview,
		Version: 1, Trust: domain.KnowledgeTrustDerived,
	}))
	hidden, err := ex.Search(ctx, SearchQuery{Query: "integrity", Limit: 20})
	require.NoError(t, err)
	for _, item := range hidden.Items {
		require.NotEqual(t, docID, item.DocID)
	}
	_, err = ex.Get(ctx, ideaIDs[0], false)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = ex.Get(ctx, docID, false)
	require.ErrorIs(t, err, ErrNotFound)

	// Unknown and malformed corpus IDs fail closed without store access.
	for _, id := range []string{"", "idea_", "kdoc_", "idea_12345678' OR 1=1", "unknown_12345678", "kdoc_" + strings.Repeat("x", 200)} {
		_, err := ex.Get(ctx, id, true)
		require.Error(t, err, id)
		require.True(t, errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotFound), id)
	}

	// FTS rows for a non-ready doc may still exist, but search filters status
	// before the join; this guards against accidental status bypasses.
	require.Equal(t, int64(1), attackFTSRows(t, st, `SELECT COUNT(*) FROM cve_attack_ideas_fts WHERE cve_attack_ideas_fts MATCH ?`, `"probe"`))
}

func attackFTSRows(t *testing.T, st *store.Store, query string, args ...any) int64 {
	t.Helper()
	var count int64
	require.NoError(t, st.DB().QueryRow(query, args...).Scan(&count))
	return count
}
