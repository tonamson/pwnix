package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func seedStoreTTP(t *testing.T, st *Store, mutate func(*domain.KB_TTP)) domain.KB_TTP {
	t.Helper()
	tTP := domain.KB_TTP{
		TechniqueID:       "T1046",
		Tactic:            "discovery",
		Platform:          "linux",
		Name:              "Network Service Discovery",
		Description:       "zzuniquettptoken enumerate exposed services in the authorized lab.",
		DetectionRefsJSON: `["sigma-network-scan"]`,
		PlaybookIDsJSON:   `["store-test-playbook"]`,
		Source:            "unit-fixture",
		SourceURL:         "https://example.invalid/attack/T1046",
		SourceVersion:     "1",
		License:           "CC-BY-4.0",
		LicenseNote:       "ATT&CK reference content.",
		Trust:             domain.PlaybookTrustUntrusted,
		ProvenanceJSON:    `{"source":"unit-fixture"}`,
	}
	if mutate != nil {
		mutate(&tTP)
	}
	saved, err := st.UpsertTTP(context.Background(), tTP)
	require.NoError(t, err)
	return *saved
}

func seedStoreDetectionRule(t *testing.T, st *Store, mutate func(*domain.DetectionRule)) domain.DetectionRule {
	t.Helper()
	rule := domain.DetectionRule{
		TechniqueID:    "T1046",
		Source:         "sigma",
		Name:           "Service Scan Detection",
		Description:    "zzuniquedetectiontoken detects network service scans.",
		Content:        "title: Service Scan Detection\nstatus: experimental\ndetection:\n  selection:\n    EventID: 5156\n",
		SourceURL:      "https://example.invalid/sigma/scan",
		SourceVersion:  "1",
		License:        "Apache-2.0",
		LicenseNote:    "Detection reference content.",
		Trust:          domain.PlaybookTrustUntrusted,
		ProvenanceJSON: `{"source":"unit-fixture"}`,
	}
	if mutate != nil {
		mutate(&rule)
	}
	saved, err := st.UpsertDetectionRule(context.Background(), rule)
	require.NoError(t, err)
	return *saved
}

func seedStorePlaybook(t *testing.T, st *Store, id, name, version, profile, description string) domain.Playbook {
	t.Helper()
	saved, err := st.UpsertPlaybook(context.Background(), domain.Playbook{
		ID:             id,
		Name:           name,
		Version:        version,
		Profile:        domain.PlaybookProfile(profile),
		Description:    description,
		SpecJSON:       `{"name":"` + name + `"}`,
		License:        "Apache-2.0",
		LicenseNote:    "Test playbook.",
		Trust:          domain.PlaybookTrustDerived,
		ProvenanceJSON: `{"source":"unit-fixture"}`,
		ContentHash:    strings.Repeat("a", 64),
		Enabled:        true,
	})
	require.NoError(t, err)
	return saved
}

func TestSanitizedFTSQueryNeverBreaksAndBoundsResults(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedStoreTTP(t, st, nil)
	seedStoreDetectionRule(t, st, nil)
	seedStorePlaybook(t, st, "pb-store-test", "store-test-playbook", "1", "apt", "zzuniqueplaybook token")

	require.Equal(t, "", sanitizeFTSQuery("AND"))
	require.Equal(t, "", sanitizeFTSQuery(`"`))
	require.Equal(t, "", sanitizeFTSQuery("*"))
	require.Equal(t, `"foo" "bar"`, sanitizeFTSQuery(`foo"bar`))
	require.Equal(t, `"3"`, sanitizeFTSQuery("NEAR/3"))
	require.Equal(t, `"foo"`, sanitizeFTSQuery("-foo"))
	require.Equal(t, `"foo"*`, buildKBFTSQuery("foo*"), "M4 prefix behavior is preserved")
	require.Equal(t, `"`+strings.Repeat("é", 64)+`"*`,
		buildKBFTSQuery(strings.Repeat("é", 70)+"*"))

	hostile := []string{
		`"`, `'`, `(`, `)`, "unbalanced )(", `NEAR/3`, `NEAR(foo, 3)`, `*`, `**`,
		`-foo`, `+foo`, `^foo`, `foo:bar`, `AND`, `OR`, `NOT`, `and or not`,
		"\x00\x01\x07", "sql \" ( injection", strings.Repeat("a", 5000),
		"é ü 中文", strings.Repeat("*", 64), "CVE-2026-1234", "T1046", "",
	}
	for _, q := range hostile {
		ttps, err := st.SearchTTPs(ctx, q, 5)
		require.NoError(t, err, "SearchTTPs(%q)", q)
		require.LessOrEqual(t, len(ttps), 5)
		rules, err := st.SearchDetectionRules(ctx, q, 5)
		require.NoError(t, err, "SearchDetectionRules(%q)", q)
		require.LessOrEqual(t, len(rules), 5)
		books, err := st.SearchPlaybooks(ctx, q, 5)
		require.NoError(t, err, "SearchPlaybooks(%q)", q)
		require.LessOrEqual(t, len(books), 5)
	}

	ttps, err := st.SearchTTPs(ctx, "zzuniquettptoken", 10)
	require.NoError(t, err)
	require.Len(t, ttps, 1)
	require.Equal(t, "T1046", ttps[0].TechniqueID)
	require.LessOrEqual(t, len(ttps[0].Description), kbSnippetMaxBytes)

	rules, err := st.SearchDetectionRules(ctx, "zzuniquedetectiontoken", 10)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Contains(t, rules[0].Content, "selection")

	books, err := st.SearchPlaybooks(ctx, "zzuniqueplaybook", 10)
	require.NoError(t, err)
	require.Len(t, books, 1)
	require.Empty(t, books[0].SpecJSON, "search results stay compact")

	// Syntax-only and empty queries use the bounded match-all fallback.
	for _, q := range []string{"AND", "*", "\x00", ""} {
		ttps, err := st.SearchTTPs(ctx, q, 1)
		require.NoError(t, err)
		require.Len(t, ttps, 1, "bounded match-all fallback for %q", q)
	}
}

func TestSanitizedFTSQueryCapsTermsAndLength(t *testing.T) {
	terms := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		terms = append(terms, "term")
	}
	q := sanitizeFTSQuery(strings.Join(terms, " "))
	require.Equal(t, ftsMaxTerms, strings.Count(q, `"term"`))
	long := sanitizeFTSQuery(strings.Repeat("word ", 100))
	require.Equal(t, ftsMaxTerms, strings.Count(long, `"word"`))
	truncated := sanitizeFTSQuery(strings.Repeat("a", 300))
	require.Equal(t, `"`+strings.Repeat("a", ftsMaxTermRunes)+`"`, truncated)
}

func TestKBTTPUpsertTrustProtectionAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	saved := seedStoreTTP(t, st, nil)
	require.NotEmpty(t, saved.ID)
	require.Len(t, saved.ContentHash, 64)
	require.Equal(t, domain.PlaybookTrustUntrusted, saved.Trust)
	require.WithinDuration(t, now, saved.CreatedAt, time.Second)

	firstID := saved.ID
	firstCreated := saved.CreatedAt
	updated := saved
	updated.Description = "updated description token"
	saved2, err := st.UpsertTTP(ctx, updated)
	require.NoError(t, err)
	require.Equal(t, firstID, saved2.ID, "id is preserved on update")
	require.WithinDuration(t, firstCreated, saved2.CreatedAt, time.Second)

	// Explicitly store a verified row, then a lower-trust pack must not win.
	storedVerified, err := st.UpsertTTPForce(ctx, domain.KB_TTP{
		TechniqueID: "T1046", Tactic: "discovery", Platform: "linux",
		Name: "Verified TTP", Description: "verified content", Trust: domain.PlaybookTrustVerified,
	}, true)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustVerified, storedVerified.Trust)

	lower := *storedVerified
	lower.Trust = domain.PlaybookTrustUntrusted
	lower.Description = "lower trust replacement"
	_, err = st.UpsertTTP(ctx, lower)
	require.ErrorIs(t, err, ErrTrustProtected)
	require.ErrorIs(t, err, ErrConflict)
	current, err := st.GetTTP(ctx, storedVerified.ID)
	require.NoError(t, err)
	require.Equal(t, "verified content", current.Description)

	forced, err := st.UpsertTTPForce(ctx, lower, true)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustUntrusted, forced.Trust)
	require.Equal(t, "lower trust replacement", forced.Description)
}

func TestDetectionRuleUpsertTrustListAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	saved := seedStoreDetectionRule(t, st, nil)
	require.NotEmpty(t, saved.ID)
	require.Len(t, saved.ContentHash, 64)

	saved.Description = "updated detection description"
	updated, err := st.UpsertDetectionRule(ctx, saved)
	require.NoError(t, err)
	require.Equal(t, saved.ID, updated.ID)

	verified, err := st.UpsertDetectionRuleForce(ctx, domain.DetectionRule{
		TechniqueID: "T1046", Source: "sigma", Name: "Service Scan Detection",
		Description: "verified rule", Content: "verified content", Trust: domain.PlaybookTrustVerified,
	}, true)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustVerified, verified.Trust)

	lower := *verified
	lower.Trust = domain.PlaybookTrustUntrusted
	lower.Content = "lower trust content"
	_, err = st.UpsertDetectionRule(ctx, lower)
	require.ErrorIs(t, err, ErrTrustProtected)
	current, err := st.GetDetectionRule(ctx, "T1046", "sigma", "Service Scan Detection")
	require.NoError(t, err)
	require.Equal(t, "verified content", current.Content)

	list, err := st.ListDetectionRulesByTechnique(ctx, "t1046")
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestKBJSONNullFieldsNormalized(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	saved, err := st.UpsertTTP(ctx, domain.KB_TTP{
		TechniqueID:       "T1046",
		Tactic:            "discovery",
		Platform:          "linux",
		Name:              "Minimal TTP",
		DetectionRefsJSON: "null",
		PlaybookIDsJSON:   " null ",
		ProvenanceJSON:    "null",
		Trust:             domain.PlaybookTrustUntrusted,
	})
	require.NoError(t, err)
	require.Equal(t, "[]", saved.DetectionRefsJSON)
	require.Equal(t, "[]", saved.PlaybookIDsJSON)
	require.Equal(t, "{}", saved.ProvenanceJSON)
	require.Len(t, saved.ContentHash, 64)

	book, err := st.UpsertPlaybook(ctx, domain.Playbook{
		ID: "pb-null-prov", Name: "null-prov-playbook", Version: "1",
		Profile: domain.PlaybookProfileAPT, Description: "null provenance",
		SpecJSON: `{"name":"null-prov-playbook"}`, License: "Apache-2.0",
		Trust: domain.PlaybookTrustDerived, ProvenanceJSON: "null",
		ContentHash: strings.Repeat("b", 64),
	})
	require.NoError(t, err)
	require.Equal(t, "{}", book.ProvenanceJSON)
}

func TestSearchPlaybooksProfileAppliedBeforeLimit(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for i := 0; i < 105; i++ {
		seedStorePlaybook(t, st, fmt.Sprintf("pb-web-%03d", i),
			fmt.Sprintf("web-%03d", i), "1", "web", "candidate cap playbook")
	}
	seedStorePlaybook(t, st, "pb-apt-late", "zzz-apt-late", "1", "apt", "late apt playbook")

	unfiltered, err := st.SearchPlaybooks(ctx, "", 100)
	require.NoError(t, err)
	require.Len(t, unfiltered, 100)
	for _, book := range unfiltered {
		require.Equal(t, domain.PlaybookProfileWeb, book.Profile)
	}

	filtered, err := st.SearchPlaybooksByProfile(ctx, "", "apt", 5)
	require.NoError(t, err)
	require.Len(t, filtered, 1)
	require.Equal(t, "zzz-apt-late", filtered[0].Name)

	filteredByQuery, err := st.SearchPlaybooksByProfile(ctx, "late", "apt", 5)
	require.NoError(t, err)
	require.Len(t, filteredByQuery, 1)
	require.Equal(t, "zzz-apt-late", filteredByQuery[0].Name)

	_, err = st.SearchPlaybooksByProfile(ctx, "", "bogus", 5)
	require.Error(t, err)
}

func TestKBTTPSearchAndFTSRebuild(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedStoreTTP(t, st, nil)
	seedStoreDetectionRule(t, st, nil)
	seedStorePlaybook(t, st, "pb-rebuild", "rebuild-playbook", "1", "web", "zzrebuildplaybook token")

	requireSearchCount := func(wantTTP, wantRule, wantBook int) {
		t.Helper()
		ttps, err := st.SearchTTPs(ctx, "zzuniquettptoken", 10)
		require.NoError(t, err)
		require.Len(t, ttps, wantTTP)
		rules, err := st.SearchDetectionRules(ctx, "zzuniquedetectiontoken", 10)
		require.NoError(t, err)
		require.Len(t, rules, wantRule)
		books, err := st.SearchPlaybooks(ctx, "zzrebuildplaybook", 10)
		require.NoError(t, err)
		require.Len(t, books, wantBook)
	}
	requireSearchCount(1, 1, 1)

	_, err := st.DB().ExecContext(ctx, `INSERT INTO kb_ttps_fts(kb_ttps_fts) VALUES('delete-all')`)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO kb_detection_rules_fts(kb_detection_rules_fts) VALUES('delete-all')`)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO kb_playbooks_fts(kb_playbooks_fts) VALUES('delete-all')`)
	require.NoError(t, err)
	requireSearchCount(0, 0, 0)

	for i := 0; i < 3; i++ {
		require.NoError(t, st.RebuildKBTTPSFTS(ctx))
		require.NoError(t, st.RebuildKBDetectionRulesFTS(ctx))
		require.NoError(t, st.RebuildKBPlaybooksFTS(ctx))
		requireSearchCount(1, 1, 1)
	}

	assertFTSNoDuplicates := func(baseTable, ftsTable string) {
		t.Helper()
		var base, fts int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+baseTable).Scan(&base))
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+ftsTable).Scan(&fts))
		require.Equal(t, base, fts, "%s base/fts row counts", ftsTable)
		var duplicates int
		require.NoError(t, st.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM (SELECT rowid FROM `+ftsTable+` GROUP BY rowid HAVING COUNT(*) > 1)`).Scan(&duplicates))
		require.Zero(t, duplicates, "%s duplicate rowids", ftsTable)
	}
	assertFTSNoDuplicates("kb_ttps", "kb_ttps_fts")
	assertFTSNoDuplicates("kb_detection_rules", "kb_detection_rules_fts")
	assertFTSNoDuplicates("playbooks", "kb_playbooks_fts")

	// Post-rebuild updates/deletes stay synchronized with the FTS index.
	updated, err := st.GetTTPByTechniquePlatform(ctx, "T1046", "linux")
	require.NoError(t, err)
	updated.Description = "zzupdatedttptoken after rebuild"
	_, err = st.UpsertTTP(ctx, *updated)
	require.NoError(t, err)
	oldHits, err := st.SearchTTPs(ctx, "zzuniquettptoken", 10)
	require.NoError(t, err)
	require.Empty(t, oldHits)
	newHits, err := st.SearchTTPs(ctx, "zzupdatedttptoken", 10)
	require.NoError(t, err)
	require.Len(t, newHits, 1)

	_, err = st.DB().ExecContext(ctx, `DELETE FROM kb_ttps WHERE technique_id='T1046' AND platform='linux'`)
	require.NoError(t, err)
	deletedHits, err := st.SearchTTPs(ctx, "zzupdatedttptoken", 10)
	require.NoError(t, err)
	require.Empty(t, deletedHits)
	require.NoError(t, st.RebuildKBTTPSFTS(ctx))
	deletedHits, err = st.SearchTTPs(ctx, "zzupdatedttptoken", 10)
	require.NoError(t, err)
	require.Empty(t, deletedHits)
	assertFTSNoDuplicates("kb_ttps", "kb_ttps_fts")
}

func TestListPlaybookKBProfileAndLimit(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedStorePlaybook(t, st, "pb-apt", "apt-list-playbook", "1", "apt", "apt list playbook")
	seedStorePlaybook(t, st, "pb-web", "web-list-playbook", "1", "web", "web list playbook")

	all, err := st.ListPlaybookKB(ctx, "", 100)
	require.NoError(t, err)
	require.Len(t, all, 2)

	apt, err := st.ListPlaybookKB(ctx, "apt", 1)
	require.NoError(t, err)
	require.Len(t, apt, 1)
	require.Equal(t, "apt-list-playbook", apt[0].Name)

	_, err = st.ListPlaybookKB(ctx, "bogus", 10)
	require.Error(t, err)

	limited, err := st.ListPlaybookKB(ctx, "", -1)
	require.NoError(t, err)
	require.Len(t, limited, 2)
}
