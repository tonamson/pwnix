package kb

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func newKBTestEnv(t *testing.T, now time.Time) (*Service, *store.Store, *artifacts.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "kb.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	arts := &artifacts.Store{
		Records: st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     func() time.Time { return now },
	}
	svc := &Service{
		Store:     st,
		Artifacts: arts,
		Now:       func() time.Time { return now },
	}
	return svc, st, arts
}

func seedKBEntry(t *testing.T, st *store.Store, c domain.KBCVE) domain.KBCVE {
	t.Helper()
	ctx := context.Background()
	saved, err := st.UpsertKBCVE(ctx, c)
	require.NoError(t, err)
	return *saved
}

func seedKBProduct(t *testing.T, st *store.Store, p domain.KBProduct) domain.KBProduct {
	t.Helper()
	ctx := context.Background()
	saved, err := st.UpsertKBProduct(ctx, p)
	require.NoError(t, err)
	return saved
}

func seedKBSource(t *testing.T, st *store.Store, src domain.KBSource) domain.KBSource {
	t.Helper()
	ctx := context.Background()
	saved, err := st.UpsertKBSource(ctx, src)
	require.NoError(t, err)
	return saved
}

func seedKBWriteup(t *testing.T, st *store.Store, w domain.KBWriteup) domain.KBWriteup {
	t.Helper()
	ctx := context.Background()
	saved, err := st.UpsertKBWriteup(ctx, w)
	require.NoError(t, err)
	return saved
}

func seedKBPOC(t *testing.T, st *store.Store, p domain.KBPOC) domain.KBPOC {
	t.Helper()
	ctx := context.Background()
	saved, err := st.UpsertKBPOC(ctx, p)
	require.NoError(t, err)
	return saved
}

func TestKBSearchFiltersRankingPaginationAndCompact(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)
	recent := now.Add(-1 * time.Hour)

	longSummary := strings.Repeat("Apache command injection vulnerability detail. ", 40)
	a := seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2024-1001", Title: "Apache HTTP Server RCE", Summary: longSummary,
		Description: "A command injection vulnerability in Apache HTTP Server.", CVSSScore: 9.8,
		Severity: "critical", CISAKEV: true, EPSSScore: 0.9, PublishedAt: now.Add(-48 * time.Hour),
		UpdatedAt: now.Add(-2 * time.Hour), Status: domain.KBStatusReady, Confidence: 0.92,
		LastCheckedAt: recent, CreatedAt: now.Add(-48 * time.Hour), VulnClass: "rce",
		TagsJSON: `["rce","apache","command-injection","tag4","tag5","tag6","tag7","tag8"]`,
		HasPOC:   true, HasWriteup: true, SourcePrimary: "nvd",
		ReferencesJSON: `["https://example.invalid/advisory/CVE-2024-1001"]`,
	})
	seedKBProduct(t, st, domain.KBProduct{
		CVEID: a.CVEID, Vendor: "Apache", Product: "HTTP Server",
		VersionsJSON:   `["2.4.49","< 2.4.50"]`,
		CPEEntriesJSON: `["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]`,
		Source:         "nvd",
	})
	seedKBSource(t, st, domain.KBSource{
		ID: "src-nvd", CVEID: a.CVEID, Kind: "nvd", URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-1001",
		Title: "NVD entry", FetchedAt: recent, ArtifactID: "art-nvd", SHA256: "sha-nvd",
		LicenseNote: "public-domain",
	})
	seedKBSource(t, st, domain.KBSource{
		ID: "src-writeup", CVEID: a.CVEID, Kind: "writeup", URL: "https://example.invalid/writeup/CVE-2024-1001",
		Title: "Writeup", FetchedAt: recent, ArtifactID: "art-wr", SHA256: "sha-wr", LicenseNote: "CC-BY-4.0",
	})
	seedKBWriteup(t, st, domain.KBWriteup{
		CVEID: a.CVEID, Title: "Exploit writeup", Summary: "Steps to exploit", Language: "en",
		ExtractedStepsJSON: `["step one"]`, ArtifactID: "art-wr", SHA256: "sha-wr", CreatedAt: recent,
	})
	seedKBPOC(t, st, domain.KBPOC{
		CVEID: a.CVEID, RepoURL: "https://github.com/example/poc", FileURL: "https://example.invalid/poc.py",
		Language: "python", ArtifactID: "art-poc", SHA256: "sha-poc", LicenseNote: "MIT",
		Summary: "PoC", CreatedAt: recent,
	})

	seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2024-1002", Title: "nginx XSS", Summary: "nginx cross-site scripting issue",
		CVSSScore: 6.5, Severity: "medium", EPSSScore: 0.1, PublishedAt: now.Add(-72 * time.Hour),
		UpdatedAt: now.Add(-24 * time.Hour), Status: domain.KBStatusReady, Confidence: 0.8,
		LastCheckedAt: now.Add(-24 * time.Hour), VulnClass: "xss", TagsJSON: `["xss","nginx"]`,
		HasWriteup: true, SourcePrimary: "nvd",
	})
	bProduct := seedKBProduct(t, st, domain.KBProduct{
		CVEID: "CVE-2024-1002", Vendor: "F5", Product: "nginx",
		VersionsJSON: `["1.20.1"]`, CPEEntriesJSON: `["cpe:2.3:a:f5:nginx:1.20.1:*:*:*:*:*:*:*"]`,
	})
	_ = bProduct

	pending := seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2024-1003", Title: "Apache Tomcat issue", Summary: "Tomcat issue without PoC",
		CVSSScore: 7.5, Severity: "high", EPSSScore: 0.2, PublishedAt: now.Add(-96 * time.Hour),
		UpdatedAt: now.Add(-72 * time.Hour), Status: domain.KBStatusPending, Confidence: 0.6,
		LastCheckedAt: now.Add(-40 * 24 * time.Hour), VulnClass: "rce", TagsJSON: `["rce","tomcat"]`,
		SourcePrimary: "cve_list",
	})
	seedKBProduct(t, st, domain.KBProduct{
		CVEID: pending.CVEID, Vendor: "Apache", Product: "Tomcat",
		VersionsJSON: `["9.0.0"]`, CPEEntriesJSON: `["cpe:2.3:a:apache:tomcat:9.0.0:*:*:*:*:*:*:*"]`,
	})

	stale := seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2024-1004", Title: "Apache HTTP Server stale info", Summary: "Stale apache note",
		CVSSScore: 5.0, Severity: "medium", EPSSScore: 0.05, PublishedAt: now.Add(-30 * 24 * time.Hour),
		UpdatedAt: now.Add(-10 * 24 * time.Hour), Status: domain.KBStatusStale, Confidence: 0.5,
		LastCheckedAt: now.Add(-10 * 24 * time.Hour), VulnClass: "info", TagsJSON: `["apache"]`,
		SourcePrimary: "nvd",
	})
	seedKBProduct(t, st, domain.KBProduct{
		CVEID: stale.CVEID, Vendor: "Apache", Product: "HTTP Server",
		VersionsJSON: `["2.4.50"]`, CPEEntriesJSON: `["cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*"]`,
	})

	ctx := context.Background()

	t.Run("text query ranking, compact caps and freshness", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchQuery{Query: "command injection"})
		require.NoError(t, err)
		require.Equal(t, 1, res.Total)
		require.Len(t, res.Items, 1)
		hit := res.Items[0]
		require.Equal(t, "CVE-2024-1001", hit.CVEID)
		require.True(t, hit.KEV)
		require.InDelta(t, 0.9, hit.EPSS, 1e-9)
		require.Equal(t, domain.KBStatusReady, hit.Status)
		require.True(t, hit.HasPOC)
		require.True(t, hit.HasWriteup)
		require.Equal(t, "rce", hit.VulnClass)
		require.Contains(t, hit.Vendors, "Apache")
		require.NotEmpty(t, hit.Products)
		require.LessOrEqual(t, utf8.RuneCountInString(hit.Summary), maxSummaryRunes)
		require.True(t, strings.HasSuffix(hit.Summary, "…"))
		require.LessOrEqual(t, len(hit.Tags), maxCompactTags)
		require.NotEmpty(t, hit.Citations)
		require.LessOrEqual(t, len(hit.Citations), maxCompactCitations)
		require.Equal(t, "nvd", hit.Citations[0].Source)
		require.Contains(t, hit.Citations[0].URL, "CVE-2024-1001")
		require.Equal(t, "public-domain", hit.Citations[0].LicenseNote)
		require.Equal(t, domain.ArtifactUntrusted, hit.Citations[0].Trust)
		require.Equal(t, "art-nvd", hit.Citations[0].ArtifactID)
		require.False(t, hit.Stale)
		require.Contains(t, hit.FreshnessNote, "fresh")
		require.True(t, res.Untrusted)
		require.Equal(t, domain.ArtifactUntrusted, res.Trust)
		require.Equal(t, recent, res.LastCheckedAt)
		require.Contains(t, res.FreshnessNote, "fresh")
		require.Greater(t, hit.Score, 0.0)
	})

	t.Run("filters: vendor/product/kev/cvss/poc/cpe/vuln_class/until/status", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchQuery{Vendor: "apache", Sort: "recent"})
		require.NoError(t, err)
		require.Equal(t, 3, res.Total)
		require.Equal(t, []string{"CVE-2024-1001", "CVE-2024-1003", "CVE-2024-1004"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{Product: "http server"})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"CVE-2024-1001", "CVE-2024-1004"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{KEV: true})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-1001"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{CVSSMin: 7.0})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"CVE-2024-1001", "CVE-2024-1003"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{HasPOC: true})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-1001"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{HasWriteup: true})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"CVE-2024-1001", "CVE-2024-1002"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{VulnClass: "RCE"})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"CVE-2024-1001", "CVE-2024-1003"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{CPE: "cpe:2.3:a:apache:http_server", Sort: "recent"})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-1001", "CVE-2024-1004"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{CVEID: "cve-2024-1002"})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-1002"}, hitIDs(res.Items))

		until := now.Add(-24 * time.Hour)
		res, err = svc.Search(ctx, SearchQuery{Until: &until, Sort: "recent"})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"CVE-2024-1002", "CVE-2024-1003", "CVE-2024-1004"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{Status: domain.KBStatusStale})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-1004"}, hitIDs(res.Items))

		res, err = svc.Search(ctx, SearchQuery{SinceDays: 1})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"CVE-2024-1001", "CVE-2024-1002"}, hitIDs(res.Items))
	})

	t.Run("sorting and pagination are deterministic", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchQuery{Sort: "cvss", Limit: 2})
		require.NoError(t, err)
		require.Equal(t, 4, res.Total)
		require.Equal(t, 2, res.Limit)
		require.True(t, res.HasMore)
		require.Equal(t, []string{"CVE-2024-1001", "CVE-2024-1003"}, hitIDs(res.Items))

		page2, err := svc.Search(ctx, SearchQuery{Sort: "cvss", Limit: 2, Offset: 2})
		require.NoError(t, err)
		require.False(t, page2.HasMore)
		require.Equal(t, []string{"CVE-2024-1002", "CVE-2024-1004"}, hitIDs(page2.Items))

		recentRes, err := svc.Search(ctx, SearchQuery{Sort: "recent"})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1003", "CVE-2024-1004"}, hitIDs(recentRes.Items))

		clamped, err := svc.Search(ctx, SearchQuery{Limit: 100, Offset: -3})
		require.NoError(t, err)
		require.Equal(t, MaxSearchLimit, clamped.Limit)
		require.Equal(t, 0, clamped.Offset)
	})

	t.Run("stale/pending freshness notes", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchQuery{CVEID: "CVE-2024-1003"})
		require.NoError(t, err)
		require.Len(t, res.Items, 1)
		require.True(t, res.Items[0].Stale)
		require.Contains(t, res.Items[0].FreshnessNote, "pending")
		require.Contains(t, res.Items[0].FreshnessNote, "fallback")
		require.True(t, res.Stale)
		require.True(t, res.FallbackRecommended)

		res, err = svc.Search(ctx, SearchQuery{CVEID: "CVE-2024-1004"})
		require.NoError(t, err)
		require.Len(t, res.Items, 1)
		require.True(t, res.Items[0].Stale)
		require.Contains(t, res.Items[0].FreshnessNote, "stale")
	})

	t.Run("safe query escaping and validation errors", func(t *testing.T) {
		for _, q := range []string{`" OR "x" --`, `NEAR(apache)`, `***`, `apache<script>`} {
			_, err := svc.Search(ctx, SearchQuery{Query: q})
			require.NoError(t, err, q)
		}
		_, err := svc.Search(ctx, SearchQuery{Sort: "bogus"})
		require.ErrorIs(t, err, ErrInvalidArgument)
		_, err = svc.Search(ctx, SearchQuery{CVSSMin: 11})
		require.ErrorIs(t, err, ErrInvalidArgument)
		_, err = svc.Search(ctx, SearchQuery{Status: "bogus"})
		require.ErrorIs(t, err, ErrInvalidArgument)
	})

	t.Run("hit citations key is always explicit", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchQuery{CVEID: "CVE-2024-1002"})
		require.NoError(t, err)
		require.Len(t, res.Items, 1)
		encoded, err := json.Marshal(res.Items[0])
		require.NoError(t, err)
		require.Contains(t, string(encoded), `"citations":[]`)
	})

	t.Run("compact output stays bounded with many entries", func(t *testing.T) {
		for i := 0; i < 24; i++ {
			cveID := "CVE-2025-" + []string{"0001", "0002", "0003", "0004", "0005", "0006", "0007", "0008", "0009", "0010", "0011", "0012", "0013", "0014", "0015", "0016", "0017", "0018", "0019", "0020", "0021", "0022", "0023", "0024"}[i]
			seedKBEntry(t, st, domain.KBCVE{
				CVEID: cveID, Title: strings.Repeat("Long title ", 80),
				Summary:   strings.Repeat("Long summary text ", 200),
				CVSSScore: 8.1, Severity: "high", UpdatedAt: now.Add(-time.Duration(i+1) * time.Minute),
				Status: domain.KBStatusReady, LastCheckedAt: now.Add(-time.Hour),
				TagsJSON: `["t1","t2","t3","t4","t5","t6","t7","t8","t9","t10"]`,
				HasPOC:   true, HasWriteup: true,
			})
			seedKBProduct(t, st, domain.KBProduct{
				CVEID: cveID, Vendor: strings.Repeat("Vendor", 20), Product: strings.Repeat("Product", 20),
				VersionsJSON: `["1.0","2.0","3.0","4.0","5.0"]`,
			})
			seedKBSource(t, st, domain.KBSource{
				CVEID: cveID, Kind: "writeup", URL: "https://example.invalid/" + strings.Repeat("very-long-url-", 50),
				Title: strings.Repeat("source title ", 40), FetchedAt: now,
				ArtifactID: strings.Repeat("art-", 20), SHA256: strings.Repeat("a", 64),
				LicenseNote: strings.Repeat("license ", 30),
			})
		}
		res, err := svc.Search(ctx, SearchQuery{Sort: "recent"})
		require.NoError(t, err)
		require.Equal(t, 28, res.Total)
		require.Len(t, res.Items, MaxSearchLimit)
		encoded, err := json.Marshal(res)
		require.NoError(t, err)
		require.Less(t, len(encoded), 64*1024)
		for _, rawKey := range []string{"tags_json", "prerequisites_json", "exploitation_steps_json", "references_json", "versions_json", "cpe_entries_json", "extracted_steps_json", "content_hash"} {
			require.NotContains(t, string(encoded), `"`+rawKey+`"`)
		}
		require.LessOrEqual(t, utf8.RuneCountInString(res.Items[0].Title), maxTitleRunes)
	})
}

func hitIDs(items []Hit) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.CVEID
	}
	return out
}

func relatedIDs(items []RelatedItem) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.CVEID
	}
	return out
}

func TestKBGetFullEntryAndNotFound(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)
	checked := now.Add(-2 * time.Hour)
	cve := seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2024-5555", Title: "Widget RCE", Summary: "Widget RCE summary",
		Description: "A detailed widget description.", CVSSScore: 9.1, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Severity: "critical", CISAKEV: true, EPSSScore: 0.77, PublishedAt: now.Add(-48 * time.Hour),
		UpdatedAt: now.Add(-3 * time.Hour), Status: domain.KBStatusReady, Confidence: 0.88,
		LastCheckedAt: checked, CreatedAt: now.Add(-48 * time.Hour), VulnClass: "rce",
		TagsJSON: `["rce","widget"]`, PrerequisitesJSON: `["network access"]`,
		ExploitationStepsJSON: `["send payload"]`, POCSummary: "PoC summary", Detection: "look for trace",
		Remediation: "upgrade", ReferencesJSON: `["https://example.invalid/ref"]`,
		HasPOC: true, HasWriteup: true, SourcePrimary: "nvd", ContentHash: "hash-5555",
	})
	src := seedKBSource(t, st, domain.KBSource{
		CVEID: cve.CVEID, Kind: "writeup", URL: "https://example.invalid/writeup",
		Title: "Widget writeup", FetchedAt: checked, ArtifactID: "art-writeup", SHA256: "sha-writeup",
		LicenseNote: "CC-BY-4.0",
	})
	seedKBProduct(t, st, domain.KBProduct{
		CVEID: cve.CVEID, Vendor: "Acme", Product: "Widget", VersionsJSON: `["1.0","1.1"]`,
		CPEEntriesJSON: `["cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"]`, Source: "nvd",
	})
	seedKBWriteup(t, st, domain.KBWriteup{
		CVEID: cve.CVEID, SourceID: src.ID, Title: "Exploit steps", Summary: "Explains exploitation",
		Language: "en", ExtractedStepsJSON: `["step one","step two"]`, ArtifactID: "art-writeup",
		SHA256: "sha-writeup", CreatedAt: checked,
	})
	poc := seedKBPOC(t, st, domain.KBPOC{
		CVEID: cve.CVEID, SourceID: src.ID, RepoURL: "https://github.com/example/poc",
		FileURL: "https://example.invalid/exploit.py", Language: "python", ArtifactID: "art-poc",
		SHA256: "sha-poc", LicenseNote: "MIT", Summary: "PoC script", CreatedAt: checked,
	})

	entry, err := svc.Get(context.Background(), " cve-2024-5555 ")
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-5555", entry.CVEID)
	require.Equal(t, "Widget RCE", entry.Title)
	require.Equal(t, "Widget RCE summary", entry.Summary)
	require.Equal(t, "A detailed widget description.", entry.Description)
	require.True(t, entry.CISAKEV)
	require.True(t, entry.KEV)
	require.InDelta(t, 0.77, entry.EPSS, 1e-9)
	require.Equal(t, domain.KBStatusReady, entry.Status)
	require.Equal(t, "rce", entry.VulnClass)
	require.Equal(t, []string{"rce", "widget"}, entry.Tags)
	require.Equal(t, []string{"network access"}, entry.Prerequisites)
	require.Equal(t, []string{"send payload"}, entry.ExploitationSteps)
	require.Equal(t, []string{"https://example.invalid/ref"}, entry.References)
	require.True(t, entry.HasPOC)
	require.True(t, entry.HasWriteup)
	require.True(t, entry.Untrusted)
	require.Equal(t, domain.ArtifactUntrusted, entry.Trust)
	require.False(t, entry.Stale)
	require.Equal(t, checked, entry.LastCheckedAt)
	require.Contains(t, entry.FreshnessNote, "fresh")

	require.Len(t, entry.Products, 1)
	require.Equal(t, "Acme", entry.Products[0].Vendor)
	require.Equal(t, []string{"1.0", "1.1"}, entry.Products[0].Versions)
	require.NotEmpty(t, entry.Products[0].CPEs)

	require.Len(t, entry.Sources, 1)
	require.Equal(t, "https://example.invalid/writeup", entry.Sources[0].URL)
	require.Equal(t, "CC-BY-4.0", entry.Sources[0].LicenseNote)
	require.Equal(t, domain.ArtifactUntrusted, entry.Sources[0].Trust)
	require.Equal(t, "art-writeup", entry.Sources[0].ArtifactID)
	require.Equal(t, "sha-writeup", entry.Sources[0].SHA256)

	require.Len(t, entry.Writeups, 1)
	require.Equal(t, "Exploit steps", entry.Writeups[0].Title)
	require.Equal(t, "Explains exploitation", entry.Writeups[0].Summary)
	require.Equal(t, []string{"step one", "step two"}, entry.Writeups[0].ExtractedSteps)
	require.Equal(t, "CC-BY-4.0", entry.Writeups[0].LicenseNote)
	require.Equal(t, "https://example.invalid/writeup", entry.Writeups[0].SourceURL)
	require.NotNil(t, entry.Writeups[0].Citation)

	require.Len(t, entry.POCs, 1)
	require.Equal(t, poc.ID, entry.POCs[0].ID)
	require.Equal(t, "python", entry.POCs[0].Language)
	require.Equal(t, "MIT", entry.POCs[0].LicenseNote)
	require.Equal(t, "https://github.com/example/poc", entry.POCs[0].RepoURL)
	require.Equal(t, "art-poc", entry.POCs[0].ArtifactID)
	require.True(t, entry.POCs[0].Untrusted)
	require.True(t, entry.POCs[0].TextOnly)
	require.NotNil(t, entry.POCs[0].Citation)
	// PoC metadata must never include code; Get only returns metadata.
	encoded, err := json.Marshal(entry)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "code_text")
	for _, rawKey := range []string{"tags_json", "prerequisites_json", "exploitation_steps_json", "references_json", "content_hash"} {
		require.NotContains(t, string(encoded), `"`+rawKey+`"`)
	}
	require.Empty(t, entry.KBCVE.TagsJSON)
	require.Empty(t, entry.KBCVE.PrerequisitesJSON)
	require.Empty(t, entry.KBCVE.ExploitationStepsJSON)
	require.Empty(t, entry.KBCVE.ReferencesJSON)
	require.Empty(t, entry.KBCVE.ContentHash)
	require.Contains(t, string(encoded), "citations")
	require.Contains(t, string(encoded), "license_note")
	require.Contains(t, string(encoded), "artifact_id")

	require.GreaterOrEqual(t, len(entry.Citations), 3)
	urls := []string{}
	for _, cit := range entry.Citations {
		urls = append(urls, cit.URL)
	}
	require.Contains(t, urls, "https://example.invalid/writeup")
	require.Contains(t, urls, "https://example.invalid/ref")
	require.Contains(t, urls, "https://example.invalid/exploit.py")

	_, err = svc.Get(context.Background(), "CVE-2099-0001")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = svc.Get(context.Background(), "   ")
	require.ErrorIs(t, err, ErrInvalidArgument)
}

func TestKBPOCGetSanitizeCapNoExecutionAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, arts := newKBTestEnv(t, now)
	ctx := context.Background()
	cve := seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2024-6001", Title: "PoC test", Description: "poc", Status: domain.KBStatusReady,
		UpdatedAt: now, LastCheckedAt: now,
	})
	src := seedKBSource(t, st, domain.KBSource{
		CVEID: cve.CVEID, Kind: "poc_repo", URL: "https://example.invalid/repo",
		Title: "PoC repo", FetchedAt: now, LicenseNote: "MIT",
	})
	marker := filepath.Join(t.TempDir(), "kb-poc-executed")
	raw := []byte("#!/bin/sh\r\n" + "sh -c 'touch " + marker + "'\x00\x07\u202e\r\n" + "echo \"ok\"\tend\n" + "bad:\xff:utf8")
	art, err := arts.Put(ctx, "", "kb-poc", domain.ArtifactUntrusted, "text/plain; charset=utf-8", raw)
	require.NoError(t, err)
	seedKBPOC(t, st, domain.KBPOC{
		CVEID: cve.CVEID, SourceID: src.ID, RepoURL: "https://github.com/example/poc",
		FileURL: "https://raw.githubusercontent.com/example/poc/main/exploit.sh", Language: "bash",
		ArtifactID: art.ID, SHA256: art.SHA256, LicenseNote: "MIT", Summary: "PoC shell script", CreatedAt: now,
	})
	var pocID string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT id FROM kb_pocs WHERE cve_id=?`, cve.CVEID).Scan(&pocID))

	res, err := svc.POCGet(ctx, pocID)
	require.NoError(t, err)
	require.True(t, res.Untrusted)
	require.Equal(t, domain.ArtifactUntrusted, res.Trust)
	require.True(t, res.TextOnly)
	require.True(t, res.Sanitized)
	require.False(t, res.Executed)
	require.False(t, res.Truncated)
	require.Equal(t, pocID, res.Metadata.ID)
	require.Equal(t, cve.CVEID, res.Metadata.CVEID)
	require.Equal(t, "bash", res.Metadata.Language)
	require.Equal(t, "MIT", res.Metadata.LicenseNote)
	require.Equal(t, "https://github.com/example/poc", res.Metadata.RepoURL)
	require.Equal(t, "https://raw.githubusercontent.com/example/poc/main/exploit.sh", res.Metadata.FileURL)
	require.Equal(t, art.ID, res.Metadata.ArtifactID)
	require.Equal(t, art.SHA256, res.Metadata.SHA256)
	require.Equal(t, "https://raw.githubusercontent.com/example/poc/main/exploit.sh", res.Citation.URL)
	require.Equal(t, domain.ArtifactUntrusted, res.Citation.Trust)
	require.Equal(t, "MIT", res.Citation.LicenseNote)
	require.Equal(t, art.ID, res.Citation.ArtifactID)
	require.NotContains(t, res.CodeText, "\x00")
	require.NotContains(t, res.CodeText, "\x07")
	require.NotContains(t, res.CodeText, "\u202e")
	require.NotContains(t, res.CodeText, "\r")
	require.Contains(t, res.CodeText, "\n")
	require.Contains(t, res.CodeText, "\t")
	require.Contains(t, res.CodeText, "echo \"ok\"")
	require.True(t, utf8.ValidString(res.CodeText))
	require.Contains(t, res.CodeText, "\uFFFD")
	// Text-only: the returned code is never executed by POCGet.
	_, statErr := os.Stat(marker)
	require.True(t, os.IsNotExist(statErr), "kb_poc_get must never execute PoC code")

	t.Run("size cap and truncated flag with rune safety", func(t *testing.T) {
		big := bytes.Repeat([]byte("A"), MaxPOCBytes-1)
		big = append(big, []byte("ééé trailing")...)
		art2, perr := arts.Put(ctx, "", "kb-poc-big", domain.ArtifactUntrusted, "text/plain", big)
		require.NoError(t, perr)
		p2 := seedKBPOC(t, st, domain.KBPOC{
			CVEID: cve.CVEID, Language: "text", ArtifactID: art2.ID, SHA256: art2.SHA256,
			RepoURL: "https://example.invalid/big", LicenseNote: "MIT", CreatedAt: now,
		})
		res2, gerr := svc.POCGet(ctx, p2.ID)
		require.NoError(t, gerr)
		require.True(t, res2.Truncated)
		require.LessOrEqual(t, len(res2.CodeText), MaxPOCBytes)
		require.Equal(t, len(res2.CodeText), res2.ReturnedBytes)
		require.Equal(t, int(art2.Size), res2.Size)
		require.True(t, utf8.ValidString(res2.CodeText))
		require.GreaterOrEqual(t, len(res2.CodeText), MaxPOCBytes-4)
		require.LessOrEqual(t, len(res2.CodeText), MaxPOCBytes)

		// Configurable small cap must also cut on a rune boundary.
		small := &Service{Store: st, Artifacts: arts, Now: func() time.Time { return now }, POCMaxBytes: 5}
		art3, perr := arts.Put(ctx, "", "kb-poc-small", domain.ArtifactUntrusted, "text/plain", []byte("ééééé"))
		require.NoError(t, perr)
		p3 := seedKBPOC(t, st, domain.KBPOC{CVEID: cve.CVEID, ArtifactID: art3.ID, Language: "text", CreatedAt: now})
		res3, gerr := small.POCGet(ctx, p3.ID)
		require.NoError(t, gerr)
		require.True(t, res3.Truncated)
		require.LessOrEqual(t, len(res3.CodeText), 5)
		require.True(t, utf8.ValidString(res3.CodeText))
		require.Equal(t, "éé", res3.CodeText)
	})

	t.Run("missing poc and missing artifact errors", func(t *testing.T) {
		_, err := svc.POCGet(ctx, "missing-poc")
		require.ErrorIs(t, err, ErrPOCNotFound)
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = svc.POCGet(ctx, "  ")
		require.ErrorIs(t, err, ErrInvalidArgument)

		p := seedKBPOC(t, st, domain.KBPOC{
			CVEID: cve.CVEID, Language: "text", ArtifactID: "does-not-exist", CreatedAt: now,
		})
		_, err = svc.POCGet(ctx, p.ID)
		require.ErrorIs(t, err, ErrArtifactMissing)
		require.ErrorIs(t, err, store.ErrNotFound)

		noArts := &Service{Store: st, Now: func() time.Time { return now }}
		_, err = noArts.POCGet(ctx, p.ID)
		require.ErrorIs(t, err, ErrArtifactMissing)
	})
}

func TestKBTechLookupVersionMatchingConfidenceAndFreshness(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)
	freshChecked := now.Add(-1 * time.Hour)
	oldChecked := now.Add(-60 * 24 * time.Hour)

	seed := func(cveID, product, vendor, versions, cpes, desc string, status domain.KBStatus, checked time.Time, kev bool, cvss float64, tags string) {
		c := seedKBEntry(t, st, domain.KBCVE{
			CVEID: cveID, Title: cveID + " title", Summary: cveID + " summary", Description: desc,
			CVSSScore: cvss, Severity: "high", CISAKEV: kev, EPSSScore: 0.4,
			PublishedAt: now.Add(-72 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
			Status: status, Confidence: 0.8, LastCheckedAt: checked, VulnClass: "rce",
			TagsJSON: tags, HasWriteup: true, SourcePrimary: "nvd",
		})
		if product != "" {
			seedKBProduct(t, st, domain.KBProduct{
				CVEID: c.CVEID, Vendor: vendor, Product: product, VersionsJSON: versions,
				CPEEntriesJSON: cpes, Source: "nvd",
			})
		}
		seedKBSource(t, st, domain.KBSource{
			CVEID: c.CVEID, Kind: "nvd", URL: "https://nvd.nist.gov/vuln/detail/" + c.CVEID,
			Title: "NVD " + c.CVEID, FetchedAt: checked, SHA256: "sha-" + cveID, LicenseNote: "public-domain",
		})
	}

	seed("CVE-2024-2001", "HTTP Server", "Apache", `[">=2.4.49 <2.4.50"]`,
		`["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]`,
		"A stack overflow in HTTP Server.", domain.KBStatusReady, freshChecked, true, 9.8, `["rce","apache"]`)
	seed("CVE-2024-2002", "HTTP Server", "Apache", `["2.4.*"]`,
		`["cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"]`,
		"Another HTTP Server flaw.", domain.KBStatusPending, freshChecked, false, 7.5, `["rce","apache"]`)
	seed("CVE-2024-2003", "OldApp", "Acme", `["1.0"]`, `[]`,
		"An old Acme flaw.", domain.KBStatusReady, oldChecked, false, 5.0, `["old"]`)
	seed("CVE-2024-2004", "BadApp", "Acme", `[">=1.0 <"]`, `[]`,
		"BadApp malformed range.", domain.KBStatusReady, freshChecked, false, 6.0, `["rce"]`)
	seed("CVE-2024-2005", "CpeOnly", "Acme", `[]`,
		`["cpe:2.3:a:acme:cpeonly:3.1:*:*:*:*:*:*:*"]`,
		"CpeOnly flaw.", domain.KBStatusReady, freshChecked, false, 6.5, `["cpe"]`)
	seed("CVE-2024-2006", "", "", "", "",
		"A vulnerability in the frobnicator component allows escape.", domain.KBStatusReady, freshChecked, false, 4.0, `["misc"]`)

	ctx := context.Background()

	t.Run("range match high confidence and stale/pending freshness", func(t *testing.T) {
		res, err := svc.TechLookup(ctx, []TechSpec{{Name: "Apache HTTP Server", Vendor: "Apache", Version: "2.4.49"}})
		require.NoError(t, err)
		require.True(t, res.Untrusted)
		require.Equal(t, domain.ArtifactUntrusted, res.Trust)
		require.NotEmpty(t, res.CandidateNote)
		require.Contains(t, strings.ToLower(res.CandidateNote), "candidate")
		require.Equal(t, freshChecked, res.LastCheckedAt)
		require.True(t, res.Stale)
		require.True(t, res.FallbackRecommended)
		require.Contains(t, res.FreshnessNote, "fallback")
		require.Contains(t, res.FreshnessNote, "last_checked_at")

		byID := map[string]TechMatch{}
		for _, c := range res.Candidates {
			byID[c.CVEID] = c
			require.False(t, c.Verified)
			require.Equal(t, "candidate", c.CandidateStatus)
			require.NotEmpty(t, c.Citations)
			require.Equal(t, "https://nvd.nist.gov/vuln/detail/"+c.CVEID, c.Citations[0].URL)
		}
		m1, ok := byID["CVE-2024-2001"]
		require.True(t, ok)
		require.Equal(t, "high", m1.Confidence)
		require.Contains(t, m1.MatchReason, "matches affected range")
		require.NotNil(t, m1.MatchedProduct)
		require.Equal(t, "Apache", m1.MatchedProduct.Vendor)
		require.Equal(t, "HTTP Server", m1.MatchedProduct.Product)
		require.Contains(t, m1.MatchedTech, "Apache HTTP Server")
		require.False(t, m1.Stale)
		require.Contains(t, m1.FreshnessNote, "fresh")

		m2, ok := byID["CVE-2024-2002"]
		require.True(t, ok)
		require.Equal(t, "high", m2.Confidence)
		require.True(t, m2.Stale)
		require.Contains(t, m2.FreshnessNote, "pending")
		require.Contains(t, m2.FreshnessNote, "fallback")
	})

	t.Run("wildcard and CPE matches", func(t *testing.T) {
		res, err := svc.TechLookup(ctx, []TechSpec{{Name: "apache http server", Version: "2.4.10"}})
		require.NoError(t, err)
		require.Len(t, res.Candidates, 1)
		require.Equal(t, "CVE-2024-2002", res.Candidates[0].CVEID)
		require.Equal(t, "high", res.Candidates[0].Confidence)
		require.Contains(t, res.Candidates[0].MatchReason, `"2.4.*"`)

		res, err = svc.TechLookup(ctx, []TechSpec{{Name: "cpeonly", Version: "3.1"}})
		require.NoError(t, err)
		require.Len(t, res.Candidates, 1)
		require.Equal(t, "CVE-2024-2005", res.Candidates[0].CVEID)
		require.Equal(t, "high", res.Candidates[0].Confidence)
		require.Contains(t, res.Candidates[0].MatchReason, "CPE version")
		require.NotNil(t, res.Candidates[0].MatchedProduct)
	})

	t.Run("no version medium, out-of-range none, malformed and description low", func(t *testing.T) {
		res, err := svc.TechLookup(ctx, []TechSpec{{Name: "Apache HTTP Server"}})
		require.NoError(t, err)
		require.NotEmpty(t, res.Candidates)
		for _, c := range res.Candidates {
			require.Equal(t, "medium", c.Confidence)
			require.Contains(t, c.MatchReason, "no version provided")
		}

		res, err = svc.TechLookup(ctx, []TechSpec{{Name: "Apache HTTP Server", Version: "3.0.0"}})
		require.NoError(t, err)
		require.Empty(t, res.Candidates)
		require.True(t, res.FallbackRecommended)
		require.Contains(t, res.FreshnessNote, "fallback")

		res, err = svc.TechLookup(ctx, []TechSpec{{Name: "Apache HTTP Server", Version: "not-a-version"}})
		require.NoError(t, err)
		require.NotEmpty(t, res.Candidates)
		for _, c := range res.Candidates {
			require.Equal(t, "low", c.Confidence)
			require.Contains(t, c.MatchReason, "could not be parsed")
		}

		res, err = svc.TechLookup(ctx, []TechSpec{{Name: "BadApp", Version: "1.5"}})
		require.NoError(t, err)
		require.Len(t, res.Candidates, 1)
		require.Equal(t, "low", res.Candidates[0].Confidence)
		require.Contains(t, res.Candidates[0].MatchReason, "malformed")

		res, err = svc.TechLookup(ctx, []TechSpec{{Name: "frobnicator", Version: "1.0"}})
		require.NoError(t, err)
		require.Len(t, res.Candidates, 1)
		require.Equal(t, "CVE-2024-2006", res.Candidates[0].CVEID)
		require.Equal(t, "low", res.Candidates[0].Confidence)
		require.Contains(t, res.Candidates[0].MatchReason, "description")
	})

	t.Run("old last_checked_at is stale and fresh entries are fresh", func(t *testing.T) {
		res, err := svc.TechLookup(ctx, []TechSpec{{Name: "OldApp", Version: "1.0"}})
		require.NoError(t, err)
		require.Len(t, res.Candidates, 1)
		require.True(t, res.Candidates[0].Stale)
		require.Contains(t, res.Candidates[0].FreshnessNote, "older than")
		require.Contains(t, res.Candidates[0].FreshnessNote, "fallback")
		require.Equal(t, oldChecked, res.LastCheckedAt)
	})

	t.Run("validation and empty technology warning", func(t *testing.T) {
		_, err := svc.TechLookup(ctx, nil)
		require.ErrorIs(t, err, ErrInvalidArgument)
		_, err = svc.TechLookup(ctx, []TechSpec{{Name: "x"}, {Name: "y"}, {Name: "z"}, {Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}, {Name: "e"}, {Name: "f"}, {Name: "g"}, {Name: "h"}, {Name: "i"}, {Name: "j"}, {Name: "k"}, {Name: "l"}, {Name: "m"}, {Name: "n"}, {Name: "o"}, {Name: "p"}, {Name: "q"}, {Name: "r"}})
		require.ErrorIs(t, err, ErrInvalidArgument)
		res, err := svc.TechLookup(ctx, []TechSpec{{Name: "  "}, {Name: "OldApp", Version: "1.0"}})
		require.NoError(t, err)
		require.Len(t, res.Candidates, 1)
		require.NotEmpty(t, res.Warnings)
	})
}

func TestKBRecentRelatedAndFreshnessThreshold(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)
	ctx := context.Background()
	mk := func(cveID, title, vendor, product, vulnClass, tags string, status domain.KBStatus, updated time.Time, checked time.Time, severity string, cvss float64, hasPOC, hasWriteup bool) domain.KBCVE {
		c := seedKBEntry(t, st, domain.KBCVE{
			CVEID: cveID, Title: title, Summary: title + " summary", CVSSScore: cvss,
			Severity: severity, UpdatedAt: updated, Status: status, Confidence: 0.8,
			LastCheckedAt: checked, VulnClass: vulnClass, TagsJSON: tags,
			HasPOC: hasPOC, HasWriteup: hasWriteup, SourcePrimary: "nvd",
		})
		if product != "" {
			seedKBProduct(t, st, domain.KBProduct{CVEID: cveID, Vendor: vendor, Product: product, VersionsJSON: `["1.0"]`})
		}
		seedKBSource(t, st, domain.KBSource{
			CVEID: cveID, Kind: "nvd", URL: "https://nvd.nist.gov/vuln/detail/" + cveID,
			Title: "NVD " + cveID, FetchedAt: checked, LicenseNote: "public-domain",
		})
		return c
	}

	mk("CVE-2024-3001", "Widget RCE", "Acme", "Widget", "rce", `["rce","web"]`, domain.KBStatusReady, now.Add(-1*time.Hour), now.Add(-1*time.Hour), "high", 8.8, true, false)
	r2 := mk("CVE-2024-3002", "Low issue", "Other", "OtherApp", "xss", `["xss"]`, domain.KBStatusReady, now.Add(-2*time.Hour), now.Add(-2*time.Hour), "low", 3.1, false, true)
	mk("CVE-2024-3003", "Pending issue", "Acme", "Widget", "info", `["misc"]`, domain.KBStatusPending, now.Add(-30*time.Minute), now.Add(-30*time.Minute), "medium", 5.0, false, false)
	mk("CVE-2024-3004", "Stale issue", "Acme", "Widget", "rce", `["rce"]`, domain.KBStatusStale, now.Add(-45*time.Minute), now.Add(-45*time.Minute), "high", 7.0, false, false)
	mk("CVE-2024-3005", "Old ready", "Acme", "Widget", "rce", `["rce"]`, domain.KBStatusReady, now.Add(-40*24*time.Hour), now.Add(-40*24*time.Hour), "high", 7.0, false, false)

	t.Run("recent default ready, filters, ordering, pagination", func(t *testing.T) {
		res, err := svc.Recent(ctx, RecentQuery{})
		require.NoError(t, err)
		require.Equal(t, 3, res.Total)
		require.Equal(t, []string{"CVE-2024-3001", "CVE-2024-3002", "CVE-2024-3005"}, hitIDs(res.Items))
		require.Equal(t, "ready", res.Status)
		require.True(t, res.Untrusted)
		require.Equal(t, domain.ArtifactUntrusted, res.Trust)
		require.NotEmpty(t, res.FreshnessNote)
		require.NotEmpty(t, res.LastCheckedAt)
		require.NotEmpty(t, res.Items[0].Citations)

		res, err = svc.Recent(ctx, RecentQuery{SinceDays: 7})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-3001", "CVE-2024-3002"}, hitIDs(res.Items))

		res, err = svc.Recent(ctx, RecentQuery{IncludeAllStatuses: true})
		require.NoError(t, err)
		require.Equal(t, 5, res.Total)
		require.Equal(t, []string{"CVE-2024-3003", "CVE-2024-3004", "CVE-2024-3001", "CVE-2024-3002", "CVE-2024-3005"}, hitIDs(res.Items))
		require.Equal(t, "all", res.Status)

		res, err = svc.Recent(ctx, RecentQuery{Severity: "high", HasPOC: true})
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2024-3001"}, hitIDs(res.Items))

		res, err = svc.Recent(ctx, RecentQuery{Product: "widget", HasWriteup: true})
		require.NoError(t, err)
		require.Equal(t, 0, res.Total)
		require.True(t, res.FallbackRecommended)

		page, err := svc.Recent(ctx, RecentQuery{Limit: 1, Offset: 1})
		require.NoError(t, err)
		require.Equal(t, 3, page.Total)
		require.Equal(t, []string{"CVE-2024-3002"}, hitIDs(page.Items))

		_, err = svc.Recent(ctx, RecentQuery{Status: "bogus"})
		require.ErrorIs(t, err, ErrInvalidArgument)
	})

	t.Run("related scoring reasons citations determinism", func(t *testing.T) {
		// Base is r1 (acme/widget, rce, tags rce+web). r2 is unrelated.
		res, err := svc.Related(ctx, "cve-2024-3001", 0)
		require.NoError(t, err)
		require.Equal(t, "CVE-2024-3001", res.CVEID)
		require.NotNil(t, res.Items)
		require.Equal(t, 3, res.Total)
		require.Equal(t, []string{"CVE-2024-3004", "CVE-2024-3005", "CVE-2024-3003"}, relatedIDs(res.Items))
		for _, it := range res.Items {
			require.NotEqual(t, "CVE-2024-3001", it.CVEID)
			require.NotEmpty(t, it.Reasons)
			require.NotEmpty(t, it.Citations)
			require.True(t, it.Stale)
		}
		require.Equal(t, "CVE-2024-3004", res.Items[0].CVEID)
		require.Contains(t, res.Items[0].Reasons, "shared_product:Acme/Widget")
		require.Contains(t, res.Items[0].SharedProducts, "Acme/Widget")
		require.Contains(t, res.Items[0].Reasons, "shared_vuln_class:rce")
		require.Contains(t, res.Items[0].Reasons, "shared_tag:rce")
		require.Contains(t, res.Items[2].Reasons, "shared_product:Acme/Widget")

		limited, err := svc.Related(ctx, "CVE-2024-3001", 1)
		require.NoError(t, err)
		require.Len(t, limited.Items, 1)
		require.Equal(t, res.Total, limited.Total)
		require.NotEmpty(t, limited.Citations)

		limited2, err := svc.Related(ctx, "CVE-2024-3001", 1)
		require.NoError(t, err)
		require.Equal(t, limited.Items[0].CVEID, limited2.Items[0].CVEID)

		_, err = svc.Related(ctx, "CVE-2099-9999", 5)
		require.ErrorIs(t, err, ErrNotFound)
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = svc.Related(ctx, " ", 5)
		require.ErrorIs(t, err, ErrInvalidArgument)
	})

	t.Run("freshness threshold configurable", func(t *testing.T) {
		strict := &Service{Store: st, Artifacts: svc.Artifacts, Now: func() time.Time { return now }, StaleAfterDays: 7}
		entry, err := svc.Get(ctx, r2.CVEID)
		require.NoError(t, err)
		require.False(t, entry.Stale)
		old := domain.KBCVE{CVEID: "CVE-X", Status: domain.KBStatusReady, LastCheckedAt: now.Add(-10 * 24 * time.Hour)}
		f := strict.CheckFreshness(old)
		require.True(t, f.Stale)
		require.Equal(t, 7, f.StaleAfterDays)
		require.Contains(t, f.Note, "fallback")
		unknown := domain.KBCVE{CVEID: "CVE-Y", Status: domain.KBStatusReady}
		require.True(t, svc.CheckFreshness(unknown).Stale)
		needsReview := domain.KBCVE{CVEID: "CVE-Z", Status: domain.KBStatusNeedsReview, LastCheckedAt: now}
		fReview := svc.CheckFreshness(needsReview)
		require.True(t, fReview.Stale)
		require.Contains(t, fReview.Note, "needs_review")
	})
}

func TestKBGetSanitizesRawFieldsIDsSchemesAndBoundsOutput(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)
	ctx := context.Background()

	jsonList := func(items []string) string {
		b, err := json.Marshal(items)
		require.NoError(t, err)
		return string(b)
	}
	hugeList := func(prefix string, n int, size int) []string {
		out := make([]string, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, prefix+strings.Repeat("A", size)+"\x07\u202e")
		}
		return out
	}
	hugeURL := "https://example.invalid/" + strings.Repeat("path-", 400)
	refs := []string{
		"javascript:alert(1)",
		"JaVaScRiPt:alert(2)",
		"data:text/html,<script>alert(1)</script>",
		"vbscript:msgbox(1)",
		"file:///etc/passwd",
		"blob:https://example.invalid/id",
		"filesystem:https://example.invalid/temporary",
		"https://example.invalid/safe",
	}
	refs = append(refs, hugeURL)
	for i := 0; i < 200; i++ {
		refs = append(refs, "https://example.invalid/ref/"+strings.Repeat("x", 200))
	}

	cve := domain.KBCVE{
		CVEID:                 "CVE-2026-7001",
		Title:                 "Raw\x07title\u202e",
		Summary:               strings.Repeat("Summary\x07\u202e", 200),
		Description:           strings.Repeat("Description\u202e", 2000),
		CVSSScore:             9.0,
		CVSSVector:            "CVSS:3.1/" + strings.Repeat("A", 500),
		Severity:              "critical\x07",
		CISAKEV:               true,
		EPSSScore:             0.5,
		PublishedAt:           now.Add(-48 * time.Hour),
		UpdatedAt:             now.Add(-time.Hour),
		Status:                domain.KBStatusReady,
		Confidence:            0.9,
		LastCheckedAt:         now.Add(-time.Hour),
		CreatedAt:             now.Add(-48 * time.Hour),
		VulnClass:             "rce\u202e",
		TagsJSON:              jsonList(hugeList("tag", 100, 100)),
		PrerequisitesJSON:     jsonList(hugeList("prereq", 100, 300)),
		ExploitationStepsJSON: jsonList(hugeList("step", 100, 500)),
		ReferencesJSON:        jsonList(refs),
		POCSummary:            strings.Repeat("POC\x07\u202e", 1000),
		Detection:             strings.Repeat("Detect\u202e", 1000),
		Remediation:           strings.Repeat("Remediate\x07", 1000),
		HasPOC:                true,
		HasWriteup:            true,
		SourcePrimary:         "nvd\x07",
		ContentHash:           "secret-internal-content-hash",
	}
	seedKBEntry(t, st, cve)

	badSrcID := "src-\x07\u202e-" + strings.Repeat("i", 300)
	seedKBSource(t, st, domain.KBSource{
		ID: badSrcID, CVEID: cve.CVEID, Kind: "writeup\x07", URL: "https://example.invalid/ok",
		Title: "ok\u202e", FetchedAt: now, ArtifactID: "art-\x07\u202e", SHA256: "sha\x07",
		LicenseNote: "CC-BY-4.0\u202e",
	})
	for i := 0; i < 30; i++ {
		seedKBSource(t, st, domain.KBSource{
			CVEID: cve.CVEID, Kind: "nvd", URL: "file:///etc/passwd\u202e",
			Title: strings.Repeat("src title ", 50), FetchedAt: now.Add(time.Duration(i) * time.Second),
			ArtifactID: strings.Repeat("art", 100), SHA256: strings.Repeat("b", 64),
			LicenseNote: strings.Repeat("license ", 50),
		})
	}
	for i := 0; i < 30; i++ {
		seedKBProduct(t, st, domain.KBProduct{
			CVEID: cve.CVEID, Vendor: "Vendor\x07\u202e", Product: strings.Repeat("product", 50),
			VersionsJSON:   jsonList(hugeList("ver", 30, 100)),
			CPEEntriesJSON: jsonList(hugeList("cpe", 30, 150)),
			Source:         "nvd\u202e",
		})
	}
	seedKBWriteup(t, st, domain.KBWriteup{
		CVEID: cve.CVEID, SourceID: badSrcID, Title: "Writeup\x07\u202e",
		Summary: strings.Repeat("Writeup summary\u202e", 1000), Language: "en\x07",
		ExtractedStepsJSON: jsonList(hugeList("wstep", 50, 300)),
		ArtifactID:         "wart-\x07\u202e", SHA256: "wsha\x07", CreatedAt: now,
	})
	for i := 0; i < 20; i++ {
		seedKBWriteup(t, st, domain.KBWriteup{
			CVEID: cve.CVEID, Title: strings.Repeat("writeup title ", 50),
			Summary: strings.Repeat("long writeup summary ", 200), Language: "en",
			ExtractedStepsJSON: jsonList(hugeList("step", 20, 200)), CreatedAt: now.Add(time.Duration(i) * time.Second),
		})
	}
	seedKBPOC(t, st, domain.KBPOC{
		ID: "poc-\x07\u202e-id", CVEID: cve.CVEID, SourceID: badSrcID,
		RepoURL: "file:///etc/passwd", FileURL: "javascript:alert(1)", Language: "bash\x07",
		ArtifactID: "part-\x07\u202e", SHA256: "psha\x07", LicenseNote: "MIT\u202e",
		Summary: strings.Repeat("POC summary\u202e", 1000), CreatedAt: now,
	})
	for i := 0; i < 20; i++ {
		seedKBPOC(t, st, domain.KBPOC{
			CVEID: cve.CVEID, RepoURL: "vbscript:msgbox(1)", FileURL: hugeURL,
			Language: "python", Summary: strings.Repeat("poc summary ", 200), CreatedAt: now.Add(time.Duration(i) * time.Second),
		})
	}

	entry, err := svc.Get(ctx, cve.CVEID)
	require.NoError(t, err)
	encoded, err := json.Marshal(entry)
	require.NoError(t, err)
	require.LessOrEqual(t, len(encoded), maxEntryJSONBytes)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	for _, rawKey := range []string{"tags_json", "prerequisites_json", "exploitation_steps_json", "references_json", "content_hash"} {
		_, exists := decoded[rawKey]
		require.False(t, exists, "raw key %s must not be serialized", rawKey)
	}
	require.Empty(t, entry.KBCVE.TagsJSON)
	require.Empty(t, entry.KBCVE.PrerequisitesJSON)
	require.Empty(t, entry.KBCVE.ExploitationStepsJSON)
	require.Empty(t, entry.KBCVE.ReferencesJSON)
	require.Empty(t, entry.KBCVE.ContentHash)
	require.NotContains(t, string(encoded), "secret-internal-content-hash")
	require.NotContains(t, string(encoded), "\x07")
	require.NotContains(t, string(encoded), "\u0007")
	require.NotContains(t, string(encoded), "\u202e")
	require.NotContains(t, string(encoded), "\u202E")

	// Parsed lists are sanitized and capped.
	require.LessOrEqual(t, len(entry.Tags), maxFullTags)
	require.LessOrEqual(t, len(entry.Prerequisites), maxFullPrereqs)
	require.LessOrEqual(t, len(entry.ExploitationSteps), maxFullSteps)
	require.LessOrEqual(t, len(entry.References), maxFullReferences)
	require.LessOrEqual(t, len(entry.Products), maxFullProducts)
	require.LessOrEqual(t, len(entry.Sources), maxFullSources)
	require.LessOrEqual(t, len(entry.Writeups), maxFullWriteups)
	require.LessOrEqual(t, len(entry.POCs), maxFullPOCs)
	require.LessOrEqual(t, len(entry.Citations), maxFullCitations)
	require.LessOrEqual(t, utf8.RuneCountInString(entry.Title), maxTitleRunes)
	require.LessOrEqual(t, utf8.RuneCountInString(entry.Description), maxDescriptionRunes)

	// Dangerous URL schemes are stripped from references, sources and PoCs.
	require.Contains(t, entry.References, "https://example.invalid/safe")
	for _, ref := range entry.References {
		require.False(t, isUnsafeSchemeForTest(ref), "unsafe reference leaked: %q", ref)
	}
	for _, src := range entry.Sources {
		require.False(t, isUnsafeSchemeForTest(src.URL), "unsafe source URL leaked: %q", src.URL)
		require.LessOrEqual(t, utf8.RuneCountInString(src.ID), maxInlineIDRunes)
		require.NotContains(t, src.ID, "\u202e")
		require.NotContains(t, src.ID, "\x07")
		require.NotContains(t, src.ArtifactID, "\u202e")
	}
	for _, p := range entry.POCs {
		require.False(t, isUnsafeSchemeForTest(p.RepoURL), "unsafe repo URL leaked: %q", p.RepoURL)
		require.False(t, isUnsafeSchemeForTest(p.FileURL), "unsafe file URL leaked: %q", p.FileURL)
		require.NotContains(t, p.ID, "\u202e")
		require.NotContains(t, p.ID, "\x07")
		require.NotContains(t, p.SourceID, "\u202e")
	}
	for _, cit := range entry.Citations {
		require.False(t, isUnsafeSchemeForTest(cit.URL), "unsafe citation URL leaked: %q", cit.URL)
		require.NotContains(t, cit.RefID, "\u202e")
		require.NotContains(t, cit.ArtifactID, "\u202e")
	}
	for _, w := range entry.Writeups {
		require.NotContains(t, w.ID, "\u202e")
		require.NotContains(t, w.SourceID, "\u202e")
		require.NotContains(t, w.ArtifactID, "\u202e")
	}
	for _, p := range entry.Products {
		require.NotContains(t, p.Vendor, "\u202e")
		require.NotContains(t, p.Source, "\u202e")
		require.LessOrEqual(t, len(p.Versions), maxProductVersions)
		require.LessOrEqual(t, len(p.CPEs), maxProductCPEs)
	}
}

func isUnsafeSchemeForTest(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	for _, scheme := range []string{"javascript:", "data:", "vbscript:", "file:", "blob:", "filesystem:"} {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	return false
}

func TestSanitizeURLAndPOCStringMinors(t *testing.T) {
	for _, raw := range []string{
		"javascript:alert(1)",
		"JaVaScRiPt:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"DATA:text/plain,hi",
		"vbscript:msgbox(1)",
		"VBScript:msgbox(1)",
		"file:///etc/passwd",
		"FILE://C:/Windows/win.ini",
		"blob:https://example.invalid/id",
		"filesystem:https://example.invalid/temporary",
	} {
		require.Empty(t, sanitizeURL(raw), raw)
	}
	for _, raw := range []string{
		"https://example.invalid/advisory",
		"http://example.invalid/path?a=1",
		"mailto:security@example.invalid",
	} {
		require.Equal(t, raw, sanitizeURL(raw))
	}

	cleaned := sanitizePOCString("a\u202eb\u200fc\x07d\x1be\n\tf\r\ng")
	require.Equal(t, "abcde\n\tf\ng", cleaned)
	require.NotContains(t, cleaned, "\u202e")
	require.NotContains(t, cleaned, "\u200f")
	require.True(t, utf8.ValidString(cleaned))
}
