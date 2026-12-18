package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/kb"
	"rtresearch/internal/store"
)

func TestKBRoutesRequireAuth(t *testing.T) {
	ts, _, _, _, _ := newCuratorAPIEnv(t, nil)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/kb/search"},
		{http.MethodGet, "/api/v1/kb/stats"},
		{http.MethodPost, "/api/v1/kb/rebuild-fts"},
		{http.MethodGet, "/api/v1/kb/pocs/some-poc"},
		{http.MethodGet, "/api/v1/kb/CVE-2026-1001"},
		{http.MethodDelete, "/api/v1/kb/CVE-2026-1001"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

type seededKB struct {
	pocID      string
	pocArtID   string
	sharedArt  *domain.Artifact
	uniqueArt  *domain.Artifact
	sharedFile string
}

func seedKBEntry(t *testing.T, st *store.Store, cveID, title, summary, description string, status domain.KBStatus, now time.Time, mutate func(*domain.KBCVE)) *domain.KBCVE {
	t.Helper()
	c := domain.KBCVE{
		CVEID: cveID, Title: title, Summary: summary, Description: description,
		Status: status, CVSSScore: 9.8, Severity: "CRITICAL", CISAKEV: true, EPSSScore: 0.9,
		PublishedAt: now.Add(-48 * time.Hour), UpdatedAt: now, CreatedAt: now, LastCheckedAt: now,
		VulnClass: "RCE", TagsJSON: `["rce","test"]`, ReferencesJSON: `["https://example.com/ref"]`,
		ContentHash: "hash-" + cveID, SourcePrimary: "nvd",
	}
	if mutate != nil {
		mutate(&c)
	}
	saved, err := st.UpsertKBCVE(context.Background(), c)
	require.NoError(t, err)
	return saved
}

func seedLibraryData(t *testing.T, st *store.Store, art *artifacts.Store, now time.Time) seededKB {
	t.Helper()
	ctx := context.Background()
	seedKBEntry(t, st, "CVE-2026-1001", "Acme RCE", "Acme Widget remote code execution", "Acme Widget remote code execution allows shell access.",
		domain.KBStatusReady, now, func(c *domain.KBCVE) { c.HasPOC = true; c.HasWriteup = true })
	old := now.Add(-40 * 24 * time.Hour)
	seedKBEntry(t, st, "CVE-2026-1002", "Beta XSS", "Beta Panel cross site scripting", "Beta Panel cross site scripting in search.",
		domain.KBStatusPending, old, func(c *domain.KBCVE) {
			c.CVSSScore = 5.0
			c.Severity = "MEDIUM"
			c.CISAKEV = false
			c.EPSSScore = 0.1
			c.VulnClass = "XSS"
			c.TagsJSON = `["xss"]`
			c.SourcePrimary = "ghsa"
		})
	_, err := st.UpsertKBProduct(ctx, domain.KBProduct{
		CVEID: "CVE-2026-1001", Vendor: "Acme", Product: "Widget",
		VersionsJSON:   `["1.0.0","1.0.1"]`,
		CPEEntriesJSON: `["cpe:2.3:a:acme:widget:1.0.0:*:*:*:*:*:*:*"]`,
		Source:         "nvd",
	})
	require.NoError(t, err)
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-1002", Vendor: "Beta", Product: "Panel", Source: "ghsa"})
	require.NoError(t, err)

	pocRec, err := art.Put(ctx, "", "curator_poc", domain.ArtifactUntrusted, "text/plain", []byte("print('poc')\x07\x1b\n"))
	require.NoError(t, err)
	source, err := st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: "CVE-2026-1001", Kind: "poc", URL: "https://example.com/acme-poc.py",
		Title: "Acme PoC", FetchedAt: now, ArtifactID: pocRec.ID, SHA256: pocRec.SHA256,
		LicenseNote: "MIT", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	poc, err := st.UpsertKBPOC(ctx, domain.KBPOC{
		CVEID: "CVE-2026-1001", SourceID: source.ID, RepoURL: "https://example.com/repo",
		FileURL: "https://example.com/acme-poc.py", Language: "python", ArtifactID: pocRec.ID,
		SHA256: pocRec.SHA256, LicenseNote: "MIT", Summary: "Acme PoC", CreatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{
		CVEID: "CVE-2026-1001", SourceID: source.ID, Title: "Acme writeup",
		Summary: "Writeup summary", Language: "markdown", ExtractedStepsJSON: `["step one"]`,
		ArtifactID: pocRec.ID, SHA256: pocRec.SHA256, CreatedAt: now,
	})
	require.NoError(t, err)
	return seededKB{pocID: poc.ID, pocArtID: pocRec.ID}
}

func TestKBSearchAPIAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, art, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	seedLibraryData(t, st, art, now)

	resp, data := doJSON(t, http.MethodGet,
		ts.URL+"/api/v1/kb/search?q=Acme&kev=true&has_poc=true&cvss_min=9&epss_min=0.8&vendor=Acme&product=Widget&cpe=cpe:2.3:a:acme:widget:1.0.0&vuln_class=RCE&status=ready&sort=cvss&limit=5",
		token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	result := decodeObject(t, data)
	assert.EqualValues(t, 1, result["total"])
	assert.Equal(t, false, result["has_more"])
	assert.Equal(t, true, result["untrusted"])
	assert.NotEmpty(t, result["freshness_note"])
	assert.EqualValues(t, 5, result["limit"])
	items := result["items"].([]any)
	require.Len(t, items, 1)
	hit := items[0].(map[string]any)
	assert.Equal(t, "CVE-2026-1001", hit["cve_id"])
	assert.Equal(t, "Acme RCE", hit["title"])
	assert.Equal(t, true, hit["kev"])
	assert.Equal(t, true, hit["has_poc"])
	assert.Equal(t, true, hit["has_writeup"])
	assert.NotEmpty(t, hit["citations"])
	assert.NotEmpty(t, hit["last_checked_at"])
	assert.NotEmpty(t, hit["freshness_note"])
	assert.NotContains(t, hit, "tags_json")
	for _, cit := range hit["citations"].([]any) {
		cm := cit.(map[string]any)
		assert.NotEmpty(t, cm["url"])
		assert.Equal(t, domain.ArtifactUntrusted, cm["trust"])
	}

	// q alias + status filter + since_days/until.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?q=Beta&status=pending", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	res := decodeObject(t, data)
	require.EqualValues(t, 1, res["total"])
	assert.Equal(t, "CVE-2026-1002", res["items"].([]any)[0].(map[string]any)["cve_id"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?query=Widget&sort=recent&has_writeup=true&since_days=7", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	res = decodeObject(t, data)
	require.EqualValues(t, 1, res["total"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?cve_id=1002", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	res = decodeObject(t, data)
	require.EqualValues(t, 1, res["total"])
	assert.Equal(t, "CVE-2026-1002", res["items"].([]any)[0].(map[string]any)["cve_id"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?since=2026-12-17T00:00:00Z&until=2026-12-19T00:00:00Z", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	res = decodeObject(t, data)
	require.EqualValues(t, 1, res["total"])

	// Route conflict: /search is not treated as a {cve_id} detail route.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?limit=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, decodeObject(t, data), "items")

	// Invalid params -> 400.
	badQueries := []string{
		"limit=0", "limit=21", "limit=abc", "offset=-1", "cvss_min=11", "cvss_min=abc",
		"epss_min=2", "kev=maybe", "has_poc=2", "has_writeup=nope", "status=bogus",
		"sort=bogus", "since=bad-date", "until=nope", "since_days=-1", "since_days=4000",
		"query=" + strings.Repeat("a", 1001),
	}
	for _, qs := range badQueries {
		resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?"+qs, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, qs+": "+string(data))
		assert.Equal(t, "bad_request", errorCode(t, data))
	}
}

func TestKBDetailAndPOCSanitization(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, art, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	seeded := seedLibraryData(t, st, art, now)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/cve-2026-1001", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	entry := decodeObject(t, data)
	assert.Equal(t, "CVE-2026-1001", entry["cve_id"])
	assert.Equal(t, "CRITICAL", entry["severity"])
	assert.Equal(t, true, entry["kev"])
	assert.Equal(t, true, entry["untrusted"])
	assert.NotContains(t, entry, "tags_json")
	assert.NotContains(t, entry, "content_hash")
	products := entry["products"].([]any)
	require.Len(t, products, 1)
	assert.Equal(t, "Acme", products[0].(map[string]any)["vendor"])
	assert.NotEmpty(t, entry["sources"])
	assert.NotEmpty(t, entry["writeups"])
	pocs := entry["pocs"].([]any)
	require.Len(t, pocs, 1)
	assert.Equal(t, seeded.pocID, pocs[0].(map[string]any)["id"])
	assert.NotContains(t, pocs[0].(map[string]any), "code_text")
	assert.NotEmpty(t, entry["citations"])
	assert.NotEmpty(t, entry["freshness_note"])
	assert.Equal(t, false, entry["stale"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/CVE-2099-0000", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/not-a-cve", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// PoC content endpoint.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/pocs/"+seeded.pocID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	var poc kb.POCResult
	require.NoError(t, json.Unmarshal(data, &poc))
	assert.Equal(t, "python", poc.Metadata.Language)
	assert.Equal(t, "MIT", poc.Metadata.LicenseNote)
	assert.Equal(t, true, poc.Untrusted)
	assert.Equal(t, domain.ArtifactUntrusted, poc.Trust)
	assert.Equal(t, true, poc.TextOnly)
	assert.Equal(t, false, poc.Executed)
	assert.Equal(t, true, poc.Sanitized)
	assert.Equal(t, "print('poc')\n", poc.CodeText, "control characters must be stripped")
	assert.NotEmpty(t, poc.Citation.URL)
	assert.NotEmpty(t, poc.Citation.SHA256)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/pocs/missing-poc", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	// PoC metadata whose artifact is missing maps to 404.
	_, err := st.UpsertKBPOC(context.Background(), domain.KBPOC{
		CVEID: "CVE-2026-1001", ArtifactID: "missing-artifact-id", Summary: "missing content", CreatedAt: now,
	})
	require.NoError(t, err)
	pocRows, err := st.ListKBPOCs(context.Background(), "CVE-2026-1001")
	require.NoError(t, err)
	var missingPOCID string
	for _, p := range pocRows {
		if p.ArtifactID == "missing-artifact-id" {
			missingPOCID = p.ID
		}
	}
	require.NotEmpty(t, missingPOCID)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/pocs/"+missingPOCID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/pocs/"+strings.Repeat("x", 129), token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

func TestKBRebuildFTSAndStats(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, art, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	seedLibraryData(t, st, art, now)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/stats", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stats := decodeObject(t, data)
	assert.EqualValues(t, 2, stats["total"])
	assert.EqualValues(t, 1, stats["ready"])
	assert.EqualValues(t, 1, stats["pending"])
	assert.EqualValues(t, 0, stats["needs_review"])
	assert.EqualValues(t, 0, stats["stale"])
	assert.EqualValues(t, 1, stats["kev"])
	assert.EqualValues(t, 1, stats["has_poc"])
	assert.EqualValues(t, 1, stats["has_writeup"])
	assert.EqualValues(t, 2, stats["products"])
	assert.EqualValues(t, 1, stats["sources"])
	assert.EqualValues(t, 1, stats["writeups"])
	assert.EqualValues(t, 1, stats["pocs"])
	assert.NotEmpty(t, stats["last_updated"])
	assert.NotEmpty(t, stats["last_checked_at"])

	// Corrupt the FTS index then rebuild through the API.
	_, err := st.DB().Exec(`DELETE FROM kb_fts`)
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?q=Acme", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.EqualValues(t, 0, decodeObject(t, data)["total"])

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/rebuild-fts", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rebuilt := decodeObject(t, data)
	assert.Equal(t, true, rebuilt["ok"])
	assert.EqualValues(t, 2, rebuilt["entries"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/search?q=Acme", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.EqualValues(t, 1, decodeObject(t, data)["total"])

	events := eventsByKind(allEvents(t, st), kbAuditFTSRebuilt)
	require.Len(t, events, 1)
	var audit map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &audit))
	assert.Equal(t, true, audit["ok"])
	assert.EqualValues(t, 2, audit["entries"])
}

func TestKBDeleteRetentionAndArtifactCleanup(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, art, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	ctx := context.Background()
	uniqueText := []byte("unique CVE-A secret artifact content AlphaUniqueTerm")
	sharedText := []byte("shared artifact content SharedUniqueTerm")
	uniqueRec, err := art.Put(ctx, "", "curator_poc", domain.ArtifactUntrusted, "text/plain", uniqueText)
	require.NoError(t, err)
	sharedRec, err := art.Put(ctx, "", "curator_writeup", domain.ArtifactUntrusted, "text/plain", sharedText)
	require.NoError(t, err)
	require.FileExists(t, uniqueRec.Path)
	require.FileExists(t, sharedRec.Path)

	seedKBEntry(t, st, "CVE-2026-2001", "Alpha", "Alpha summary", "AlphaUniqueTerm description", domain.KBStatusReady, now, nil)
	seedKBEntry(t, st, "CVE-2026-2002", "Beta", "Beta summary", "SharedUniqueTerm description", domain.KBStatusReady, now, nil)
	_, err = st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: "CVE-2026-2001", Kind: "writeup", URL: "https://example.com/unique", ArtifactID: uniqueRec.ID, SHA256: uniqueRec.SHA256, Trust: domain.ArtifactUntrusted, FetchedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: "CVE-2026-2001", Kind: "writeup", URL: "https://example.com/shared-a", ArtifactID: sharedRec.ID, SHA256: sharedRec.SHA256, Trust: domain.ArtifactUntrusted, FetchedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: "CVE-2026-2002", Kind: "writeup", URL: "https://example.com/shared-b", ArtifactID: sharedRec.ID, SHA256: sharedRec.SHA256, Trust: domain.ArtifactUntrusted, FetchedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{CVEID: "CVE-2026-2001", Title: "Alpha writeup", ArtifactID: uniqueRec.ID, SHA256: uniqueRec.SHA256, CreatedAt: now})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{CVEID: "CVE-2026-2001", ArtifactID: uniqueRec.ID, SHA256: uniqueRec.SHA256, Summary: "Alpha PoC", CreatedAt: now})
	require.NoError(t, err)
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-2001", Vendor: "Alpha", Product: "Thing"})
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodDelete, ts.URL+"/api/v1/kb/CVE-2026-2001", token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))

	// Entry, children and FTS are gone.
	_, err = st.GetKBEntry(ctx, "CVE-2026-2001")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = st.GetKBCVE(ctx, "CVE-2026-2001")
	require.ErrorIs(t, err, store.ErrNotFound)
	products, err := st.ListKBProducts(ctx, "CVE-2026-2001")
	require.NoError(t, err)
	assert.Empty(t, products)
	search, err := st.SearchKB(ctx, store.SearchQuery{Query: "AlphaUniqueTerm"})
	require.NoError(t, err)
	assert.Zero(t, search.Total)

	// Unshared artifact metadata and file are removed.
	_, err = st.GetArtifact(ctx, uniqueRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr := os.Stat(uniqueRec.Path)
	assert.True(t, os.IsNotExist(statErr), "unshared artifact file must be removed")

	// Shared artifact metadata and file survive.
	sharedStored, err := st.GetArtifact(ctx, sharedRec.ID)
	require.NoError(t, err)
	assert.Equal(t, sharedRec.Path, sharedStored.Path)
	require.FileExists(t, sharedRec.Path)
	_, err = st.GetKBEntry(ctx, "CVE-2026-2002")
	require.NoError(t, err)
	search, err = st.SearchKB(ctx, store.SearchQuery{Query: "SharedUniqueTerm"})
	require.NoError(t, err)
	assert.Equal(t, 1, search.Total)

	// Deleting the last entry referencing the shared artifact removes it too.
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/kb/CVE-2026-2002", token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = st.GetArtifact(ctx, sharedRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr = os.Stat(sharedRec.Path)
	assert.True(t, os.IsNotExist(statErr))

	// Missing / invalid delete.
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/kb/CVE-2026-2001", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/kb/not-a-cve", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	events := eventsByKind(allEvents(t, st), kbAuditEntryDeleted)
	require.Len(t, events, 2)
	for _, ev := range events {
		var audit map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &audit))
		assert.NotEmpty(t, audit["cve_id"])
		assert.NotContains(t, ev.PayloadJSON, "AlphaUniqueTerm")
		assert.NotContains(t, ev.PayloadJSON, "SharedUniqueTerm")
	}
	var first map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &first))
	assert.Equal(t, "CVE-2026-2001", first["cve_id"])
	assert.EqualValues(t, 2, first["artifact_count"])
	assert.EqualValues(t, 1, first["metadata_removed"])
	assert.EqualValues(t, 1, first["files_removed"])
	assert.EqualValues(t, 0, first["file_cleanup_errors"])
	assert.EqualValues(t, 1, first["shared_retained"])
}

func TestKBDeleteRecordsFileCleanupErrors(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	ctx := context.Background()
	outside := domain.Artifact{
		ID: "art-outside-dir", RunID: "run-test", Path: "/definitely-outside-artifacts-dir/poc.txt",
		MediaType: "text/plain", Size: 4, SHA256: "sha-outside-dir",
		Provenance: "curator_poc", Trust: domain.ArtifactUntrusted, CreatedAt: now,
	}
	require.NoError(t, st.CreateArtifact(ctx, outside))
	seedKBEntry(t, st, "CVE-2026-2101", "Outside artifact", "Outside summary", "Outside description", domain.KBStatusReady, now, nil)
	_, err := st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: "CVE-2026-2101", Kind: "poc", URL: "https://example.com/outside",
		ArtifactID: outside.ID, SHA256: outside.SHA256, Trust: domain.ArtifactUntrusted, FetchedAt: now,
	})
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodDelete, ts.URL+"/api/v1/kb/CVE-2026-2101", token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = st.GetArtifact(ctx, outside.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	// The cleanup error is recorded in the audit event rather than swallowed.
	events := eventsByKind(allEvents(t, st), kbAuditEntryDeleted)
	require.Len(t, events, 1)
	var audit map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &audit))
	assert.Equal(t, "CVE-2026-2101", audit["cve_id"])
	assert.EqualValues(t, 1, audit["artifact_count"])
	assert.EqualValues(t, 1, audit["metadata_removed"])
	assert.EqualValues(t, 0, audit["files_removed"])
	assert.EqualValues(t, 1, audit["file_cleanup_errors"])
}
