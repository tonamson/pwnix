package kb

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestKBSecuritySanitizesUntrustedContentBoundsAndProvenance(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, arts := newKBTestEnv(t, now)
	ctx := context.Background()

	art, err := arts.Put(ctx, "", "curator_poc", domain.ArtifactUntrusted, "text/plain", []byte("print('proof')\n"))
	require.NoError(t, err)

	// Deliberately hostile/large untrusted fields: control + bidi chars, XSS
	// markers, non-http URL schemes and oversized list/string fields.
	hostileText := "\x00\x07 leading\u202e bidi <script>alert(1)</script> " + strings.Repeat("A", 3000)
	longList := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		longList = append(longList, "item-"+strings.Repeat("x", 80)+strings.Repeat("z", i%3))
	}
	listJSON, _ := json.Marshal(longList)
	refsJSON := `["javascript:alert(1)","data:text/html,<script>alert(1)</script>","vbscript:msgbox(1)","file:///etc/passwd","https://example.invalid/valid-advisory"]`
	versionsJSON := `["` + strings.Repeat("1.", 100) + `1.0.0","1.0.1","v1.0.2"]`

	entry := seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2026-4001", Title: hostileText, Summary: hostileText, Description: hostileText,
		CVSSScore: 9.8, Severity: "critical", CISAKEV: true, EPSSScore: 0.9,
		PublishedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
		Status: domain.KBStatusReady, Confidence: 0.9, LastCheckedAt: now, CreatedAt: now.Add(-48 * time.Hour),
		VulnClass: hostileText, TagsJSON: string(listJSON), PrerequisitesJSON: string(listJSON),
		ExploitationStepsJSON: string(listJSON), POCSummary: hostileText, Detection: hostileText,
		Remediation: hostileText, ReferencesJSON: refsJSON, HasPOC: true, HasWriteup: true,
		SourcePrimary: "nvd", ContentHash: "hash-security-test",
	})
	seedKBProduct(t, st, domain.KBProduct{
		CVEID: entry.CVEID, Vendor: "Acme", Product: "Example Server",
		VersionsJSON:   versionsJSON,
		CPEEntriesJSON: `["cpe:2.3:a:acme:example_server:1.0.0:*:*:*:*:*:*:*","javascript:alert(1)"]`,
		Source:         "nvd",
	})
	src, err := st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: entry.CVEID, Kind: "writeup", URL: "javascript:alert(document.cookie)",
		Title: hostileText, FetchedAt: now, ArtifactID: "art-missing", SHA256: strings.Repeat("a", 64),
		LicenseNote: "CC-BY-4.0 attribution required", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	validSrc, err := st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: entry.CVEID, Kind: "poc", URL: "https://example.invalid/poc.py",
		Title: "PoC source", FetchedAt: now, ArtifactID: art.ID, SHA256: art.SHA256,
		LicenseNote: "MIT", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{
		CVEID: entry.CVEID, SourceID: src.ID, Title: hostileText, Summary: hostileText,
		Language: "en", ExtractedStepsJSON: string(listJSON), ArtifactID: "art-missing",
		SHA256: strings.Repeat("b", 64), CreatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{
		CVEID: entry.CVEID, SourceID: validSrc.ID, RepoURL: "javascript:alert(1)",
		FileURL: "data:text/html,<script>alert(1)</script>", Language: "python",
		ArtifactID: art.ID, SHA256: art.SHA256, LicenseNote: "MIT", Summary: hostileText, CreatedAt: now,
	})
	require.NoError(t, err)

	got, err := svc.Get(ctx, "cve-2026-4001")
	require.NoError(t, err)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	require.True(t, json.Valid(raw))
	require.LessOrEqual(t, len(raw), maxEntryJSONBytes, "kb_get output must stay bounded")
	assert.Equal(t, "CVE-2026-4001", got.CVEID)
	assert.True(t, got.Untrusted)
	assert.Equal(t, domain.ArtifactUntrusted, got.Trust)
	assert.NotEmpty(t, got.FreshnessNote)
	assert.LessOrEqual(t, utf8.RuneCountInString(got.Summary), maxSummaryFullRunes)
	assert.LessOrEqual(t, utf8.RuneCountInString(got.Description), maxDescriptionRunes)
	for _, field := range []string{got.Title, got.Summary, got.Description, got.VulnClass, got.POCSummary} {
		assert.NotContains(t, field, "\x00")
		assert.NotContains(t, field, "\x07")
		assert.NotContains(t, field, "\u202e")
	}
	// Raw DB JSON/internal hash columns are omitted from kb_get output.
	var generic map[string]any
	require.NoError(t, json.Unmarshal(raw, &generic))
	for _, hidden := range []string{"tags_json", "prerequisites_json", "exploitation_steps_json", "references_json", "content_hash"} {
		assert.NotContains(t, generic, hidden)
	}

	// Unsafe URL schemes are stripped from references, sources and PoCs.
	assert.NotContains(t, strings.Join(got.References, ","), "javascript:")
	assert.NotContains(t, strings.Join(got.References, ","), "data:")
	assert.NotContains(t, strings.Join(got.References, ","), "file:")
	require.Contains(t, got.References, "https://example.invalid/valid-advisory")
	for _, s := range got.Sources {
		assert.NotContains(t, s.URL, "javascript:")
		assert.Equal(t, domain.ArtifactUntrusted, s.Trust)
		assert.NotEmpty(t, s.LicenseNote)
		assert.NotEmpty(t, s.SHA256)
		assert.Equal(t, now, s.FetchedAt)
		assert.NotEmpty(t, s.ArtifactID)
	}
	for _, p := range got.POCs {
		assert.NotContains(t, p.RepoURL, "javascript:")
		assert.NotContains(t, p.FileURL, "data:")
		assert.Equal(t, "MIT", p.LicenseNote)
		assert.True(t, p.Untrusted)
		assert.True(t, p.TextOnly)
		assert.Equal(t, domain.ArtifactUntrusted, p.Trust)
	}
	for _, cit := range got.Citations {
		assert.Equal(t, domain.ArtifactUntrusted, cit.Trust)
		if cit.URL != "" {
			assert.False(t, strings.HasPrefix(strings.ToLower(cit.URL), "javascript:"))
			assert.False(t, strings.HasPrefix(strings.ToLower(cit.URL), "data:"))
		}
	}

	// Compact search results stay bounded, citation-limited and untrusted.
	res, err := svc.Search(ctx, SearchQuery{Query: "Example Server", Limit: 5})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Len(t, res.Items, 1)
	hit := res.Items[0]
	assert.True(t, res.Untrusted)
	assert.Equal(t, domain.ArtifactUntrusted, res.Trust)
	assert.LessOrEqual(t, utf8.RuneCountInString(hit.Summary), maxSummaryRunes)
	assert.LessOrEqual(t, len(hit.Citations), maxCompactCitations)
	assert.LessOrEqual(t, len(hit.Tags), maxCompactTags)
	for _, cit := range hit.Citations {
		assert.Equal(t, domain.ArtifactUntrusted, cit.Trust)
	}
	hitRaw, err := json.Marshal(hit)
	require.NoError(t, err)
	assert.Less(t, len(hitRaw), 16*1024, "search hits must be compact")
}

func TestKBSecurityPOCGetCapsSanitizesNoExecution(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, st, arts := newKBTestEnv(t, now)
	ctx := context.Background()
	marker := filepath.Join(t.TempDir(), "kb-poc-executed.marker")
	pocText := "#!/bin/sh\nsh -c 'touch " + marker + "'\x00\x07\u202e\r\n" + strings.Repeat("A", MaxPOCBytes+1024)
	art, err := arts.Put(ctx, "", "curator_fetch:127.0.0.1", domain.ArtifactUntrusted, "text/plain", []byte(pocText))
	require.NoError(t, err)
	entry := seedKBEntry(t, st, domain.KBCVE{
		CVEID: "CVE-2026-4002", Title: "PoC cap test", Summary: "PoC cap test",
		Status: domain.KBStatusReady, LastCheckedAt: now, UpdatedAt: now, CreatedAt: now,
		HasPOC: true, ContentHash: "hash-poc-security",
	})
	src := seedKBSource(t, st, domain.KBSource{
		CVEID: entry.CVEID, Kind: "poc", URL: "https://example.invalid/poc.sh",
		Title: "PoC script", FetchedAt: now, ArtifactID: art.ID, SHA256: art.SHA256,
		LicenseNote: "Apache-2.0", Trust: domain.ArtifactUntrusted,
	})
	poc := seedKBPOC(t, st, domain.KBPOC{
		CVEID: entry.CVEID, SourceID: src.ID, RepoURL: "https://example.invalid/repo",
		FileURL: "https://example.invalid/poc.sh", Language: "bash",
		ArtifactID: art.ID, SHA256: art.SHA256, LicenseNote: "Apache-2.0",
		Summary: "oversized shell PoC", CreatedAt: now,
	})

	res, err := svc.POCGet(ctx, poc.ID)
	require.NoError(t, err)
	assert.True(t, res.Untrusted)
	assert.True(t, res.TextOnly)
	assert.True(t, res.Sanitized)
	assert.False(t, res.Executed)
	assert.Equal(t, domain.ArtifactUntrusted, res.Trust)
	assert.True(t, res.Truncated, "oversized PoC must be truncated")
	assert.LessOrEqual(t, len(res.CodeText), MaxPOCBytes)
	assert.Equal(t, len(res.CodeText), res.ReturnedBytes)
	assert.Equal(t, len(pocText), res.Size)
	assert.NotContains(t, res.CodeText, "\x00")
	assert.NotContains(t, res.CodeText, "\x07")
	assert.NotContains(t, res.CodeText, "\u202e")
	assert.NotContains(t, res.CodeText, "\r")
	assert.Contains(t, res.CodeText, "touch "+marker, "code is returned as inert text")
	assert.Equal(t, "Apache-2.0", res.Metadata.LicenseNote)
	assert.Equal(t, art.SHA256, res.Metadata.SHA256)
	assert.Equal(t, art.ID, res.Metadata.ArtifactID)
	assert.Equal(t, domain.ArtifactUntrusted, res.Citation.Trust)
	assert.Equal(t, "Apache-2.0", res.Citation.LicenseNote)
	assert.Equal(t, art.SHA256, res.Citation.SHA256)
	assert.Equal(t, art.ID, res.Citation.ArtifactID)
	require.Len(t, res.Citations, 1)

	_, statErr := os.Stat(marker)
	assert.True(t, os.IsNotExist(statErr), "PoC text must never be executed")
}
