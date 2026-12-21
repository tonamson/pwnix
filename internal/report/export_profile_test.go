package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func readProfileZip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	out := map[string][]byte{}
	names := []string{}
	for _, f := range zr.File {
		names = append(names, f.Name)
		require.False(t, strings.HasPrefix(f.Name, "/"))
		require.False(t, strings.Contains(f.Name, ".."))
		require.NotContains(t, f.Name, "\\")
		require.NotContains(t, f.Name, "\x00")
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		require.Equal(t, path.Clean(f.Name), f.Name)
		rc, err := f.Open()
		require.NoError(t, err)
		b, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		out[f.Name] = b
	}
	require.True(t, sort.StringsAreSorted(names))
	return out
}

func TestProfileZIPContentsAndManifest(t *testing.T) {
	f := seedProfileFixture(t)
	opts := ProfileExportOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", IncludeEvidence: true, RedactPII: true, Now: func() time.Time { return f.now }}
	zip1, man1, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	zip2, man2, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Equal(t, zip1, zip2)
	require.Equal(t, man1, man2)
	require.Equal(t, 2, man1.SchemaVersion)
	require.Equal(t, "profile_report", man1.Kind)
	require.Equal(t, string(domain.ReportProfileBugBounty), man1.Profile)
	require.Equal(t, "en", man1.Language)
	require.NotEmpty(t, man1.InputHash)
	z := readProfileZip(t, zip1)
	for _, required := range []string{"report.md", "report.html", "report.json", "graph.json", "graph.mmd", "attack-navigator.json", "manifest.json"} {
		require.Contains(t, z, required)
	}
	pocPrefix := "poc/f-profile/"
	require.Contains(t, z, pocPrefix+"poc.py")
	require.Contains(t, z, pocPrefix+"README.md")
	require.Contains(t, z, pocPrefix+"metadata.json")
	for name := range z {
		if strings.HasPrefix(name, "poc/") {
			require.Contains(t, name, "f-profile/")
		}
	}
	foundEvidence := false
	for name := range z {
		if strings.HasPrefix(name, "evidence/") {
			foundEvidence = true
			require.NotContains(t, string(z[name]), "Sup3rSecret!")
			require.Contains(t, string(z[name]), "[REDACTED]")
		}
	}
	require.True(t, foundEvidence)
	// Manifest matches zip bytes and hashes; manifest does not list itself.
	var parsed ExportManifest
	require.NoError(t, json.Unmarshal(z["manifest.json"], &parsed))
	require.Equal(t, man1, parsed)
	for _, mf := range parsed.Files {
		data, ok := z[mf.Path]
		require.True(t, ok, mf.Path)
		require.Equal(t, int64(len(data)), mf.Size)
		sum := sha256.Sum256(data)
		require.Equal(t, hex.EncodeToString(sum[:]), mf.SHA256)
	}
	// Report contents localized.
	require.Contains(t, string(z["report.md"]), "## Steps to Reproduce")
	require.Contains(t, string(z["report.md"]), "not recorded")
	require.Contains(t, string(z["report.html"]), "Content-Security-Policy")
	// VI apt export.
	opts.Profile = domain.ReportProfileAPTAttack
	opts.Language = "vi"
	viZip, viMan, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Equal(t, "vi", viMan.Language)
	vz := readProfileZip(t, viZip)
	require.Contains(t, string(vz["report.md"]), ProfileHeadings(domain.ReportProfileAPTAttack, "vi")[0])
	require.Contains(t, vz, "attack-navigator.json")
	// Legacy exports remain schema 1.
	legacyZip, legacyMan, err := ExportRunZIP(f.ctx, f.deps, f.runID, "en")
	require.NoError(t, err)
	require.Equal(t, 1, legacyMan.SchemaVersion)
	lz := readExportZip(t, legacyZip)
	for _, req := range []string{"report.md", "report.json", "graph.json", "graph.mmd", "manifest.json"} {
		require.Contains(t, lz.files, req)
	}
}

func TestExportProfileNoSecretOrPIILeak(t *testing.T) {
	f := seedProfileFixture(t)
	// Add raw evidence containing a non-Bearer Authorization header, Cookie,
	// vault exact secret and PII, then reference it from the real finding.
	rawEvidence := "GET /admin HTTP/1.1\nAuthorization: Basic dXNlcjpwYXNz\nProxy-Authorization: Digest username=alice, response=abcdef123456\nCookie: session=abc123\ncontact user@example.com +1-555-123-4567 Sup3rSecret!\n"
	evArt, err := f.arts.Put(f.ctx, f.runID, "legacy_http_response", domain.ArtifactUntrusted, "text/plain", []byte(rawEvidence))
	require.NoError(t, err)
	require.NoError(t, f.st.CreateEvidence(f.ctx, domain.Evidence{
		ID: "ev-auth-basic", EngagementID: f.engID, RunID: f.runID, FindingID: "f-profile",
		Kind: domain.EvidenceKindArtifact, Title: "HTTP response with Authorization Basic", ArtifactID: evArt.ID,
		SHA256: evArt.SHA256, ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived, CreatedAt: f.now,
	}))
	_, err = f.st.DB().ExecContext(f.ctx, `UPDATE findings SET title=?, summary=?, impact=? WHERE id=?`,
		"Leak Sup3rSecret! user@example.com +1-555-123-4567",
		"Authorization: Basic dXNlcjpwYXNz contact user@example.com",
		"impact for +1-555-123-4567", "f-profile")
	require.NoError(t, err)
	opts := ProfileExportOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", IncludeEvidence: true, RedactPII: true, Now: func() time.Time { return f.now }}
	zipBytes, man, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	z := readProfileZip(t, zipBytes)
	foundEvidence := false
	evidenceHasAuthPlaceholder, evidenceHasEmail, evidenceHasPhone := false, false, false
	for name, data := range z {
		s := string(data)
		for _, leak := range []string{
			"Sup3rSecret!", "sk-SECRET", "user@example.com", "+1-555-123-4567",
			"Authorization: Basic", "dXNlcjpwYXNz", "Digest username",
			"Cookie: session=abc123", "abc123",
		} {
			require.NotContains(t, s, leak, name)
		}
		if strings.HasPrefix(name, "evidence/") {
			foundEvidence = true
			if strings.Contains(s, "Authorization: [REDACTED_SECRET]") && strings.Contains(s, "Proxy-Authorization: [REDACTED_SECRET]") {
				evidenceHasAuthPlaceholder = true
			}
			if strings.Contains(s, "[USER_EMAIL]") {
				evidenceHasEmail = true
			}
			if strings.Contains(s, "[PHONE]") {
				evidenceHasPhone = true
			}
		}
		if strings.HasSuffix(name, ".html") {
			require.NotContains(t, s, "<USER_EMAIL>", name)
			require.NotContains(t, s, "<PHONE>", name)
			require.NotContains(t, s, "<REDACTED_SECRET>", name)
			require.NotContains(t, strings.ToLower(s), "<script", name)
			require.NoError(t, validateStandaloneHTMLSafety(data), name)
			require.Contains(t, s, "[USER_EMAIL]", name)
		}
	}
	require.True(t, foundEvidence)
	require.True(t, evidenceHasAuthPlaceholder)
	require.True(t, evidenceHasEmail)
	require.True(t, evidenceHasPhone)
	require.NotEmpty(t, man.Files)
	// nil redactor fail closed.
	badDeps := f.deps
	badDeps.Redactor = nil
	_, _, err = ExportProfileZIP(f.ctx, badDeps, opts)
	require.ErrorIs(t, err, ErrRedactorRequired)
	// ExportApprovalHash canonical domain separated.
	payload := ExportApprovalPayload{Kind: "report_export", ReportRunID: "rr-1", EngagementID: "eng", RunID: "run", Profile: "bug_bounty", Language: "en", InputHash: "h", Format: "zip", IncludeEvidence: true, RedactPII: true}
	h1, err := ExportApprovalHash(payload)
	require.NoError(t, err)
	h2, err := ExportApprovalHash(payload)
	require.NoError(t, err)
	require.Equal(t, h1, h2)
	require.Len(t, h1, 64)
	payload2 := payload
	payload2.Format = "md"
	h3, err := ExportApprovalHash(payload2)
	require.NoError(t, err)
	require.NotEqual(t, h1, h3)
}

func TestExportProfileZIPPCFolderCollisionUsesUniqueSuffix(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	check := `{"kind":"marker","value":"PWNED"}`
	for i, id := range []string{"f/slash", "f slash"} {
		f.seedFinding(t, id, "Collision finding", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
		_, err := f.st.DB().ExecContext(f.ctx, `UPDATE findings SET affected_asset_ids_json=? WHERE id=?`, `["app.example.test"]`, id)
		require.NoError(t, err)
		art, err := f.arts.Put(f.ctx, f.runID, "poc_script", domain.ArtifactUntrusted, "text/x-python", []byte("print('PWNED')\n"))
		require.NoError(t, err)
		require.NoError(t, f.st.CreateEvidence(f.ctx, domain.Evidence{
			ID: "ev-collision-" + string(rune('a'+i)), EngagementID: f.engID, RunID: f.runID, FindingID: id,
			Kind: domain.EvidenceKindArtifact, Title: "collision evidence", ArtifactID: art.ID, SHA256: art.SHA256,
			ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived, CreatedAt: f.now,
		}))
		p := f.seedPOC(t, "poc-collision-"+string(rune('a'+i)), id, art.ID, check)
		f.replayPass(t, p, domain.POCRunModeLabReplica)
	}
	// Sorted finding IDs "f slash" then "f/slash": first gets base folder,
	// second gets deterministic -2 suffix in both rendering and ZIP export.
	for _, profile := range []domain.ReportProfile{domain.ReportProfileBugBounty, domain.ReportProfileTechnicalWriteup, domain.ReportProfileClientRedteam} {
		opts := ProfileExportOptions{
			EngagementID: f.engID, RunID: f.runID, Profile: profile,
			Language: "en", IncludeEvidence: false, RedactPII: true, Now: func() time.Time { return f.now },
		}
		zipBytes, _, err := ExportProfileZIP(f.ctx, f.deps, opts)
		require.NoError(t, err, profile)
		z := readProfileZip(t, zipBytes)
		folders := map[string]bool{}
		for name := range z {
			if strings.HasPrefix(name, "poc/") {
				parts := strings.SplitN(strings.TrimPrefix(name, "poc/"), "/", 2)
				if len(parts) == 2 {
					folders[parts[0]] = true
				}
			}
		}
		require.Len(t, folders, 2, profile)
		require.Contains(t, folders, "f_slash")
		require.Contains(t, folders, "f_slash-2")
		if profile == domain.ReportProfileBugBounty || profile == domain.ReportProfileTechnicalWriteup {
			doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: profile})
			require.NoError(t, err)
			rr, err := RenderProfile(doc, "en")
			require.NoError(t, err)
			for _, want := range []string{"f slash: poc/f_slash/poc.py", "f/slash: poc/f_slash-2/poc.py"} {
				require.Contains(t, rr.Markdown, want, profile)
				require.Contains(t, string(z["report.md"]), want, profile)
				require.Contains(t, string(z["report.html"]), want, profile)
			}
		}
	}
}

func TestQuotedJSONHeaderValidatorsReject(t *testing.T) {
	f := seedProfileFixture(t)
	variants := []struct {
		name            string
		raw             string
		expectValidJSON bool
	}{
		{
			name:            "pretty newline",
			raw:             "{\n  \"Authorization\":\n    \"Basic dXNlcjpwYXNz\",\n  \"Cookie\": [\"session=abc123\"]\n}",
			expectValidJSON: true,
		},
		{
			name:            "array cookie",
			raw:             `{"Cookie": ["session=abc123"]}`,
			expectValidJSON: true,
		},
		{
			name:            "nested escaped",
			raw:             `{"note":"{\"Authorization\": \"Basic dXNlcjpwYXNz\"}"}`,
			expectValidJSON: true,
		},
		{
			name:            "double escaped nested",
			raw:             `{"note":"{\\\"Authorization\\\": \\\"Basic dXNlcjpwYXNz\\\"}"}`,
			expectValidJSON: true,
		},
		{
			name:            "escaped whole JSON",
			raw:             `{\"Authorization\": \"Basic dXNlcjpwYXNz\", \"Cookie\": [\"session=abc123\"]}`,
			expectValidJSON: true,
		},
		{
			name:            "quoted unquoted header value",
			raw:             `Authorization: Basic "quoted-secret"`,
			expectValidJSON: false,
		},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, hasSecretPattern(tc.raw))
			require.ErrorIs(t, validateExportEntry("evidence/headers.txt", []byte(tc.raw), f.red, true), ErrRedactionLeak)
			clean, err := scrubExportOutput([]byte(tc.raw), f.red, true)
			require.NoError(t, err)
			for _, leak := range []string{"dXNlcjpwYXNz", "session=abc123", "quoted-secret"} {
				require.NotContains(t, string(clean), leak)
			}
			if tc.expectValidJSON {
				require.True(t, json.Valid(clean), string(clean))
			}
			require.False(t, hasSecretPattern(string(clean)))
			require.NoError(t, validateExportEntry("evidence/headers.txt", clean, f.red, true))
			clean2, err := scrubExportOutput(clean, f.red, true)
			require.NoError(t, err)
			require.Equal(t, string(clean), string(clean2))
		})
	}

	// ValidateDocument on a forged document containing deeply nested escaped
	// JSON headers detects the secret pattern.
	raw := []byte(variants[3].raw)
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	rawDoc, err := json.Marshal(doc)
	require.NoError(t, err)
	var forged Document
	require.NoError(t, json.Unmarshal(rawDoc, &forged))
	forged.ground = doc.ground
	forged.redactor = doc.redactor
	for i := range forged.Findings {
		if len(forged.Findings[i].Evidence) > 0 {
			forged.Findings[i].Evidence[0].Excerpt = string(raw)
			break
		}
	}
	var joined strings.Builder
	for _, e := range ValidateDocument(&forged, ledger, f.red) {
		joined.WriteString(e.Error())
		joined.WriteByte('\n')
	}
	require.Contains(t, joined.String(), "secret pattern detected")
}

func TestExportProfileFileCapsAndUniqueFolderHelpers(t *testing.T) {
	require.NoError(t, checkExportProfileFileCaps(MaxExportPackageFiles, MaxExportProfileZIPFiles))
	require.ErrorIs(t, checkExportProfileFileCaps(MaxExportPackageFiles+1, 0), errExportTooLarge)
	require.ErrorIs(t, checkExportProfileFileCaps(0, MaxExportProfileZIPFiles+1), errExportTooLarge)
	require.ErrorIs(t, checkExportProfileFileCaps(-1, 0), errExportTooLarge)
	used := map[string]bool{}
	require.Equal(t, "same", uniqueExportFolder("same", used))
	require.Equal(t, "same-2", uniqueExportFolder("same", used))
	require.Equal(t, "same-3", uniqueExportFolder("same", used))
}
