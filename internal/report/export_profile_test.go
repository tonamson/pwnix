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
	"pwnix/internal/poc"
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
		{
			name:            "json credential fields",
			raw:             `{"password":"Hunter2!","api_key":"jsonapikey","client_secret":"clientsecretvalue","secret":"mysecret","token":"tok_abcdefghijk","refresh_token":"refreshtok123","token_scope_hash":"scopehashsafe","key_fingerprint":"fpsafe"}`,
			expectValidJSON: true,
		},
		{
			name:            "json pii header keys",
			raw:             `{"user@example.com":"value","+1-555-123-4567":"value2","Authorization: Basic dXNlcjpwYXNz":"value3","api_key":"value4"}`,
			expectValidJSON: true,
		},
		{
			name:            "folded header continuation",
			raw:             "Authorization: Basic\n  dXNlcjpwYXNz\nCookie: session=abc123\n  ; theme=dark",
			expectValidJSON: false,
		},
		{
			name:            "zero width json key",
			raw:             "{\"Authorization\u200b\":\"Basic dXNlcjpwYXNz\",\"pass\u200bword\":\"Hunter2!\",\"token\u200b_scope_hash\":\"safe\"}",
			expectValidJSON: true,
		},
		{
			name:            "six backslash layers",
			raw:             "{" + strings.Repeat("\\", 6) + "\"Authorization" + strings.Repeat("\\", 6) + "\": " + strings.Repeat("\\", 6) + "\"Basic dXNlcjpwYXNz" + strings.Repeat("\\", 6) + "\"}",
			expectValidJSON: false,
		},
		{
			name:            "seven backslash layers",
			raw:             "{" + strings.Repeat("\\", 7) + "\"Authorization" + strings.Repeat("\\", 7) + "\": " + strings.Repeat("\\", 7) + "\"Basic dXNlcjpwYXNz" + strings.Repeat("\\", 7) + "\"}",
			expectValidJSON: true,
		},
		{
			name:            "additional credential keys and nbsp",
			raw:             `{"SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","secret_access_key":"plainawssecretvalue","my_aws_access_key_id":"plainkeyidvalue","bearer":"opaque","jwt":"opaque","auth":"opaque","credential":"opaque","pass":"Hunter2!","pin":"123456","Author\u00a0ization":"Basic dXNlcjpwYXNz","token_scope_hash":"scopehashsafe","key_fingerprint":"fpsafe"}`,
			expectValidJSON: true,
		},
		{
			name:            "escaped log credential fragment",
			raw:             `log: {\"password\":\"Hunter2!\"}`,
			expectValidJSON: false,
		},
		{
			name:            "escaped api key fragment",
			raw:             `{\"api_key\":\"jsonapikey\"}`,
			expectValidJSON: true,
		},
		{
			name:            "65 backslash credential layers",
			raw:             "{" + strings.Repeat("\\", 65) + "\"password" + strings.Repeat("\\", 65) + "\": " + strings.Repeat("\\", 65) + "\"Hunter2!secret\"" + strings.Repeat("\\", 65) + "}",
			expectValidJSON: false,
		},
		{
			name:            "placeholder marker key bypass",
			raw:             `{"password[REDACTED]evil":"Hunter2!","token[REDACTED_SECRET]":"opaque","Authorization[REDACTED]":"Basic dXNlcjpwYXNz","Authorization: [REDACTED_SECRET]":"value3"}`,
			expectValidJSON: true,
		},
		{
			name:            "placeholder marker plain header",
			raw:             "Authorization[REDACTED]: Basic dXNlcjpwYXNz\npassword[REDACTED]=Hunter2!",
			expectValidJSON: false,
		},
		{
			name:            "multiline quoted assignments",
			raw:             "SecretAccessKey: \"abcdef\nghijkl\"\napi_key: \"mnopqr\nstuvwx\"",
			expectValidJSON: false,
		},
		{
			name:            "unclosed multiline quoted assignment",
			raw:             "api_key: \"abcdef\nghijkl",
			expectValidJSON: false,
		},
		{
			name:            "authorization code certificate ssh key",
			raw:             `{"authorization_code":"codevalue","certificate":"certvalue","ssh_key":"sshkeyvalue"}`,
			expectValidJSON: true,
		},
		{
			name:            "composed shape keys with live values",
			raw:             `{"Authorization: [REDACTED_SECRET]":"Basic dXNlcjpwYXNz","password: [REDACTED]":"Hunter2!"}`,
			expectValidJSON: true,
		},
		{
			name:            "single quoted multiline assignments",
			raw:             "password: 'abcdef\nghijkl'\nsecret: 'mnopqr\nstuvwx'\ntoken: 'yzabcd\nefghij'",
			expectValidJSON: false,
		},
		{
			name:            "unquoted multiline assignments",
			raw:             "password: abcdef\nghijkl\nsecret: mnopqr\nstuvwx\ntoken: yzabcd\nefghij",
			expectValidJSON: false,
		},
		{
			name:            "placeholder prefix live suffix",
			raw:             "password: [REDACTED]Hunter2!\nAuthorization: [REDACTED_SECRET] Basic dXNlcjpwYXNz",
			expectValidJSON: false,
		},
		{
			name:            "escaped placeholder prefix live suffix",
			raw:             "password: \\[REDACTED]Hunter2!\npassword: \\[REDACTED_SECRET]Hunter2!",
			expectValidJSON: false,
		},
		{
			name:            "cross line credential assignments",
			raw:             "password:\nHunter2!\npassword\n: Hunter2!\nsecret\n=\nHunter2!",
			expectValidJSON: false,
		},
		{
			name:            "colon prefixed split credential assignments",
			raw:             "foo: Authorization\n: Basic dXNlcjpwYXNz\n2026-12-21T12:00:00Z: api_key\n: abcdef123456\nfoo: authorization_code\n: codevalue\nlog: certificate\n: certvalue",
			expectValidJSON: false,
		},
		{
			name:            "escaped separator split header",
			raw:             "foo: Authorization\n\\: Basic dXNlcjpwYXNz",
			expectValidJSON: false,
		},
		{
			name:            "escaped marker before split separator",
			raw:             "foo: Authorization \\[REDACTED]\n: Basic dXNlcjpwYXNz",
			expectValidJSON: false,
		},
		{
			name:            "escaped newline between keyword and separator",
			raw:             "foo: Authorization \\\n: Basic dXNlcjpwYXNz\npassword \\\n: Hunter2!\napi_key \\\n= abcdef123456",
			expectValidJSON: false,
		},
		{
			name:            "indented continuation after paired split header",
			raw:             "foo: Authorization\n: Basic\n  dXNlcjpwYXNz",
			expectValidJSON: false,
		},
		{
			name:            "standalone separator continuation after paired split header",
			raw:             "foo: Authorization\n: Basic\n: dXNlcjpwYXNz",
			expectValidJSON: false,
		},
	}
	extraVariants := []struct {
		name            string
		raw             string
		expectValidJSON bool
	}{
		{"CR between keyword and separator", "Authorization\r: Basic dXNlcjpwYXNz", false},
		{"formfeed between keyword and separator", "Authorization\f: Basic dXNlcjpwYXNz", false},
		{"vertical tab between keyword and separator", "password\v: Hunter2!", false},
		{"paired split separator after CRLF formfeed", "foo: Authorization\r\n\f: Basic dXNlcjpwYXNz", false},
		{"paired split separator after bare CR", "foo: Authorization\r: Basic dXNlcjpwYXNz", false},
		{"paired split separator after vertical tab", "foo: Authorization\n\v: Basic dXNlcjpwYXNz", false},
		{"vertical tab equals password", "password\v=Hunter2!", false},
		{"formfeed equals api key", "api_key\f=abcdef123456", false},
		{"control noise marker CR split", "foo: Authorization\v\\[REDACTED]\r: Basic dXNlcjpwYXNz", false},
		{"CRLF controls before separator", "foo: Authorization\r\n\f\v: Basic dXNlcjpwYXNz", false},
		{"split authorization newline", "Author\nization: Basic dXNlcjpwYXNz", false},
		{"split authorization escaped newline", "Author\\\nization: Basic dXNlcjpwYXNz", false},
		{"split password escaped newline", "pass\\\nword: Hunter2!", false},
		{"split authorization CRLF", "Author\r\nization: Basic dXNlcjpwYXNz", false},
		{"split authorization escaped CRLF", "Author\\\r\nization: Basic dXNlcjpwYXNz", false},
		{"split authorization formfeed", "Author\fization: Basic dXNlcjpwYXNz", false},
		{"split authorization space backslash newline", "Author \\\nization: Basic dXNlcjpwYXNz", false},
		{"split authorization indented next line", "Author\n  ization: Basic dXNlcjpwYXNz", false},
		{"split authorization followed CR separator", "Author\\\nization\r: Basic dXNlcjpwYXNz", false},
		{"split api key newline", "api\nkey: keyvalue123456", false},
		{"split api key escaped newline", "api\\\nkey: keyvalue123456", false},
		{"split authorization code escaped newline with space", "authorization\\\\\n code: codevalue", false},
		{"split password escaped newline equals", "pass\\\nword=Hunter2!", false},
		{"split indexed password escaped newline", "user[pass\\\nword]=Hunter2!", false},
		{"split secretkey escaped newline", "secret\\\nkey: secval123", false},
		{"split compound auth escaped newline", "my_Auth\\\norization: Basic dXNlcjpwYXNz", false},
		{"split authorization space", "Author ization: Basic dXNlcjpwYXNz", false},
		{"split authorization tab", "Author\tization: Basic dXNlcjpwYXNz", false},
		{"split password space", "pass word: Hunter2!", false},
		{"split rollback preserves later keyword", "Author token: Hunter2!", false},
		{"split rollback preserves matched later keyword", "pass token: Hunter2!", false},
		{"quoted placeholder colon suffix", "password: \"[REDACTED_SECRET]\": Hunter2!", false},
		{"quoted placeholder semicolon suffix", "password: \"[REDACTED_SECRET]\"; Hunter2!", false},
		{"quoted secret colon suffix", "password: \"abc\": Hunter2!", false},
		{"quoted redacted marker colon suffix", "password: \"[REDACTED]\": Hunter2!", false},
		{"quoted secret semicolon suffix", "password: \"abc\"; Hunter2!", false},
		{"single quoted secret colon suffix", "password: 'abc': Hunter2!", false},
		{"quoted secret spaced colon suffix", "password: \"abc\" : Hunter2!", false},
		{"quoted header placeholder colon suffix", "Authorization: \"[REDACTED_SECRET]\": Basic dXNlcjpwYXNz", false},
		{"quoted token colon suffix", "token: \"abc\": suffixsecret42", false},
		{"quoted secret comma suffix", "password: \"abc\", Hunter2!", false},
		{"quoted secret pipe suffix", "password: \"abc\"|Hunter2!", false},
		{"quoted secret next line separator", "password: \"abc\"\n: Hunter2!", false},
		{"quoted placeholder colon suffix indented continuation", "password: \"[REDACTED_SECRET]\": Hunter2!\n  moresecret", false},
		{"camelCase apiKey equals", "myApiKey=keyvalue123456", false},
		{"camelCase someAuthorization header", "someAuthorization: Basic dXNlcjpwYXNz", false},
		{"bracketed Authorization header", "[Authorization]: Basic dXNlcjpwYXNz", false},
		{"indexed password assignment", "user[password]=Hunter2!", false},
		{"camelCase apiKey colon", "myApiKey: keyvalue123456", false},
		{"camelCase acronym APIKey equals", "myAPIKey=keyvalue123456", false},
		{"camelCase authorizationCode", "someAuthorizationCode: codevalue", false},
		{"camelCase clientSecret", "clientSecret: clientsecretvalue", false},
		{"camelCase accessToken", "accessToken: accesstok456", false},
		{"camelCase someAuth", "someAuth: authvalue123", false},
		{"camelCase somePass", "somePass: passvalue123", false},
		{"paren password wrapper", "(password): Hunter2!", false},
		{"bracketed api key assignment", "[api_key]=keyvalue123456", false},
		{"indexed pin paren", "user(pin): 123456", false},
		{"indexed camelCase key", "user[myApiKey]=keyvalue123456", false},
		{"json someAuthorization key", `{"someAuthorization":"Basic dXNlcjpwYXNz"}`, true},
		{"json camelCase apiKey key", `{"myApiKey":"keyvalue123456"}`, true},
		{"json indexed password key", `{"user[password]":"Hunter2!"}`, true},
		{"json bracketed Authorization key", `{"[Authorization]":"Basic dXNlcjpwYXNz"}`, true},
		{"json camelCase someApiKey key", `{"someApiKey":"keyvalue123456"}`, true},
		{"json camelCase someAuthorizationCode key", `{"someAuthorizationCode":"codevalue"}`, true},
		{"json camelCase someAuth key", `{"someAuth":"authvalue123"}`, true},
		{"json camelCase somePass key", `{"somePass":"passvalue123"}`, true},
		{"quoted secret comma quoted suffix", "password: \"abc\", \"Hunter2!\"", false},
		{"quoted secret close brace live suffix", "password: \"abc\"} Hunter2!", false},
		{"quoted secret close brace colon suffix", "password: \"abc\"}: Hunter2!", false},
		{"curly password wrapper", "{password}: Hunter2!", false},
		{"snake authorization key", "some_authorization: Basic dXNlcjpwYXNz", false},
		{"json AuthorizationHeader key", `{"AuthorizationHeader":"Basic dXNlcjpwYXNz"}`, true},
		{"json paren indexed password key", `{"user(password)":"Hunter2!"}`, true},
		{"plain AuthorizationHeader", "AuthorizationHeader: Basic dXNlcjpwYXNz", false},
		{"plain authorization_header", "authorization_header: Basic dXNlcjpwYXNz", false},
		{"plain passwordHash", "passwordHash: Hunter2!", false},
		{"plain x-api-key-header", "x-api-key-header: keyvalue123456", false},
		{"plain AuthorizationHeader equals", "AuthorizationHeader=Basic dXNlcjpwYXNz", false},
		{"plain password_hash", "password_hash=Hunter2!", false},
		{"plain secretValue", "secretValue: secval123", false},
		{"plain credentialBlob", "credentialBlob: credval123", false},
		{"plain proxyAuthorizationHeader", "proxyAuthorizationHeader: Basic dXNlcjpwYXNz", false},
		{"plain authorizationCodeHeader", "authorizationCodeHeader: codevalue", false},
		{"plain my-api-key-header", "my-api-key-header: keyvalue123456", false},
		{"json AuthorizationHeader hash key", `{"AuthorizationHeader":"Basic dXNlcjpwYXNz","passwordHash":"Hunter2!"}`, true},
		{"json x-api-key-header key", `{"x-api-key-header":"keyvalue123456"}`, true},
		{"concat myapikey equals", "myapikey=keyvalue123456", false},
		{"concat MYAPIKEY equals", "MYAPIKEY=keyvalue123456", false},
		{"concat someauthorization", "someauthorization: Basic dXNlcjpwYXNz", false},
		{"concat myauthorization", "myauthorization: Basic dXNlcjpwYXNz", false},
		{"concat myapikey colon", "myapikey: keyvalue123456", false},
		{"concat MYAUTHORIZATION", "MYAUTHORIZATION: Basic dXNlcjpwYXNz", false},
		{"concat somepassword", "somepassword=Hunter2!", false},
		{"concat xapikey", "xapikey=keyvalue123456", false},
		{"concat awssecretaccesskey", "awssecretaccesskey: awssecretvalue123", false},
		{"json concat myapikey", `{"myapikey":"keyvalue123456"}`, true},
		{"json concat MYAPIKEY", `{"MYAPIKEY":"keyvalue123456"}`, true},
		{"json concat someauthorization", `{"someauthorization":"Basic dXNlcjpwYXNz"}`, true},
		{"json concat myauthorization", `{"myauthorization":"Basic dXNlcjpwYXNz"}`, true},
		{"C1 U+0080 between keyword and separator", "Authorization\u0080: Basic dXNlcjpwYXNz", false},
		{"C1 U+009F between keyword and separator", "password\u009f: Hunter2!", false},
		{"C1 U+0081 inside keyword", "Author\u0081ization: Basic dXNlcjpwYXNz", false},
		{"invalid UTF-8 between keyword and separator", "Authorization\x80: Basic dXNlcjpwYXNz", false},
		{"U+FFFD between keyword and separator", "Authorization\uFFFD: Basic dXNlcjpwYXNz", false},
		{"invalid UTF-8 inside keyword", "Author\x80ization: Basic dXNlcjpwYXNz", false},
		{"U+FFFD inside keyword", "Author\uFFFDization: Basic dXNlcjpwYXNz", false},
		{"C1 equals password", "password\u009f=Hunter2!", false},
		{"C1 after split keyword and separator", "foo: Authorization\u0080\\[REDACTED]\n: Basic dXNlcjpwYXNz", false},
		{"invalid UTF-8 with escaped split keyword", "Author\x80\\\nization: Basic dXNlcjpwYXNz", false},
		{"json C1 key", "{\"Authorization\u0080\":\"Basic dXNlcjpwYXNz\"}", true},
		{"json C1 passwordHash key", "{\"passwordHash\u009f\":\"Hunter2!\"}", true},
		{"json U+FFFD key", "{\"Authorization\uFFFD\":\"Basic dXNlcjpwYXNz\"}", true},
		{"json invalid UTF-8 key", "{\"Authorization\x80\":\"Basic dXNlcjpwYXNz\"}", true},
		{"split authorization 65 spaces", "Author" + strings.Repeat(" ", 65) + "ization: Basic dXNlcjpwYXNz", false},
		{"split authorization 65 newlines", "Author" + strings.Repeat("\n", 65) + "ization: Basic dXNlcjpwYXNz", false},
		{"split authorization 65 backslashes", "Author" + strings.Repeat("\\", 65) + "ization: Basic dXNlcjpwYXNz", false},
		{"split authorization 65 escaped newlines", "Author" + strings.Repeat("\\\n", 65) + "ization: Basic dXNlcjpwYXNz", false},
		{"split authorization 512 spaces", "Author" + strings.Repeat(" ", 512) + "ization: Basic dXNlcjpwYXNz", false},
		{"split authorization bracket wrapper", "Author[ization]: Basic dXNlcjpwYXNz", false},
		{"split authorization bracket wrapper newline", "Author\n[ization]: Basic dXNlcjpwYXNz", false},
		{"split authorization paren wrapper", "Author(ization): Basic dXNlcjpwYXNz", false},
		{"split authorization brace wrapper", "Author{ization}: Basic dXNlcjpwYXNz", false},
		{"split authorization nested wrappers", "Author[({ization})]: Basic dXNlcjpwYXNz", false},
		{"split authorization space bracket wrapper", "Author [ization]: Basic dXNlcjpwYXNz", false},
		{"split authorization long gap bracket wrapper", "Author" + strings.Repeat(" ", 65) + "[ization]: Basic dXNlcjpwYXNz", false},
		{"split password bracket wrapper", "pass[word]: Hunter2!", false},
		{"split password paren wrapper", "pass(word)=Hunter2!", false},
		{"wrapper around authorization before separator", "Authorization[: Basic dXNlcjpwYXNz", false},
	}
	for _, extra := range extraVariants {
		variants = append(variants, extra)
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, hasSecretPattern(tc.raw))
			require.ErrorIs(t, validateExportEntry("evidence/headers.txt", []byte(tc.raw), f.red, true), ErrRedactionLeak)
			clean, err := scrubExportOutput([]byte(tc.raw), f.red, true)
			require.NoError(t, err)
			for _, leak := range []string{
				"dXNlcjpwYXNz", "session=abc123", "quoted-secret",
				"Hunter2!", "jsonapikey", "clientsecretvalue", "mysecret",
				"tok_abcdefghijk", "refreshtok123", "user@example.com", "+1-555-123-4567", "theme=dark",
				"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "plainawssecretvalue", "plainkeyidvalue",
				"opaque", "123456", "Hunter2!secret", "abc", "abcdef", "ghijkl", "mnopqr", "stuvwx",
				"codevalue", "certvalue", "sshkeyvalue", "value3", "yzabcd", "efghij", "abcdef123456",
				"keyvalue123456", "secval123", "suffixsecret42", "moresecret", "accesstok456", "authvalue123", "passvalue123",
				"credval123", "awssecretvalue123",
			} {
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

	safeJSON := `{"secretary":"secretaryvalue","credential_id":"credentialidvalue","secret_name":"secretnamevalue","oauth":"oauthvalue","token_scope_hash":"scopehash","key_fingerprint":"fpsafe","public_key":"pubkeysafe","key_id":"kidsafe","token_type":"bearsafe","password_policy":"policysafe"}`
	require.False(t, hasSecretPattern(safeJSON))
	safeClean, err := scrubExportOutput([]byte(safeJSON), f.red, true)
	require.NoError(t, err)
	require.Equal(t, safeJSON, string(safeClean))

	// PII-only JSON keys are detected by the PII floor (not the secret
	// pattern floor) and scrubbed to valid JSON.
	piiKeys := []byte(`{"user@example.com":"value","+1-555-123-4567":"value2"}`)
	require.False(t, hasSecretPattern(string(piiKeys)))
	require.True(t, hasPIIPattern(string(piiKeys)))
	require.ErrorIs(t, validateExportEntry("evidence/pii.json", piiKeys, f.red, true), ErrRedactionLeak)
	piiClean, err := scrubExportOutput(piiKeys, f.red, true)
	require.NoError(t, err)
	require.True(t, json.Valid(piiClean), string(piiClean))
	require.NotContains(t, string(piiClean), "user@example.com")
	require.NotContains(t, string(piiClean), "+1-555-123-4567")
	require.NoError(t, validateExportEntry("evidence/pii.json", piiClean, f.red, true))

	// ValidateDocument detects every secret/PII variant in a forged document.
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	rawDoc, err := json.Marshal(doc)
	require.NoError(t, err)
	for _, tc := range variants {
		var forged Document
		require.NoError(t, json.Unmarshal(rawDoc, &forged))
		forged.ground = doc.ground
		forged.redactor = doc.redactor
		for i := range forged.Findings {
			if len(forged.Findings[i].Evidence) > 0 {
				forged.Findings[i].Evidence[0].Excerpt = tc.raw
				break
			}
		}
		var joined strings.Builder
		for _, e := range ValidateDocument(&forged, ledger, f.red) {
			joined.WriteString(e.Error())
			joined.WriteByte('\n')
		}
		require.Contains(t, joined.String(), "secret pattern detected", tc.name)
	}
	var forgedPII Document
	require.NoError(t, json.Unmarshal(rawDoc, &forgedPII))
	forgedPII.ground = doc.ground
	forgedPII.redactor = doc.redactor
	for i := range forgedPII.Findings {
		if len(forgedPII.Findings[i].Evidence) > 0 {
			forgedPII.Findings[i].Evidence[0].Excerpt = string(piiKeys)
			break
		}
	}
	var piiJoined strings.Builder
	for _, e := range ValidateDocument(&forgedPII, ledger, f.red) {
		piiJoined.WriteString(e.Error())
		piiJoined.WriteByte('\n')
	}
	require.Contains(t, piiJoined.String(), "PII pattern detected")
}

func TestRedactedPlaceholderTextIsNotFlagged(t *testing.T) {
	s := "12252daa-34da-455f-9018-e8b4c3829d52 — Users table exfiltrated unauthenticated: [REDACTED_SECRET] — unverified (appendix only)"
	require.False(t, hasSecretPattern(s))
	require.False(t, hasPIIPattern(s))
}

func TestNormalizeReportFindingTitle(t *testing.T) {
	base := normalizeReportFindingTitle("Public /ftp/ directory listing served despite robots.txt disallow")
	require.NotEmpty(t, base)
	require.Equal(t, base, normalizeReportFindingTitle("Public /ftp/ directory listing served despite robots.txt disallow (CONFIRMED)"))
	require.Equal(t, base, normalizeReportFindingTitle("Public /ftp/ directory listing served despite robots.txt disallow (independently reproduced, unchanged)"))
	require.Equal(t, base, normalizeReportFindingTitle("Public /ftp/ directory listing served despite robots.txt disallow (independently reprodu..."))
}

func TestDecodedJSONEscapedSecretValidators(t *testing.T) {
	f := seedProfileFixture(t)
	opts := poc.SanitizeOptions{RedactPII: true}
	variants := []struct {
		name       string
		raw        string
		expectJSON bool
	}{
		{"json unicode vault secret", `{"note":"Sup3r\u0053ecret!"}`, true},
		{"json unicode sk token", `{"note":"sk-abcdefg\u0068"}`, true},
		{"json unicode email", `{"note":"alice\u0040example.com"}`, true},
		{"json unicode aws key", `{"note":"AKIAABCDEFGHIJKLMN\u004fP"}`, true},
		{"allowlisted key decoded vault secret", `{"secret_name":"Sup3r\u0053ecret!"}`, true},
		{"nested array decoded vault secret", `{"items":["Sup3r\u0053ecret!"]}`, true},
		{"embedded json unicode vault secret", `prefix {"note":"Sup3r\u0053ecret!"} suffix`, false},
		{"embedded json unicode sk token", `prefix {"note":"sk-abcdefg\u0068"} suffix`, false},
		{"escaped json layer unicode secret", `{\"note\":\"Sup3r\\u0053ecret!\"}`, false},
	}
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	rawDoc, err := json.Marshal(doc)
	require.NoError(t, err)
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, poc.DetectResidualCredentialLeak([]byte(tc.raw), f.red, opts), tc.raw)
			require.ErrorIs(t, validateExportEntry("report.json", []byte(tc.raw), f.red, true), ErrRedactionLeak, tc.raw)
			clean, serr := scrubExportOutput([]byte(tc.raw), f.red, true)
			if serr != nil {
				require.ErrorIs(t, serr, poc.ErrResidualSecret, tc.name)
			} else {
				require.False(t, poc.DetectResidualCredentialLeak(clean, f.red, opts), string(clean))
				require.NoError(t, validateExportEntry("report.json", clean, f.red, true), string(clean))
				if tc.expectJSON {
					require.True(t, json.Valid(clean), string(clean))
				}
				clean2, err2 := scrubExportOutput(clean, f.red, true)
				require.NoError(t, err2)
				require.Equal(t, string(clean), string(clean2))
			}
			var forged Document
			require.NoError(t, json.Unmarshal(rawDoc, &forged))
			forged.ground = doc.ground
			forged.redactor = doc.redactor
			set := false
			for i := range forged.Findings {
				if len(forged.Findings[i].Evidence) > 0 {
					forged.Findings[i].Evidence[0].Excerpt = tc.raw
					set = true
					break
				}
			}
			require.True(t, set)
			var joined strings.Builder
			for _, e := range ValidateDocument(&forged, ledger, f.red) {
				joined.WriteString(e.Error())
				joined.WriteByte('\n')
			}
			require.NotEmpty(t, joined.String(), tc.name)
			require.Contains(t, joined.String(), "pattern detected", tc.name)
		})
	}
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
