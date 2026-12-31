package poc

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type pocFixture struct {
	ctx   context.Context
	st    *store.Store
	arts  *artifacts.Store
	red   *vault.Redactor
	engID string
	runID string
	fnd   domain.Finding
	poc   domain.POC
	now   time.Time
	deps  BuildDeps
}

func newPOCFixture(t *testing.T, script string) *pocFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "poc.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)
	engID := "eng-poc"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: engID, Name: "Poc Eng", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}))
	runID := "run-poc"
	require.NoError(t, st.CreateRun(ctx, domain.Run{ID: runID, EngagementID: engID, Goal: "poc", Origin: domain.OriginAPI, Status: domain.RunCompleted, CreatedAt: now}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return now }}
	scriptArt, err := arts.Put(ctx, runID, "poc_script", domain.ArtifactUntrusted, "text/x-python", []byte(script))
	require.NoError(t, err)
	fnd := domain.Finding{ID: "f-poc", EngagementID: engID, RunID: runID, NodeID: "node-1", Title: "Verified PoC finding", Severity: domain.SeverityHigh, VulnClass: "web", Status: domain.FindingStatusVerified, Summary: "summary", Impact: "impact", Remediation: "fix", Confidence: 0.9, ProvenanceAgent: "analyst", ProvenanceNode: "node-1", MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now}
	require.NoError(t, st.CreateFinding(ctx, fnd))
	pocRow := domain.POC{ID: "poc-1", FindingID: "f-poc", Title: "PoC one", Language: domain.POCLanguagePython, ScriptArtifactID: scriptArt.ID, Entrypoint: "poc.py", ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`, Status: domain.POCStatusVerified, LicenseNote: "MIT", CreatedAt: now, UpdatedAt: now}
	require.NoError(t, st.CreatePOC(ctx, pocRow))
	red := vault.NewRedactor()
	red.AddSecret("Sup3rSecret!")
	return &pocFixture{ctx: ctx, st: st, arts: arts, red: red, engID: engID, runID: runID, fnd: fnd, poc: pocRow, now: now,
		deps: BuildDeps{Store: st, Artifacts: arts, Redactor: red, Now: func() time.Time { return now }}}
}

func TestBuildPackageForVerifiedFindingRedactsSecrets(t *testing.T) {
	script := "#!/usr/bin/env python3\n# Authorization: Bearer sk-SECRETVALUE123456\n# Cookie: session=abc123\n# Sup3rSecret! password=Hunter2! user a@b.com\nprint('PWNED')\n"
	f := newPOCFixture(t, script)
	pkg, err := BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: f.poc.ID, RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, "poc.py", pkg.Entrypoint)
	require.Equal(t, "python3", pkg.Interpreter)
	require.NotEmpty(t, pkg.ManifestSHA256)
	require.Equal(t, pkg.ManifestSHA256, sha256Hex(mustManifestJSON(t, pkg)))
	require.Equal(t, f.poc.CreatedAt, pkg.Manifest.CreatedAt)
	require.Equal(t, "verified", string(f.fnd.Status))
	require.NotEmpty(t, pkg.VerificationHash)
	paths := []string{}
	for _, pf := range pkg.Files {
		paths = append(paths, pf.Path)
		require.Equal(t, sha256Hex(pf.Data), pf.SHA256)
		require.Equal(t, int64(len(pf.Data)), pf.Size)
		require.NotContains(t, string(pf.Data), "Sup3rSecret!")
		require.NotContains(t, string(pf.Data), "sk-SECRETVALUE123456")
		require.NotContains(t, string(pf.Data), "abc123")
		require.NotContains(t, string(pf.Data), "a@b.com")
		require.NotContains(t, string(pf.Data), "Hunter2!")
	}
	require.Contains(t, paths, "README.md")
	require.Contains(t, paths, "poc.py")
	require.Contains(t, paths, "metadata.json")
	require.NotContains(t, paths, "requirements.txt")
	require.Greater(t, pkg.RedactionCount, 0)
	// Manifest hashes match content files.
	for _, mf := range pkg.Manifest.Files {
		found := false
		for _, pf := range pkg.Files {
			if pf.Path == mf.Path {
				found = true
				require.Equal(t, pf.SHA256, mf.SHA256)
				require.Equal(t, pf.Size, mf.Size)
			}
		}
		require.True(t, found, mf.Path)
	}
	// Deterministic across builds.
	pkg2, err := BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: f.poc.ID, RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, pkg.Manifest, pkg2.Manifest)
	require.Equal(t, pkg.ManifestSHA256, pkg2.ManifestSHA256)
	require.Equal(t, mustManifestJSON(t, pkg), mustManifestJSON(t, pkg2))
	// Preview bounded/redacted.
	prev := Preview(pkg)
	require.NotEmpty(t, prev.Files)
	for _, pf := range prev.Files {
		require.LessOrEqual(t, len(pf.Excerpt), 4096)
		require.NotContains(t, pf.Excerpt, "Sup3rSecret!")
		require.NotContains(t, pf.Excerpt, "sk-SECRETVALUE123456")
	}
	// ValidatePackage passes.
	require.Empty(t, ValidatePackage(pkg, &ValidateLedger{FindingID: f.fnd.ID, POCID: f.poc.ID, ScriptArtifactID: f.poc.ScriptArtifactID, ExpectedCheckJSON: f.poc.ExpectedCheckJSON, FindingVerified: true}, f.red))
	// Candidate/unverified findings can be packaged for approved verification
	// replay; rejected findings remain rejected.
	unv := f.fnd
	unv.ID = "f-unverified"
	unv.Status = domain.FindingStatusUnverified
	require.NoError(t, f.st.CreateFinding(f.ctx, unv))
	unvPoc := f.poc
	unvPoc.ID = "poc-unverified"
	unvPoc.FindingID = unv.ID
	require.NoError(t, f.st.CreatePOC(f.ctx, unvPoc))
	_, err = BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: unv.ID, POCID: unvPoc.ID})
	require.NoError(t, err)
	rej := f.fnd
	rej.ID = "f-rejected-package"
	rej.Status = domain.FindingStatusRejected
	require.NoError(t, f.st.CreateFinding(f.ctx, rej))
	rejPoc := f.poc
	rejPoc.ID = "poc-rejected"
	rejPoc.FindingID = rej.ID
	require.NoError(t, f.st.CreatePOC(f.ctx, rejPoc))
	_, err = BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: rej.ID, POCID: rejPoc.ID})
	require.ErrorIs(t, err, ErrFindingNotVerified)
	// invalid expected check
	badPoc := f.poc
	badPoc.ID = "poc-bad"
	badPoc.FindingID = f.fnd.ID
	badPoc.ExpectedCheckJSON = `{"kind":"regex","value":"x"}`
	require.NoError(t, f.st.CreatePOC(f.ctx, badPoc))
	_, err = BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: badPoc.ID})
	require.Error(t, err)
	// nil redactor
	d := f.deps
	d.Redactor = nil
	_, err = BuildPackage(f.ctx, d, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: f.poc.ID})
	require.ErrorIs(t, err, ErrRedactorRequired)
	// unsupported language other
	other := f.poc
	other.ID = "poc-other"
	other.Language = domain.POCLanguageOther
	require.NoError(t, f.st.CreatePOC(f.ctx, other))
	_, err = BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: other.ID})
	require.ErrorIs(t, err, ErrUnsupportedLanguage)
	// requirements included only when declared.
	_, err = f.st.DB().ExecContext(f.ctx, `UPDATE findings SET metadata_json=? WHERE id=?`, `{"poc_requirements":["requests","urllib3"]}`, f.fnd.ID)
	require.NoError(t, err)
	pkgReq, err := BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: f.poc.ID})
	require.NoError(t, err)
	foundReq := false
	for _, pf := range pkgReq.Files {
		if pf.Path == "requirements.txt" {
			foundReq = true
			require.Contains(t, string(pf.Data), "requests")
		}
	}
	require.True(t, foundReq)
}

func TestValidatePackageDecodedJSONSecretsAndEmbeddedFragments(t *testing.T) {
	f := newPOCFixture(t, "print('PWNED')\n")
	pkg, err := BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: f.poc.ID, RedactPII: true})
	require.NoError(t, err)
	ledger := &ValidateLedger{FindingID: f.fnd.ID, POCID: f.poc.ID, ScriptArtifactID: f.poc.ScriptArtifactID, ExpectedCheckJSON: f.poc.ExpectedCheckJSON, FindingVerified: true}
	require.Empty(t, ValidatePackage(pkg, ledger, f.red))
	errorText := func(errs []error) string {
		var b strings.Builder
		for _, e := range errs {
			b.WriteString(e.Error())
			b.WriteByte('\n')
		}
		return b.String()
	}
	for _, tc := range decodedJSONSecretRepros {
		bad := *pkg
		bad.Files = append([]PackageFile{}, pkg.Files...)
		for i := range bad.Files {
			if bad.Files[i].Path == "poc.py" {
				bad.Files[i].Data = []byte(tc.raw)
				bad.Files[i].SHA256 = sha256Hex(bad.Files[i].Data)
				bad.Files[i].Size = int64(len(bad.Files[i].Data))
			}
		}
		errs := ValidatePackage(&bad, ledger, f.red)
		require.NotEmpty(t, errs, tc.name)
		require.Contains(t, errorText(errs), "secret or PII pattern", tc.name)
	}
}

func TestPackagePathSafetyAndCaps(t *testing.T) {
	big := strings.Repeat("A", 300*1024)
	f := newPOCFixture(t, big)
	_, err := BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: f.poc.ID})
	require.Error(t, err)
	f2 := newPOCFixture(t, "print('PWNED')\x00binary")
	_, err = BuildPackage(f2.ctx, f2.deps, BuildInput{EngagementID: f2.engID, RunID: f2.runID, FindingID: f2.fnd.ID, POCID: f2.poc.ID})
	require.Error(t, err)
	// weird IDs sanitized in preview paths; missing artifact rejected.
	f3 := newPOCFixture(t, "print('PWNED')")
	p := f3.poc
	p.ID = "poc-missing-art"
	p.ScriptArtifactID = "art-missing"
	require.NoError(t, f3.st.CreatePOC(f3.ctx, p))
	_, err = BuildPackage(f3.ctx, f3.deps, BuildInput{EngagementID: f3.engID, RunID: f3.runID, FindingID: f3.fnd.ID, POCID: p.ID})
	require.Error(t, err)
	// Unsupported manifest tamper validation.
	pkg, err := BuildPackage(f3.ctx, f3.deps, BuildInput{EngagementID: f3.engID, RunID: f3.runID, FindingID: f3.fnd.ID, POCID: f3.poc.ID})
	require.NoError(t, err)
	bad := *pkg
	bad.Files = append([]PackageFile{}, pkg.Files...)
	bad.Files[1].Path = "../evil.py"
	require.NotEmpty(t, ValidatePackage(&bad, nil, f3.red))
	// metadata file must exist and match.
	badManifest := *pkg
	badManifest.Manifest.POCID = "other"
	require.NotEmpty(t, ValidatePackage(&badManifest, nil, f3.red))
	// Secret pattern in file rejected.
	badSecret := *pkg
	badSecret.Files = append([]PackageFile{}, pkg.Files...)
	for i := range badSecret.Files {
		if badSecret.Files[i].Path == "poc.py" {
			badSecret.Files[i].Data = []byte("Authorization: Bearer sk-SECRETVALUE123456")
			badSecret.Files[i].SHA256 = sha256Hex(badSecret.Files[i].Data)
			badSecret.Files[i].Size = int64(len(badSecret.Files[i].Data))
		}
	}
	require.NotEmpty(t, ValidatePackage(&badSecret, nil, f3.red))
	// Non-lab packages flag the exploited credential pattern...
	nonLabFlagged := false
	for _, e := range ValidatePackage(&badSecret, &ValidateLedger{}, f3.red) {
		if strings.Contains(e.Error(), "secret or PII pattern") {
			nonLabFlagged = true
		}
	}
	require.True(t, nonLabFlagged, "non-lab package must flag secret/PII pattern")
	// ...but a LAB engagement retains it as training data (pattern check skipped);
	// other structural errors may still be present, so assert only its absence.
	for _, e := range ValidatePackage(&badSecret, &ValidateLedger{LabEngagement: true}, f3.red) {
		require.NotContains(t, e.Error(), "secret or PII pattern",
			"lab package must retain exploited credential pattern")
	}
	// Operator-vault secrets are still rejected even for labs.
	vaultLeak := *pkg
	vaultLeak.Files = append([]PackageFile{}, pkg.Files...)
	for i := range vaultLeak.Files {
		if vaultLeak.Files[i].Path == "poc.py" {
			vaultLeak.Files[i].Data = []byte("token=Sup3rSecret!")
			vaultLeak.Files[i].SHA256 = sha256Hex(vaultLeak.Files[i].Data)
			vaultLeak.Files[i].Size = int64(len(vaultLeak.Files[i].Data))
		}
	}
	vaultFlagged := false
	for _, e := range ValidatePackage(&vaultLeak, &ValidateLedger{LabEngagement: true}, f3.red) {
		if strings.Contains(e.Error(), "vault secret") {
			vaultFlagged = true
		}
	}
	require.True(t, vaultFlagged, "lab package must still reject operator-vault secret")
	// Ensure no files created on host for package files (package builder is pure).
	_, err = os.Stat(filepath.Join(f3.arts.Dir, "poc.py"))
	require.Error(t, err)
}

func TestSecurityCheckKindsAndSafetyInvariants(t *testing.T) {
	ctx := context.Background()
	in := SecurityCheckInput{ExpectedCheck: ExpectedCheck{Kind: "marker", Value: "PWNED"}, Stdout: []byte("hello PWNED"), ExitCode: 0, ContainerCleaned: true, CleanStateVerified: true, ScopeVerified: true}
	res, err := SecurityCheck(ctx, in)
	require.NoError(t, err)
	require.True(t, res.Passed)
	require.True(t, res.ExpectedMatched)
	require.True(t, res.SafetyPassed)
	// marker case sensitive fail
	in.Stdout = []byte("pwned")
	res, err = SecurityCheck(ctx, in)
	require.NoError(t, err)
	require.False(t, res.Passed)
	require.Contains(t, res.Reasons, "expected_mismatch")
	// status pass/fail
	st := in
	st.ExpectedCheck = ExpectedCheck{Kind: "status", Value: "0"}
	st.Stdout = nil
	st.ExitCode = 0
	res, _ = SecurityCheck(ctx, st)
	require.True(t, res.Passed)
	st.ExitCode = 1
	res, _ = SecurityCheck(ctx, st)
	require.False(t, res.Passed)
	// http status
	hs := in
	hs.ExpectedCheck = ExpectedCheck{Kind: "http_status", StatusCode: 200}
	hs.HTTPStatus = 200
	res, _ = SecurityCheck(ctx, hs)
	require.True(t, res.Passed)
	require.True(t, res.HTTPStatusMatched)
	hs.HTTPStatus = 500
	res, _ = SecurityCheck(ctx, hs)
	require.False(t, res.Passed)
	// json path
	jp := in
	jp.ExpectedCheck = ExpectedCheck{Kind: "json_path", JSONPath: "$.user.id", Value: "42"}
	jp.Stdout = []byte(`{"user":{"id":42},"ok":true}`)
	res, _ = SecurityCheck(ctx, jp)
	require.True(t, res.Passed)
	require.True(t, res.JSONPathMatched)
	jp.Stdout = []byte(`{"user":{}}`)
	res, _ = SecurityCheck(ctx, jp)
	require.False(t, res.Passed)
	require.Contains(t, res.Reasons, "json_path_missing")
	// each safety flag false fails even expected matches
	for _, mut := range []func(*SecurityCheckInput){
		func(i *SecurityCheckInput) { i.ContainerCleaned = false },
		func(i *SecurityCheckInput) { i.CleanStateVerified = false },
		func(i *SecurityCheckInput) { i.ScopeVerified = false },
	} {
		x := in
		x.Stdout = []byte("PWNED")
		mut(&x)
		res, err = SecurityCheck(ctx, x)
		require.NoError(t, err)
		require.False(t, res.Passed)
		require.False(t, res.SafetyPassed)
	}
	// invalid expected check / oversized / cancelled ctx -> error
	_, err = SecurityCheck(ctx, SecurityCheckInput{ExpectedCheck: ExpectedCheck{Kind: "bogus"}})
	require.Error(t, err)
	over := SecurityCheckInput{ExpectedCheck: ExpectedCheck{Kind: "marker", Value: "X"}, Stdout: make([]byte, 300*1024)}
	_, err = SecurityCheck(ctx, over)
	require.Error(t, err)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = SecurityCheck(cctx, in)
	require.Error(t, err)
	_, err = SecurityCheck(nil, in)
	require.Error(t, err)
	// ValidateExpectedCheck kinds
	require.NoError(t, ValidateExpectedCheck(ExpectedCheck{Kind: "marker", Value: "PWNED"}))
	require.Error(t, ValidateExpectedCheck(ExpectedCheck{Kind: "marker", Value: strings.Repeat("A", 201)}))
	require.NoError(t, ValidateExpectedCheck(ExpectedCheck{Kind: "status", Value: "255"}))
	require.Error(t, ValidateExpectedCheck(ExpectedCheck{Kind: "status", Value: "256"}))
	require.NoError(t, ValidateExpectedCheck(ExpectedCheck{Kind: "http_status", StatusCode: 404}))
	require.Error(t, ValidateExpectedCheck(ExpectedCheck{Kind: "http_status", StatusCode: 99}))
	require.NoError(t, ValidateExpectedCheck(ExpectedCheck{Kind: "json_path", JSONPath: "$.a.b_1", Value: "true"}))
	require.Error(t, ValidateExpectedCheck(ExpectedCheck{Kind: "json_path", JSONPath: "a.b", Value: "x"}))
	require.Error(t, ValidateExpectedCheck(ExpectedCheck{Kind: "json_path", JSONPath: "$.a..b", Value: "x"}))
}

func mustManifestJSON(t *testing.T, pkg *Package) []byte {
	t.Helper()
	b, err := PlanPackageArtifact(pkg)
	require.NoError(t, err)
	var m Manifest
	require.NoError(t, json.Unmarshal(b, &m))
	return b
}

func TestValidatePackageStrictExpectedCheckAndRequiredReadme(t *testing.T) {
	f := newPOCFixture(t, "print('PWNED')\n")
	pkg, err := BuildPackage(f.ctx, f.deps, BuildInput{EngagementID: f.engID, RunID: f.runID, FindingID: f.fnd.ID, POCID: f.poc.ID, RedactPII: true})
	require.NoError(t, err)
	ledger := &ValidateLedger{FindingID: f.fnd.ID, POCID: f.poc.ID, ScriptArtifactID: f.poc.ScriptArtifactID, ExpectedCheckJSON: f.poc.ExpectedCheckJSON, FindingVerified: true}
	require.Empty(t, ValidatePackage(pkg, ledger, f.red))
	errorText := func(errs []error) string {
		var b strings.Builder
		for _, e := range errs {
			b.WriteString(e.Error())
			b.WriteByte('\n')
		}
		return b.String()
	}
	// Ledger supplied without a stored expected check fails closed.
	errs := ValidatePackage(pkg, &ValidateLedger{FindingVerified: true}, f.red)
	require.NotEmpty(t, errs)
	require.Contains(t, errorText(errs), "stored expected check is required")
	// JSON/quoted Authorization/Cookie headers (newline, array and nested
	// escaped forms) are detected and scrubbed in package files.
	bs6 := strings.Repeat("\\", 6)
	bs7 := strings.Repeat("\\", 7)
	bs65 := strings.Repeat("\\", 65)
	headerVariants := []string{
		"{\n \"Authorization\":\n  \"Basic dXNlcjpwYXNz\"\n}",
		`{"Cookie": ["session=abc123"]}`,
		`{"note":"{\"Authorization\": \"Basic dXNlcjpwYXNz\"}"}`,
		`{"note":"{\\\"Authorization\\\": \\\"Basic dXNlcjpwYXNz\\\"}"}`,
		`{\"Authorization\": \"Basic dXNlcjpwYXNz\", \"Cookie\": [\"session=abc123\"]}`,
		`{"password":"Hunter2!","api_key":"jsonapikey","client_secret":"clientsecretvalue","secret":"mysecret","token":"tok_abcdefghijk","refresh_token":"refreshtok123","token_scope_hash":"scopehashsafe","key_fingerprint":"fpsafe"}`,
		`{"user@example.com":"value","+1-555-123-4567":"value2","Authorization: Basic dXNlcjpwYXNz":"value3","api_key":"value4"}`,
		"Authorization: Basic\n  dXNlcjpwYXNz\nCookie: session=abc123\n  ; theme=dark",
		"{\"Authorization\u200b\":\"Basic dXNlcjpwYXNz\",\"pass\u200bword\":\"Hunter2!\"}",
		"{" + bs6 + "\"Authorization" + bs6 + "\": " + bs6 + "\"Basic dXNlcjpwYXNz\"}",
		"{" + bs7 + "\"Authorization" + bs7 + "\": " + bs7 + "\"Basic dXNlcjpwYXNz\"}",
		`{"SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","secret_access_key":"plainawssecretvalue","my_aws_access_key_id":"plainkeyidvalue","bearer":"opaque","jwt":"opaque","auth":"opaque","credential":"opaque","pass":"Hunter2!","pin":"123456","Author\u00a0ization":"Basic dXNlcjpwYXNz"}`,
		`log: {\"password\":\"Hunter2!\"}`,
		`{\"api_key\":\"jsonapikey\"}`,
		"{" + bs65 + "\"password" + bs65 + "\": " + bs65 + "\"Hunter2!secret\"" + bs65 + "}",
		`{"password[REDACTED]evil":"Hunter2!","token[REDACTED_SECRET]":"opaque","Authorization[REDACTED]":"Basic dXNlcjpwYXNz"}`,
		"Authorization[REDACTED]: Basic dXNlcjpwYXNz\npassword[REDACTED]=Hunter2!",
		"SecretAccessKey: \"abcdef\nghijkl\"\napi_key: \"mnopqr\nstuvwx\"",
		"api_key: \"abcdef\nghijkl",
		`{"authorization_code":"codevalue","certificate":"certvalue","ssh_key":"sshkeyvalue"}`,
		`{"Authorization: [REDACTED_SECRET]":"Basic dXNlcjpwYXNz","password: [REDACTED]":"Hunter2!"}`,
		"password: 'abcdef\nghijkl'\nsecret: 'mnopqr\nstuvwx'\ntoken: 'yzabcd\nefghij'",
		"password: abcdef\nghijkl\nsecret: mnopqr\nstuvwx\ntoken: yzabcd\nefghij",
		"password: [REDACTED]Hunter2!\nAuthorization: [REDACTED_SECRET] Basic dXNlcjpwYXNz",
		"password: \\[REDACTED]Hunter2!\npassword: \\[REDACTED_SECRET]Hunter2!",
		"password:\nHunter2!\npassword\n: Hunter2!\nsecret\n=\nHunter2!",
		"foo: Authorization\n: Basic dXNlcjpwYXNz\n2026-12-21T12:00:00Z: api_key\n: abcdef123456\nfoo: authorization_code\n: codevalue\nlog: certificate\n: certvalue",
		"foo: Authorization\n\\: Basic dXNlcjpwYXNz",
		"foo: Authorization \\[REDACTED]\n: Basic dXNlcjpwYXNz",
		"foo: Authorization \\\n: Basic dXNlcjpwYXNz",
		"password \\\n: Hunter2!",
		"api_key \\\n= abcdef123456",
		"foo: Authorization\n: Basic\n  dXNlcjpwYXNz",
		"foo: Authorization\n: Basic\n: dXNlcjpwYXNz",
	}
	for _, tc := range adversarialCredentialReproCases {
		headerVariants = append(headerVariants, tc.raw)
	}
	for _, variant := range headerVariants {
		require.True(t, hasPOCSecretPattern(variant), variant)
		san, serr := Sanitize([]byte(variant), f.red, SanitizeOptions{RedactPII: true})
		require.NoError(t, serr)
		require.False(t, hasPOCSecretPattern(string(san.Data)), string(san.Data))
		require.Equal(t, string(san.Data), f.red.RedactString(string(san.Data)))
		badHeader := *pkg
		badHeader.Files = append([]PackageFile{}, pkg.Files...)
		for i := range badHeader.Files {
			if badHeader.Files[i].Path == "poc.py" {
				badHeader.Files[i].Data = []byte(variant)
				badHeader.Files[i].SHA256 = sha256Hex(badHeader.Files[i].Data)
				badHeader.Files[i].Size = int64(len(badHeader.Files[i].Data))
			}
		}
		errs = ValidatePackage(&badHeader, ledger, f.red)
		require.NotEmpty(t, errs)
		require.Contains(t, errorText(errs), "secret or PII pattern")
	}
	// PII-only keys are caught by the package PII floor and scrubbed to valid
	// JSON without relying on a secret pattern.
	piiOnly := `{"user@example.com":"value","+1-555-123-4567":"value2"}`
	badPII := *pkg
	badPII.Files = append([]PackageFile{}, pkg.Files...)
	for i := range badPII.Files {
		if badPII.Files[i].Path == "poc.py" {
			badPII.Files[i].Data = []byte(piiOnly)
			badPII.Files[i].SHA256 = sha256Hex(badPII.Files[i].Data)
			badPII.Files[i].Size = int64(len(badPII.Files[i].Data))
		}
	}
	errs = ValidatePackage(&badPII, ledger, f.red)
	require.NotEmpty(t, errs)
	require.Contains(t, errorText(errs), "secret or PII pattern")
	piiSan, serr := Sanitize([]byte(piiOnly), f.red, SanitizeOptions{RedactPII: true})
	require.NoError(t, serr)
	require.True(t, json.Valid(piiSan.Data), string(piiSan.Data))
	require.NotContains(t, string(piiSan.Data), "user@example.com")
	require.NotContains(t, string(piiSan.Data), "+1-555-123-4567")
	// Tampered manifest expected check must fail even if verification hash is
	// unchanged and package ExpectedCheckJSON is blank.
	tampered := *pkg
	tampered.ExpectedCheckJSON = ""
	tampered.Manifest.ExpectedCheck.Value = "TAMPERED"
	errs = ValidatePackage(&tampered, ledger, f.red)
	require.NotEmpty(t, errs)
	text := errorText(errs)
	require.Contains(t, text, "expected_check_json")
	require.Contains(t, text, "does not match stored expected check")
	// ExpectedCheckJSON/manifest mismatch fails closed.
	mismatch := *pkg
	mismatch.ExpectedCheckJSON = `{"kind":"marker","value":"OTHER"}`
	errs = ValidatePackage(&mismatch, ledger, f.red)
	require.NotEmpty(t, errs)
	require.Contains(t, errorText(errs), "expected_check_json does not match manifest expected check")
	// README.md is mandatory; removing it must fail even if manifest metadata
	// is edited consistently enough to avoid unrelated errors.
	noReadme := *pkg
	noReadme.Files = nil
	for _, pf := range pkg.Files {
		if pf.Path == "README.md" {
			continue
		}
		noReadme.Files = append(noReadme.Files, pf)
	}
	errs = ValidatePackage(&noReadme, ledger, f.red)
	require.NotEmpty(t, errs)
	require.Contains(t, errorText(errs), "README.md is required")
}
