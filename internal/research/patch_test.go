package research

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func newPatchTestService(env *ingestEnv) *PatchService {
	return &PatchService{
		Store: env.st, Artifacts: env.arts, Redactor: vault.NewRedactor(),
		Now: func() time.Time { return env.now },
	}
}

func countPatchRows(t *testing.T, env *ingestEnv) int {
	t.Helper()
	var n int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM kb_patches`).Scan(&n))
	return n
}

func TestPatchImportValidationDedupeAndFTS(t *testing.T) {
	env := newIngestEnv(t)
	svc := newPatchTestService(env)
	diff := []byte("--- a/src/app.go\n+++ b/src/app.go\n@@ -1,2 +1,2 @@\n package app\n-func run(q string) { exec.Command(\"sh\", \"-c\", q) }\n+func run(q string) { exec.Command(q) }\n")

	imp := PatchImport{
		CVEID:          "cve-2024-7777",
		Source:         "advisory-fixture",
		Title:          "Fix unsafe command invocation in run",
		RepoURL:        "https://example.org/advisories/CVE-2024-7777",
		License:        "MIT",
		LicenseNote:    "public advisory patch",
		PatchRef:       "commit-abcdef",
		Trust:          "verified",
		ProvenanceJSON: `{"advisory":"https://example.org/advisories/CVE-2024-7777"}`,
		Diff:           diff,
	}
	rec, created, err := svc.ImportPatchIfNew(env.ctx, imp)
	require.NoError(t, err)
	require.True(t, created)
	require.NotEmpty(t, rec.ID)
	require.Equal(t, "CVE-2024-7777", rec.CVEID)
	require.Equal(t, "advisory-fixture", rec.Source)
	require.Equal(t, "MIT", rec.License)
	require.Equal(t, "public advisory patch", rec.LicenseNote)
	require.Equal(t, domain.PatchTrustVerified, rec.Trust)
	require.Equal(t, imp.ProvenanceJSON, rec.ProvenanceJSON)
	require.Equal(t, sha256Hex(string(diff)), rec.DiffSHA256)
	require.NotEmpty(t, rec.DiffArtifactID)
	require.WithinDuration(t, env.now, rec.CreatedAt, time.Second)

	data, art, err := env.arts.Read(env.ctx, rec.DiffArtifactID, int64(len(diff))+16)
	require.NoError(t, err)
	require.Equal(t, diff, data)
	require.NotNil(t, art)
	require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	require.Equal(t, "text/plain", art.MediaType)
	require.Equal(t, rec.DiffSHA256, art.SHA256)

	// Duplicate import returns the existing record; created=false and original
	// fields are preserved.
	dup := imp
	dup.Title = "different title"
	dup.Trust = "untrusted"
	rec2, created2, err := svc.ImportPatchIfNew(env.ctx, dup)
	require.NoError(t, err)
	require.False(t, created2)
	require.Equal(t, rec.ID, rec2.ID)
	require.Equal(t, rec.Title, rec2.Title)
	rec3, err := svc.ImportPatch(env.ctx, dup)
	require.NoError(t, err)
	require.Equal(t, rec.ID, rec3.ID)
	require.Equal(t, 1, countPatchRows(t, env))

	// Default trust is curated; JSON-string provenance is accepted.
	diff2 := []byte("--- a/src/app.go\n+++ b/src/app.go\n@@ -1,2 +1,2 @@\n package main\n-func run(q string) { exec.Command(\"sh\", \"-c\", q) }\n+func run(q string) { exec.Command(q) }\n")
	imp2 := PatchImport{
		CVEID: "CVE-2024-7778", Source: "advisory-fixture",
		Title: "Default trust patch", License: "Apache-2.0",
		ProvenanceJSON: `"plain-string-provenance"`, Diff: diff2,
	}
	recDefault, created, err := svc.ImportPatchIfNew(env.ctx, imp2)
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, domain.PatchTrustCurated, recDefault.Trust)

	// A plain non-empty provenance string is also accepted.
	diff2b := []byte("--- a/src/app.go\n+++ b/src/app.go\n@@ -1,2 +1,2 @@\n package buf\n-func run(q string) { exec.Command(\"sh\", \"-c\", q) }\n+func run(q string) { exec.Command(q) }\n")
	recPlain, err := svc.ImportPatch(env.ctx, PatchImport{
		Source: "advisory-fixture", Title: "Plain provenance patch",
		License: "MIT", ProvenanceJSON: "advisory-note", Diff: diff2b,
	})
	require.NoError(t, err)
	require.Equal(t, "advisory-note", recPlain.ProvenanceJSON)

	// Secret in diff is redacted before artifact persistence; DiffSHA256 is
	// the hash of the redacted bytes.
	secretDiff := []byte("--- a/conf/app.env\n+++ b/conf/app.env\n@@ -1,1 +1,2 @@\n-DB_PASSWORD=old\n+DB_PASSWORD=SuperSecretSentinel123!\n+aws=AKIAIOSFODNN7EXAMPLE\n")
	recSecret, err := svc.ImportPatch(env.ctx, PatchImport{
		CVEID: "CVE-2024-7779", Source: "advisory-fixture",
		Title: "Secret bearing patch", License: "MIT",
		ProvenanceJSON: `{"source":"fixture"}`, Diff: secretDiff,
	})
	require.NoError(t, err)
	secretData, _, err := env.arts.Read(env.ctx, recSecret.DiffArtifactID, 0)
	require.NoError(t, err)
	require.NotContains(t, string(secretData), "SuperSecretSentinel123!")
	require.NotContains(t, string(secretData), "AKIAIOSFODNN7EXAMPLE")
	require.Contains(t, string(secretData), "[REDACTED")
	require.Equal(t, sha256Hex(string(secretData)), recSecret.DiffSHA256)
	require.NotEqual(t, sha256Hex(string(secretDiff)), recSecret.DiffSHA256)

	// FindPatchByCVE is canonical and fail-closed.
	found, err := svc.FindPatchByCVE(env.ctx, "cve-2024-7777")
	require.NoError(t, err)
	require.Equal(t, rec.ID, found.ID)
	_, err = svc.FindPatchByCVE(env.ctx, "CVE-2099-0000")
	require.Error(t, err)
	require.True(t, errors.Is(err, store.ErrNotFound))

	// FTS search finds title/CVE and sanitizes hostile queries.
	hits, err := svc.SearchPatchesFTS(env.ctx, "unsafe", 10)
	require.NoError(t, err)
	require.NotEmpty(t, hits)
	foundViaFTS := false
	for _, hit := range hits {
		require.LessOrEqual(t, len([]rune(hit.Snippet)), 240)
		if hit.ID == rec.ID {
			foundViaFTS = true
		}
	}
	require.True(t, foundViaFTS)
	cveHits, err := svc.SearchPatchesFTS(env.ctx, "CVE-2024-7778", 10)
	require.NoError(t, err)
	require.NotEmpty(t, cveHits)
	for _, raw := range []string{`unsafe" OR "1"="1`, `CVE-2024-7777 OR DROP TABLE`, `***`, `(((`} {
		_, err := svc.SearchPatchesFTS(env.ctx, raw, 10)
		require.NoError(t, err, raw)
	}
}

func TestPatchImportRejectsUnsafeInputs(t *testing.T) {
	env := newIngestEnv(t)
	svc := newPatchTestService(env)
	baseDiff := []byte("--- a/src/app.go\n+++ b/src/app.go\n@@ -1,2 +1,2 @@\n package app\n-func run(q string) { exec.Command(\"sh\", \"-c\", q) }\n+func run(q string) { exec.Command(q) }\n")
	base := PatchImport{
		CVEID: "CVE-2024-8888", Source: "advisory-fixture",
		Title: "Valid baseline", RepoURL: "https://example.org/advisory",
		License: "MIT", ProvenanceJSON: `{"source":"fixture"}`,
		Diff: baseDiff,
	}
	bigDiff := append(append([]byte(nil), []byte("--- a/src/big.txt\n+++ b/src/big.txt\n@@ -0,0 +1,1 @@\n+")...), bytes.Repeat([]byte("a"), MaxPatchDiffBytes)...)
	var manyLines bytes.Buffer
	manyLines.WriteString("--- a/src/many.txt\n+++ b/src/many.txt\n@@ -0,0 +1,20001 @@\n")
	for i := 0; i < MaxPatchDiffLines+1; i++ {
		manyLines.WriteString("+x\n")
	}

	cases := []struct {
		name string
		mut  func(*PatchImport)
	}{
		{"missing license", func(p *PatchImport) { p.License = "" }},
		{"blank license", func(p *PatchImport) { p.License = "   " }},
		{"missing provenance", func(p *PatchImport) { p.ProvenanceJSON = "" }},
		{"blank provenance", func(p *PatchImport) { p.ProvenanceJSON = "  " }},
		{"array provenance", func(p *PatchImport) { p.ProvenanceJSON = `["x"]` }},
		{"oversized provenance", func(p *PatchImport) {
			p.ProvenanceJSON = `{"x":"` + strings.Repeat("a", MaxPatchProvenanceBytes+16) + `"}`
		}},
		{"malformed object provenance", func(p *PatchImport) { p.ProvenanceJSON = `{"x":` }},
		{"invalid trust", func(p *PatchImport) { p.Trust = "totally-trusted" }},
		{"ftp url", func(p *PatchImport) { p.RepoURL = "ftp://example.org/x" }},
		{"url credentials", func(p *PatchImport) { p.RepoURL = "https://user:pass@example.org/x" }},
		{"metadata ipv4", func(p *PatchImport) { p.RepoURL = "http://169.254.169.254/latest/meta-data/" }},
		{"metadata ipv6", func(p *PatchImport) { p.RepoURL = "http://[fd00:ec2::254]/latest" }},
		{"metadata host", func(p *PatchImport) { p.RepoURL = "http://metadata.google.internal/computeMetadata/v1/" }},
		{"loopback url", func(p *PatchImport) { p.RepoURL = "http://127.0.0.1/admin" }},
		{"javascript url", func(p *PatchImport) { p.RepoURL = "javascript:alert(1)" }},
		{"missing host url", func(p *PatchImport) { p.RepoURL = "https:///path" }},
		{"empty diff", func(p *PatchImport) { p.Diff = nil }},
		{"oversized diff", func(p *PatchImport) { p.Diff = bigDiff }},
		{"too many diff lines", func(p *PatchImport) { p.Diff = manyLines.Bytes() }},
		{"nul byte diff", func(p *PatchImport) {
			p.Diff = append(append([]byte(nil), baseDiff...), 0)
		}},
		{"git binary patch", func(p *PatchImport) {
			p.Diff = []byte("diff --git a/x.bin b/x.bin\nGIT binary patch\nliteral 3\n")
		}},
		{"binary files differ", func(p *PatchImport) {
			p.Diff = []byte("diff --git a/x.bin b/x.bin\nBinary files a/x.bin and b/x.bin differ\n")
		}},
		{"missing hunk", func(p *PatchImport) {
			p.Diff = []byte("--- a/src/app.go\n+++ b/src/app.go\n")
		}},
		{"absolute path", func(p *PatchImport) {
			p.Diff = []byte("--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n")
		}},
		{"traversal path", func(p *PatchImport) {
			p.Diff = []byte("--- a/../outside.go\n+++ b/../outside.go\n@@ -1 +1 @@\n-a\n+b\n")
		}},
		{"backslash path", func(p *PatchImport) {
			p.Diff = []byte("--- a/src\\evil.go\n+++ b/src\\evil.go\n@@ -1 +1 @@\n-a\n+b\n")
		}},
		{"control char path", func(p *PatchImport) {
			p.Diff = []byte("--- a/src/bad\x01.go\n+++ b/src/bad\x01.go\n@@ -1 +1 @@\n-a\n+b\n")
		}},
		{"malformed hunk counts", func(p *PatchImport) {
			p.Diff = []byte("--- a/src/app.go\n+++ b/src/app.go\n@@ -1,3 +1,3 @@\n-only-one-line\n")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			imp := base
			tc.mut(&imp)
			rec, created, err := svc.ImportPatchIfNew(env.ctx, imp)
			require.Error(t, err)
			require.False(t, created)
			require.Nil(t, rec)
			require.Equal(t, 0, countPatchRows(t, env), "rejected input must not persist a patch")
			require.Equal(t, 0, len(env.artifactRecords()), "rejected input must not persist an artifact")
		})
	}

	// Sanity: baseline import still works after all rejections.
	rec, created, err := svc.ImportPatchIfNew(env.ctx, base)
	require.NoError(t, err)
	require.True(t, created)
	require.NotEmpty(t, rec.ID)
}

func TestExtractPatchSignatureNormalizesAndTouchesFunction(t *testing.T) {
	diff := []byte("diff --git a/c/copy.c b/c/copy.c\nindex 1111111..2222222 100644\n--- a/c/copy.c\n+++ b/c/copy.c\n@@ -1,5 +1,5 @@\n #include <string.h>\n \n void copy_name(char *dst, const char *src) {\n-    strcpy(dst, src);\n+    strncpy(dst, src, sizeof(dst) - 1);\n }\n")
	sig, err := ExtractPatchSignature(diff)
	require.NoError(t, err)
	require.Equal(t, []string{"c/copy.c"}, sig.Files)
	require.Equal(t, []string{"strcpy(dst, src);"}, sig.RemovedLines)
	require.Equal(t, []string{"strncpy(dst, src, sizeof(dst) - 1);"}, sig.AddedLines)
	require.Equal(t, []string{"copy_name"}, sig.TouchedFunctions)
	for _, token := range []string{"strcpy", "dst", "src"} {
		require.Contains(t, sig.PatternTokens, token)
	}

	whitespaceDiff := []byte(`--- a/src/calc.py
+++ b/src/calc.py
@@ -10,3 +10,3 @@ def compute(value):
     total = 0
-    result   =   eval( value )
+    result = int(value)
     return result
`)
	wsSig, err := ExtractPatchSignature(whitespaceDiff)
	require.NoError(t, err)
	require.Equal(t, []string{"src/calc.py"}, wsSig.Files)
	require.Equal(t, []string{"result = eval( value )"}, wsSig.RemovedLines)
	require.Equal(t, []string{"result = int(value)"}, wsSig.AddedLines)
	require.Equal(t, []string{"compute"}, wsSig.TouchedFunctions)
	require.Contains(t, wsSig.PatternTokens, "eval")
	require.Contains(t, wsSig.PatternTokens, "value")

	// Hunk section suffix supplies the function when context does not.
	headerOnly := []byte(`--- a/src/handler.go
+++ b/src/handler.go
@@ -20,1 +20,1 @@ func HandleRequest(w http.ResponseWriter, r *http.Request) {
-	query := "SELECT * FROM users WHERE id=" + r.URL.Query().Get("id")
+	query := "SELECT * FROM users WHERE id=?"
`)
	hs, err := ExtractPatchSignature(headerOnly)
	require.NoError(t, err)
	require.Contains(t, hs.TouchedFunctions, "HandleRequest")

	for _, bad := range [][]byte{
		nil,
		[]byte("not a diff\n"),
		[]byte("--- a/x\n+++ b/x\n"),
		[]byte("--- a/../x\n+++ b/../x\n@@ -1 +1 @@\n-a\n+b\n"),
		[]byte("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\x00b\n+c\n"),
	} {
		_, err := ExtractPatchSignature(bad)
		require.Error(t, err, "%q", string(bad))
	}
}

func TestDiffSourcesDeterministicRedactedAndBounded(t *testing.T) {
	env := newIngestEnv(t)
	oldAsset := ingestCustomAsset(t, env, "diff-old", CloneFile{
		Path:    "c/copy.c",
		Content: []byte("#include <string.h>\n\nvoid copy_name(char *dst, const char *src) {\n    strcpy(dst, src);\n}\n"),
	}, CloneFile{
		Path:    "conf/app.env",
		Content: []byte("DB_PASSWORD=old\n"),
	})
	newAsset := ingestCustomAsset(t, env, "diff-new", CloneFile{
		Path:    "c/copy.c",
		Content: []byte("#include <string.h>\n\nvoid copy_name(char *dst, const char *src) {\n    strncpy(dst, src, sizeof(dst) - 1);\n}\n"),
	}, CloneFile{
		Path:    "conf/app.env",
		Content: []byte("DB_PASSWORD=DiffSecretSentinel123!\n"),
	}, CloneFile{
		Path:    "c/added.go",
		Content: []byte("package c\n\nfunc added() {}\n"),
	})
	q := newQueryService(env)

	req := DiffRequest{FromSourceID: oldAsset.ID, ToSourceID: newAsset.ID, Path: "c/copy.c"}
	res1, err := q.DiffSources(env.ctx, req)
	require.NoError(t, err)
	res2, err := q.DiffSources(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, res1.Diff, res2.Diff)
	require.False(t, res1.Truncated)
	require.Contains(t, res1.Diff, "--- a/c/copy.c")
	require.Contains(t, res1.Diff, "+++ b/c/copy.c")
	require.Contains(t, res1.Diff, "-    strcpy(dst, src);")
	require.Contains(t, res1.Diff, "+    strncpy(dst, src, sizeof(dst) - 1);")
	require.Greater(t, res1.Lines, 0)

	// Secret-bearing content is redacted in the returned diff.
	resSecret, err := q.DiffSources(env.ctx, DiffRequest{FromSourceID: oldAsset.ID, ToSourceID: newAsset.ID, Path: "conf/app.env"})
	require.NoError(t, err)
	require.NotContains(t, resSecret.Diff, "DiffSecretSentinel123!")
	require.Contains(t, resSecret.Diff, "[REDACTED")

	// File present only in the destination diffs as an addition.
	resAdded, err := q.DiffSources(env.ctx, DiffRequest{FromSourceID: oldAsset.ID, ToSourceID: newAsset.ID, Path: "c/added.go"})
	require.NoError(t, err)
	require.Contains(t, resAdded.Diff, "+func added() {}")
	require.NotContains(t, resAdded.Diff, "--- a/c/added.go")

	// Missing in both sources fails closed.
	_, err = q.DiffSources(env.ctx, DiffRequest{FromSourceID: oldAsset.ID, ToSourceID: newAsset.ID, Path: "missing.c"})
	require.Error(t, err)
	for _, tc := range []DiffRequest{
		{FromSourceID: oldAsset.ID, ToSourceID: newAsset.ID, Path: "../escape"},
		{FromSourceID: oldAsset.ID, ToSourceID: newAsset.ID, Path: "/etc/passwd"},
		{FromSourceID: "", ToSourceID: newAsset.ID, Path: "c/copy.c"},
		{FromSourceID: oldAsset.ID, ToSourceID: "missing-asset", Path: "c/copy.c"},
	} {
		_, err := q.DiffSources(env.ctx, tc)
		require.Error(t, err, "%+v", tc)
	}

	// VariantService exposes the same diff service.
	patchSvc := newPatchTestService(env)
	vs := &VariantService{Store: env.st, Source: q, Patches: patchSvc, Now: func() time.Time { return env.now }}
	viaVariant, err := vs.DiffSources(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, res1.Diff, viaVariant.Diff)
	_, err = (&VariantService{Store: env.st}).DiffSources(env.ctx, req)
	require.Error(t, err)

	// Large rewrite is bounded to MaxPatchDiffLines.
	var oldLines, newLines strings.Builder
	for i := 0; i < 11000; i++ {
		oldLines.WriteString("old_line_")
		oldLines.WriteString(strings.Repeat("o", 6))
		oldLines.WriteByte('\n')
		newLines.WriteString("new_line_")
		newLines.WriteString(strings.Repeat("n", 6))
		newLines.WriteByte('\n')
	}
	bigOld := ingestCustomAsset(t, env, "diff-big-old", CloneFile{Path: "big.txt", Content: []byte(oldLines.String())})
	bigNew := ingestCustomAsset(t, env, "diff-big-new", CloneFile{Path: "big.txt", Content: []byte(newLines.String())})
	bigRes, err := q.DiffSources(env.ctx, DiffRequest{FromSourceID: bigOld.ID, ToSourceID: bigNew.ID, Path: "big.txt"})
	require.NoError(t, err)
	require.True(t, bigRes.Truncated)
	require.LessOrEqual(t, len(bigRes.Diff), MaxPatchDiffBytes)
	require.LessOrEqual(t, strings.Count(bigRes.Diff, "\n"), MaxPatchDiffLines)

	// Sanity: no persisted artifact/file leaks the secret sentinel.
	files, err := os.ReadDir(env.artifactDir)
	require.NoError(t, err)
	for _, entry := range files {
		data, err := os.ReadFile(filepath.Join(env.artifactDir, entry.Name()))
		require.NoError(t, err)
		require.NotContains(t, string(data), "DiffSecretSentinel123!")
	}
}

func TestPatchImportRedactsProvenanceSecretsBeforePersistence(t *testing.T) {
	env := newIngestEnv(t)
	svc := newPatchTestService(env)
	svc.Redactor.AddSecret("PATCH-EXACT-SECRET-900")
	diff := []byte("--- a/src/app.go\n+++ b/src/app.go\n@@ -1,1 +1,1 @@\n-int x;\n+int y;\n")
	rec, created, err := svc.ImportPatchIfNew(env.ctx, PatchImport{
		CVEID: "CVE-2026-9100", Source: "advisory", Title: "redacted provenance",
		License:        "MIT",
		ProvenanceJSON: `{"advisory":"safe-source","license":"MIT","provenance":"{\"password\":\"hunter2-patch\",\"api_key\":\"sk-live-patch-123456\"}","note":"PATCH-EXACT-SECRET-900","sk-key-patch-123456":"value"}`,
		Diff:           diff,
	})
	require.NoError(t, err)
	require.True(t, created)
	var storedProv string
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT provenance_json FROM kb_patches WHERE id=?`, rec.ID).Scan(&storedProv))
	for _, sentinel := range []string{"hunter2-patch", "sk-live-patch-123456", "PATCH-EXACT-SECRET-900", "sk-key-patch-123456", `"password"`, `"api_key"`} {
		require.NotContains(t, storedProv, sentinel)
		require.NotContains(t, rec.ProvenanceJSON, sentinel)
	}
	require.Contains(t, storedProv, "MIT")
	require.Contains(t, storedProv, "advisory")
}
