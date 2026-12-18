package report

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

type exportZipContents struct {
	names []string
	files map[string][]byte
	dirs  map[string]bool
}

func readExportZip(t *testing.T, data []byte) exportZipContents {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	out := exportZipContents{files: map[string][]byte{}, dirs: map[string]bool{}}
	safeName := regexp.MustCompile(`^(report\.md|report\.json|graph\.json|graph\.mmd|manifest\.json|(poc|evidence)/[A-Za-z0-9_-]+)$`)
	for _, f := range zr.File {
		out.names = append(out.names, f.Name)
		require.False(t, strings.HasPrefix(f.Name, "/"), "absolute zip path %q", f.Name)
		require.False(t, strings.Contains(f.Name, ".."), "traversal zip path %q", f.Name)
		require.NotContains(t, f.Name, "\\")
		require.NotContains(t, f.Name, "\x00")
		if strings.HasSuffix(f.Name, "/") {
			require.True(t, f.Name == "poc/" || f.Name == "evidence/", "unexpected dir %q", f.Name)
			out.dirs[f.Name] = true
			continue
		}
		require.True(t, safeName.MatchString(f.Name), "unsafe zip path %q", f.Name)
		require.Equal(t, path.Clean(f.Name), f.Name)
		rc, err := f.Open()
		require.NoError(t, err)
		var buf bytes.Buffer
		_, err = buf.ReadFrom(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		out.files[f.Name] = buf.Bytes()
	}
	return out
}

func manifestFileByPath(m ExportManifest, p string) *ExportFile {
	for i := range m.Files {
		if m.Files[i].Path == p {
			return &m.Files[i]
		}
	}
	return nil
}

func skippedByArtifact(m ExportManifest, id string) []string {
	reasons := []string{}
	for _, s := range m.Skipped {
		if s.ArtifactID == id {
			reasons = append(reasons, s.Reason)
		}
	}
	sort.Strings(reasons)
	return reasons
}

func addReferencedArtifactRecord(t *testing.T, f *fixture, artID, title string, refs []string) {
	t.Helper()
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID:     "obs-" + artID,
		RunID:  f.runID,
		Kind:   domain.CaseObservation,
		Trust:  domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen,
		Title:  title,
		ContentJSON: mustJSON(map[string]any{
			"text": "observed artifact reference", "asset": "app.example.test",
		}),
		ProvenanceAgent:  "recon",
		ProvenanceNode:   "node-recon",
		ProvenanceSource: "agent_report",
		ArtifactRefsJSON: mustJSON(refs),
		CreatedAt:        f.now.Add(20 * time.Second),
		UpdatedAt:        f.now.Add(20 * time.Second),
	}))
}

func addReferencedArtifact(t *testing.T, f *fixture, provenance string, data []byte) *domain.Artifact {
	t.Helper()
	art, err := f.art.Put(f.ctx, f.runID, provenance, domain.ArtifactUntrusted, "text/plain", data)
	require.NoError(t, err)
	addReferencedArtifactRecord(t, f, art.ID, "Artifact ref "+art.ID, []string{art.ID})
	return art
}

func TestReportJSONSupportsModelAndRollup(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	b, err := ReportJSON(m)
	require.NoError(t, err)
	require.True(t, bytes.HasSuffix(b, []byte("\n")))
	var parsed Model
	require.NoError(t, json.Unmarshal(b, &parsed))
	require.Equal(t, m.RunID, parsed.RunID)
	require.Equal(t, m.Version, parsed.Version)

	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	rb, err := ReportJSON(r)
	require.NoError(t, err)
	var parsedRollup EngagementRollup
	require.NoError(t, json.Unmarshal(rb, &parsedRollup))
	require.Equal(t, r.EngagementID, parsedRollup.EngagementID)

	_, err = ReportJSON((*Model)(nil))
	require.Error(t, err)
	_, err = ReportJSON((*EngagementRollup)(nil))
	require.Error(t, err)
	_, err = ReportJSON("not-a-report")
	require.Error(t, err)
}

func TestExportRunZIPRequiredFilesManifestHashesAndDeterminism(t *testing.T) {
	f := newFixture(t)
	providerSecret := "sk-ant-EXPORT-ENV-PROVIDER-KEY-DO-NOT-EMIT"
	t.Setenv("ANTHROPIC_API_KEY", providerSecret)
	t.Setenv("OPENAI_API_KEY", "sk-OPENAI-EXPORT-ENV-SECRET-DO-NOT-EMIT")

	zip1, man1, err := ExportRunZIP(f.ctx, f.deps, f.runID, "en")
	require.NoError(t, err)
	zip2, man2, err := ExportRunZIP(f.ctx, f.deps, f.runID, "en")
	require.NoError(t, err)
	require.Equal(t, zip1, zip2, "two exports with fixed clock must be byte-identical")
	require.Equal(t, man1, man2)

	z := readExportZip(t, zip1)
	require.True(t, sort.StringsAreSorted(z.names), "zip entries must be sorted: %v", z.names)
	for _, required := range []string{"report.md", "report.json", "graph.json", "graph.mmd", "manifest.json"} {
		require.Contains(t, z.files, required)
	}
	require.True(t, z.dirs["poc/"])
	require.True(t, z.dirs["evidence/"])

	// EN markdown has EN headings and no VI headings.
	reportMD := string(z.files["report.md"])
	require.Contains(t, reportMD, "## Executive Summary\n")
	require.Contains(t, reportMD, "## Appendix\n")
	require.Contains(t, reportMD, "not performed")
	require.NotContains(t, reportMD, "## Tóm tắt điều hành\n")

	// VI export differs in headings/language only by rendering; same structure.
	viZip, viMan, err := ExportRunZIP(f.ctx, f.deps, f.runID, "vi")
	require.NoError(t, err)
	require.Equal(t, "vi", viMan.Language)
	viContents := readExportZip(t, viZip)
	viMD := string(viContents.files["report.md"])
	require.Contains(t, viMD, "## Tóm tắt điều hành\n")
	require.Contains(t, viMD, "## Phụ lục\n")
	require.NotContains(t, viMD, "## Executive Summary\n")

	// report.json parses back to the validated run model.
	var model Model
	require.NoError(t, json.Unmarshal(z.files["report.json"], &model))
	require.Equal(t, ModelVersion, model.Version)
	require.Equal(t, f.runID, model.RunID)
	require.Equal(t, f.engID, model.EngagementID)
	require.Len(t, model.VerifiedFindings, 1)
	require.Len(t, model.UnverifiedFindings, 1)
	require.Len(t, model.RejectedFindings, 1)
	require.True(t, model.PersistenceNotPerformed)
	require.Empty(t, ValidateModel(&model, *f.ledger()))

	// graph.json and graph.mmd match deterministic renderers and each other.
	wantGraphJSON, err := RenderGraphJSON(model.Graph)
	require.NoError(t, err)
	require.Equal(t, string(wantGraphJSON), string(z.files["graph.json"]))
	wantMMD := RenderGraphMMD(model.Graph)
	require.Equal(t, wantMMD, string(z.files["graph.mmd"]))
	require.Equal(t, model.Graph.Mermaid, wantMMD)

	// Manifest matches the embedded manifest entry and file hashes/sizes.
	var manifest ExportManifest
	require.NoError(t, json.Unmarshal(z.files["manifest.json"], &manifest))
	require.Equal(t, man1, manifest)
	require.Equal(t, ExportManifestSchemaVersion, manifest.SchemaVersion)
	require.Equal(t, "run_report", manifest.Kind)
	require.Equal(t, f.runID, manifest.RunID)
	require.Equal(t, f.engID, manifest.EngagementID)
	require.Equal(t, "en", manifest.Language)
	require.Equal(t, f.now, manifest.GeneratedAt)
	require.Empty(t, manifest.Skipped)
	require.Nil(t, manifestFileByPath(manifest, "manifest.json"), "manifest must not list itself")

	// Every manifest file matches the exact ZIP bytes and hash.
	listed := map[string]bool{}
	for _, mf := range manifest.Files {
		listed[mf.Path] = true
		data, ok := z.files[mf.Path]
		require.True(t, ok, "manifest lists missing zip file %q", mf.Path)
		require.Equal(t, int64(len(data)), mf.Size)
		sum := sha256.Sum256(data)
		require.Equal(t, hex.EncodeToString(sum[:]), mf.SHA256)
	}
	require.True(t, listed["report.md"])
	require.True(t, listed["report.json"])
	require.True(t, listed["graph.json"])
	require.True(t, listed["graph.mmd"])
	require.Equal(t, ExportKindReport, manifestFileByPath(manifest, "report.md").Kind)
	require.Equal(t, ExportKindModel, manifestFileByPath(manifest, "report.json").Kind)
	require.Equal(t, ExportKindGraphJSON, manifestFileByPath(manifest, "graph.json").Kind)
	require.Equal(t, ExportKindGraphMMD, manifestFileByPath(manifest, "graph.mmd").Kind)

	// PoC artifact lands under poc/, evidence artifact under evidence/, exact
	// bytes preserved, metadata recorded.
	var pocFile, evidenceFile *ExportFile
	for i := range manifest.Files {
		switch manifest.Files[i].Kind {
		case ExportKindPOC:
			pocFile = &manifest.Files[i]
		case ExportKindEvidence:
			evidenceFile = &manifest.Files[i]
		}
	}
	require.NotNil(t, pocFile)
	require.True(t, strings.HasPrefix(pocFile.Path, "poc/"))
	require.Equal(t, "untrusted", pocFile.Trust)
	require.Equal(t, "poc:script", pocFile.Provenance)
	require.Equal(t, "print('poc')\n", string(z.files[pocFile.Path]))

	require.NotNil(t, evidenceFile)
	require.True(t, strings.HasPrefix(evidenceFile.Path, "evidence/"))
	require.Equal(t, "untrusted", evidenceFile.Trust)
	require.Equal(t, "tool:http_fetch", evidenceFile.Provenance)
	require.Equal(t, "HTTP/1.1 200 OK\nadmin panel body", string(z.files[evidenceFile.Path]))

	// Unreferenced decoy artifact is not exported.
	for name := range z.files {
		require.NotContains(t, name, f.unusedArt.ID)
	}

	// No provider/env or invocation-argument secret appears anywhere in the
	// raw ZIP bytes, entry names, manifest, or decompressed files.
	haystacks := [][]byte{zip1, []byte(strings.Join(z.names, "\n")), z.files["manifest.json"]}
	for _, data := range z.files {
		haystacks = append(haystacks, data)
	}
	for _, haystack := range haystacks {
		require.NotContains(t, string(haystack), providerSecret)
		require.NotContains(t, string(haystack), "sk-OPENAI-EXPORT-ENV-SECRET-DO-NOT-EMIT")
		require.NotContains(t, string(haystack), fxFakeSecret)
	}

	// Invalid language fails closed without echoing input.
	_, _, err = ExportRunZIP(f.ctx, f.deps, f.runID, "fr-secret-lang")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "fr-secret-lang")
}

func TestExportRunZIPSkipsMissingUnreadableOversizedAndDuplicates(t *testing.T) {
	f := newFixture(t)

	// Metadata exists but content file is missing -> missing.
	missingID := "art-missing-file"
	require.NoError(t, f.st.CreateArtifact(f.ctx, domain.Artifact{
		ID: missingID, RunID: f.runID, Path: filepath.Join(f.art.Dir, "does-not-exist"),
		MediaType: "text/plain", Size: 5, SHA256: strings.Repeat("1", 64),
		Provenance: "evidence:missing", Trust: domain.ArtifactUntrusted, CreatedAt: f.now,
	}))
	addReferencedArtifactRecord(t, f, missingID, "Missing artifact", []string{missingID})

	// Metadata path outside artifact dir -> unreadable.
	outsideID := "art-outside-dir"
	require.NoError(t, f.st.CreateArtifact(f.ctx, domain.Artifact{
		ID: outsideID, RunID: f.runID, Path: filepath.Join(t.TempDir(), "outside.txt"),
		MediaType: "text/plain", Size: 5, SHA256: strings.Repeat("2", 64),
		Provenance: "evidence:outside", Trust: domain.ArtifactUntrusted, CreatedAt: f.now,
	}))
	addReferencedArtifactRecord(t, f, outsideID, "Outside artifact", []string{outsideID})

	// Oversized artifact (above the default 2 MiB per-artifact cap).
	oversized := addReferencedArtifact(t, f, "evidence:oversized", bytes.Repeat([]byte("L"), int(MaxExportArtifactBytes)+1))

	// Two distinct artifacts with identical content SHA: one included, one
	// skipped as duplicate.
	dupA := addReferencedArtifact(t, f, "evidence:dup-a", []byte("identical-duplicate-content"))
	dupB := addReferencedArtifact(t, f, "evidence:dup-b", []byte("identical-duplicate-content"))

	zipBytes, manifest, err := ExportRunZIP(f.ctx, f.deps, f.runID, "en")
	require.NoError(t, err)
	z := readExportZip(t, zipBytes)

	require.Equal(t, []string{ExportSkipMissing}, skippedByArtifact(manifest, missingID))
	require.Equal(t, []string{ExportSkipUnreadable}, skippedByArtifact(manifest, outsideID))
	require.Equal(t, []string{ExportSkipTooLarge}, skippedByArtifact(manifest, oversized.ID))
	firstDup, secondDup := dupA.ID, dupB.ID
	if firstDup > secondDup {
		firstDup, secondDup = secondDup, firstDup
	}
	require.Empty(t, skippedByArtifact(manifest, firstDup))
	require.Equal(t, []string{ExportSkipDuplicate}, skippedByArtifact(manifest, secondDup))

	// Only one duplicate file is packaged; nil artifact IDs absent from zip.
	includedDup := 0
	for _, mf := range manifest.Files {
		if mf.SHA256 == sha256Hex([]byte("identical-duplicate-content")) {
			includedDup++
		}
	}
	require.Equal(t, 1, includedDup)

	// Skipped artifacts are never included as ZIP entries.
	for name, data := range z.files {
		require.NotContains(t, string(data), strings.Repeat("L", 100), "oversized artifact leaked into %s", name)
	}

	// Total evidence cap via bounded internal limits: all artifacts fit
	// individually, later ones exceed the cumulative cap.
	f2 := newFixture(t)
	for i := 0; i < 3; i++ {
		addReferencedArtifact(t, f2, "evidence:cap-"+string(rune('a'+i)), bytes.Repeat([]byte{byte('a' + i)}, 80))
	}
	capZip, capMan, err := exportRunZIP(f2.ctx, f2.deps, f2.runID, "en", exportLimits{
		maxArtifactBytes: 100, maxTotalBytes: 150, maxZipBytes: 1 << 20,
	})
	require.NoError(t, err)
	var total int64
	for _, mf := range capMan.Files {
		if mf.Kind == ExportKindPOC || mf.Kind == ExportKindEvidence {
			total += mf.Size
		}
	}
	require.LessOrEqual(t, total, int64(150))
	sawTotalCap := false
	for _, s := range capMan.Skipped {
		if s.Reason == ExportSkipTotalCapReached {
			sawTotalCap = true
		}
	}
	require.True(t, sawTotalCap, "expected total_cap_reached skipped entry: %+v", capMan.Skipped)
	readExportZip(t, capZip)

	// Oversized artifact with internal small cap -> too_large.
	f3 := newFixture(t)
	bigSmall := addReferencedArtifact(t, f3, "evidence:big-small", bytes.Repeat([]byte("Z"), 101))
	_, smallMan, err := exportRunZIP(f3.ctx, f3.deps, f3.runID, "en", exportLimits{
		maxArtifactBytes: 100, maxTotalBytes: 1 << 20, maxZipBytes: 1 << 20,
	})
	require.NoError(t, err)
	require.Equal(t, []string{ExportSkipTooLarge}, skippedByArtifact(smallMan, bigSmall.ID))

	// ZIP cap failure is a fixed sanitized error.
	_, _, err = exportRunZIP(f3.ctx, f3.deps, f3.runID, "en", exportLimits{
		maxArtifactBytes: 1 << 20, maxTotalBytes: 1 << 20, maxZipBytes: 16,
	})
	require.Error(t, err)
	require.Equal(t, errExportTooLarge.Error(), err.Error())
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestExportRunZIPVerifiesArtifactIntegrityAndFailsClosedOnCancellation(t *testing.T) {
	f := newFixture(t)

	// Tampered on-disk content (same length, different SHA) -> integrity_mismatch.
	originalBytes := []byte("original-content")
	tampered := addReferencedArtifact(t, f, "evidence:tampered", originalBytes)
	tamperedBytes := []byte("tampered-content")
	require.Equal(t, len(originalBytes), len(tamperedBytes))
	require.NoError(t, os.WriteFile(tampered.Path, tamperedBytes, 0o600))

	// Stale metadata SHA: metadata claims it matches valid artifact A, but the
	// actual content is distinct. It must fail integrity, not dedupe as duplicate.
	artA := addReferencedArtifact(t, f, "evidence:valid-a", []byte("first-valid-content"))
	staleBytes := []byte("second-valid-content")
	staleBase, err := f.art.Put(f.ctx, f.runID, "evidence:stale-base", domain.ArtifactUntrusted, "text/plain", staleBytes)
	require.NoError(t, err)
	staleID := "art-stale-sha"
	require.NoError(t, f.st.CreateArtifact(f.ctx, domain.Artifact{
		ID: staleID, RunID: f.runID, Path: staleBase.Path, MediaType: "text/plain",
		Size: int64(len(staleBytes)), SHA256: artA.SHA256,
		Provenance: "evidence:stale", Trust: domain.ArtifactUntrusted, CreatedAt: f.now,
	}))
	addReferencedArtifactRecord(t, f, staleID, "Stale metadata artifact", []string{staleID})

	// Under-cap metadata size mismatch -> integrity_mismatch (size is verified).
	sizeBase, err := f.art.Put(f.ctx, f.runID, "evidence:size-base", domain.ArtifactUntrusted, "text/plain", []byte("size-meta-mismatch"))
	require.NoError(t, err)
	sizeID := "art-bad-size"
	require.NoError(t, f.st.CreateArtifact(f.ctx, domain.Artifact{
		ID: sizeID, RunID: f.runID, Path: sizeBase.Path, MediaType: "text/plain",
		Size: 3, SHA256: sizeBase.SHA256,
		Provenance: "evidence:bad-size", Trust: domain.ArtifactUntrusted, CreatedAt: f.now,
	}))
	addReferencedArtifactRecord(t, f, sizeID, "Bad size artifact", []string{sizeID})

	// Symlink escaping the artifact directory is rejected as unreadable.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside-secret.txt")
	outsideBytes := []byte("symlink-outside-secret")
	require.NoError(t, os.WriteFile(outsideFile, outsideBytes, 0o600))
	linkPath := filepath.Join(f.art.Dir, "symlink-escape")
	require.NoError(t, os.Symlink(outsideFile, linkPath))
	symlinkID := "art-symlink"
	require.NoError(t, f.st.CreateArtifact(f.ctx, domain.Artifact{
		ID: symlinkID, RunID: f.runID, Path: linkPath, MediaType: "text/plain",
		Size: int64(len(outsideBytes)), SHA256: sha256Hex(outsideBytes),
		Provenance: "evidence:symlink", Trust: domain.ArtifactUntrusted, CreatedAt: f.now,
	}))
	addReferencedArtifactRecord(t, f, symlinkID, "Symlink artifact", []string{symlinkID})

	zipBytes, manifest, err := ExportRunZIP(f.ctx, f.deps, f.runID, "en")
	require.NoError(t, err)
	z := readExportZip(t, zipBytes)

	require.Equal(t, []string{ExportSkipIntegrityMismatch}, skippedByArtifact(manifest, tampered.ID))
	require.Equal(t, []string{ExportSkipIntegrityMismatch}, skippedByArtifact(manifest, staleID))
	require.Equal(t, []string{ExportSkipIntegrityMismatch}, skippedByArtifact(manifest, sizeID))
	require.Equal(t, []string{ExportSkipUnreadable}, skippedByArtifact(manifest, symlinkID))
	require.Empty(t, skippedByArtifact(manifest, artA.ID))

	// Valid artifact is included; tampered/stale/outside bytes never appear.
	foundValid := false
	for _, mf := range manifest.Files {
		if mf.SHA256 == sha256Hex([]byte("first-valid-content")) {
			foundValid = true
		}
		require.NotEqual(t, tampered.ID, mf.Path)
	}
	require.True(t, foundValid)
	for _, data := range z.files {
		require.NotContains(t, string(data), string(tamperedBytes))
		require.NotContains(t, string(data), string(staleBytes))
		require.NotContains(t, string(data), string(outsideBytes))
	}

	// Understated metadata size cannot bypass the actual per-artifact cap:
	// bounded Read(cap+1) sees the real oversized length -> too_large.
	fCap := newFixture(t)
	bigBytes := bytes.Repeat([]byte("U"), 101)
	bigBase, err := fCap.art.Put(fCap.ctx, fCap.runID, "evidence:understated-base", domain.ArtifactUntrusted, "text/plain", bigBytes)
	require.NoError(t, err)
	understatedID := "art-understated-size"
	require.NoError(t, fCap.st.CreateArtifact(fCap.ctx, domain.Artifact{
		ID: understatedID, RunID: fCap.runID, Path: bigBase.Path, MediaType: "text/plain",
		Size: 5, SHA256: bigBase.SHA256,
		Provenance: "evidence:understated", Trust: domain.ArtifactUntrusted, CreatedAt: fCap.now,
	}))
	addReferencedArtifactRecord(t, fCap, understatedID, "Understated size artifact", []string{understatedID})
	_, capMan, err := exportRunZIP(fCap.ctx, fCap.deps, fCap.runID, "en", exportLimits{
		maxArtifactBytes: 100, maxTotalBytes: 1 << 20, maxZipBytes: 1 << 20,
	})
	require.NoError(t, err)
	require.Equal(t, []string{ExportSkipTooLarge}, skippedByArtifact(capMan, understatedID))

	// Context cancellation during artifact reads fails closed with a fixed
	// sentinel error rather than silently skipping artifacts.
	fCancel := newFixture(t)
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	input := exportInput{
		kind: "run_report", language: "en", generatedAt: fCancel.now,
		markdown: []byte("# md\n"), modelJSON: []byte("{}\n"), graphJSON: []byte("{}\n"), graphMMD: []byte("graph\n"),
		appendix: AppendixSection{Artifacts: []ArtifactRef{{ID: fCancel.proofArt.ID}}},
	}
	zipOut, manOut, err := packageExport(canceledCtx, fCancel.deps, defaultExportLimits(), input)
	require.ErrorIs(t, err, errExportInterrupted)
	require.Nil(t, zipOut)
	require.Equal(t, ExportManifest{}, manOut)

	// DeadlineExceeded is likewise fail-closed.
	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	zipOut, manOut, err = packageExport(expiredCtx, fCancel.deps, defaultExportLimits(), input)
	require.ErrorIs(t, err, errExportInterrupted)
	require.Nil(t, zipOut)
	require.Equal(t, ExportManifest{}, manOut)
}

func TestExportRunZIPSanitizesTraversalNamesAndNeverExecutesPoC(t *testing.T) {
	f := newFixture(t)

	// Weird provenance/ID with traversal, NUL/control and markup characters.
	weirdID := "../../etc/passwd"
	weirdContent := []byte("weird-artifact-content")
	base, err := f.art.Put(f.ctx, f.runID, "evidence:base", domain.ArtifactUntrusted, "text/plain", weirdContent)
	require.NoError(t, err)
	require.NoError(t, f.st.CreateArtifact(f.ctx, domain.Artifact{
		ID: weirdID, RunID: f.runID, Path: base.Path, MediaType: "text/plain",
		Size: int64(len(weirdContent)), SHA256: base.SHA256,
		Provenance: "../../etc/passwd\x00\n<script>alert(1)</script>\u202e",
		Trust:      domain.ArtifactUntrusted, CreatedAt: f.now,
	}))
	addReferencedArtifactRecord(t, f, weirdID, "Weird artifact id", []string{weirdID})

	// PoC script that would create a marker file if executed.
	marker := filepath.Join(t.TempDir(), "poc-executed-marker")
	pocData := []byte("#!/bin/sh\ntouch " + marker + "\n")
	poc, err := f.art.Put(f.ctx, f.runID, "../../poc:script\x00<script>", domain.ArtifactUntrusted, "text/x-shellscript", pocData)
	require.NoError(t, err)
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID:     "obs-poc-marker",
		RunID:  f.runID,
		Kind:   domain.CaseObservation,
		Trust:  domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen,
		Title:  "PoC reference",
		ContentJSON: mustJSON(map[string]any{
			"text": "poc ref", "asset": "app.example.test", "poc_artifact_id": poc.ID,
		}),
		ProvenanceAgent: "recon", ProvenanceNode: "node-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(21 * time.Second), UpdatedAt: f.now.Add(21 * time.Second),
	}))

	zipBytes, manifest, err := ExportRunZIP(f.ctx, f.deps, f.runID, "en")
	require.NoError(t, err)
	z := readExportZip(t, zipBytes)

	_, statErr := os.Stat(marker)
	require.True(t, os.IsNotExist(statErr), "PoC content must never be executed during export")

	var weirdFile, pocFile *ExportFile
	for i := range manifest.Files {
		mf := &manifest.Files[i]
		if mf.Kind == ExportKindPOC && string(z.files[mf.Path]) == string(pocData) {
			pocFile = mf
		}
		if mf.Kind == ExportKindEvidence && string(z.files[mf.Path]) == string(weirdContent) {
			weirdFile = mf
		}
	}
	require.NotNil(t, pocFile)
	require.NotNil(t, weirdFile)
	require.True(t, strings.HasPrefix(pocFile.Path, "poc/"))
	require.True(t, strings.HasPrefix(weirdFile.Path, "evidence/"))
	require.NotContains(t, weirdFile.Path, "..")
	require.NotContains(t, weirdFile.Path, "/etc")
	require.NotContains(t, pocFile.Path, ":")
	require.NotContains(t, weirdFile.Provenance, "\x00")
	require.NotContains(t, weirdFile.Provenance, "\u202e")
	require.NotContains(t, weirdFile.Provenance, "\n")

	// Direct sanitizer unit checks for traversal/NUL/unicode.
	for _, raw := range []string{"..", "../..", "/abs/path", "a/b\\c", "evil\x00name\n\u202e", "   ", ""} {
		got := sanitizeExportNamePart(raw)
		if got != "" {
			require.Regexp(t, `^[A-Za-z0-9_-]+$`, got)
			require.NotContains(t, got, "..")
		}
		baseName := buildExportBaseName(ExportKindEvidence, raw, raw)
		require.Regexp(t, `^[A-Za-z0-9_-]+$`, baseName)
		require.LessOrEqual(t, len(baseName), maxExportNameLength)
		require.NotContains(t, baseName, "..")
	}

	// Unique names: two artifacts with colliding sanitized names get suffixes.
	used := map[string]bool{}
	p1 := uniqueExportPath("evidence/", "same", used)
	used[p1] = true
	p2 := uniqueExportPath("evidence/", "same", used)
	require.NotEqual(t, p1, p2)
	require.Equal(t, "evidence/same", p1)
	require.Equal(t, "evidence/same-2", p2)
}

func TestExportEngagementZIPEmptyAndMultiRunDedupe(t *testing.T) {
	t.Run("empty engagement valid and deterministic", func(t *testing.T) {
		f := newFixture(t)
		engID := "77777777-0000-0000-0000-000000000099"
		require.NoError(t, f.st.CreateEngagement(f.ctx, domain.Engagement{
			ID: engID, Name: "Empty Engagement", Client: "Empty Co", ContractRef: "CTR-EMPTY",
			AuthorizedBy: "Operator", Status: domain.EngagementActive,
			ValidFrom: f.now.Add(-time.Hour), ValidTo: f.now.Add(time.Hour),
			CreatedAt: f.now, UpdatedAt: f.now,
		}))
		zip1, man1, err := ExportEngagementZIP(f.ctx, f.deps, engID, "en")
		require.NoError(t, err)
		zip2, man2, err := ExportEngagementZIP(f.ctx, f.deps, engID, "en")
		require.NoError(t, err)
		require.Equal(t, zip1, zip2)
		require.Equal(t, man1, man2)

		z := readExportZip(t, zip1)
		for _, required := range []string{"report.md", "report.json", "graph.json", "graph.mmd", "manifest.json"} {
			require.Contains(t, z.files, required)
		}
		require.True(t, z.dirs["poc/"])
		require.True(t, z.dirs["evidence/"])
		require.Contains(t, string(z.files["report.md"]), "## Executive Summary\n")
		require.Contains(t, string(z.files["report.md"]), "not performed")

		var rollup EngagementRollup
		require.NoError(t, json.Unmarshal(z.files["report.json"], &rollup))
		require.Equal(t, engID, rollup.EngagementID)
		require.NotNil(t, rollup.Runs)
		require.Empty(t, rollup.Runs)
		require.True(t, rollup.PersistenceNotPerformed)
		ledger, err := BuildEngagementLedger(f.ctx, f.st, engID)
		require.NoError(t, err)
		require.Empty(t, ValidateRollup(&rollup, *ledger))

		var manifest ExportManifest
		require.NoError(t, json.Unmarshal(z.files["manifest.json"], &manifest))
		require.Equal(t, "engagement_report", manifest.Kind)
		require.Equal(t, engID, manifest.EngagementID)
		require.Empty(t, manifest.RunID)
		require.Equal(t, "en", manifest.Language)
		require.Len(t, manifest.Files, 4)
		require.Empty(t, manifest.Skipped)
		require.Nil(t, manifestFileByPath(manifest, "manifest.json"))

		viZip, viMan, err := ExportEngagementZIP(f.ctx, f.deps, engID, "vi")
		require.NoError(t, err)
		require.Equal(t, "vi", viMan.Language)
		viZ := readExportZip(t, viZip)
		require.Contains(t, string(viZ.files["report.md"]), "## Tóm tắt điều hành\n")
		require.Contains(t, string(viZ.files["report.md"]), "not performed")
	})

	t.Run("multi-run dedupe and rollup packaging", func(t *testing.T) {
		f := newFixture(t)
		m1, err := BuildRunReport(f.ctx, f.deps, f.runID)
		require.NoError(t, err)
		sharedTitle := m1.VerifiedFindings[0].Title

		run2 := "88888888-0000-0000-0000-000000000002"
		require.NoError(t, f.st.CreateRun(f.ctx, domain.Run{
			ID: run2, EngagementID: f.engID, Goal: "Second pass", Origin: domain.OriginSupervisor,
			Status: domain.RunCompleted, CreatedAt: f.now.Add(time.Hour),
			StartedAt: f.now.Add(time.Hour), EndedAt: f.now.Add(2 * time.Hour),
		}))
		run2Art, err := f.art.Put(f.ctx, run2, "tool:http_fetch_run2", domain.ArtifactUntrusted, "text/plain", []byte("HTTP/1.1 200 OK\nadmin panel body"))
		require.NoError(t, err)
		require.Equal(t, f.proofArt.SHA256, run2Art.SHA256)
		require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
			ID: "aaaaaaaa-0000-0000-0000-000000000101", RunID: run2,
			Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusVerified,
			Title: sharedTitle,
			ContentJSON: mustJSON(map[string]any{
				"title": sharedTitle, "severity": "high", "evidence": "reproduced again",
				"impact": "same admin access", "remediation": "fix auth", "confidence": "high",
				"cve_id":       "CVE-2021-41773",
				"artifact_ids": []string{run2Art.ID},
			}),
			ProvenanceAgent: "verifier", ProvenanceNode: "node2", ProvenanceSource: "agent_report",
			ArtifactRefsJSON: mustJSON([]string{run2Art.ID}),
			CreatedAt:        f.now.Add(110 * time.Second), UpdatedAt: f.now.Add(110 * time.Second),
		}))
		require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
			ID: "aaaaaaaa-0000-0000-0000-000000000102", RunID: run2,
			Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusVerified,
			Title: "Unique RCE on worker",
			ContentJSON: mustJSON(map[string]any{
				"title": "Unique RCE on worker", "severity": "critical", "evidence": "command output",
				"impact": "code execution", "remediation": "patch worker", "confidence": "high",
			}),
			ProvenanceAgent: "verifier", ProvenanceNode: "node2", ProvenanceSource: "agent_report",
			ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(120 * time.Second), UpdatedAt: f.now.Add(120 * time.Second),
		}))

		zip1, man1, err := ExportEngagementZIP(f.ctx, f.deps, f.engID, "en")
		require.NoError(t, err)
		zip2, man2, err := ExportEngagementZIP(f.ctx, f.deps, f.engID, "en")
		require.NoError(t, err)
		require.Equal(t, zip1, zip2)
		require.Equal(t, man1, man2)

		z := readExportZip(t, zip1)
		var rollup EngagementRollup
		require.NoError(t, json.Unmarshal(z.files["report.json"], &rollup))
		require.Equal(t, f.engID, rollup.EngagementID)
		require.Len(t, rollup.Runs, 2)
		require.Len(t, rollup.VerifiedFindings, 2)
		require.Len(t, rollup.UnverifiedFindings, 1)
		require.Len(t, rollup.RejectedFindings, 1)
		require.Contains(t, string(z.files["report.md"]), run2)
		require.Contains(t, string(z.files["report.md"]), "Unique RCE on worker")

		var manifest ExportManifest
		require.NoError(t, json.Unmarshal(z.files["manifest.json"], &manifest))
		require.Equal(t, "engagement_report", manifest.Kind)
		require.Equal(t, f.engID, manifest.EngagementID)
		require.Equal(t, "en", manifest.Language)
		dupReasons := append(skippedByArtifact(manifest, run2Art.ID), skippedByArtifact(manifest, f.proofArt.ID)...)
		require.Equal(t, []string{ExportSkipDuplicate}, dupReasons)

		// Shared SHA appears once; PoC still in poc/, proof evidence once.
		proofSHA := sha256Hex([]byte("HTTP/1.1 200 OK\nadmin panel body"))
		proofCount := 0
		pocCount := 0
		for _, mf := range manifest.Files {
			if mf.SHA256 == proofSHA {
				proofCount++
			}
			if mf.Kind == ExportKindPOC {
				pocCount++
			}
		}
		require.Equal(t, 1, proofCount)
		require.Equal(t, 1, pocCount)
		for _, mf := range manifest.Files {
			require.Contains(t, z.files, mf.Path)
		}
	})
}
