package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/vault"
)

type testZipEntry struct {
	name string
	data []byte
}

func writeTestZip(t *testing.T, entries []testZipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		hdr.Modified = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		_, err = w.Write(e.data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func validProfileExportZip(t *testing.T) ([]byte, ExportManifest, *vault.Redactor) {
	t.Helper()
	f := seedProfileFixture(t)
	opts := ProfileExportOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty,
		Language: "en", IncludeEvidence: true, RedactPII: true,
		Now: func() time.Time { return f.now },
	}
	z, m, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	return z, m, f.deps.Redactor
}

func manifestJSONBytes(t *testing.T, m ExportManifest) []byte {
	t.Helper()
	b, err := json.MarshalIndent(m, "", "  ")
	require.NoError(t, err)
	return append(b, '\n')
}

func TestValidateExportZipRejectsTamperedMissingAndDuplicateManifest(t *testing.T) {
	zipBytes, manifest, redactor := validProfileExportZip(t)
	require.NoError(t, ValidateExportZip(zipBytes, manifest, redactor, true))

	entries := readReportZip(t, zipBytes)
	ordered := func(overrides map[string][]byte, drop map[string]bool, extra []testZipEntry) []byte {
		var list []testZipEntry
		for name, data := range entries {
			if drop[name] {
				continue
			}
			if ov, ok := overrides[name]; ok {
				data = ov
			}
			list = append(list, testZipEntry{name: name, data: data})
		}
		list = append(list, extra...)
		return writeTestZip(t, list)
	}

	t.Run("tampered embedded manifest", func(t *testing.T) {
		tampered := manifest
		tampered.Language = "vi"
		tamperedJSON := manifestJSONBytes(t, tampered)
		z := ordered(map[string][]byte{"manifest.json": tamperedJSON}, nil, nil)
		err := ValidateExportZip(z, manifest, redactor, true)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrReportValidationFailed)
		require.ErrorIs(t, err, ErrRedactionLeak)
	})

	t.Run("missing manifest", func(t *testing.T) {
		z := ordered(nil, map[string]bool{"manifest.json": true}, nil)
		err := ValidateExportZip(z, manifest, redactor, true)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrReportValidationFailed)
	})

	t.Run("duplicate manifest", func(t *testing.T) {
		z := ordered(nil, nil, []testZipEntry{{name: "manifest.json", data: entries["manifest.json"]}})
		err := ValidateExportZip(z, manifest, redactor, true)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrReportValidationFailed)
	})

	t.Run("non-canonical whitespace manifest still compares canonically", func(t *testing.T) {
		// Re-marshaled supplied-equivalent JSON with whitespace/trailing newline
		// is valid; actual tampering above must fail.
		z := ordered(map[string][]byte{"manifest.json": manifestJSONBytes(t, manifest)}, nil, nil)
		require.NoError(t, ValidateExportZip(z, manifest, redactor, true))
	})
}

func TestLegacyRunExportGateRejectsOperatorSecret(t *testing.T) {
	f := newFixture(t)
	secret := "LEGACY_EXPORT_OPERATOR_SENTINEL_4c8d"
	red := vault.NewRedactor()
	red.AddSecret(secret)
	content := mustJSON(map[string]any{
		"title": "Operator secret finding", "severity": "high",
		"summary": "leaked " + secret, "impact": "x", "remediation": "y", "confidence": "high",
	})
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: "case-operator-secret", RunID: f.runID, Kind: domain.CaseFinding,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen,
		Title: "Operator secret finding", ContentJSON: content,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-1", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(30 * time.Second), UpdatedAt: f.now.Add(30 * time.Second),
	}))
	deps := f.deps
	deps.Redactor = red
	_, _, err := ExportRunZIP(f.ctx, deps, f.runID, "en")
	require.ErrorIs(t, err, ErrRedactionLeak)
	_, _, err = ExportEngagementZIP(f.ctx, deps, f.engID, "en")
	require.ErrorIs(t, err, ErrRedactionLeak)
}

func TestValidateExportZipRejectsEvidenceReclassificationAndBindingMismatch(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	red := vault.NewRedactor()
	red.AddSecret("EXPORT_OPERATOR_SENTINEL_7c1a")

	buildZip := func(files []ExportFile, evidence []ExportEvidenceRef, contents map[string][]byte, supplied *ExportManifest) ([]byte, ExportManifest) {
		m := ExportManifest{
			SchemaVersion: ExportManifestSchemaVersion, GeneratedAt: now,
			Kind: "run_report", Language: "en", Files: files,
			Skipped: []ExportSkipped{}, Evidence: evidence,
		}
		entries := []testZipEntry{{name: "manifest.json", data: manifestJSONBytes(t, m)}}
		for name, data := range contents {
			entries = append(entries, testZipEntry{name: name, data: data})
		}
		if supplied != nil {
			return writeTestZip(t, entries), *supplied
		}
		return writeTestZip(t, entries), m
	}

	leakyReport := []byte("Authorization: Bearer generic-target-token-123456\ncontact user@example.com\n")
	leakySum := sha256.Sum256(leakyReport)
	leakySHA := hex.EncodeToString(leakySum[:])

	t.Run("generic auth/PII report fails redaction", func(t *testing.T) {
		files := []ExportFile{{
			Path: "report.md", SHA256: leakySHA, Size: int64(len(leakyReport)),
			Kind: ExportKindReport, Trust: ExportTrustGenerated, Provenance: ExportProvenanceBuild,
		}}
		z, m := buildZip(files, nil, map[string][]byte{"report.md": leakyReport}, nil)
		err := ValidateExportZip(z, m, red, true)
		require.ErrorIs(t, err, ErrRedactionLeak)
	})

	t.Run("manifest.Evidence reclassification of report.md rejected", func(t *testing.T) {
		files := []ExportFile{{
			Path: "report.md", SHA256: leakySHA, Size: int64(len(leakyReport)),
			Kind: ExportKindReport, Trust: ExportTrustGenerated, Provenance: ExportProvenanceBuild,
		}}
		evidence := []ExportEvidenceRef{{
			CaptureID: "cap_reclass", Path: "report.md", Class: string(domain.SecretClassTargetEvidence),
			Kind: string(domain.EvidenceKindOther), SHA256: leakySHA, SizeBytes: int64(len(leakyReport)),
			Role: "request",
		}}
		z, m := buildZip(files, evidence, map[string][]byte{"report.md": leakyReport}, nil)
		err := ValidateExportZip(z, m, red, true)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrRedactionLeak)
	})

	t.Run("manifest.Evidence reclassification with kind spoof still rejected", func(t *testing.T) {
		files := []ExportFile{{
			Path: "report.md", SHA256: leakySHA, Size: int64(len(leakyReport)),
			Kind: ExportKindEvidence, Trust: ExportTrustGenerated, Provenance: ExportProvenanceBuild,
		}}
		evidence := []ExportEvidenceRef{{
			CaptureID: "cap_reclass", Path: "report.md", Class: string(domain.SecretClassTargetEvidence),
			Kind: string(domain.EvidenceKindOther), SHA256: leakySHA, SizeBytes: int64(len(leakyReport)),
			Role: "request",
		}}
		z, m := buildZip(files, evidence, map[string][]byte{"report.md": leakyReport}, nil)
		err := ValidateExportZip(z, m, red, true)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrRedactionLeak)
	})

	t.Run("valid evidence classification requires matching kind sha size", func(t *testing.T) {
		target := []byte("GET /api HTTP/1.1\r\nAuthorization: Bearer target-raw-token\r\n\r\n")
		sum := sha256.Sum256(target)
		shaHex := hex.EncodeToString(sum[:])
		files := []ExportFile{{
			Path: "evidence/evidence-cap_test-request", SHA256: shaHex, Size: int64(len(target)),
			Kind: ExportKindEvidence, Trust: "derived", Provenance: "evidence_capture:cap_test",
		}}
		evidence := []ExportEvidenceRef{{
			CaptureID: "cap_test", Path: files[0].Path, Class: string(domain.SecretClassTargetEvidence),
			Kind: string(domain.EvidenceKindOther), SHA256: shaHex, SizeBytes: int64(len(target)),
			Role: "request",
		}}
		z, m := buildZip(files, evidence, map[string][]byte{files[0].Path: target}, nil)
		require.NoError(t, ValidateExportZip(z, m, red, true))

		// Mismatched manifest.Evidence hash must fail, not reclassify.
		badEvidence := append([]ExportEvidenceRef(nil), evidence...)
		badEvidence[0].SHA256 = strings.Repeat("0", 64)
		zBad, mBad := buildZip(files, badEvidence, map[string][]byte{files[0].Path: target}, nil)
		err := ValidateExportZip(zBad, mBad, red, true)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrReportValidationFailed)
		require.ErrorIs(t, err, ErrRedactionLeak)

		// Wrong kind must fail.
		badFiles := append([]ExportFile(nil), files...)
		badFiles[0].Kind = ExportKindReport
		zKind, mKind := buildZip(badFiles, evidence, map[string][]byte{files[0].Path: target}, nil)
		err = ValidateExportZip(zKind, mKind, red, true)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrRedactionLeak)
	})
}
