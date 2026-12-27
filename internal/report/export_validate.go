package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	pathpkg "path"
	"strings"

	"pwnix/internal/vault"
)

// errExportManifestIntegrity fails closed with both validation and redaction
// sentinels: a tampered/missing/duplicate manifest or a manifest-evidence
// reclassification attempt crosses the export validation and redaction
// boundary at once.
var errExportManifestIntegrity = errors.Join(ErrReportValidationFailed, ErrRedactionLeak)

// validateTargetEvidenceEntry enforces the ATEC boundary for authorized raw
// target evidence packaged into a ZIP: target proof values are preserved
// verbatim (no generic token/header/PII pattern scrubbing) while exact known
// operator secrets are rejected fail-closed.
func validateTargetEvidenceEntry(name string, data []byte, redactor *vault.Redactor) error {
	if redactor == nil {
		return ErrRedactorRequired
	}
	if !safeExportEntryPath(name) {
		return ErrRedactionLeak
	}
	if redactor.ContainsExactSecret(string(data)) {
		return ErrRedactionLeak
	}
	return nil
}

func safeExportEntryPath(name string) bool {
	return name != "" && !strings.HasPrefix(name, "/") && !strings.Contains(name, "..") &&
		!strings.ContainsAny(name, "\\\x00") && pathpkg.Clean(name) == name
}

func decodeEmbeddedExportManifest(data []byte) (ExportManifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m ExportManifest
	if err := dec.Decode(&m); err != nil {
		return ExportManifest{}, errExportManifestIntegrity
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return ExportManifest{}, errExportManifestIntegrity
	}
	return m, nil
}

func normalizeExportManifestForCompare(m ExportManifest) ExportManifest {
	m.GeneratedAt = m.GeneratedAt.UTC()
	if m.Files == nil {
		m.Files = []ExportFile{}
	}
	if m.Skipped == nil {
		m.Skipped = []ExportSkipped{}
	}
	return m
}

func exportManifestsCanonicalEqual(a, b ExportManifest) bool {
	a = normalizeExportManifestForCompare(a)
	b = normalizeExportManifestForCompare(b)
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ab, bb)
}

// ValidateExportZip verifies a report export ZIP against its manifest and the
// ATEC redaction boundary:
//   - manifest.json must be present exactly once, parse strictly, validate for
//     residual secrets/PII, and equal the supplied manifest canonically;
//   - every manifest file must exist with matching size and SHA-256 and no
//     unlisted/duplicate entries are allowed;
//   - manifest.Evidence entries may only classify manifest files with
//     Kind=="evidence", path under evidence/, and matching SHA-256/size;
//   - target evidence entries are checked for exact operator secrets only,
//     while all other entries fail closed on residual secret/PII patterns or
//     invalid standalone HTML.
func ValidateExportZip(zipBytes []byte, manifest ExportManifest, redactor *vault.Redactor, redactPII bool) error {
	return validateExportZipWithExempt(zipBytes, manifest, redactor, redactPII, nil)
}

func validateExportZipWithExempt(zipBytes []byte, manifest ExportManifest, redactor *vault.Redactor, redactPII bool, exempt FlagExemptor) error {
	if redactor == nil {
		return ErrRedactorRequired
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return ErrReportValidationFailed
	}
	// Pass 1: locate, parse and verify the embedded manifest before trusting
	// any file classification from the supplied manifest.
	manifestSeen := false
	for _, f := range zr.File {
		if f.Name != "manifest.json" || strings.HasSuffix(f.Name, "/") {
			continue
		}
		if manifestSeen {
			return errExportManifestIntegrity
		}
		manifestSeen = true
		rc, openErr := f.Open()
		if openErr != nil {
			return errExportManifestIntegrity
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, MaxExportZIPBytes+1))
		closeErr := rc.Close()
		if readErr != nil || closeErr != nil || int64(len(data)) > MaxExportZIPBytes {
			return errExportManifestIntegrity
		}
		if err := validateExportEntryExempt("manifest.json", data, redactor, redactPII, exempt); err != nil {
			return errExportManifestIntegrity
		}
		embedded, decodeErr := decodeEmbeddedExportManifest(data)
		if decodeErr != nil {
			return errExportManifestIntegrity
		}
		if !exportManifestsCanonicalEqual(embedded, manifest) {
			return errExportManifestIntegrity
		}
	}
	if !manifestSeen {
		return errExportManifestIntegrity
	}

	listed := make(map[string]ExportFile, len(manifest.Files))
	for _, mf := range manifest.Files {
		if !safeExportEntryPath(mf.Path) || mf.Path == "manifest.json" {
			return errExportManifestIntegrity
		}
		if _, dup := listed[mf.Path]; dup {
			return errExportManifestIntegrity
		}
		listed[mf.Path] = mf
	}
	targetPaths := make(map[string]bool, len(manifest.Evidence))
	for _, ev := range manifest.Evidence {
		if !safeExportEntryPath(ev.Path) || !strings.HasPrefix(ev.Path, "evidence/") {
			return errExportManifestIntegrity
		}
		mf, ok := listed[ev.Path]
		if !ok || mf.Kind != ExportKindEvidence || ev.SHA256 == "" ||
			mf.SHA256 != ev.SHA256 || mf.Size != ev.SizeBytes || ev.SizeBytes < 0 {
			return errExportManifestIntegrity
		}
		if targetPaths[ev.Path] {
			return errExportManifestIntegrity
		}
		targetPaths[ev.Path] = true
	}

	// Pass 2: verify every entry against the verified manifest and per-class
	// redaction rules.
	seen := map[string]bool{}
	for _, f := range zr.File {
		name := f.Name
		if strings.HasSuffix(name, "/") {
			if name != "poc/" && name != "evidence/" {
				return ErrReportValidationFailed
			}
			continue
		}
		if name == "manifest.json" {
			continue
		}
		if !safeExportEntryPath(name) {
			return ErrReportValidationFailed
		}
		mf, ok := listed[name]
		if !ok || seen[name] {
			return ErrReportValidationFailed
		}
		seen[name] = true
		rc, openErr := f.Open()
		if openErr != nil {
			return ErrReportValidationFailed
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, MaxExportZIPBytes+1))
		closeErr := rc.Close()
		if readErr != nil || closeErr != nil || int64(len(data)) > MaxExportZIPBytes {
			return ErrReportValidationFailed
		}
		sum := sha256.Sum256(data)
		if mf.Size != int64(len(data)) || mf.SHA256 != hex.EncodeToString(sum[:]) {
			return ErrReportValidationFailed
		}
		if targetPaths[name] {
			if err := validateTargetEvidenceEntry(name, data, redactor); err != nil {
				return err
			}
			continue
		}
		if err := validateExportEntryExempt(name, data, redactor, redactPII, exempt); err != nil {
			return err
		}
	}
	if len(seen) != len(listed) {
		return ErrReportValidationFailed
	}
	return nil
}
