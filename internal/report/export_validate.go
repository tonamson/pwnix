package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	pathpkg "path"
	"strings"

	"pwnix/internal/vault"
)

// validateTargetEvidenceEntry enforces the ATEC boundary for authorized raw
// target evidence packaged into a ZIP: target proof values are preserved
// verbatim (no generic token/header/PII pattern scrubbing) while exact known
// operator secrets are rejected fail-closed.
func validateTargetEvidenceEntry(name string, data []byte, redactor *vault.Redactor) error {
	if redactor == nil {
		return ErrRedactorRequired
	}
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") ||
		strings.ContainsAny(name, "\\\x00") || pathpkg.Clean(name) != name {
		return ErrRedactionLeak
	}
	if redactor.ContainsExactSecret(string(data)) {
		return ErrRedactionLeak
	}
	return nil
}

// ValidateExportZip verifies a report export ZIP against its manifest and the
// ATEC redaction boundary: every manifest file must exist with matching size
// and SHA-256, every entry path must be safe, target evidence entries are
// checked only for exact operator secrets, and all other entries fail closed
// on residual secret/PII patterns or invalid standalone HTML.
func ValidateExportZip(zipBytes []byte, manifest ExportManifest, redactor *vault.Redactor, redactPII bool) error {
	if redactor == nil {
		return ErrRedactorRequired
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return ErrReportValidationFailed
	}
	listed := make(map[string]ExportFile, len(manifest.Files))
	for _, mf := range manifest.Files {
		if mf.Path == "" || strings.HasPrefix(mf.Path, "/") || strings.Contains(mf.Path, "..") ||
			strings.ContainsAny(mf.Path, "\\\x00") || pathpkg.Clean(mf.Path) != mf.Path {
			return ErrReportValidationFailed
		}
		if _, dup := listed[mf.Path]; dup {
			return ErrReportValidationFailed
		}
		listed[mf.Path] = mf
	}
	targetPaths := make(map[string]bool, len(manifest.Evidence))
	for _, ev := range manifest.Evidence {
		if ev.Path == "" {
			continue
		}
		targetPaths[ev.Path] = true
		if _, ok := listed[ev.Path]; !ok {
			return ErrReportValidationFailed
		}
	}
	seen := map[string]bool{}
	for _, f := range zr.File {
		name := f.Name
		if strings.HasSuffix(name, "/") {
			if name != "poc/" && name != "evidence/" {
				return ErrReportValidationFailed
			}
			continue
		}
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") ||
			strings.ContainsAny(name, "\\\x00") || pathpkg.Clean(name) != name {
			return ErrReportValidationFailed
		}
		rc, err := f.Open()
		if err != nil {
			return ErrReportValidationFailed
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, MaxExportZIPBytes+1))
		closeErr := rc.Close()
		if readErr != nil || closeErr != nil || int64(len(data)) > MaxExportZIPBytes {
			return ErrReportValidationFailed
		}
		if name == "manifest.json" {
			continue
		}
		mf, ok := listed[name]
		if !ok || seen[name] {
			return ErrReportValidationFailed
		}
		seen[name] = true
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
		if err := validateExportEntry(name, data, redactor, redactPII); err != nil {
			return err
		}
	}
	if len(seen) != len(listed) {
		return ErrReportValidationFailed
	}
	return nil
}
