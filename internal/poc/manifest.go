package poc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
)

type PackageFile struct {
	Path      string `json:"path"`
	Role      string `json:"role"`
	MediaType string `json:"media_type"`
	Data      []byte `json:"data,omitempty"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Redacted  bool   `json:"redacted"`
}

type ManifestFile struct {
	Path      string `json:"path"`
	Role      string `json:"role"`
	MediaType string `json:"media_type"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Redacted  bool   `json:"redacted"`
}

type Manifest struct {
	SchemaVersion    int            `json:"schema_version"`
	FindingID        string         `json:"finding_id"`
	POCID            string         `json:"poc_id"`
	Title            string         `json:"title"`
	Language         string         `json:"language"`
	Entrypoint       string         `json:"entrypoint"`
	Interpreter      string         `json:"interpreter"`
	ExpectedCheck    ExpectedCheck  `json:"expected_check"`
	VerificationHash string         `json:"verification_hash"`
	RequiredTools    []string       `json:"required_tools"`
	NetworkMode      string         `json:"network_mode"`
	Cleanup          string         `json:"cleanup"`
	LicenseNote      string         `json:"license_note"`
	Files            []ManifestFile `json:"files"`
	SHA256           string         `json:"sha256"`
	Size             int64          `json:"size"`
	CreatedAt        time.Time      `json:"created_at"`
}

type Package struct {
	SchemaVersion    int           `json:"schema_version"`
	FindingID        string        `json:"finding_id"`
	POCID            string        `json:"poc_id"`
	Title            string        `json:"title"`
	Language         string        `json:"language"`
	Entrypoint       string        `json:"entrypoint"`
	Interpreter      string        `json:"interpreter"`
	Files            []PackageFile `json:"files"`
	Manifest         Manifest      `json:"manifest"`
	ManifestSHA256   string        `json:"manifest_sha256"`
	VerificationHash string        `json:"verification_hash"`
	Status           string        `json:"status"`
	Warnings         []string      `json:"warnings"`
	RedactionCount   int           `json:"redaction_count,omitempty"`
	// Additive grounding inputs used by ValidatePackage to recompute the U1
	// verification hash without re-reading the store.
	ScriptArtifactID  string `json:"script_artifact_id,omitempty"`
	ExpectedCheckJSON string `json:"expected_check_json,omitempty"`
}

type PreviewFile struct {
	Path      string `json:"path"`
	Role      string `json:"role"`
	MediaType string `json:"media_type"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Redacted  bool   `json:"redacted"`
	Truncated bool   `json:"truncated"`
	Excerpt   string `json:"excerpt"`
}

type PreviewView struct {
	FindingID        string        `json:"finding_id"`
	POCID            string        `json:"poc_id"`
	PackageID        string        `json:"package_id"`
	Status           string        `json:"status"`
	Language         string        `json:"language"`
	Entrypoint       string        `json:"entrypoint"`
	Interpreter      string        `json:"interpreter"`
	ManifestSHA256   string        `json:"manifest_sha256"`
	VerificationHash string        `json:"verification_hash"`
	LicenseNote      string        `json:"license_note"`
	Files            []PreviewFile `json:"files"`
	RedactionCount   int           `json:"redaction_count"`
	Warnings         []string      `json:"warnings"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func canonicalJSONBytes(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// PlanPackageArtifact returns the canonical metadata.json manifest bytes.
func PlanPackageArtifact(pkg *Package) ([]byte, error) {
	if pkg == nil {
		return nil, errors.New("poc: package is nil")
	}
	return canonicalJSONBytes(pkg.Manifest)
}

func computeManifestContentDigest(files []ManifestFile) (string, int64) {
	sorted := append([]ManifestFile(nil), files...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	var b strings.Builder
	var total int64
	for _, f := range sorted {
		b.WriteString(f.Path)
		b.WriteByte(0)
		b.WriteString(f.SHA256)
		b.WriteByte(0)
		b.WriteString(f.Role)
		b.WriteByte(0)
		b.WriteString(f.MediaType)
		b.WriteByte(0)
		b.WriteString(strings.TrimSpace(int64String(f.Size)))
		b.WriteByte('\n')
		total += f.Size
	}
	return sha256Hex([]byte(b.String())), total
}

func int64String(v int64) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.TrimSpace(jsonNumber(v)), "\"", ""))
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
