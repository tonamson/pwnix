package backup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
)

const (
	// ManifestSchemaVersion is the manifest JSON schema version.
	ManifestSchemaVersion = 1
	// ToolVersion identifies the archive producer.
	ToolVersion = "pwnix-rtbackup/1"

	// MaxEntryBytes caps a single archived file (2 GiB).
	MaxEntryBytes int64 = 2 << 30
	// MaxArchiveBytes caps total archived payload bytes (16 GiB).
	MaxArchiveBytes int64 = 16 << 30
	// MaxManifestBytes caps manifest.json size (16 MiB).
	MaxManifestBytes int64 = 16 << 20
	// MaxArchiveEntries caps manifest entry count.
	MaxArchiveEntries = 200000

	// Entry kind values recorded in manifest.json.
	KindDatabase  = "database"
	KindMasterKey = "master_key"
	KindAuthToken = "auth_token"
	KindArtifact  = "artifact"
	KindReport    = "report"
	KindLog       = "log"
	KindDataset   = "dataset"
	KindFile      = "file"
)

// Entry describes one archived regular file.
type Entry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Kind   string `json:"kind"`
}

// Manifest is the authenticated archive manifest. It contains metadata and
// hashes only; secret values and file paths outside the archive namespace are
// never stored.
type Manifest struct {
	SchemaVersion   int       `json:"schema_version"`
	DBSchemaVersion int64     `json:"db_schema_version"`
	CreatedAt       time.Time `json:"created_at"`
	ToolVersion     string    `json:"tool_version"`
	Entries         []Entry   `json:"entries"`
	TotalBytes      int64     `json:"total_bytes"`
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func kindForPath(p string) string {
	switch p {
	case "rt.db":
		return KindDatabase
	case "master.key":
		return KindMasterKey
	case "auth.token":
		return KindAuthToken
	}
	switch {
	case strings.HasPrefix(p, "artifacts/"):
		return KindArtifact
	case strings.HasPrefix(p, "reports/"):
		return KindReport
	case strings.HasPrefix(p, "logs/"):
		return KindLog
	case strings.HasPrefix(p, "datasets/objects/"):
		return KindDataset
	case strings.HasPrefix(p, "blobs/objects/"):
		return KindDataset
	case strings.HasPrefix(p, "datasets/"):
		return KindDataset
	default:
		return KindFile
	}
}

func validateArchivePath(p string) error {
	if p == "" || len(p) > 4096 {
		return fmt.Errorf("%w: empty or too long", ErrInvalidPath)
	}
	if strings.ContainsRune(p, 0) || strings.Contains(p, `\`) {
		return fmt.Errorf("%w: contains NUL or backslash", ErrInvalidPath)
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: absolute path", ErrInvalidPath)
	}
	if p == "manifest.json" {
		return fmt.Errorf("%w: reserved manifest path", ErrInvalidPath)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%w: path is not cleaned", ErrInvalidPath)
	}
	if p == "." || p == ".." {
		return fmt.Errorf("%w: relative dot path", ErrInvalidPath)
	}
	parts := strings.Split(p, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("%w: traversal component", ErrInvalidPath)
		}
		if isTempOrStagingName(part) {
			return fmt.Errorf("%w: temp or staging entry", ErrInvalidPath)
		}
	}
	top := parts[0]
	switch top {
	case "backups", "tmp", "rt.db-wal", "rt.db-shm", "rt.db-journal":
		return fmt.Errorf("%w: excluded data path", ErrInvalidPath)
	case "artifacts", "reports", "logs", "datasets", "blobs":
		if len(parts) == 1 {
			return fmt.Errorf("%w: managed directory is not a file entry", ErrInvalidPath)
		}
	}
	if (top == "rt.db" || top == "master.key" || top == "auth.token") && len(parts) != 1 {
		return fmt.Errorf("%w: reserved file path has children", ErrInvalidPath)
	}
	if strings.HasPrefix(p, "datasets/objects/") {
		rest := strings.TrimPrefix(p, "datasets/objects/")
		if strings.Contains(rest, "/") || !isLowerHex64(rest) {
			return fmt.Errorf("%w: dataset object name must be 64 lowercase hex", ErrInvalidPath)
		}
	}
	if strings.HasPrefix(p, "blobs/objects/") {
		rest := strings.TrimPrefix(p, "blobs/objects/")
		if strings.Contains(rest, "/") || !isLowerHex64(rest) {
			return fmt.Errorf("%w: blob object name must be 64 lowercase hex", ErrInvalidPath)
		}
	}
	return nil
}

func isTempOrStagingName(name string) bool {
	return strings.HasPrefix(name, ".restore-") ||
		strings.HasPrefix(name, ".rtbackup-") ||
		strings.HasPrefix(name, ".artifact-") ||
		strings.HasPrefix(name, ".blob-") ||
		strings.HasPrefix(name, ".master.key-") ||
		strings.HasPrefix(name, ".rt.db-")
}

func validateManifest(m Manifest) error {
	if m.SchemaVersion != ManifestSchemaVersion {
		return fmt.Errorf("%w: unsupported manifest schema version %d", ErrManifestInvalid, m.SchemaVersion)
	}
	if m.DBSchemaVersion <= 0 {
		return fmt.Errorf("%w: database schema version is required", ErrManifestInvalid)
	}
	if m.CreatedAt.IsZero() {
		return fmt.Errorf("%w: created_at is required", ErrManifestInvalid)
	}
	if strings.TrimSpace(m.ToolVersion) == "" || len(m.ToolVersion) > 256 {
		return fmt.Errorf("%w: tool_version is invalid", ErrManifestInvalid)
	}
	if len(m.Entries) == 0 || len(m.Entries) > MaxArchiveEntries {
		return fmt.Errorf("%w: entry count out of range", ErrManifestInvalid)
	}
	seen := make(map[string]bool, len(m.Entries))
	required := map[string]bool{"rt.db": false, "master.key": false, "auth.token": false}
	var total int64
	for _, e := range m.Entries {
		if err := validateArchivePath(e.Path); err != nil {
			return err
		}
		if seen[e.Path] {
			return fmt.Errorf("%w: duplicate entry %s", ErrManifestInvalid, e.Path)
		}
		seen[e.Path] = true
		if e.Kind != kindForPath(e.Path) {
			return fmt.Errorf("%w: entry %s has invalid kind %q", ErrManifestInvalid, e.Path, e.Kind)
		}
		if !isLowerHex64(e.SHA256) {
			return fmt.Errorf("%w: entry %s has invalid sha256", ErrManifestInvalid, e.Path)
		}
		if e.Size < 0 {
			return fmt.Errorf("%w: entry %s has negative size", ErrManifestInvalid, e.Path)
		}
		if e.Size > MaxEntryBytes {
			return fmt.Errorf("%w: entry %s size %d exceeds cap", ErrEntryTooLarge, e.Path, e.Size)
		}
		if e.Size > MaxArchiveBytes-total {
			return fmt.Errorf("%w: archive total size exceeds cap", ErrEntryTooLarge)
		}
		total += e.Size
		if _, ok := required[e.Path]; ok {
			required[e.Path] = true
		}
	}
	for name, found := range required {
		if !found {
			return fmt.Errorf("%w: missing required entry %s", ErrManifestInvalid, name)
		}
	}
	if total != m.TotalBytes {
		return fmt.Errorf("%w: total_bytes mismatch", ErrManifestInvalid)
	}
	if m.TotalBytes < 0 || m.TotalBytes > MaxArchiveBytes {
		return fmt.Errorf("%w: archive total size out of range", ErrEntryTooLarge)
	}
	return nil
}

func parseManifestJSON(data []byte) (Manifest, error) {
	var m Manifest
	if int64(len(data)) > MaxManifestBytes {
		return m, fmt.Errorf("%w: manifest too large", ErrEntryTooLarge)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("%w: malformed manifest JSON", ErrManifestInvalid)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return m, fmt.Errorf("%w: trailing manifest JSON", ErrManifestInvalid)
	}
	if err := validateManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func marshalManifest(m Manifest) ([]byte, error) {
	if err := validateManifest(m); err != nil {
		return nil, err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("backup: encode manifest: %w", err)
	}
	if int64(len(data)) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: manifest too large", ErrEntryTooLarge)
	}
	return data, nil
}
