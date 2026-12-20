package toolcatalog

import (
	"fmt"
	"regexp"
	"strings"
)

// DataSet describes one bounded, read-only curated dataset staged into
// /work/data/<id> for sandboxed tools. SHA256 and SourceCommit are the real
// pinned upstream values verified at image build time (never fabricated).
type DataSet struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Category     string `json:"category"`
	Source       string `json:"source"`
	SourceCommit string `json:"source_commit"`
	License      string `json:"license"`
	Path         string `json:"path"`
	MaxBytes     int64  `json:"max_bytes"`
	SHA256       string `json:"sha256"`
}

const (
	// MaxDataSetBytes bounds one curated dataset file (8 MiB).
	MaxDataSetBytes int64 = 8 << 20
	// MaxTotalDataBytes bounds the curated data image data total (25 MiB).
	MaxTotalDataBytes int64 = 25 << 20
	minDataSetBytes   int64 = 1024
)

var validDataCategories = map[string]bool{
	"xss":                 true,
	"sqli":                true,
	"ssrf":                true,
	"command-injection":   true,
	"file-inclusion":      true,
	"directory-traversal": true,
	"ssti":                true,
	"graphql-api":         true,
}

var dataCategoryOrder = []string{
	"xss", "sqli", "ssrf", "command-injection",
	"file-inclusion", "directory-traversal", "ssti", "graphql-api",
}

var datasetIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
var datasetSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var datasetCommitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Pinned upstream source commits (real commits verified on 2026-12-18).
const (
	SecListsCommit             = "5f007371eecc99c4a2c335b806f78cf5fc03cf57"
	PayloadsAllTheThingsCommit = "40ec65b3d4b2d48f7879791ef5066b4e481f42cb"
)

// dataSets is the fixed curated data catalog order with verified upstream
// commits and SHA-256 checksums of the exact bounded files in pwnix-data:local.
var dataSets = []DataSet{
	{
		ID:           "dir-small",
		Name:         "Small web content discovery wordlist",
		Category:     "directory-traversal",
		Source:       "SecLists",
		SourceCommit: SecListsCommit,
		License:      "MIT",
		Path:         "seclists/dir-small.txt",
		MaxBytes:     256 * 1024,
		SHA256:       "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a",
	},
	{
		ID:           "dir-medium",
		Name:         "Medium web content discovery wordlist",
		Category:     "directory-traversal",
		Source:       "SecLists",
		SourceCommit: SecListsCommit,
		License:      "MIT",
		Path:         "seclists/dir-medium.txt",
		MaxBytes:     2 * 1024 * 1024,
		SHA256:       "2cd8c7b89a9981abeb9edae42e7aff923fb43f626d4887fe1689b2dc7e92950f",
	},
	{
		ID:           "dns-small",
		Name:         "Small DNS/host discovery wordlist",
		Category:     "ssrf",
		Source:       "SecLists",
		SourceCommit: SecListsCommit,
		License:      "MIT",
		Path:         "seclists/dns-small.txt",
		MaxBytes:     128 * 1024,
		SHA256:       "e331367c140298cb179114fdeefa78f58f696219f0dec017a28bb79487cfcf19",
	},
	{
		ID:           "users-small",
		Name:         "Small username wordlist",
		Category:     "command-injection",
		Source:       "SecLists",
		SourceCommit: SecListsCommit,
		License:      "MIT",
		Path:         "seclists/users-small.txt",
		MaxBytes:     256 * 1024,
		SHA256:       "8aa737d5cdf42c19b11afe1deb392ae15d3bd8f90d2608b5b63860f28c2c7c6e",
	},
	{
		ID:           "passwords-small",
		Name:         "Small password wordlist",
		Category:     "command-injection",
		Source:       "SecLists",
		SourceCommit: SecListsCommit,
		License:      "MIT",
		Path:         "seclists/passwords-small.txt",
		MaxBytes:     512 * 1024,
		SHA256:       "c63d5e4ccc31344d662583cc39ca4bd5bd20517ff1d24501f0c4e0c22d9b722a",
	},
	{
		ID:           "payloads-index",
		Name:         "PayloadsAllTheThings bounded payload index",
		Category:     "xss",
		Source:       "PayloadsAllTheThings",
		SourceCommit: PayloadsAllTheThingsCommit,
		License:      "MIT",
		Path:         "payloads/payloads-index.json",
		MaxBytes:     2 * 1024 * 1024,
		SHA256:       "88752c53579ac4d6765446a8aa6f46514190bfa4a996b4b35dd9144a9c239588",
	},
}

// ListDataSets returns a copy of the curated dataset catalog in fixed order.
func ListDataSets() []DataSet {
	out := make([]DataSet, len(dataSets))
	copy(out, dataSets)
	return out
}

// GetDataSet returns the named curated dataset metadata.
func GetDataSet(id string) (DataSet, bool) {
	for _, ds := range dataSets {
		if ds.ID == id {
			return ds, true
		}
	}
	return DataSet{}, false
}

// DataCategories returns the allowlisted payload categories in fixed order.
func DataCategories() []string {
	out := make([]string, len(dataCategoryOrder))
	copy(out, dataCategoryOrder)
	return out
}

// ValidDataCategory reports whether category is an allowlisted payload
// category.
func ValidDataCategory(category string) bool {
	return validDataCategories[category]
}

// ValidateDataCatalog validates the pinned curated data catalog invariants:
// unique fixed IDs, allowlisted categories, safe relative paths, positive
// bounded MaxBytes, catalog total cap, verified upstream commit IDs and
// non-empty 64-hex SHA256 checksums for every dataset.
func ValidateDataCatalog() error {
	if len(dataSets) != 6 {
		return fmt.Errorf("curated data catalog must define exactly 6 datasets; got %d", len(dataSets))
	}
	seen := map[string]bool{}
	var total int64
	for _, ds := range dataSets {
		if !datasetIDPattern.MatchString(ds.ID) {
			return fmt.Errorf("dataset ID %q is invalid", ds.ID)
		}
		if seen[ds.ID] {
			return fmt.Errorf("duplicate dataset ID %q", ds.ID)
		}
		seen[ds.ID] = true
		if strings.TrimSpace(ds.Name) == "" {
			return fmt.Errorf("dataset %q name is required", ds.ID)
		}
		if !ValidDataCategory(ds.Category) {
			return fmt.Errorf("dataset %q has invalid category %q", ds.ID, ds.Category)
		}
		if strings.TrimSpace(ds.Source) == "" || strings.TrimSpace(ds.License) == "" {
			return fmt.Errorf("dataset %q source/license are required", ds.ID)
		}
		if !datasetCommitPattern.MatchString(ds.SourceCommit) {
			return fmt.Errorf("dataset %q source_commit must be 40 lowercase hex characters", ds.ID)
		}
		if ds.Path == "" || strings.HasPrefix(ds.Path, "/") || strings.Contains(ds.Path, "\\") ||
			strings.Contains(ds.Path, "..") || strings.ContainsAny(ds.Path, "\x00\r\n") {
			return fmt.Errorf("dataset %q path %q must be a safe relative path", ds.ID, ds.Path)
		}
		if ds.MaxBytes < minDataSetBytes || ds.MaxBytes > MaxDataSetBytes {
			return fmt.Errorf("dataset %q max_bytes must be between %d and %d; got %d", ds.ID, minDataSetBytes, MaxDataSetBytes, ds.MaxBytes)
		}
		if !datasetSHA256Pattern.MatchString(ds.SHA256) {
			return fmt.Errorf("dataset %q sha256 must be 64 lowercase hex characters", ds.ID)
		}
		total += ds.MaxBytes
		if total > MaxTotalDataBytes {
			return fmt.Errorf("curated data catalog total max_bytes exceeds %d", MaxTotalDataBytes)
		}
	}
	return nil
}
