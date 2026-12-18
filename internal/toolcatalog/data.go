package toolcatalog

import (
	"fmt"
	"regexp"
	"strings"
)

// DataSet describes one bounded, read-only curated dataset staged into
// /work/data/<id> for sandboxed tools. The Task 4 skeleton fixes IDs, caps,
// categories and metadata; Task 8 fills real pinned source paths and SHA256
// values (never fabricated hashes) and tightens SHA validation to non-empty.
type DataSet struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Source   string `json:"source"`
	License  string `json:"license"`
	Path     string `json:"path"`
	MaxBytes int64  `json:"max_bytes"`
	SHA256   string `json:"sha256"`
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

// dataSets is the fixed curated data catalog order. SHA256 values intentionally
// remain empty until Task 8 pins and verifies the real upstream files.
var dataSets = []DataSet{
	{
		ID:       "dir-small",
		Name:     "Small web content discovery wordlist",
		Category: "directory-traversal",
		Source:   "SecLists",
		License:  "MIT",
		Path:     "seclists/dir-small.txt",
		MaxBytes: 256 * 1024,
	},
	{
		ID:       "dir-medium",
		Name:     "Medium web content discovery wordlist",
		Category: "directory-traversal",
		Source:   "SecLists",
		License:  "MIT",
		Path:     "seclists/dir-medium.txt",
		MaxBytes: 2 * 1024 * 1024,
	},
	{
		ID:       "dns-small",
		Name:     "Small DNS/host discovery wordlist",
		Category: "ssrf",
		Source:   "SecLists",
		License:  "MIT",
		Path:     "seclists/dns-small.txt",
		MaxBytes: 128 * 1024,
	},
	{
		ID:       "users-small",
		Name:     "Small username wordlist",
		Category: "command-injection",
		Source:   "SecLists",
		License:  "MIT",
		Path:     "seclists/users-small.txt",
		MaxBytes: 256 * 1024,
	},
	{
		ID:       "passwords-small",
		Name:     "Small password wordlist",
		Category: "command-injection",
		Source:   "SecLists",
		License:  "MIT",
		Path:     "seclists/passwords-small.txt",
		MaxBytes: 512 * 1024,
	},
	{
		ID:       "payloads-index",
		Name:     "PayloadsAllTheThings bounded payload index",
		Category: "xss",
		Source:   "PayloadsAllTheThings",
		License:  "MIT",
		Path:     "payloads/payloads-index.json",
		MaxBytes: 2 * 1024 * 1024,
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

// ValidateDataCatalog validates the skeleton catalog invariants: unique fixed
// IDs, allowlisted categories, safe relative paths, positive bounded MaxBytes,
// total cap, and valid SHA256 values when present (empty is allowed until
// Task 8 pins real files).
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
		if ds.Path == "" || strings.HasPrefix(ds.Path, "/") || strings.Contains(ds.Path, "\\") ||
			strings.Contains(ds.Path, "..") || strings.ContainsAny(ds.Path, "\x00\r\n") {
			return fmt.Errorf("dataset %q path %q must be a safe relative path", ds.ID, ds.Path)
		}
		if ds.MaxBytes < minDataSetBytes || ds.MaxBytes > MaxDataSetBytes {
			return fmt.Errorf("dataset %q max_bytes must be between %d and %d; got %d", ds.ID, minDataSetBytes, MaxDataSetBytes, ds.MaxBytes)
		}
		if ds.SHA256 != "" && !datasetSHA256Pattern.MatchString(ds.SHA256) {
			return fmt.Errorf("dataset %q sha256 must be 64 lowercase hex characters", ds.ID)
		}
		total += ds.MaxBytes
		if total > MaxTotalDataBytes {
			return fmt.Errorf("curated data catalog total max_bytes exceeds %d", MaxTotalDataBytes)
		}
	}
	return nil
}
