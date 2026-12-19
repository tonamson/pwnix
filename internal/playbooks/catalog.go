package playbooks

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// CatalogSource is the provenance source recorded for embedded catalog rows.
const CatalogSource = "rt-research-embedded"

//go:embed catalog/*.json
var catalogFS embed.FS

// LoadCatalog reads, strictly decodes and validates every embedded playbook
// spec. Files are processed in sorted filename order for deterministic sync.
func LoadCatalog() ([]PlaybookSpec, error) {
	entries, err := fs.Glob(catalogFS, "catalog/*.json")
	if err != nil {
		return nil, fmt.Errorf("glob embedded playbooks: %w", err)
	}
	sort.Strings(entries)
	if len(entries) == 0 {
		return nil, fmt.Errorf("embedded playbook catalog is empty")
	}
	specs := make([]PlaybookSpec, 0, len(entries))
	for _, name := range entries {
		data, err := catalogFS.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		spec, err := ParseSpec(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if strings.TrimSpace(spec.License) == "" || strings.TrimSpace(spec.LicenseNote) == "" {
			return nil, fmt.Errorf("%s: catalog specs require license and license_note metadata", name)
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// LoadCatalogSpec loads one embedded catalog file by its base name (for
// example "ad-enumeration"). It is used by tests and targeted tooling.
func LoadCatalogSpec(name string) (PlaybookSpec, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".json")
	data, err := catalogFS.ReadFile("catalog/" + name + ".json")
	if err != nil {
		return PlaybookSpec{}, fmt.Errorf("read catalog spec %q: %w", name, err)
	}
	return ParseSpec(data)
}
