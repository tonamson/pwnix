package playbooks

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// CatalogSource is the provenance source recorded for embedded catalog rows.
const CatalogSource = "pwnix-embedded"

//go:embed catalog/*.json catalog/m9/*.json
var catalogFS embed.FS

// LoadCatalog reads, strictly decodes and validates every embedded playbook
// spec. Files are processed in sorted filename order for deterministic sync.
func LoadCatalog() ([]PlaybookSpec, error) {
	entries, err := fs.Glob(catalogFS, "catalog/*.json")
	if err != nil {
		return nil, fmt.Errorf("glob playbooks: %w", err)
	}
	m9Entries, err := fs.Glob(catalogFS, "catalog/m9/*.json")
	if err != nil {
		return nil, fmt.Errorf("glob m9 playbooks: %w", err)
	}
	entries = append(entries, m9Entries...)
	sort.Strings(entries)
	if len(entries) == 0 {
		return nil, fmt.Errorf("playbook catalog is empty")
	}
	return loadCatalogEntriesFS(catalogFS, entries)
}

// loadCatalogFromFS is the testable catalog loader. It rejects duplicate
// (name, version) pairs, which would otherwise collide on the playbooks unique
// key during sync.
func loadCatalogFromFS(fsys fs.FS, pattern string) ([]PlaybookSpec, error) {
	entries, err := fs.Glob(fsys, pattern)
	if err != nil {
		return nil, fmt.Errorf("glob playbooks: %w", err)
	}
	sort.Strings(entries)
	if len(entries) == 0 {
		return nil, fmt.Errorf("playbook catalog is empty")
	}
	return loadCatalogEntriesFS(fsys, entries)
}

func loadCatalogEntriesFS(fsys fs.FS, entries []string) ([]PlaybookSpec, error) {
	specs := make([]PlaybookSpec, 0, len(entries))
	seen := map[string]string{}
	for _, name := range entries {
		data, err := fs.ReadFile(fsys, name)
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
		key := spec.Name + "\x00" + spec.Version
		if prev, ok := seen[key]; ok {
			return nil, fmt.Errorf("%s: duplicate playbook %s v%s (already defined in %s)", name, spec.Name, spec.Version, prev)
		}
		seen[key] = name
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
		data, err = catalogFS.ReadFile("catalog/m9/" + name + ".json")
	}
	if err != nil {
		return PlaybookSpec{}, fmt.Errorf("read catalog spec %q: %w", name, err)
	}
	return ParseSpec(data)
}
