// Package toolcatalog defines the embedded tool manifests and builds the
// fixed-argv command lines used for sandboxed tool execution.
package toolcatalog

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"sync"
)

//go:embed manifests/*.json
var manifestFS embed.FS

const manifestsDir = "manifests"

// Manifest describes a callable sandboxed tool: its image and binary paths,
// fixed argv contract, strict JSON input schema, risk/network metadata, and
// allowed worker roles.
//
// Checksum identifies the tool asset/image revision. It is optional and, when
// present, must be "sha256:" followed by exactly 64 lowercase hex characters.
type Manifest struct {
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Pack             string          `json:"pack"`
	Class            string          `json:"class"`
	Image            string          `json:"image"`
	Binary           string          `json:"binary"`
	ArgvPrefix       []string        `json:"argv_prefix"`
	InputSchema      json.RawMessage `json:"input_schema"`
	Risk             string          `json:"risk"`
	NetworkMode      string          `json:"network_mode"`
	OutputParser     string          `json:"output_parser"`
	AllowedRoles     []string        `json:"allowed_roles"`
	TimeoutMaxS      int             `json:"timeout_max_s"`
	MaxOutputBytes   int             `json:"max_output_bytes"`
	RequiresApproval bool            `json:"requires_approval"`
	Version          string          `json:"version"`
	Checksum         string          `json:"checksum"`
}

var (
	loadOnce sync.Once
	loaded   []Manifest
	loadErr  error
)

// Load returns copies of all embedded, validated manifests.
func Load() ([]Manifest, error) {
	loadOnce.Do(func() {
		loaded, loadErr = loadEmbedded()
	})
	if loadErr != nil {
		return nil, loadErr
	}
	return cloneManifests(loaded), nil
}

// Get returns a copy of the named manifest. It reports false for unknown
// names or if the embedded catalog failed to load.
func Get(name string) (Manifest, bool) {
	loadOnce.Do(func() {
		loaded, loadErr = loadEmbedded()
	})
	if loadErr != nil {
		return Manifest{}, false
	}
	for _, m := range loaded {
		if m.Name == name {
			return cloneManifest(m), true
		}
	}
	return Manifest{}, false
}

// List returns copies of all embedded manifests. It returns nil only if the
// embedded catalog failed to load (which is covered by tests).
func List() []Manifest {
	ms, err := Load()
	if err != nil {
		return nil
	}
	return ms
}

func loadEmbedded() ([]Manifest, error) {
	entries, err := fs.ReadDir(manifestFS, manifestsDir)
	if err != nil {
		return nil, fmt.Errorf("read embedded manifests: %w", err)
	}
	var out []Manifest
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := manifestsDir + "/" + entry.Name()
		data, err := manifestFS.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s: %w", entry.Name(), err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var m Manifest
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("decode manifest %s: %w", entry.Name(), err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			if err == nil {
				err = fmt.Errorf("unexpected trailing JSON")
			}
			return nil, fmt.Errorf("decode manifest %s: %w", entry.Name(), err)
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tool manifests found")
	}
	if err := validateManifests(out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func validateManifests(ms []Manifest) error {
	seen := make(map[string]bool, len(ms))
	for i, m := range ms {
		if err := Validate(m); err != nil {
			return fmt.Errorf("manifest #%d (%q): %w", i, m.Name, err)
		}
		if seen[m.Name] {
			return fmt.Errorf("duplicate manifest name %q", m.Name)
		}
		seen[m.Name] = true
	}
	return nil
}

func cloneManifest(m Manifest) Manifest {
	m.ArgvPrefix = cloneStrings(m.ArgvPrefix)
	m.AllowedRoles = cloneStrings(m.AllowedRoles)
	if m.InputSchema != nil {
		m.InputSchema = append(json.RawMessage(nil), m.InputSchema...)
	}
	return m
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneManifests(ms []Manifest) []Manifest {
	if ms == nil {
		return nil
	}
	out := make([]Manifest, len(ms))
	for i, m := range ms {
		out[i] = cloneManifest(m)
	}
	return out
}
