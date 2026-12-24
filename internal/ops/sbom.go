package ops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SBOMImage is one container image pinned into the software bill of materials.
// Ref is the full reference as supplied; Digest and Tag are parsed out of it.
type SBOMImage struct {
	Ref    string `json:"ref"`
	Digest string `json:"digest,omitempty"`
	Tag    string `json:"tag,omitempty"`
}

// SBOMModule is one dependency (Go module or npm production package).
type SBOMModule struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

// SBOM is a deterministic software bill of materials. It records only
// versions, module paths and image digests — never operator secrets or
// target/campaign evidence.
type SBOM struct {
	Version     string       `json:"version"`
	Commit      string       `json:"commit"`
	GeneratedAt string       `json:"generated_at"`
	GoModules   []SBOMModule `json:"go_modules"`
	NPMDeps     []SBOMModule `json:"npm_deps"`
	Images      []SBOMImage  `json:"images"`
	SHA256      string       `json:"sha256"`
}

// BuildSBOM assembles an SBOM from the repository at root plus the supplied
// image references. Go modules come from <root>/go.mod, npm PRODUCTION deps
// from <root>/web/package.json (devDependencies are excluded). Every slice is
// sorted so the result is deterministic, and SHA256 is computed over the
// canonical JSON of the SBOM with its own SHA256 field cleared.
//
// Version, Commit and GeneratedAt are left empty here; callers that know them
// set the fields and call Finalize to refresh the hash.
func BuildSBOM(ctx context.Context, root string, images []string) (SBOM, error) {
	if err := ctx.Err(); err != nil {
		return SBOM{}, err
	}

	s := SBOM{}

	goMods, err := parseGoModules(filepath.Join(root, "go.mod"))
	if err != nil {
		return SBOM{}, err
	}
	s.GoModules = goMods

	npm, err := parseNPMProductionDeps(filepath.Join(root, "web", "package.json"))
	if err != nil {
		return SBOM{}, err
	}
	s.NPMDeps = npm

	for _, ref := range images {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		s.Images = append(s.Images, splitImageRef(ref))
	}

	s.sortAll()
	if err := s.Finalize(); err != nil {
		return SBOM{}, err
	}
	return s, nil
}

// Finalize sorts every slice and recomputes SHA256 over the canonical JSON of
// the SBOM with the SHA256 field cleared. Call it after mutating Version,
// Commit or GeneratedAt.
func (s *SBOM) Finalize() error {
	s.sortAll()
	sum, err := s.canonicalSHA256()
	if err != nil {
		return err
	}
	s.SHA256 = sum
	return nil
}

func (s *SBOM) sortAll() {
	sort.Slice(s.GoModules, func(i, j int) bool {
		if s.GoModules[i].Path == s.GoModules[j].Path {
			return s.GoModules[i].Version < s.GoModules[j].Version
		}
		return s.GoModules[i].Path < s.GoModules[j].Path
	})
	sort.Slice(s.NPMDeps, func(i, j int) bool {
		if s.NPMDeps[i].Path == s.NPMDeps[j].Path {
			return s.NPMDeps[i].Version < s.NPMDeps[j].Version
		}
		return s.NPMDeps[i].Path < s.NPMDeps[j].Path
	})
	sort.Slice(s.Images, func(i, j int) bool {
		return s.Images[i].Ref < s.Images[j].Ref
	})
}

// canonicalSHA256 hashes the SBOM with its SHA256 field cleared. Struct field
// order is stable in encoding/json, and every slice is pre-sorted, so the
// digest is deterministic for identical content.
func (s SBOM) canonicalSHA256() (string, error) {
	c := s
	c.SHA256 = ""
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// splitImageRef parses name[:tag][@sha256:...] into Ref/Digest/Tag. A ':' that
// belongs to a registry port (followed by a '/') is not treated as a tag.
func splitImageRef(ref string) SBOMImage {
	img := SBOMImage{Ref: ref}
	name := ref
	if at := strings.Index(ref, "@"); at >= 0 {
		img.Digest = ref[at+1:]
		name = ref[:at]
	}
	if colon := strings.LastIndex(name, ":"); colon >= 0 {
		if !strings.Contains(name[colon+1:], "/") {
			img.Tag = name[colon+1:]
		}
	}
	return img
}

// parseGoModules reads require blocks from a go.mod with a small line parser
// (no golang.org/x/mod dependency required).
func parseGoModules(path string) ([]SBOMModule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var mods []SBOMModule
	inReq := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if inReq {
			if line == ")" {
				inReq = false
				continue
			}
			if m, ok := parseModLine(line); ok {
				mods = append(mods, m)
			}
			continue
		}
		if line == "require (" || line == "require(" {
			inReq = true
			continue
		}
		if strings.HasPrefix(line, "require ") {
			if m, ok := parseModLine(strings.TrimSpace(strings.TrimPrefix(line, "require"))); ok {
				mods = append(mods, m)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return mods, nil
}

func parseModLine(line string) (SBOMModule, bool) {
	if i := strings.Index(line, "//"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return SBOMModule{}, false
	}
	return SBOMModule{Path: fields[0], Version: fields[1]}, true
}

// parseNPMProductionDeps reads only the "dependencies" map (production) from a
// package.json. A missing file yields no deps (web assets may be absent in a
// Go-only checkout); a malformed file is an error.
func parseNPMProductionDeps(path string) ([]SBOMModule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, err
	}
	mods := make([]SBOMModule, 0, len(pkg.Dependencies))
	for name, ver := range pkg.Dependencies {
		mods = append(mods, SBOMModule{Path: name, Version: ver})
	}
	return mods, nil
}
