package research

import (
	"encoding/json"
	"encoding/xml"
	"path"
	"regexp"
	"sort"
	"strings"
)

// ExtractedDep is one normalized dependency candidate parsed from a manifest
// or lockfile. Advisory refs are always empty at this stage and License is
// populated only when the manifest/lock carries an explicit per-dependency
// license field.
type ExtractedDep struct {
	Ecosystem string
	Name      string
	Version   string
	License   string
	Direct    bool
}

// ParseDependencies parses one manifest/lockfile by basename. Unsupported
// files return an empty slice; malformed input is ignored safely (bounded).
func ParseDependencies(filePath, content string) []ExtractedDep {
	base := strings.ToLower(path.Base(strings.ReplaceAll(filePath, `\`, "/")))
	var out []ExtractedDep
	switch base {
	case "go.mod":
		out = parseGoMod(content)
	case "package.json":
		out = parsePackageJSON(content)
	case "package-lock.json", "npm-shrinkwrap.json":
		out = parsePackageLock(content)
	case "yarn.lock":
		out = parseYarnLock(content)
	case "requirements.txt":
		out = parseRequirementsTxt(content)
	case "pyproject.toml":
		out = parsePyprojectToml(content)
	case "pom.xml":
		out = parsePomXML(content)
	case "build.gradle", "build.gradle.kts":
		out = parseBuildGradle(content)
	case "composer.json":
		out = parseComposerJSON(content)
	case "gemfile.lock":
		out = parseGemfileLock(content)
	case "cargo.toml":
		out = parseCargoToml(content)
	default:
		return []ExtractedDep{}
	}
	return mergeExtractedDeps(out)
}

func normalizeDepVersion(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.Trim(v, `"'`)
	if v == "" {
		return ""
	}
	// Strip a single leading range operator common in npm/pypi/composer/cargo.
	for _, prefix := range []string{">=", "<=", "==", "~=", "^", "~", "=", ">", "<"} {
		if strings.HasPrefix(v, prefix) {
			v = strings.TrimSpace(strings.TrimPrefix(v, prefix))
			break
		}
	}
	if i := strings.IndexAny(v, " \t,"); i >= 0 {
		v = v[:i]
	}
	v = strings.Trim(v, `"'`)
	return strings.TrimSpace(v)
}

func normalizePyPIName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "_", "-")
	name = strings.ReplaceAll(name, ".", "-")
	return name
}

func mergeExtractedDeps(in []ExtractedDep) []ExtractedDep {
	merged := map[string]ExtractedDep{}
	for _, d := range in {
		d.Ecosystem = strings.TrimSpace(d.Ecosystem)
		d.Name = strings.TrimSpace(d.Name)
		d.Version = strings.TrimSpace(d.Version)
		d.License = strings.TrimSpace(d.License)
		if d.Name == "" {
			continue
		}
		key := d.Ecosystem + "|" + d.Name + "|" + d.Version
		if existing, ok := merged[key]; ok {
			if d.Direct {
				existing.Direct = true
			}
			if existing.License == "" && d.License != "" {
				existing.License = d.License
			}
			merged[key] = existing
		} else {
			merged[key] = d
		}
	}
	out := make([]ExtractedDep, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// --- go.mod ---------------------------------------------------------------

func parseGoMod(content string) []ExtractedDep {
	out := []ExtractedDep{}
	inRequire := false
	for _, raw := range splitSourceLines(content) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if inRequire {
			if strings.HasPrefix(line, ")") {
				inRequire = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			name := fields[0]
			version := normalizeDepVersion(fields[1])
			rest := strings.Join(fields[2:], " ")
			direct := !strings.Contains(strings.ToLower(rest), "indirect")
			out = append(out, ExtractedDep{Ecosystem: "go", Name: name, Version: version, Direct: direct})
			continue
		}
		if strings.HasPrefix(line, "require") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require"))
			if strings.HasPrefix(rest, "(") {
				inRequire = true
				continue
			}
			rest = strings.Split(rest, "//")[0]
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				direct := !strings.Contains(strings.ToLower(line), "indirect")
				out = append(out, ExtractedDep{Ecosystem: "go", Name: fields[0], Version: normalizeDepVersion(fields[1]), Direct: direct})
			}
		}
	}
	return out
}

// --- npm ------------------------------------------------------------------

func sortedStringMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func parsePackageJSON(content string) []ExtractedDep {
	var pkg struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal([]byte(content), &pkg); err != nil {
		return []ExtractedDep{}
	}
	out := []ExtractedDep{}
	for _, deps := range []map[string]string{pkg.Dependencies, pkg.DevDependencies, pkg.PeerDependencies, pkg.OptionalDependencies} {
		for _, name := range sortedStringMapKeys(deps) {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			out = append(out, ExtractedDep{
				Ecosystem: "npm", Name: name, Version: normalizeDepVersion(deps[name]), Direct: true,
			})
		}
	}
	return out
}

type lockPackage struct {
	Version string          `json:"version"`
	License json.RawMessage `json:"license"`
}

func parseJSONLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		return strings.TrimSpace(arr[0])
	}
	return ""
}

func npmLockPackageName(key string) string {
	key = strings.ReplaceAll(key, `\`, "/")
	if key == "" {
		return ""
	}
	if idx := strings.LastIndex(key, "node_modules/"); idx >= 0 {
		rest := key[idx+len("node_modules/"):]
		if rest != "" {
			return rest
		}
	}
	return strings.TrimPrefix(key, "/")
}

func parsePackageLock(content string) []ExtractedDep {
	var lock struct {
		Packages     map[string]lockPackage     `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(content), &lock); err != nil {
		return []ExtractedDep{}
	}
	out := []ExtractedDep{}
	if len(lock.Packages) > 0 {
		for _, key := range sortedStringMapKeys(lock.Packages) {
			if strings.TrimSpace(key) == "" {
				continue
			}
			pkg := lock.Packages[key]
			name := npmLockPackageName(key)
			if name == "" {
				continue
			}
			out = append(out, ExtractedDep{
				Ecosystem: "npm", Name: name, Version: normalizeDepVersion(pkg.Version),
				License: parseJSONLicense(pkg.License), Direct: false,
			})
		}
		return out
	}
	if len(lock.Dependencies) > 0 {
		walkNPMV1Dependencies(lock.Dependencies, &out)
	}
	return out
}

func walkNPMV1Dependencies(deps map[string]json.RawMessage, out *[]ExtractedDep) {
	for _, name := range sortedStringMapKeys(deps) {
		var entry struct {
			Version      string                     `json:"version"`
			Dependencies map[string]json.RawMessage `json:"dependencies"`
		}
		if err := json.Unmarshal(deps[name], &entry); err != nil {
			continue
		}
		*out = append(*out, ExtractedDep{
			Ecosystem: "npm", Name: name, Version: normalizeDepVersion(entry.Version), Direct: false,
		})
		if len(entry.Dependencies) > 0 {
			walkNPMV1Dependencies(entry.Dependencies, out)
		}
	}
}

var yarnVersionRE = regexp.MustCompile(`^\s+version\s+"([^"]+)"`)

func parseYarnLock(content string) []ExtractedDep {
	lines := splitSourceLines(content)
	out := []ExtractedDep{}
	currentName := ""
	for _, raw := range lines {
		if raw == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") && strings.HasSuffix(strings.TrimSpace(raw), ":") {
			header := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), ":"))
			header = strings.Trim(header, `"'`)
			name := header
			if idx := strings.LastIndex(header, "@"); idx > 0 {
				name = header[:idx]
			}
			currentName = strings.Trim(name, `"'`)
			continue
		}
		if currentName != "" {
			if m := yarnVersionRE.FindStringSubmatch(raw); len(m) == 2 {
				out = append(out, ExtractedDep{
					Ecosystem: "npm", Name: strings.ToLower(currentName),
					Version: normalizeDepVersion(m[1]), Direct: false,
				})
				currentName = ""
			}
		}
	}
	return out
}

// --- Python ---------------------------------------------------------------

func parseRequirementSpec(spec string) (ExtractedDep, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ExtractedDep{}, false
	}
	if i := strings.Index(spec, ";"); i >= 0 {
		spec = strings.TrimSpace(spec[:i])
	}
	if i := strings.Index(spec, " @ "); i >= 0 {
		spec = strings.TrimSpace(spec[:i])
	}
	namePart := spec
	versionPart := ""
	if idx := strings.IndexAny(spec, "<>=!~"); idx >= 0 {
		namePart = strings.TrimSpace(spec[:idx])
		versionPart = strings.TrimSpace(strings.Trim(spec[idx:], " ;"))
	}
	for _, sep := range []string{"[", " "} {
		if idx := strings.Index(namePart, sep); idx >= 0 {
			namePart = namePart[:idx]
		}
	}
	namePart = normalizePyPIName(namePart)
	if namePart == "" {
		return ExtractedDep{}, false
	}
	return ExtractedDep{Ecosystem: "pypi", Name: namePart, Version: normalizeDepVersion(versionPart), Direct: true}, true
}

func parseRequirementsTxt(content string) []ExtractedDep {
	out := []ExtractedDep{}
	for _, raw := range splitSourceLines(content) {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "git+") {
			continue
		}
		if dep, ok := parseRequirementSpec(line); ok {
			out = append(out, dep)
		}
	}
	return out
}

var tomlQuotedStringRE = regexp.MustCompile(`"([^"\r\n]*)"|'([^'\r\n]*)'`)

func extractQuotedStrings(text string) []string {
	out := []string{}
	for _, m := range tomlQuotedStringRE.FindAllStringSubmatch(text, -1) {
		if len(m) >= 3 {
			if m[1] != "" {
				out = append(out, m[1])
			} else if m[2] != "" {
				out = append(out, m[2])
			}
		}
	}
	return out
}

func collectTomlArray(lines []string, start int, first string) ([]string, int) {
	var b strings.Builder
	b.WriteString(first)
	i := start
	for {
		if strings.Contains(b.String(), "]") {
			break
		}
		if i+1 >= len(lines) {
			break
		}
		i++
		b.WriteString(" ")
		b.WriteString(lines[i])
	}
	text := b.String()
	if idx := strings.Index(text, "["); idx >= 0 {
		text = text[idx+1:]
	}
	if idx := strings.LastIndex(text, "]"); idx >= 0 {
		text = text[:idx]
	}
	return extractQuotedStrings(text), i
}

var (
	tomlInlineVersionRE = regexp.MustCompile(`version\s*=\s*["']([^"']+)["']`)
	tomlInlineLicenseRE = regexp.MustCompile(`license\s*=\s*["']([^"']+)["']`)
)

func parsePyprojectToml(content string) []ExtractedDep {
	lines := splitSourceLines(content)
	out := []ExtractedDep{}
	section := ""
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(strings.Trim(trimmed, "[]")))
			continue
		}
		if section == "project" || section == "project.optional-dependencies" || section == "tool.poetry.dependencies" || strings.HasPrefix(section, "tool.poetry.group.") && strings.HasSuffix(section, ".dependencies") {
			eq := strings.Index(trimmed, "=")
			if eq <= 0 {
				continue
			}
			key := strings.TrimSpace(trimmed[:eq])
			value := strings.TrimSpace(trimmed[eq+1:])
			if section == "project" || section == "project.optional-dependencies" {
				if section == "project" && !strings.EqualFold(key, "dependencies") {
					continue
				}
				if !strings.HasPrefix(value, "[") {
					continue
				}
				values, next := collectTomlArray(lines, i, value)
				i = next
				for _, value := range values {
					if dep, ok := parseRequirementSpec(value); ok {
						out = append(out, dep)
					}
				}
				continue
			}
			// Poetry tables: name = "version" or { version = "...", ... }
			name := strings.Trim(strings.TrimSpace(key), `"'`)
			if name == "" || strings.EqualFold(name, "python") {
				continue
			}
			version := ""
			if strings.HasPrefix(value, "{") {
				if m := tomlInlineVersionRE.FindStringSubmatch(value); len(m) == 2 {
					version = m[1]
				}
			} else {
				version = strings.Trim(value, `"'`)
			}
			out = append(out, ExtractedDep{
				Ecosystem: "pypi", Name: normalizePyPIName(name),
				Version: normalizeDepVersion(version), Direct: true,
			})
		}
	}
	return out
}

// --- Maven ----------------------------------------------------------------

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type pomProject struct {
	Dependencies []pomDependency `xml:"dependencies>dependency"`
}

func parsePomXML(content string) []ExtractedDep {
	var project pomProject
	if err := xml.Unmarshal([]byte(content), &project); err != nil {
		return []ExtractedDep{}
	}
	out := []ExtractedDep{}
	for _, dep := range project.Dependencies {
		group := strings.TrimSpace(dep.GroupID)
		artifact := strings.TrimSpace(dep.ArtifactID)
		name := artifact
		if group != "" && artifact != "" {
			name = group + ":" + artifact
		} else if artifact == "" {
			name = group
		}
		if name == "" {
			continue
		}
		out = append(out, ExtractedDep{
			Ecosystem: "maven", Name: name,
			Version: normalizeDepVersion(dep.Version), Direct: true,
		})
	}
	return out
}

var (
	gradleCoordRE = regexp.MustCompile(`\b(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|kapt)\s*(?:\(\s*)?["']([^"']+)["']`)
	gradleMapRE   = regexp.MustCompile(`\b(?:implementation|api|testImplementation)\s+group:\s*["']([^"']+)["']\s*,\s*name:\s*["']([^"']+)["'](?:\s*,\s*version:\s*["']([^"']+)["'])?`)
)

func parseBuildGradle(content string) []ExtractedDep {
	out := []ExtractedDep{}
	for _, raw := range splitSourceLines(content) {
		if m := gradleCoordRE.FindStringSubmatch(raw); len(m) == 2 {
			parts := strings.Split(strings.TrimSpace(m[1]), ":")
			if len(parts) >= 3 {
				out = append(out, ExtractedDep{
					Ecosystem: "maven", Name: strings.TrimSpace(parts[0]) + ":" + strings.TrimSpace(parts[1]),
					Version: normalizeDepVersion(parts[2]), Direct: true,
				})
				continue
			}
		}
		if m := gradleMapRE.FindStringSubmatch(raw); len(m) >= 3 {
			version := ""
			if len(m) >= 4 {
				version = m[3]
			}
			out = append(out, ExtractedDep{
				Ecosystem: "maven", Name: strings.TrimSpace(m[1]) + ":" + strings.TrimSpace(m[2]),
				Version: normalizeDepVersion(version), Direct: true,
			})
		}
	}
	return out
}

// --- Composer -------------------------------------------------------------

func parseComposerJSON(content string) []ExtractedDep {
	var composer struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if err := json.Unmarshal([]byte(content), &composer); err != nil {
		return []ExtractedDep{}
	}
	out := []ExtractedDep{}
	for _, reqs := range []map[string]string{composer.Require, composer.RequireDev} {
		for _, orig := range sortedStringMapKeys(reqs) {
			name := strings.ToLower(strings.TrimSpace(orig))
			if !strings.Contains(name, "/") {
				continue
			}
			out = append(out, ExtractedDep{
				Ecosystem: "composer", Name: name,
				Version: normalizeDepVersion(reqs[orig]), Direct: true,
			})
		}
	}
	return out
}

// --- RubyGems -------------------------------------------------------------

var (
	gemSpecLineRE = regexp.MustCompile(`^ {4}([A-Za-z0-9_.\-]+) \(([^)]+)\)`)
	gemDepLineRE  = regexp.MustCompile(`^ {2}([A-Za-z0-9_.\-]+)(?:\s*\(([^)]*)\))?!?\s*$`)
)

func parseGemfileLock(content string) []ExtractedDep {
	lines := splitSourceLines(content)
	type gemEntry struct {
		name    string
		version string
	}
	specs := []gemEntry{}
	directNames := map[string]bool{}
	section := ""
	for _, raw := range lines {
		if raw == "" {
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			section = strings.TrimSpace(raw)
			continue
		}
		switch section {
		case "GEM", "GIT", "PATH":
			if m := gemSpecLineRE.FindStringSubmatch(raw); len(m) == 3 {
				specs = append(specs, gemEntry{name: m[1], version: normalizeDepVersion(m[2])})
			}
		case "DEPENDENCIES":
			if m := gemDepLineRE.FindStringSubmatch(raw); len(m) >= 2 {
				directNames[m[1]] = true
			}
		}
	}
	out := make([]ExtractedDep, 0, len(specs))
	for _, spec := range specs {
		out = append(out, ExtractedDep{
			Ecosystem: "rubygems", Name: spec.name, Version: spec.version,
			Direct: directNames[spec.name],
		})
	}
	return out
}

// --- Cargo ----------------------------------------------------------------

func parseCargoToml(content string) []ExtractedDep {
	lines := splitSourceLines(content)
	entries := map[string]ExtractedDep{}
	section := ""
	tableDep := ""
	emit := func(name, version, license string) {
		name = strings.TrimSpace(strings.Trim(name, `"'`))
		if name == "" {
			return
		}
		key := name
		entry := entries[key]
		entry.Ecosystem = "cargo"
		entry.Name = name
		if version != "" {
			entry.Version = normalizeDepVersion(version)
		}
		if license != "" {
			entry.License = strings.TrimSpace(license)
		}
		entry.Direct = true
		entries[key] = entry
	}
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(strings.Trim(trimmed, "[]")))
			tableDep = ""
			if strings.HasPrefix(section, "dependencies.") {
				tableDep = strings.TrimSpace(strings.TrimPrefix(section, "dependencies."))
			} else if strings.HasPrefix(section, "dev-dependencies.") {
				tableDep = strings.TrimSpace(strings.TrimPrefix(section, "dev-dependencies."))
			} else if strings.HasPrefix(section, "build-dependencies.") {
				tableDep = strings.TrimSpace(strings.TrimPrefix(section, "build-dependencies."))
			} else if strings.HasPrefix(section, "workspace.dependencies.") {
				tableDep = strings.TrimSpace(strings.TrimPrefix(section, "workspace.dependencies."))
			}
			continue
		}
		if tableDep != "" {
			eq := strings.Index(trimmed, "=")
			if eq <= 0 {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(trimmed[:eq]))
			value := strings.TrimSpace(trimmed[eq+1:])
			switch key {
			case "version":
				emit(tableDep, strings.Trim(value, `"'`), "")
			case "license":
				emit(tableDep, "", strings.Trim(value, `"'`))
			}
			continue
		}
		isDepTable := section == "dependencies" || section == "dev-dependencies" ||
			section == "build-dependencies" || section == "workspace.dependencies" ||
			strings.HasSuffix(section, ".dependencies")
		if !isDepTable {
			continue
		}
		eq := strings.Index(trimmed, "=")
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(trimmed[:eq])
		value := strings.TrimSpace(trimmed[eq+1:])
		version := ""
		license := ""
		if strings.HasPrefix(value, "{") {
			if m := tomlInlineVersionRE.FindStringSubmatch(value); len(m) == 2 {
				version = m[1]
			}
			if m := tomlInlineLicenseRE.FindStringSubmatch(value); len(m) == 2 {
				license = m[1]
			}
		} else {
			version = strings.Trim(value, `"'`)
		}
		emit(name, version, license)
	}
	out := make([]ExtractedDep, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry)
	}
	return out
}
