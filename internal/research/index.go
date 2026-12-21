package research

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	maxIndexManifestBytes    int64 = 64 << 20
	maxSymbolsPerAsset             = 20000
	maxRoutesPerAsset              = 5000
	maxEdgesPerAsset               = 50000
	maxDepsPerAsset                = 5000
	maxWarningRunes                = 512
	maxCallCandidatesPerFile       = 20000
)

// IndexService builds the deterministic source index (files/symbols/callgraph/
// routes/sinks/deps) from sanitized source artifacts and writes it atomically
// through store.ReplaceSourceIndex.
type IndexService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Now       func() time.Time
}

// IndexStats reports the counts written by IndexSource. Warnings carries
// per-file issues (oversized/missing artifacts) without failing the index.
type IndexStats struct {
	AssetID  string   `json:"asset_id"`
	Files    int      `json:"files"`
	Symbols  int      `json:"symbols"`
	Edges    int      `json:"edges"`
	Routes   int      `json:"routes"`
	Sinks    int      `json:"sinks"`
	Deps     int      `json:"deps"`
	Warnings []string `json:"warnings,omitempty"`
}

type indexedFile struct {
	path    string
	content string
	file    domain.SourceFile
	symbols []domain.SourceSymbol
}

type sourceIndexedPayload struct {
	AssetID  string `json:"asset_id"`
	Files    int    `json:"files"`
	Symbols  int    `json:"symbols"`
	Edges    int    `json:"edges"`
	Routes   int    `json:"routes"`
	Sinks    int    `json:"sinks"`
	Deps     int    `json:"deps"`
	Warnings int    `json:"warnings"`
}

func (s *IndexService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func indexID(assetID string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(assetID))
	for _, part := range parts {
		h.Write([]byte("|"))
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func sanitizeIndexWarning(s string) string {
	return truncateRunes(cleanRouteText(s), maxWarningRunes)
}

func resolveFileSHA(mf manifestFile, rec *domain.Artifact, content string) string {
	if sha, err := domain.NormalizeSourceSHA256(mf.SHA256); err == nil {
		return sha
	}
	if rec != nil {
		if sha, err := domain.NormalizeSourceSHA256(rec.SHA256); err == nil {
			return sha
		}
	}
	return sha256String(content)
}

// IndexSource loads the source asset manifest, reads each sanitized file
// artifact bounded by domain.MaxSourceContentBytes, extracts symbols, routes,
// sinks and dependencies, writes the complete index in one store transaction
// (so source_fts receives the bounded sanitized content), marks the asset
// indexed and appends a counts-only research_source_indexed event.
func (s *IndexService) IndexSource(ctx context.Context, assetID string) (IndexStats, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return IndexStats{}, errors.New("research: index service not configured")
	}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return IndexStats{}, errors.New("research: source asset id is required")
	}
	asset, err := s.Store.GetSourceAsset(ctx, assetID)
	if err != nil {
		return IndexStats{}, err
	}
	if asset == nil {
		return IndexStats{}, store.ErrNotFound
	}
	stats := IndexStats{AssetID: asset.ID, Warnings: []string{}}
	now := s.nowUTC()

	if strings.TrimSpace(asset.ArtifactID) == "" {
		return IndexStats{}, newReasonError(errSourceIngestFailed, "manifest_missing")
	}
	manifestRaw, manifestRec, err := s.Artifacts.Read(ctx, asset.ArtifactID, maxIndexManifestBytes)
	if err != nil {
		return IndexStats{}, newReasonError(errSourceIngestFailed, "manifest_unavailable")
	}
	if manifestRec != nil && manifestRec.Size > maxIndexManifestBytes {
		return IndexStats{}, newReasonError(ErrArchiveTooLarge, "manifest_too_large")
	}
	var manifest sourceManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return IndexStats{}, newReasonError(errSourceIngestFailed, "manifest_invalid")
	}
	manifestFiles := append([]manifestFile(nil), manifest.Files...)
	sort.Slice(manifestFiles, func(i, j int) bool { return manifestFiles[i].Path < manifestFiles[j].Path })

	indexed := make([]indexedFile, 0, len(manifestFiles))
	pathToFileID := map[string]string{}
	for _, mf := range manifestFiles {
		if err := domain.ValidateSourcePath(mf.Path); err != nil {
			stats.Warnings = append(stats.Warnings, sanitizeIndexWarning("invalid_manifest_path"))
			continue
		}
		content := ""
		var rec *domain.Artifact
		truncatedArtifact := false
		if strings.TrimSpace(mf.ArtifactID) == "" {
			stats.Warnings = append(stats.Warnings, sanitizeIndexWarning(mf.Path+": artifact_missing"))
		} else {
			data, artifactRec, readErr := s.Artifacts.Read(ctx, mf.ArtifactID, domain.MaxSourceContentBytes+1)
			if readErr != nil {
				stats.Warnings = append(stats.Warnings, sanitizeIndexWarning(mf.Path+": artifact_missing"))
			} else {
				rec = artifactRec
				if len(data) > domain.MaxSourceContentBytes || (rec != nil && rec.Size > domain.MaxSourceContentBytes) {
					truncatedArtifact = true
				}
				if len(data) > domain.MaxSourceContentBytes {
					data = data[:domain.MaxSourceContentBytes]
				}
				content = string(data)
			}
		}
		content = domain.SanitizeSourceContent(content)
		if len(content) > domain.MaxSourceContentBytes {
			content = truncateUTF8Bytes(content, domain.MaxSourceContentBytes)
			truncatedArtifact = true
		}
		if truncatedArtifact {
			stats.Warnings = append(stats.Warnings, sanitizeIndexWarning(mf.Path+": artifact_truncated"))
		}
		sha := resolveFileSHA(mf, rec, content)
		size := mf.Size
		if size <= 0 && rec != nil {
			size = rec.Size
		}
		if size <= 0 {
			size = int64(len(content))
		}
		fileID := indexID(asset.ID, "file", mf.Path)
		file := domain.SourceFile{
			ID:            fileID,
			SourceAssetID: asset.ID,
			Path:          mf.Path,
			Language:      DetectLanguage(mf.Path, content),
			SHA256:        sha,
			ArtifactID:    mf.ArtifactID,
			Size:          size,
			IndexedAt:     now,
			Content:       content,
		}
		indexed = append(indexed, indexedFile{path: mf.Path, content: content, file: file})
		pathToFileID[mf.Path] = fileID
	}

	// Extract symbols, routes and sinks in deterministic path order.
	symbols := []domain.SourceSymbol{}
	routes := []domain.SourceRoute{}
	sinks := []domain.SourceSink{}
	depsMap := map[string]domain.SourceDep{}
	for i := range indexed {
		entry := &indexed[i]
		lang := entry.file.Language
		fileID := entry.file.ID

		if lang != LangOther {
			for _, sym := range ExtractSymbols(lang, entry.content) {
				if len(symbols) >= maxSymbolsPerAsset {
					break
				}
				id := indexID(asset.ID, "symbol", entry.path, strconv.Itoa(sym.Line), strconv.Itoa(sym.Col), sym.Kind, sym.Name)
				symbol := domain.SourceSymbol{
					ID:            id,
					SourceAssetID: asset.ID,
					SourceFileID:  fileID,
					Name:          sym.Name,
					Kind:          sym.Kind,
					Signature:     sym.Signature,
					Language:      lang,
					Line:          sym.Line,
					Col:           sym.Col,
					MetadataJSON:  "{}",
				}
				symbols = append(symbols, symbol)
				entry.symbols = append(entry.symbols, symbol)
			}

			for _, rt := range ExtractRoutes(lang, entry.content) {
				if len(routes) >= maxRoutesPerAsset {
					break
				}
				routes = append(routes, domain.SourceRoute{
					ID:            indexID(asset.ID, "route", rt.Method, rt.Path, rt.Handler, strconv.Itoa(rt.Line), fileID),
					SourceAssetID: asset.ID,
					SourceFileID:  fileID,
					Method:        rt.Method,
					Path:          rt.Path,
					Handler:       rt.Handler,
					AuthRequired:  rt.AuthRequired,
					Line:          rt.Line,
					MetadataJSON:  `{"heuristic":true}`,
				})
			}

			for _, sk := range ExtractSinks(lang, entry.content) {
				if len(sinks) >= maxSinksPerAsset {
					break
				}
				sinks = append(sinks, domain.SourceSink{
					ID:            indexID(asset.ID, "sink", sk.Kind, entry.path, strconv.Itoa(sk.Line), sk.SnippetHash),
					SourceAssetID: asset.ID,
					SourceFileID:  fileID,
					Kind:          sk.Kind,
					Line:          sk.Line,
					SnippetHash:   sk.SnippetHash,
					Confidence:    "heuristic",
					Analyzer:      "builtin",
					MetadataJSON:  `{"heuristic":true}`,
				})
			}
		}

		for _, dep := range ParseDependencies(entry.path, entry.content) {
			key := dep.Ecosystem + "|" + dep.Name + "|" + dep.Version
			if existing, ok := depsMap[key]; ok {
				if dep.Direct {
					existing.Direct = true
				}
				if existing.License == "" && dep.License != "" {
					existing.License = dep.License
				}
				depsMap[key] = existing
				continue
			}
			if len(depsMap) >= maxDepsPerAsset {
				continue
			}
			depsMap[key] = domain.SourceDep{
				ID:               indexID(asset.ID, "dep", dep.Ecosystem, dep.Name, dep.Version),
				SourceAssetID:    asset.ID,
				Ecosystem:        dep.Ecosystem,
				Name:             dep.Name,
				Version:          dep.Version,
				License:          dep.License,
				AdvisoryRefsJSON: "[]",
				Direct:           dep.Direct,
			}
		}
	}
	deps := make([]domain.SourceDep, 0, len(depsMap))
	for _, dep := range depsMap {
		deps = append(deps, dep)
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Ecosystem != deps[j].Ecosystem {
			return deps[i].Ecosystem < deps[j].Ecosystem
		}
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		if deps[i].Version != deps[j].Version {
			return deps[i].Version < deps[j].Version
		}
		return deps[i].ID < deps[j].ID
	})

	edges := buildImportEdges(asset.ID, indexed, pathToFileID)
	if len(edges) > maxEdgesPerAsset {
		edges = edges[:maxEdgesPerAsset]
	}
	if len(edges) < maxEdgesPerAsset {
		callEdges := buildCallEdges(asset.ID, indexed)
		if len(callEdges)+len(edges) > maxEdgesPerAsset {
			callEdges = callEdges[:maxEdgesPerAsset-len(edges)]
		}
		edges = append(edges, callEdges...)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Line != edges[j].Line {
			return edges[i].Line < edges[j].Line
		}
		return edges[i].ID < edges[j].ID
	})

	files := make([]domain.SourceFile, 0, len(indexed))
	for i := range indexed {
		files = append(files, indexed[i].file)
	}

	if err := s.Store.ReplaceSourceIndex(ctx, asset.ID, files, symbols, edges, routes, sinks, deps); err != nil {
		return IndexStats{}, err
	}
	if err := s.Store.UpdateSourceAssetStatus(ctx, asset.ID, domain.SourceStatusIndexed); err != nil {
		return IndexStats{}, err
	}
	stats.Files = len(files)
	stats.Symbols = len(symbols)
	stats.Edges = len(edges)
	stats.Routes = len(routes)
	stats.Sinks = len(sinks)
	stats.Deps = len(deps)
	if stats.Warnings == nil {
		stats.Warnings = []string{}
	}
	payload := sourceIndexedPayload{
		AssetID:  asset.ID,
		Files:    stats.Files,
		Symbols:  stats.Symbols,
		Edges:    stats.Edges,
		Routes:   stats.Routes,
		Sinks:    stats.Sinks,
		Deps:     stats.Deps,
		Warnings: len(stats.Warnings),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return IndexStats{}, err
	}
	actorID := strings.TrimSpace(asset.EngagementID)
	if actorID == "" {
		actorID = "system"
	}
	if _, err := s.Store.AppendEvent(ctx, domain.Event{
		Ts:          now,
		Kind:        "research_source_indexed",
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		PayloadJSON: string(body),
	}); err != nil {
		return IndexStats{}, err
	}
	return stats, nil
}

func buildImportEdges(assetID string, files []indexedFile, pathToFileID map[string]string) []domain.SourceEdge {
	paths := make([]string, 0, len(files))
	fileByPath := map[string]indexedFile{}
	for _, f := range files {
		paths = append(paths, f.path)
		fileByPath[f.path] = f
	}
	sort.Strings(paths)
	edges := []domain.SourceEdge{}
	seen := map[string]bool{}
	for _, filePath := range paths {
		entry := fileByPath[filePath]
		for _, sym := range entry.symbols {
			if sym.Kind != "import" {
				continue
			}
			targetFileID := resolveImportTarget(filePath, sym.Name, pathToFileID, paths)
			id := indexID(assetID, "edge", "import", sym.ID, targetFileID, entry.file.ID, strconv.Itoa(sym.Line))
			if seen[id] || len(edges) >= maxEdgesPerAsset {
				continue
			}
			seen[id] = true
			edges = append(edges, domain.SourceEdge{
				ID:            id,
				SourceAssetID: assetID,
				FromSymbolID:  sym.ID,
				ToSymbolID:    targetFileID,
				Kind:          "import",
				FileID:        entry.file.ID,
				Confidence:    "heuristic",
				Line:          sym.Line,
			})
		}
	}
	return edges
}

var importExtensions = []string{
	".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".c", ".h", ".cc", ".cpp", ".hpp",
	".java", ".php", ".rb", ".rs", ".cs",
}

func resolveImportTarget(fromPath, importName string, pathToFileID map[string]string, sortedPaths []string) string {
	name := strings.TrimSpace(importName)
	name = strings.Trim(name, `"'`)
	if name == "" {
		return ""
	}
	tryCandidate := func(candidate string) string {
		candidate = strings.TrimPrefix(path.Clean(candidate), "./")
		if candidate == "" || candidate == "." || candidate == ".." || strings.HasPrefix(candidate, "../") {
			return ""
		}
		if id, ok := pathToFileID[candidate]; ok {
			return id
		}
		for _, ext := range importExtensions {
			if id, ok := pathToFileID[candidate+ext]; ok {
				return id
			}
		}
		for _, indexName := range []string{"index.js", "index.ts", "index.py", "__init__.py", "main.go"} {
			if id, ok := pathToFileID[path.Join(candidate, indexName)]; ok {
				return id
			}
		}
		return ""
	}
	baseDir := path.Dir(fromPath)
	if relative := strings.HasPrefix(name, "."); relative {
		return tryCandidate(path.Join(baseDir, name))
	}
	normalized := strings.ReplaceAll(name, "::", "/")
	normalized = strings.ReplaceAll(normalized, ".", "/")
	for _, candidate := range []string{name, normalized, path.Join(baseDir, name), path.Join(baseDir, normalized)} {
		if id := tryCandidate(candidate); id != "" {
			return id
		}
	}
	// Suffix match against indexed files (module-style imports).
	for _, candidateName := range []string{name, normalized} {
		if candidateName == "" {
			continue
		}
		needle := strings.Trim(candidateName, "/")
		for _, p := range sortedPaths {
			withoutExt := p
			for _, ext := range importExtensions {
				if strings.HasSuffix(withoutExt, ext) {
					withoutExt = strings.TrimSuffix(withoutExt, ext)
					break
				}
			}
			if withoutExt == needle || strings.HasSuffix(withoutExt, "/"+needle) {
				return pathToFileID[p]
			}
		}
	}
	return ""
}

var callCandidateRE = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)

var callKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
	"sizeof": true, "typeof": true, "func": true, "function": true, "def": true, "class": true,
	"new": true, "delete": true, "import": true, "package": true, "using": true, "namespace": true,
	"public": true, "private": true, "protected": true, "static": true, "const": true, "var": true,
	"let": true, "async": true, "await": true, "super": true, "this": true, "self": true,
	"else": true, "do": true, "try": true, "defer": true, "go": true, "range": true, "select": true,
	"require": true, "include": true, "assert": true, "print": true, "println": true, "match": true,
	"when": true, "case": true, "throw": true, "throws": true, "extends": true, "implements": true,
}

func buildCallEdges(assetID string, files []indexedFile) []domain.SourceEdge {
	// Per-file symbol index and global known-name index, deterministic order.
	byFile := make(map[string]map[string][]domain.SourceSymbol, len(files))
	globalByName := map[string][]domain.SourceSymbol{}
	for _, entry := range files {
		syms := append([]domain.SourceSymbol(nil), entry.symbols...)
		sort.Slice(syms, func(i, j int) bool {
			if syms[i].Line != syms[j].Line {
				return syms[i].Line < syms[j].Line
			}
			if syms[i].Col != syms[j].Col {
				return syms[i].Col < syms[j].Col
			}
			return syms[i].ID < syms[j].ID
		})
		fileMap := map[string][]domain.SourceSymbol{}
		for _, sym := range syms {
			if sym.Kind == "function" || sym.Kind == "method" {
				fileMap[sym.Name] = append(fileMap[sym.Name], sym)
				globalByName[sym.Name] = append(globalByName[sym.Name], sym)
			}
		}
		byFile[entry.file.ID] = fileMap
	}
	for name := range globalByName {
		list := globalByName[name]
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		globalByName[name] = list
	}

	edges := []domain.SourceEdge{}
	seen := map[string]bool{}
	for _, entry := range files {
		if entry.content == "" || len(entry.symbols) == 0 {
			continue
		}
		syms := append([]domain.SourceSymbol(nil), entry.symbols...)
		sort.Slice(syms, func(i, j int) bool {
			if syms[i].Line != syms[j].Line {
				return syms[i].Line < syms[j].Line
			}
			if syms[i].Col != syms[j].Col {
				return syms[i].Col < syms[j].Col
			}
			return syms[i].ID < syms[j].ID
		})
		lines := splitSourceLines(entry.content)
		emitted := 0
		candidates := 0
		for lineIdx, raw := range lines {
			if emitted >= maxCallsPerFile || candidates >= maxCallCandidatesPerFile {
				break
			}
			lineNo := lineIdx + 1
			for _, loc := range callCandidateRE.FindAllStringSubmatchIndex(raw, -1) {
				if emitted >= maxCallsPerFile || candidates >= maxCallCandidatesPerFile {
					break
				}
				if len(loc) < 4 || loc[2] < 0 {
					continue
				}
				name := raw[loc[2]:loc[3]]
				if callKeywords[name] {
					continue
				}
				callCol := runeColumn(raw, loc[2])
				if symbolAtPosition(syms, lineNo, callCol) {
					continue
				}
				from := enclosingSymbol(syms, lineNo, callCol)
				if from == nil {
					continue
				}
				candidates++
				var target *domain.SourceSymbol
				for i := range byFile[entry.file.ID][name] {
					cand := byFile[entry.file.ID][name][i]
					if cand.Line == lineNo && cand.Col == callCol {
						continue
					}
					target = &cand
					break
				}
				if target == nil {
					if g := globalByName[name]; len(g) > 0 {
						cand := g[0]
						target = &cand
					}
				}
				if target == nil {
					continue
				}
				id := indexID(assetID, "edge", "call", from.ID, target.ID, entry.file.ID, strconv.Itoa(lineNo))
				if seen[id] {
					continue
				}
				seen[id] = true
				edges = append(edges, domain.SourceEdge{
					ID:            id,
					SourceAssetID: assetID,
					FromSymbolID:  from.ID,
					ToSymbolID:    target.ID,
					Kind:          "call",
					FileID:        entry.file.ID,
					Confidence:    "heuristic",
					Line:          lineNo,
				})
				emitted++
			}
		}
		if len(edges) >= maxEdgesPerAsset {
			break
		}
	}
	if len(edges) > maxEdgesPerAsset {
		edges = edges[:maxEdgesPerAsset]
	}
	return edges
}

func symbolAtPosition(syms []domain.SourceSymbol, line, col int) bool {
	for _, sym := range syms {
		if sym.Line == line && sym.Col == col {
			return true
		}
	}
	return false
}

func enclosingSymbol(syms []domain.SourceSymbol, line, col int) *domain.SourceSymbol {
	var best *domain.SourceSymbol
	for i := range syms {
		sym := &syms[i]
		if sym.Kind != "function" && sym.Kind != "method" {
			continue
		}
		if sym.Line < line || (sym.Line == line && sym.Col < col) {
			if best == nil || sym.Line > best.Line || (sym.Line == best.Line && sym.Col > best.Col) {
				best = sym
			}
		}
	}
	if best == nil {
		return nil
	}
	copy := *best
	return &copy
}
