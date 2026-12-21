package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	maxSearchLimit       = 20
	defaultSearchLimit   = 10
	maxSymbolResults     = 100
	defaultSymbolResults = 50
	maxCallgraphNodes    = 100
	maxCallgraphEdges    = 500
	maxRouteResults      = 500
	maxDependencyResults = 1000
	maxSecretFindings    = 500
)

var (
	// ErrScopeDenied reports a source asset outside the requested engagement
	// scope (missing asset is treated fail-closed as out of scope).
	ErrScopeDenied = errors.New("research: source scope denied")
	// ErrQueryNotConfigured reports a nil/misconfigured QueryService.
	ErrQueryNotConfigured = errors.New("research: query service not configured")
)

// PatchService and VariantService are forward-declared placeholders so the
// Task 3 researchtools executor can hold nil-safe references. Task 6 extends
// these types in patch.go/variant.go with their fields and methods.
type PatchService struct{}
type VariantService struct{}

// QueryService is the read-only query surface over an indexed source asset.
// It is nil-safe/fail-closed and content is always resolved from sanitized
// file artifacts, never raw source or untrusted HTML.
type QueryService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Now       func() time.Time
}

// SourceFileContent is the bounded plain-text result of source_read.
type SourceFileContent struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Language  string `json:"language"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}

type SymbolView struct {
	ID            string `json:"id"`
	SourceAssetID string `json:"source_asset_id"`
	SourceFileID  string `json:"source_file_id"`
	Path          string `json:"path"`
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Signature     string `json:"signature"`
	Language      string `json:"language"`
	Line          int    `json:"line"`
	Col           int    `json:"col"`
	MetadataJSON  string `json:"metadata_json"`
}

type RouteView struct {
	ID            string `json:"id"`
	SourceAssetID string `json:"source_asset_id"`
	SourceFileID  string `json:"source_file_id"`
	File          string `json:"file_path"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Handler       string `json:"handler"`
	AuthRequired  bool   `json:"auth_required"`
	Line          int    `json:"line"`
	MetadataJSON  string `json:"metadata_json"`
}

type CallgraphNode struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Path     string `json:"path"`
	Language string `json:"language"`
	Line     int    `json:"line"`
	Col      int    `json:"col"`
}

type CallgraphEdge struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Kind       string `json:"kind"`
	Confidence string `json:"confidence"`
	Path       string `json:"path"`
	Line       int    `json:"line"`
}

type CallgraphResult struct {
	Symbol    string          `json:"symbol"`
	Depth     int             `json:"depth"`
	Nodes     []CallgraphNode `json:"nodes"`
	Edges     []CallgraphEdge `json:"edges"`
	Truncated bool            `json:"truncated"`
}

type MaskedSecretFinding struct {
	Path          string `json:"path"`
	Line          int    `json:"line"`
	Type          string `json:"type"`
	SnippetHash   string `json:"snippet_hash"`
	MaskedPreview string `json:"masked_preview"`
	Confidence    string `json:"confidence"`
	Severity      string `json:"severity"`
}

var redactedSourceMarkerRE = regexp.MustCompile(`\[REDACTED(?:_SECRET:[A-Za-z0-9_]+:[0-9]+)?\]`)

// redactSourceText applies secret-pattern scanning/redaction to source text
// while preserving existing [REDACTED...] markers produced by ingestion. This
// keeps re-reads idempotent and never exposes raw secrets.
func redactSourceText(text, filePath string, redactor *vault.Redactor) string {
	if text == "" {
		return text
	}
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	locs := redactedSourceMarkerRE.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		out, _ := scanAndRedact(text, filePath, redactor)
		return out
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, loc := range locs {
		if loc[0] > last {
			chunk, _ := scanAndRedact(text[last:loc[0]], filePath, redactor)
			b.WriteString(chunk)
		}
		b.WriteString(text[loc[0]:loc[1]])
		last = loc[1]
	}
	if last < len(text) {
		chunk, _ := scanAndRedact(text[last:], filePath, redactor)
		b.WriteString(chunk)
	}
	return b.String()
}

func (s *QueryService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *QueryService) configured() error {
	if s == nil || s.Store == nil {
		return ErrQueryNotConfigured
	}
	return nil
}

// VerifyAssetScope verifies that assetID exists and belongs to engagementID.
func (s *QueryService) VerifyAssetScope(ctx context.Context, engagementID, assetID string) (*domain.SourceAsset, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	engagementID = strings.TrimSpace(engagementID)
	assetID = strings.TrimSpace(assetID)
	if engagementID == "" || assetID == "" {
		return nil, ErrScopeDenied
	}
	asset, err := s.Store.GetSourceAsset(ctx, assetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: source asset not found", ErrScopeDenied)
		}
		return nil, err
	}
	if asset == nil || asset.EngagementID != engagementID {
		return nil, ErrScopeDenied
	}
	return asset, nil
}

func sanitizeQueryPlainText(s string) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			b.WriteRune(r)
			continue
		}
		if r == 0 || r == 0x7f || r < 0x20 || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Search runs sanitized FTS5 search over one asset, returning bounded plain
// text snippets (<=240 runes) with secrets re-redacted defensively.
func (s *QueryService) Search(ctx context.Context, assetID, query string, limit int) ([]domain.SourceSearchHit, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = defaultSearchLimit
	}
	if limit > maxSearchLimit {
		limit = maxSearchLimit
	}
	hits, err := s.Store.SearchSourceFilesFTS(ctx, strings.TrimSpace(assetID), query, limit)
	if err != nil {
		return nil, err
	}
	redactor := s.redactor()
	for i := range hits {
		cleaned := redactSourceText(hits[i].Snippet, hits[i].Path, redactor)
		cleaned = sanitizeQueryPlainText(cleaned)
		hits[i].Snippet = truncateRunes(strings.TrimSpace(cleaned), 240)
	}
	if hits == nil {
		hits = []domain.SourceSearchHit{}
	}
	return hits, nil
}

// ReadFile returns bounded sanitized content for an indexed source path from
// its sanitized file artifact. Unknown, unsafe or artifact-less paths fail.
func (s *QueryService) ReadFile(ctx context.Context, assetID, filePath string, maxBytes int) (*SourceFileContent, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	if s.Artifacts == nil {
		return nil, ErrQueryNotConfigured
	}
	if err := domain.ValidateSourcePath(filePath); err != nil {
		return nil, fmt.Errorf("research: invalid source path: %w", err)
	}
	file, err := s.Store.GetSourceFileByPath(ctx, strings.TrimSpace(assetID), filePath)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("research: source file not found: %w", store.ErrNotFound)
		}
		return nil, err
	}
	if file == nil {
		return nil, fmt.Errorf("research: source file not found: %w", store.ErrNotFound)
	}
	if strings.TrimSpace(file.ArtifactID) == "" {
		return nil, errors.New("research: source file artifact missing")
	}
	data, _, err := s.Artifacts.Read(ctx, file.ArtifactID, domain.MaxSourceContentBytes+1)
	if err != nil {
		return nil, errors.New("research: source file artifact unavailable")
	}
	truncated := false
	if len(data) > domain.MaxSourceContentBytes {
		data = data[:domain.MaxSourceContentBytes]
		truncated = true
	}
	content := string(data)
	if !utf8.ValidString(content) {
		content = strings.ToValidUTF8(content, " ")
	}
	redacted := redactSourceText(content, file.Path, s.redactor())
	content = sanitizeQueryPlainText(redacted)
	if maxBytes > 0 && len(content) > maxBytes {
		content = truncateUTF8Bytes(content, maxBytes)
		truncated = true
	}
	return &SourceFileContent{
		ID:        file.ID,
		Path:      file.Path,
		Language:  file.Language,
		SHA256:    file.SHA256,
		Size:      file.Size,
		Content:   content,
		Truncated: truncated,
	}, nil
}

// Symbols returns indexed symbols matching name (exact first, then
// case-insensitive fallback), bounded and ordered deterministically.
func (s *QueryService) Symbols(ctx context.Context, assetID, name string, limit int) ([]SymbolView, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = defaultSymbolResults
	}
	if limit > maxSymbolResults {
		limit = maxSymbolResults
	}
	name = strings.TrimSpace(name)
	all, err := s.Store.ListSourceSymbolsByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	files, err := s.Store.ListSourceFilesByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	paths := make(map[string]string, len(files))
	for _, f := range files {
		paths[f.ID] = f.Path
	}
	out := []SymbolView{}
	matched := all
	if name != "" {
		exact := make([]domain.SourceSymbol, 0)
		for _, sym := range all {
			if sym.Name == name {
				exact = append(exact, sym)
			}
		}
		if len(exact) > 0 {
			matched = exact
		} else {
			lower := strings.ToLower(name)
			ci := make([]domain.SourceSymbol, 0)
			for _, sym := range all {
				if strings.ToLower(sym.Name) == lower {
					ci = append(ci, sym)
				}
			}
			matched = ci
		}
	}
	for _, sym := range matched {
		if len(out) >= limit {
			break
		}
		out = append(out, SymbolView{
			ID:            sym.ID,
			SourceAssetID: sym.SourceAssetID,
			SourceFileID:  sym.SourceFileID,
			Path:          paths[sym.SourceFileID],
			Name:          sym.Name,
			Kind:          sym.Kind,
			Signature:     sym.Signature,
			Language:      sym.Language,
			Line:          sym.Line,
			Col:           sym.Col,
			MetadataJSON:  sym.MetadataJSON,
		})
	}
	return out, nil
}

// Callgraph returns an outgoing call graph around symbol bounded to depth 1..2
// and at most 100 nodes/500 edges.
func (s *QueryService) Callgraph(ctx context.Context, assetID, symbol string, depth int) (*CallgraphResult, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	if depth <= 0 {
		depth = 1
	}
	if depth > 2 {
		depth = 2
	}
	symbol = strings.TrimSpace(symbol)
	result := &CallgraphResult{Symbol: symbol, Depth: depth, Nodes: []CallgraphNode{}, Edges: []CallgraphEdge{}}
	symbols, err := s.Store.ListSourceSymbolsByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	files, err := s.Store.ListSourceFilesByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	edges, err := s.Store.ListSourceEdgesByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	paths := make(map[string]string, len(files))
	for _, f := range files {
		paths[f.ID] = f.Path
	}
	byID := make(map[string]domain.SourceSymbol, len(symbols))
	for _, sym := range symbols {
		byID[sym.ID] = sym
	}
	outgoing := map[string][]domain.SourceEdge{}
	for _, edge := range edges {
		if edge.Kind != "call" || edge.FromSymbolID == "" || edge.ToSymbolID == "" {
			continue
		}
		outgoing[edge.FromSymbolID] = append(outgoing[edge.FromSymbolID], edge)
	}
	for id := range outgoing {
		list := outgoing[id]
		sort.Slice(list, func(i, j int) bool {
			if list[i].Line != list[j].Line {
				return list[i].Line < list[j].Line
			}
			return list[i].ID < list[j].ID
		})
		outgoing[id] = list
	}
	// Roots: exact name match first, then case-insensitive.
	roots := []domain.SourceSymbol{}
	for _, sym := range symbols {
		if sym.Name == symbol {
			roots = append(roots, sym)
		}
	}
	if len(roots) == 0 {
		lower := strings.ToLower(symbol)
		for _, sym := range symbols {
			if strings.ToLower(sym.Name) == lower {
				roots = append(roots, sym)
			}
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].ID < roots[j].ID })

	type queueItem struct {
		id   string
		dist int
	}
	queue := make([]queueItem, 0, len(roots))
	included := map[string]bool{}
	addNode := func(sym domain.SourceSymbol) bool {
		if included[sym.ID] {
			return true
		}
		if len(result.Nodes) >= maxCallgraphNodes {
			result.Truncated = true
			return false
		}
		included[sym.ID] = true
		result.Nodes = append(result.Nodes, CallgraphNode{
			ID: sym.ID, Name: sym.Name, Kind: sym.Kind,
			Path: paths[sym.SourceFileID], Language: sym.Language,
			Line: sym.Line, Col: sym.Col,
		})
		return true
	}
	for _, root := range roots {
		if !addNode(root) {
			break
		}
		queue = append(queue, queueItem{id: root.ID, dist: 0})
	}
	seenEdge := map[string]bool{}
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		if item.dist >= depth {
			continue
		}
		for _, edge := range outgoing[item.id] {
			target, ok := byID[edge.ToSymbolID]
			if !ok {
				continue
			}
			if !included[target.ID] {
				if !addNode(target) {
					continue
				}
				queue = append(queue, queueItem{id: target.ID, dist: item.dist + 1})
			}
			key := edge.FromSymbolID + "|" + edge.ToSymbolID + "|" + edge.Kind + "|" + itoa(edge.Line) + "|" + edge.Confidence
			if seenEdge[key] {
				continue
			}
			if len(result.Edges) >= maxCallgraphEdges {
				result.Truncated = true
				continue
			}
			seenEdge[key] = true
			edgePath := paths[edge.FileID]
			if edgePath == "" {
				edgePath = paths[byID[edge.FromSymbolID].SourceFileID]
			}
			result.Edges = append(result.Edges, CallgraphEdge{
				From: edge.FromSymbolID, To: edge.ToSymbolID, Kind: edge.Kind,
				Confidence: edge.Confidence, Path: edgePath, Line: edge.Line,
			})
		}
	}
	sort.Slice(result.Edges, func(i, j int) bool {
		if result.Edges[i].From != result.Edges[j].From {
			return result.Edges[i].From < result.Edges[j].From
		}
		if result.Edges[i].To != result.Edges[j].To {
			return result.Edges[i].To < result.Edges[j].To
		}
		if result.Edges[i].Line != result.Edges[j].Line {
			return result.Edges[i].Line < result.Edges[j].Line
		}
		return result.Edges[i].Kind < result.Edges[j].Kind
	})
	return result, nil
}

// Routes returns indexed route declarations (heuristic metadata preserved).
func (s *QueryService) Routes(ctx context.Context, assetID string) ([]RouteView, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	routes, err := s.Store.ListSourceRoutesByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	files, err := s.Store.ListSourceFilesByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	paths := make(map[string]string, len(files))
	for _, f := range files {
		paths[f.ID] = f.Path
	}
	out := make([]RouteView, 0, len(routes))
	for _, r := range routes {
		if len(out) >= maxRouteResults {
			break
		}
		out = append(out, RouteView{
			ID:            r.ID,
			SourceAssetID: r.SourceAssetID,
			SourceFileID:  r.SourceFileID,
			File:          paths[r.SourceFileID],
			Method:        r.Method,
			Path:          r.Path,
			Handler:       r.Handler,
			AuthRequired:  r.AuthRequired,
			Line:          r.Line,
			MetadataJSON:  r.MetadataJSON,
		})
	}
	return out, nil
}

// Deps returns normalized dependency rows for source_sbom.
func (s *QueryService) Deps(ctx context.Context, assetID string) ([]domain.SourceDep, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	deps, err := s.Store.ListSourceDepsByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	if len(deps) > maxDependencyResults {
		deps = deps[:maxDependencyResults]
	}
	if deps == nil {
		deps = []domain.SourceDep{}
	}
	return deps, nil
}

// SecretFindings returns masked secret findings only: type/path/line/hash/
// masked preview/confidence/severity. Raw descriptions/provenance/content are
// never returned.
func (s *QueryService) SecretFindings(ctx context.Context, assetID string) ([]MaskedSecretFinding, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	findings, err := s.Store.ListSourceFindingsByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	out := make([]MaskedSecretFinding, 0)
	for _, f := range findings {
		if f.Kind != "secret" {
			continue
		}
		var prov struct {
			Type          string `json:"type"`
			Line          int    `json:"line"`
			SnippetHash   string `json:"snippet_hash"`
			MaskedPreview string `json:"masked_preview"`
		}
		if err := json.Unmarshal([]byte(f.ProvenanceJSON), &prov); err != nil {
			continue
		}
		line := prov.Line
		if line <= 0 {
			line = f.Line
		}
		preview := sanitizeQueryPlainText(prov.MaskedPreview)
		visible := strings.ReplaceAll(strings.ReplaceAll(preview, "*", ""), "…", "")
		if preview == "" || utf8.RuneCountInString(visible) > 6 {
			preview = "****"
		}
		hash := sanitizeQueryPlainText(prov.SnippetHash)
		typ := sanitizeQueryPlainText(prov.Type)
		if typ == "" {
			typ = "secret"
		}
		out = append(out, MaskedSecretFinding{
			Path:          sanitizeQueryPlainText(f.Path),
			Line:          line,
			Type:          typ,
			SnippetHash:   truncateRunes(hash, 64),
			MaskedPreview: preview,
			Confidence:    sanitizeQueryPlainText(f.Confidence),
			Severity:      sanitizeQueryPlainText(f.Severity),
		})
		if len(out) >= maxSecretFindings {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].SnippetHash < out[j].SnippetHash
	})
	return out, nil
}
