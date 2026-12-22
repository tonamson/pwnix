package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// BuiltinAnalyzerName is the analyzer name for the deterministic pure-Go
	// taint/query engine. It never executes a host or sandbox tool.
	BuiltinAnalyzerName = "builtin"
	builtinToolName     = "pwnix-builtin"
)

// QuerySpec is one bounded deterministic taint query configuration.
// Sources are patterns matched against expressions (literal substrings,
// plain identifiers or the special env/file sources). Sinks are indexed
// source_sinks kinds or line patterns; Rules are additional line patterns
// (`re:<regexp>` or literal).
type QuerySpec struct {
	ID       string   `json:"id"`
	CWE      string   `json:"cwe"`
	Sources  []string `json:"sources"`
	Sinks    []string `json:"sinks"`
	Severity string   `json:"severity"`
	Rules    []string `json:"rules,omitempty"`
}

// DefaultBuiltinSources are the request/env/file taint origins recognized by
// the built-in query packs.
func defaultBuiltinSources() []string {
	return []string{"req.", "r.URL", "request.args", "req.query", "params[", "$_GET", "env", "file"}
}

var builtinCWERE = regexp.MustCompile(`^CWE-[0-9]{1,4}$`)

// DefaultBuiltinQueries returns fresh copies of the six pinned query packs.
func DefaultBuiltinQueries() []QuerySpec {
	return []QuerySpec{
		{ID: "sql-injection", CWE: "CWE-89", Sources: defaultBuiltinSources(), Sinks: []string{"sql"}, Severity: "high"},
		{ID: "command-injection", CWE: "CWE-78", Sources: defaultBuiltinSources(), Sinks: []string{"command"}, Severity: "critical"},
		{ID: "path-traversal", CWE: "CWE-22", Sources: defaultBuiltinSources(), Sinks: []string{"path"}, Severity: "high"},
		{ID: "ssrf-unvalidated", CWE: "CWE-918", Sources: defaultBuiltinSources(), Sinks: []string{"ssrf"}, Severity: "high"},
		{ID: "unsafe-deserialize", CWE: "CWE-502", Sources: defaultBuiltinSources(), Sinks: []string{"deserialize"}, Severity: "high"},
		{ID: "template-injection", CWE: "CWE-1336", Sources: defaultBuiltinSources(), Sinks: []string{"template"}, Severity: "high"},
	}
}

var builtinQueryDescriptions = map[string]string{
	"sql-injection":      "Untrusted input reaches a SQL query sink without parameterization (CWE-89).",
	"command-injection":  "Untrusted input reaches a command execution sink (CWE-78).",
	"path-traversal":     "Untrusted input reaches a filesystem path sink (CWE-22).",
	"ssrf-unvalidated":   "Untrusted input reaches an outbound request sink without validation (CWE-918).",
	"unsafe-deserialize": "Untrusted input reaches an unsafe deserialization sink (CWE-502).",
	"template-injection": "Untrusted input reaches a template rendering sink (CWE-1336).",
}

func builtinQueryDescription(id, cwe string) string {
	if desc, ok := builtinQueryDescriptions[id]; ok {
		return desc
	}
	return "Heuristic intra-procedural taint query " + id + " (" + cwe + ")."
}

// ValidateQuerySpec rejects malformed query configurations fail-closed.
func ValidateQuerySpec(spec QuerySpec) error {
	id := strings.TrimSpace(spec.ID)
	if id == "" || id != spec.ID || len(id) > 128 || !querySpecIDRE.MatchString(id) {
		return errors.New("research: invalid query spec id")
	}
	if !builtinCWERE.MatchString(spec.CWE) {
		return fmt.Errorf("research: invalid query spec CWE %q", spec.CWE)
	}
	switch spec.Severity {
	case "critical", "high", "medium", "low", "info":
	default:
		return fmt.Errorf("research: invalid query spec severity %q", spec.Severity)
	}
	if len(spec.Sources) == 0 {
		return errors.New("research: query spec requires sources")
	}
	for _, source := range spec.Sources {
		if strings.TrimSpace(source) == "" || strings.TrimSpace(source) != source || len(source) > 200 || hasControlRune(source) {
			return errors.New("research: query spec source is invalid")
		}
	}
	if len(spec.Sinks) == 0 && len(spec.Rules) == 0 {
		return errors.New("research: query spec requires sinks or rules")
	}
	for _, sink := range spec.Sinks {
		if err := validateQueryPattern(sink); err != nil {
			return err
		}
	}
	for _, rule := range spec.Rules {
		if err := validateQueryPattern(rule); err != nil {
			return err
		}
	}
	return nil
}

var querySpecIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func validateQueryPattern(pattern string) error {
	p := strings.TrimSpace(pattern)
	if p == "" || p != pattern || len(p) > 200 || hasControlRune(p) {
		return errors.New("research: query spec pattern is invalid")
	}
	if strings.HasPrefix(p, "re:") {
		expr := strings.TrimPrefix(p, "re:")
		if expr == "" || len(expr) > 256 {
			return errors.New("research: query spec regex is invalid")
		}
		if _, err := regexp.Compile(expr); err != nil {
			return errors.New("research: query spec regex is invalid")
		}
	}
	return nil
}

// BuiltinAnalyzer is the deterministic pure-Go static analyzer.
type BuiltinAnalyzer struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Queries   []QuerySpec
	Disabled  bool
	Now       func() time.Time
}

func (b *BuiltinAnalyzer) Name() string { return BuiltinAnalyzerName }

func (b *BuiltinAnalyzer) availableQueries() ([]QuerySpec, error) {
	if b == nil || b.Disabled {
		return nil, fmt.Errorf("%w: builtin analyzer disabled", ErrToolUnavailable)
	}
	if b.Store == nil || b.Artifacts == nil {
		return nil, errors.New("research: builtin analyzer is not configured")
	}
	specs := b.Queries
	if len(specs) == 0 {
		specs = DefaultBuiltinQueries()
	}
	seen := map[string]bool{}
	out := make([]QuerySpec, 0, len(specs))
	for _, spec := range specs {
		if err := ValidateQuerySpec(spec); err != nil {
			return nil, err
		}
		if seen[spec.ID] {
			continue
		}
		seen[spec.ID] = true
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Available returns nil when the built-in analyzer is enabled and configured.
func (b *BuiltinAnalyzer) Available(ctx context.Context) error {
	_ = ctx
	_, err := b.availableQueries()
	return err
}

func (b *BuiltinAnalyzer) redactor() *vault.Redactor {
	if b != nil && b.Redactor != nil {
		return b.Redactor
	}
	return vault.NewRedactor()
}

func (b *BuiltinAnalyzer) nowUTC() time.Time {
	if b != nil && b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

type builtinSourceFile struct {
	file    domain.SourceFile
	content string
	symbols []domain.SourceSymbol
	sinks   []domain.SourceSink
}

// Analyze runs the built-in taint queries over indexed files/sinks and returns
// a normalized SARIF 2.1.0 report. Matched sink records are persisted into
// source_sinks (idempotent deterministic IDs); source_findings/evidence are
// stored by StaticService.
func (b *BuiltinAnalyzer) Analyze(ctx context.Context, req AnalyzeRequest) (SARIFReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	specs, err := b.availableQueries()
	if err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("engagement id", req.EngagementID, true); err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("source asset id", req.SourceAssetID, true); err != nil {
		return SARIFReport{}, err
	}
	asset, err := b.Store.GetSourceAsset(ctx, req.SourceAssetID)
	if err != nil || asset == nil || asset.EngagementID != req.EngagementID {
		return SARIFReport{}, fmt.Errorf("%w: source asset outside engagement", ErrScopeDenied)
	}
	files, err := b.Store.ListSourceFilesByAsset(ctx, asset.ID)
	if err != nil {
		return SARIFReport{}, err
	}
	if len(files) == 0 {
		return SARIFReport{}, errors.New("research: source asset has no indexed files")
	}
	symbols, err := b.Store.ListSourceSymbolsByAsset(ctx, asset.ID)
	if err != nil {
		return SARIFReport{}, err
	}
	sinks, err := b.Store.ListSourceSinksByAsset(ctx, asset.ID)
	if err != nil {
		return SARIFReport{}, err
	}
	symbolsByFile := map[string][]domain.SourceSymbol{}
	for _, sym := range symbols {
		symbolsByFile[sym.SourceFileID] = append(symbolsByFile[sym.SourceFileID], sym)
	}
	sinksByFile := map[string][]domain.SourceSink{}
	for _, sink := range sinks {
		sinksByFile[sink.SourceFileID] = append(sinksByFile[sink.SourceFileID], sink)
	}

	fileEntries := make([]builtinSourceFile, 0, len(files))
	for _, file := range files {
		if strings.TrimSpace(file.ArtifactID) == "" {
			return SARIFReport{}, errors.New("research: indexed source file artifact missing")
		}
		data, _, readErr := b.Artifacts.Read(ctx, file.ArtifactID, domain.MaxSourceContentBytes+1)
		if readErr != nil {
			return SARIFReport{}, errors.New("research: indexed source file artifact unavailable")
		}
		if len(data) > domain.MaxSourceContentBytes {
			data = data[:domain.MaxSourceContentBytes]
		}
		content := domain.SanitizeSourceContent(string(data))
		if len(content) > domain.MaxSourceContentBytes {
			content = truncateUTF8Bytes(content, domain.MaxSourceContentBytes)
		}
		fileEntries = append(fileEntries, builtinSourceFile{
			file:    file,
			content: content,
			symbols: symbolsByFile[file.ID],
			sinks:   sinksByFile[file.ID],
		})
	}
	sort.Slice(fileEntries, func(i, j int) bool { return fileEntries[i].file.Path < fileEntries[j].file.Path })

	rules := make([]SARIFRule, 0, len(specs))
	for _, spec := range specs {
		desc := builtinQueryDescription(spec.ID, spec.CWE)
		rules = append(rules, SARIFRule{
			ID:               spec.ID,
			Name:             spec.ID,
			ShortDescription: SARIFMessage{Text: desc},
			Properties:       SARIFProperties{"cwe": spec.CWE, "severity": spec.Severity},
			Severity:         spec.Severity,
		})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	results := make([]SARIFResult, 0)
	seenResults := map[string]bool{}
	sinkRows := map[string]domain.SourceSink{}
	for _, entry := range fileEntries {
		for _, spec := range specs {
			matches := analyzeFileTaint(entry.content, entry.file.Language, entry.file.Path, entry.file.ID,
				entry.symbols, entry.sinks, spec)
			for _, match := range matches {
				key := match.QueryID + "|" + match.File + "|" + strconv.Itoa(match.Line) + "|" + match.SnippetHash
				if seenResults[key] {
					continue
				}
				seenResults[key] = true
				fingerprint := sha256String(asset.ID + "|builtin|" + match.QueryID + "|" +
					match.File + "|" + strconv.Itoa(match.Line) + "|" + match.SnippetHash)
				level, levelErr := normalizeSARIFLevel("", spec.Severity)
				if levelErr != nil {
					return SARIFReport{}, levelErr
				}
				message := sanitizeSARIFMessage(
					"Heuristic intra-procedural taint: request-controlled input reaches "+match.SinkKind+
						" sink ("+spec.CWE+").", b.redactor())
				props := SARIFProperties{
					"confidence":   "heuristic",
					"cwe":          spec.CWE,
					"sink_kind":    match.SinkKind,
					"snippet_hash": match.SnippetHash,
					"source_kind":  match.SourceKind,
					"source_line":  strconv.Itoa(match.SourceLine),
					"taint_scope":  "intraprocedural",
				}
				results = append(results, SARIFResult{
					RuleID:  match.QueryID,
					Message: SARIFMessage{Text: message},
					Level:   level,
					Locations: []SARIFLocation{{
						PhysicalLocation: SARIFPhysicalLocation{
							ArtifactLocation: SARIFArtifactLocation{URI: match.File},
							Region:           SARIFRegion{StartLine: match.Line, StartColumn: maxInt(1, match.Column)},
						},
					}},
					Properties:          props,
					PartialFingerprints: map[string]string{"pwnix/v1": fingerprint},
					Confidence:          "heuristic",
				})
				sinkID := indexID(asset.ID, "sink", match.SinkKind, match.File, strconv.Itoa(match.Line), match.SnippetHash)
				if _, exists := sinkRows[sinkID]; !exists {
					meta, _ := json.Marshal(map[string]any{"heuristic": true, "query": spec.ID})
					sinkRows[sinkID] = domain.SourceSink{
						ID:            sinkID,
						SourceAssetID: asset.ID,
						SourceFileID:  entry.file.ID,
						Kind:          match.SinkKind,
						Line:          match.Line,
						SnippetHash:   match.SnippetHash,
						Confidence:    "heuristic",
						Analyzer:      "builtin",
						MetadataJSON:  string(meta),
					}
				}
			}
		}
	}
	results = dedupeAndSortSARIFResults(results)

	// Persist matched SourceSink records idempotently (indexed sinks use the
	// same deterministic ID formula, custom rule matches add their sink row).
	if len(sinkRows) > 0 {
		ids := make([]string, 0, len(sinkRows))
		for id := range sinkRows {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			sk := sinkRows[id]
			if _, err := b.Store.DB().ExecContext(ctx,
				`INSERT OR IGNORE INTO source_sinks (id, source_asset_id, source_file_id, kind, line, snippet_hash, confidence, analyzer, metadata_json)
				 VALUES (?,?,?,?,?,?,?,?,?)`,
				sk.ID, sk.SourceAssetID, sk.SourceFileID, sk.Kind, sk.Line, sk.SnippetHash,
				sk.Confidence, sk.Analyzer, sk.MetadataJSON); err != nil {
				return SARIFReport{}, fmt.Errorf("research: persist builtin source sink: %w", err)
			}
		}
	}

	return SARIFReport{
		Version: "2.1.0",
		Runs: []SARIFRun{{
			Tool:    SARIFTool{Driver: SARIFDriver{Name: builtinToolName, Rules: rules}},
			Results: results,
		}},
	}, nil
}
