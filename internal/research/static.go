package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// DefaultStaticTimeout bounds one static analyzer sandbox invocation.
	DefaultStaticTimeout = 120 * time.Second
	// MaxStaticTimeout caps any static analyzer sandbox invocation.
	MaxStaticTimeout = 600 * time.Second

	// SemgrepImageEnv and CodeQLImageEnv configure lazy pinned analyzer images.
	SemgrepImageEnv = "PWNIX_SEMGREP_IMAGE"
	CodeQLImageEnv  = "PWNIX_CODEQL_IMAGE"

	semgrepBundledRulesRelative = ".pwnix/semgrep-rules.yml"
	semgrepBundledRulesPath     = "/src/" + semgrepBundledRulesRelative
	builtinRulesetName          = "pwnix-builtin"

	staticAnalyzerBuiltin = "builtin"
	staticAnalyzerSemgrep = "semgrep"
	staticAnalyzerCodeQL  = "codeql"
	staticAnalyzerAll     = "all"

	maxStaticHypotheses = 100
)

// AnalyzeRequest is passed to external/builtin analyzers. Ruleset may only
// select a server-defined bundled ruleset; adapters never pass it as argv.
type AnalyzeRequest struct {
	EngagementID  string
	RunID         string
	SourceAssetID string
	Ruleset       string
	Timeout       time.Duration
}

// Analyzer is the common static analyzer interface.
type Analyzer interface {
	Name() string
	Available(ctx context.Context) error
	Analyze(ctx context.Context, req AnalyzeRequest) (SARIFReport, error)
}

// StaticRequest selects one indexed source asset and analyzer mode.
type StaticRequest struct {
	EngagementID     string
	RunID            string
	NodeID           string
	SourceAssetID    string
	Analyzer         string
	Ruleset          string
	CreateHypotheses bool
}

// StaticAnalyzerResult reports one requested analyzer's honest outcome.
type StaticAnalyzerResult struct {
	Analyzer        string `json:"analyzer"`
	Status          string `json:"status"`
	Error           string `json:"error,omitempty"`
	SARIFArtifactID string `json:"sarif_artifact_id,omitempty"`
	Findings        int    `json:"findings"`
	NewFindings     int    `json:"new_findings"`
	Deduped         int    `json:"deduped"`
}

// StaticFinding is one ranked, grounded source finding.
type StaticFinding struct {
	ID                 string  `json:"id"`
	RuleID             string  `json:"rule_id"`
	Title              string  `json:"title"`
	Description        string  `json:"description,omitempty"`
	Severity           string  `json:"severity"`
	Confidence         string  `json:"confidence"`
	CWE                string  `json:"cwe,omitempty"`
	File               string  `json:"file"`
	Path               string  `json:"path"`
	Line               int     `json:"line"`
	Column             int     `json:"column"`
	SnippetHash        string  `json:"snippet_hash"`
	Fingerprint        string  `json:"fingerprint"`
	Analyzer           string  `json:"analyzer"`
	Reachable          bool    `json:"reachable"`
	AuthRequired       bool    `json:"auth_required"`
	PatchTouched       bool    `json:"patch_touched"`
	Score              float64 `json:"score"`
	Rank               int     `json:"rank"`
	New                bool    `json:"new"`
	EvidenceArtifactID string  `json:"evidence_artifact_id,omitempty"`
}

// StaticResult is the bounded outcome of RunStaticScan.
type StaticResult struct {
	EngagementID      string                 `json:"engagement_id"`
	RunID             string                 `json:"run_id,omitempty"`
	NodeID            string                 `json:"node_id,omitempty"`
	SourceAssetID     string                 `json:"source_asset_id"`
	Analyzer          string                 `json:"analyzer"`
	Status            string                 `json:"status"`
	Analyzers         []StaticAnalyzerResult `json:"analyzers"`
	Findings          []StaticFinding        `json:"findings"`
	NewFindings       int                    `json:"new_findings"`
	DedupedFindings   int                    `json:"deduped_findings"`
	HypothesesCreated int                    `json:"hypotheses_created"`
}

// StaticService orchestrates bounded static analysis, SARIF normalization,
// finding persistence/dedupe, deterministic ranking and candidate hypotheses.
type StaticService struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Source       *QueryService
	Builtin      *BuiltinAnalyzer
	Analyzers    map[string]Analyzer
	Availability *ToolAvailability
	Caps         *Caps
	Now          func() time.Time
}

func (s *StaticService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *StaticService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func validateStaticIDField(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("research: static %s is required", field)
		}
		return nil
	}
	if value != strings.TrimSpace(value) || len(value) > 256 || !utf8.ValidString(value) ||
		hasControlRune(value) || hasShellMetacharacters(value) || strings.HasPrefix(value, "-") {
		return fmt.Errorf("research: invalid static %s", field)
	}
	return nil
}

func validateStaticAssetStatus(asset *domain.SourceAsset) error {
	if asset == nil {
		return errors.New("research: source asset not found")
	}
	switch asset.Status {
	case domain.SourceStatusIndexed, domain.SourceStatusBuildOK, domain.SourceStatusBuildFailed:
		return nil
	default:
		return fmt.Errorf("research: static analysis requires an indexed source asset (status %s)", asset.Status)
	}
}

// --- Source staging shared by adapters ------------------------------------

func stageStaticSourceFiles(ctx context.Context, st *store.Store, arts *artifacts.Store, redactor *vault.Redactor, assetID string) ([]SandboxFile, error) {
	if st == nil || arts == nil {
		return nil, errors.New("research: static analyzer source staging is not configured")
	}
	files, err := st.ListSourceFilesByAsset(ctx, strings.TrimSpace(assetID))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("research: source asset has no indexed files")
	}
	if len(files) > MaxSandboxSourceFiles {
		return nil, fmt.Errorf("research: too many indexed source files for sandbox (%d exceeds %d)", len(files), MaxSandboxSourceFiles)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	out := make([]SandboxFile, 0, len(files))
	var total int64
	for _, f := range files {
		if err := validateSandboxSourcePath(f.Path); err != nil {
			return nil, err
		}
		if strings.TrimSpace(f.ArtifactID) == "" {
			return nil, fmt.Errorf("research: indexed source file %q has no artifact", f.Path)
		}
		data, _, readErr := arts.Read(ctx, f.ArtifactID, MaxSandboxSourceFileBytes+1)
		if readErr != nil {
			return nil, fmt.Errorf("research: read indexed source file %q: %w", f.Path, readErr)
		}
		if int64(len(data)) > MaxSandboxSourceFileBytes {
			return nil, fmt.Errorf("research: indexed source file %q exceeds sandbox limit", f.Path)
		}
		total += int64(len(data))
		if total > MaxSandboxSourceTotalBytes {
			return nil, errors.New("research: indexed source files exceed sandbox total limit")
		}
		content := redactor.RedactBytes(append([]byte(nil), data...))
		out = append(out, SandboxFile{Path: f.Path, Content: content, ReadOnly: true})
	}
	return out, nil
}

func validateStaticAssetForAdapter(ctx context.Context, st *store.Store, engagementID, assetID string) (*domain.SourceAsset, error) {
	if st == nil {
		return nil, errors.New("research: static analyzer store is not configured")
	}
	asset, err := st.GetSourceAsset(ctx, assetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: source asset not found", ErrScopeDenied)
		}
		return nil, err
	}
	if asset == nil || asset.EngagementID != engagementID {
		return nil, fmt.Errorf("%w: source asset outside engagement", ErrScopeDenied)
	}
	if err := validateStaticAssetStatus(asset); err != nil {
		return nil, err
	}
	return asset, nil
}

func validateStaticRuleset(ruleset string) error {
	r := strings.TrimSpace(ruleset)
	if r == "" || r == builtinRulesetName {
		return nil
	}
	return errors.New("research: unsupported static ruleset")
}

func appendAdapterUnavailable(ctx context.Context, st *store.Store, engagementID, runID, tool, reason string) error {
	if st == nil {
		return nil
	}
	return AppendToolUnavailableEvent(ctx, st, engagementID, runID, tool, reason)
}

func resolveStaticImage(configured, envKey string, getenv func(string) string) string {
	if strings.TrimSpace(configured) != "" {
		return strings.TrimSpace(configured)
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	return strings.TrimSpace(getenv(envKey))
}

func staticSandboxEnv() map[string]string {
	return map[string]string{"HOME": "/work", "TMPDIR": "/tmp"}
}

func staticAnalyzerTimeout(reqTimeout time.Duration) time.Duration {
	if reqTimeout <= 0 {
		return DefaultStaticTimeout
	}
	return sandboxRunTimeout(reqTimeout)
}

// --- Semgrep adapter -------------------------------------------------------

const semgrepBundledRulesYAML = `rules:
  - id: pwnix-sql-sink
    languages: [go, python, javascript, typescript, java, php, ruby, csharp]
    severity: WARNING
    message: Request input reaches a SQL query sink; use parameterized queries.
    pattern-either:
      - pattern: $DB.Query($SQL)
      - pattern: $DB.Exec($SQL)
      - pattern: $CURSOR.execute($SQL)
  - id: pwnix-command-sink
    languages: [go, python, javascript, typescript, java, php, ruby, csharp]
    severity: ERROR
    message: Request input reaches a command execution sink.
    pattern-either:
      - pattern: exec.Command(...)
      - pattern: subprocess.$F(...)
      - pattern: os.system(...)
  - id: pwnix-path-sink
    languages: [go, python, javascript, typescript, java, php, ruby, csharp]
    severity: WARNING
    message: Request input reaches a filesystem path sink; validate against traversal.
    pattern-either:
      - pattern: os.$F($PATH, ...)
      - pattern: open($PATH, ...)
      - pattern: fs.$F($PATH, ...)
`

// SemgrepAdapter runs the pinned Semgrep image with a server-bundled rule
// file. Agent input can only select the fixed ruleset name, never argv.
type SemgrepAdapter struct {
	Image        string
	Runner       SandboxRunner
	Availability *ToolAvailability
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Getenv       func(string) string
}

func (a *SemgrepAdapter) Name() string { return staticAnalyzerSemgrep }

func (a *SemgrepAdapter) redactor() *vault.Redactor {
	if a != nil && a.Redactor != nil {
		return a.Redactor
	}
	return vault.NewRedactor()
}

func (a *SemgrepAdapter) requireAvailable(ctx context.Context, engagementID, runID string) (string, error) {
	image := resolveStaticImage(a.Image, SemgrepImageEnv, a.Getenv)
	if image == "" {
		err := fmt.Errorf("%w: %s is not configured", ErrToolUnavailable, SemgrepImageEnv)
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerSemgrep, "image_env_unset"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if err := validateSandboxImageRef(image); err != nil {
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerSemgrep, "image_ref_invalid"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if a.Runner == nil {
		err := fmt.Errorf("%w: sandbox runner is not configured", ErrToolUnavailable)
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerSemgrep, "runner_unavailable"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if a.Availability == nil {
		err := fmt.Errorf("%w: tool availability is not configured", ErrToolUnavailable)
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerSemgrep, "availability_not_configured"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if err := a.Availability.Require(ctx, image); err != nil {
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerSemgrep, "image_unavailable"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	return image, nil
}

// Available probes the pinned image lazily and records an audit event when
// unavailable. It never falls back to host tools.
func (a *SemgrepAdapter) Available(ctx context.Context) error {
	if a == nil {
		return fmt.Errorf("%w: semgrep adapter is not configured", ErrToolUnavailable)
	}
	_, err := a.requireAvailable(ctx, "", "")
	return err
}

func (a *SemgrepAdapter) Analyze(ctx context.Context, req AnalyzeRequest) (SARIFReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if a == nil {
		return SARIFReport{}, fmt.Errorf("%w: semgrep adapter is not configured", ErrToolUnavailable)
	}
	if err := validateStaticRuleset(req.Ruleset); err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("engagement id", req.EngagementID, true); err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("run id", req.RunID, false); err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("source asset id", req.SourceAssetID, true); err != nil {
		return SARIFReport{}, err
	}
	if _, err := validateStaticAssetForAdapter(ctx, a.Store, req.EngagementID, req.SourceAssetID); err != nil {
		return SARIFReport{}, err
	}
	image, err := a.requireAvailable(ctx, req.EngagementID, req.RunID)
	if err != nil {
		return SARIFReport{}, err
	}
	sourceFiles, err := stageStaticSourceFiles(ctx, a.Store, a.Artifacts, a.redactor(), req.SourceAssetID)
	if err != nil {
		return SARIFReport{}, err
	}
	if len(sourceFiles)+1 > MaxSandboxSourceFiles {
		return SARIFReport{}, errors.New("research: too many source files to stage bundled semgrep rules")
	}
	for _, sf := range sourceFiles {
		if sf.Path == semgrepBundledRulesRelative {
			return SARIFReport{}, errors.New("research: source path conflicts with bundled semgrep rules")
		}
	}
	sourceFiles = append(sourceFiles, SandboxFile{
		Path: semgrepBundledRulesRelative, Content: []byte(semgrepBundledRulesYAML), ReadOnly: true,
	})
	env := staticSandboxEnv()
	env["SEMGREP_SEND_METRICS"] = "off"
	env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
	runReq := SandboxRunRequest{
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		Kind:         "static",
		ImageRef:     image,
		NetworkMode:  "none",
		Args: []string{
			"semgrep", "scan", "--sarif",
			"--config", semgrepBundledRulesPath,
			"/src",
		},
		Env:         env,
		SourceFiles: sourceFiles,
		Timeout:     staticAnalyzerTimeout(req.Timeout),
		Limits: SandboxLimits{
			CPUS: 1, MemoryBytes: DefaultBuildMemoryBytes, PidsLimit: DefaultBuildPids,
		},
		Labels: map[string]string{
			"research.analyzer":        staticAnalyzerSemgrep,
			"research.source_asset_id": req.SourceAssetID,
		},
	}
	res, err := a.Runner.Run(ctx, runReq)
	if err != nil {
		return SARIFReport{}, err
	}
	if res.ExitCode != 0 {
		return SARIFReport{}, fmt.Errorf("research: semgrep exited with status %d", res.ExitCode)
	}
	return ParseSARIF(res.Stdout, MaxSARIFBytes)
}

// --- CodeQL adapter --------------------------------------------------------

// CodeQLAdapter runs server-pinned CodeQL database create + analyze commands.
// The database/query profile is fixed by configuration and never accepts
// agent-supplied argv.
type CodeQLAdapter struct {
	Image        string
	Runner       SandboxRunner
	Availability *ToolAvailability
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Getenv       func(string) string
	Language     string
	QuerySuite   string
}

func (a *CodeQLAdapter) Name() string { return staticAnalyzerCodeQL }

func (a *CodeQLAdapter) redactor() *vault.Redactor {
	if a != nil && a.Redactor != nil {
		return a.Redactor
	}
	return vault.NewRedactor()
}

var codeqlLanguageRE = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)
var codeqlSuiteRE = regexp.MustCompile(`^[A-Za-z0-9_./:-]{1,200}$`)

var codeqlDefaultSuites = map[string]string{
	"go":         "codeql/go-queries:codeql-suites/go-code-scanning.qls",
	"python":     "codeql/python-queries:codeql-suites/python-code-scanning.qls",
	"javascript": "codeql/javascript-queries:codeql-suites/javascript-code-scanning.qls",
	"java":       "codeql/java-queries:codeql-suites/java-code-scanning.qls",
	"cpp":        "codeql/cpp-queries:codeql-suites/cpp-code-scanning.qls",
	"csharp":     "codeql/csharp-queries:codeql-suites/csharp-code-scanning.qls",
	"ruby":       "codeql/ruby-queries:codeql-suites/ruby-code-scanning.qls",
}

func (a *CodeQLAdapter) profile() (language, suite string, err error) {
	language = strings.TrimSpace(a.Language)
	if language == "" {
		language = "go"
	}
	if !codeqlLanguageRE.MatchString(language) {
		return "", "", errors.New("research: invalid CodeQL language profile")
	}
	defaultSuite, ok := codeqlDefaultSuites[language]
	if !ok {
		return "", "", errors.New("research: unsupported CodeQL language profile")
	}
	suite = strings.TrimSpace(a.QuerySuite)
	if suite == "" {
		suite = defaultSuite
	}
	if !codeqlSuiteRE.MatchString(suite) || strings.Contains(suite, "..") ||
		strings.ContainsAny(suite, " \t\r\n;|&$()<>`") {
		return "", "", errors.New("research: invalid CodeQL query suite profile")
	}
	return language, suite, nil
}

func (a *CodeQLAdapter) requireAvailable(ctx context.Context, engagementID, runID string) (string, error) {
	image := resolveStaticImage(a.Image, CodeQLImageEnv, a.Getenv)
	if image == "" {
		err := fmt.Errorf("%w: %s is not configured", ErrToolUnavailable, CodeQLImageEnv)
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerCodeQL, "image_env_unset"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if err := validateSandboxImageRef(image); err != nil {
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerCodeQL, "image_ref_invalid"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if a.Runner == nil {
		err := fmt.Errorf("%w: sandbox runner is not configured", ErrToolUnavailable)
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerCodeQL, "runner_unavailable"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if a.Availability == nil {
		err := fmt.Errorf("%w: tool availability is not configured", ErrToolUnavailable)
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerCodeQL, "availability_not_configured"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	if err := a.Availability.Require(ctx, image); err != nil {
		if eventErr := appendAdapterUnavailable(ctx, a.Store, engagementID, runID, staticAnalyzerCodeQL, "image_unavailable"); eventErr != nil {
			return "", errors.Join(err, eventErr)
		}
		return "", err
	}
	return image, nil
}

func (a *CodeQLAdapter) Available(ctx context.Context) error {
	if a == nil {
		return fmt.Errorf("%w: codeql adapter is not configured", ErrToolUnavailable)
	}
	_, err := a.requireAvailable(ctx, "", "")
	return err
}

func (a *CodeQLAdapter) Analyze(ctx context.Context, req AnalyzeRequest) (SARIFReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if a == nil {
		return SARIFReport{}, fmt.Errorf("%w: codeql adapter is not configured", ErrToolUnavailable)
	}
	if err := validateStaticRuleset(req.Ruleset); err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("engagement id", req.EngagementID, true); err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("run id", req.RunID, false); err != nil {
		return SARIFReport{}, err
	}
	if err := validateStaticIDField("source asset id", req.SourceAssetID, true); err != nil {
		return SARIFReport{}, err
	}
	if _, err := validateStaticAssetForAdapter(ctx, a.Store, req.EngagementID, req.SourceAssetID); err != nil {
		return SARIFReport{}, err
	}
	language, suite, err := a.profile()
	if err != nil {
		return SARIFReport{}, err
	}
	image, err := a.requireAvailable(ctx, req.EngagementID, req.RunID)
	if err != nil {
		return SARIFReport{}, err
	}
	sourceFiles, err := stageStaticSourceFiles(ctx, a.Store, a.Artifacts, a.redactor(), req.SourceAssetID)
	if err != nil {
		return SARIFReport{}, err
	}
	labels := map[string]string{
		"research.analyzer":        staticAnalyzerCodeQL,
		"research.source_asset_id": req.SourceAssetID,
	}
	limits := SandboxLimits{CPUS: 1, MemoryBytes: DefaultBuildMemoryBytes, PidsLimit: DefaultBuildPids}
	createReq := SandboxRunRequest{
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		Kind:         "static",
		ImageRef:     image,
		NetworkMode:  "none",
		Args: []string{
			"codeql", "database", "create", "/work/codeql-db",
			"--language=" + language,
			"--source-root=/src",
			"--overwrite",
		},
		Env:         staticSandboxEnv(),
		SourceFiles: sourceFiles,
		Timeout:     staticAnalyzerTimeout(req.Timeout),
		Limits:      limits,
		Labels:      labels,
	}
	createRes, err := a.Runner.Run(ctx, createReq)
	if err != nil {
		return SARIFReport{}, err
	}
	if createRes.ExitCode != 0 {
		return SARIFReport{}, fmt.Errorf("research: codeql database create exited with status %d", createRes.ExitCode)
	}
	analyzeReq := createReq
	analyzeReq.Args = []string{
		"codeql", "database", "analyze", "/work/codeql-db", suite,
		"--format=sarif-latest", "--output=-",
	}
	analyzeRes, err := a.Runner.Run(ctx, analyzeReq)
	if err != nil {
		return SARIFReport{}, err
	}
	if analyzeRes.ExitCode != 0 {
		return SARIFReport{}, fmt.Errorf("research: codeql database analyze exited with status %d", analyzeRes.ExitCode)
	}
	return ParseSARIF(analyzeRes.Stdout, MaxSARIFBytes)
}

// --- StaticService ---------------------------------------------------------

type staticFileSnapshot struct {
	infos    map[string]SARIFFileInfo
	lines    map[string][]string
	files    map[string]domain.SourceFile
	fileByID map[string]domain.SourceFile
}

func (s *StaticService) loadFileSnapshot(ctx context.Context, assetID string) (*staticFileSnapshot, error) {
	files, err := s.Store.ListSourceFilesByAsset(ctx, assetID)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("research: source asset has no indexed files")
	}
	snap := &staticFileSnapshot{
		infos:    map[string]SARIFFileInfo{},
		lines:    map[string][]string{},
		files:    map[string]domain.SourceFile{},
		fileByID: map[string]domain.SourceFile{},
	}
	for _, f := range files {
		if strings.TrimSpace(f.ArtifactID) == "" {
			return nil, fmt.Errorf("research: indexed source file %q has no artifact", f.Path)
		}
		data, _, readErr := s.Artifacts.Read(ctx, f.ArtifactID, domain.MaxSourceContentBytes+1)
		if readErr != nil {
			return nil, fmt.Errorf("research: read indexed source file artifact: %w", readErr)
		}
		if len(data) > domain.MaxSourceContentBytes {
			data = data[:domain.MaxSourceContentBytes]
		}
		content := domain.SanitizeSourceContent(string(data))
		if len(content) > domain.MaxSourceContentBytes {
			content = truncateUTF8Bytes(content, domain.MaxSourceContentBytes)
		}
		lines := splitSourceLines(content)
		runeCounts := make([]int, len(lines))
		for i, line := range lines {
			runeCounts[i] = utf8.RuneCountInString(line)
		}
		snap.infos[f.Path] = SARIFFileInfo{Path: f.Path, Lines: len(lines), LineRunes: runeCounts}
		snap.lines[f.Path] = lines
		snap.files[f.Path] = f
		snap.fileByID[f.ID] = f
	}
	return snap, nil
}

type staticRankContext struct {
	ranges       map[string][]funcRange
	reachable    map[string]bool
	unauth       map[string]bool
	patchTouched map[string]bool
}

func buildStaticRankContext(ctx context.Context, st *store.Store, asset *domain.SourceAsset, snap *staticFileSnapshot) (*staticRankContext, error) {
	rc := &staticRankContext{
		ranges:       map[string][]funcRange{},
		reachable:    map[string]bool{},
		unauth:       map[string]bool{},
		patchTouched: map[string]bool{},
	}
	symbols, err := st.ListSourceSymbolsByAsset(ctx, asset.ID)
	if err != nil {
		return nil, err
	}
	edges, err := st.ListSourceEdgesByAsset(ctx, asset.ID)
	if err != nil {
		return nil, err
	}
	routes, err := st.ListSourceRoutesByAsset(ctx, asset.ID)
	if err != nil {
		return nil, err
	}
	symbolsByPath := map[string][]domain.SourceSymbol{}
	for _, sym := range symbols {
		file, ok := snap.fileByID[sym.SourceFileID]
		if !ok {
			continue
		}
		symbolsByPath[file.Path] = append(symbolsByPath[file.Path], sym)
	}
	for path, syms := range symbolsByPath {
		rc.ranges[path] = functionRanges(syms, snap.infos[path].Lines)
	}

	adjacency := map[string][]string{}
	for _, edge := range edges {
		if edge.Kind != "call" || edge.FromSymbolID == "" || edge.ToSymbolID == "" {
			continue
		}
		adjacency[edge.FromSymbolID] = append(adjacency[edge.FromSymbolID], edge.ToSymbolID)
	}
	for id, list := range adjacency {
		sort.Strings(list)
		uniq := list[:0]
		for i, v := range list {
			if i == 0 || v != list[i-1] {
				uniq = append(uniq, v)
			}
		}
		adjacency[id] = uniq
	}
	symbolsByName := map[string][]domain.SourceSymbol{}
	for _, sym := range symbols {
		if sym.Kind != "function" && sym.Kind != "method" {
			continue
		}
		symbolsByName[sym.Name] = append(symbolsByName[sym.Name], sym)
	}
	for name := range symbolsByName {
		sort.Slice(symbolsByName[name], func(i, j int) bool {
			return symbolsByName[name][i].ID < symbolsByName[name][j].ID
		})
	}

	seeds := map[string]bool{}
	for _, route := range routes {
		handler := strings.TrimSpace(route.Handler)
		if handler == "" || handler == "anonymous" {
			continue
		}
		candidates := []domain.SourceSymbol{}
		if list, ok := symbolsByName[handler]; ok {
			candidates = append(candidates, list...)
		} else {
			for _, part := range []string{lastAfter(handler, "."), lastAfter(handler, "::")} {
				if part != "" && part != handler {
					if list, ok := symbolsByName[part]; ok {
						candidates = append(candidates, list...)
					}
				}
			}
		}
		for _, sym := range candidates {
			key := sym.ID + "|" + strconv.FormatBool(!route.AuthRequired)
			if seeds[key] {
				continue
			}
			seeds[key] = true
			if !route.AuthRequired {
				rc.unauth[sym.ID] = true
			}
			rc.reachable[sym.ID] = true
		}
	}
	// Monotonic BFS propagating reachability and unauthenticated exposure.
	type item struct {
		id     string
		unauth bool
	}
	queue := []item{}
	for id := range rc.reachable {
		queue = append(queue, item{id: id, unauth: rc.unauth[id]})
	}
	sort.Slice(queue, func(i, j int) bool { return queue[i].id < queue[j].id })
	processed := map[string]bool{}
	for len(queue) > 0 && len(processed) < 5000 {
		cur := queue[0]
		queue = queue[1:]
		stateKey := cur.id + "|" + strconv.FormatBool(cur.unauth)
		if processed[stateKey] {
			continue
		}
		processed[stateKey] = true
		for _, next := range adjacency[cur.id] {
			wasUnauth := rc.unauth[next]
			wasReachable := rc.reachable[next]
			rc.reachable[next] = true
			if cur.unauth {
				rc.unauth[next] = true
			}
			if !wasReachable || (cur.unauth && !wasUnauth) {
				queue = append(queue, item{id: next, unauth: rc.unauth[next]})
			}
		}
	}

	// Patch-touched file history: asset metadata and KB patch provenance
	// arrays (bounded; malformed metadata is ignored fail-soft for ranking).
	addPaths := func(raw any) {
		list, ok := raw.([]any)
		if !ok {
			return
		}
		for _, v := range list {
			if s, ok := v.(string); ok {
				if p := strings.TrimSpace(s); p != "" {
					rc.patchTouched[p] = true
				}
			}
		}
	}
	var meta map[string]any
	if strings.TrimSpace(asset.MetadataJSON) != "" && json.Unmarshal([]byte(asset.MetadataJSON), &meta) == nil {
		for _, key := range []string{"patch_touched_files", "patch_touched_paths"} {
			addPaths(meta[key])
		}
	}
	if patches, err := st.ListPatches(ctx); err == nil {
		if len(patches) > 500 {
			patches = patches[:500]
		}
		for _, p := range patches {
			var prov map[string]any
			if strings.TrimSpace(p.ProvenanceJSON) == "" || json.Unmarshal([]byte(p.ProvenanceJSON), &prov) != nil {
				continue
			}
			for _, key := range []string{"files", "touched_files", "paths", "patch_files"} {
				addPaths(prov[key])
			}
		}
	}
	return rc, nil
}

func lastAfter(s, sep string) string {
	if idx := strings.LastIndex(s, sep); idx >= 0 && idx+len(sep) < len(s) {
		return strings.TrimSpace(s[idx+len(sep):])
	}
	return s
}

func staticSeverityPoints(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 40
	case "high":
		return 30
	case "medium":
		return 20
	case "low":
		return 10
	default:
		return 5
	}
}

func (s *StaticService) applyRanking(ctx context.Context, asset *domain.SourceAsset, snap *staticFileSnapshot, candidates []StaticFinding) error {
	rc, err := buildStaticRankContext(ctx, s.Store, asset, snap)
	if err != nil {
		return err
	}
	for i := range candidates {
		c := &candidates[i]
		if fr := enclosingFunctionRange(rc.ranges[c.File], c.Line); fr != nil && rc.reachable[fr.ID] {
			c.Reachable = true
			c.AuthRequired = !rc.unauth[fr.ID]
		}
		c.PatchTouched = rc.patchTouched[c.File]
		points := staticSeverityPoints(c.Severity)
		if c.Reachable {
			if c.AuthRequired {
				points += 15
			} else {
				points += 30
			}
		}
		if c.PatchTouched {
			points += 10
		}
		c.Score = float64(points) / 100.0
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Reachable != b.Reachable {
			return a.Reachable
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Fingerprint < b.Fingerprint
	})
	for i := range candidates {
		candidates[i].Rank = i + 1
	}
	return nil
}

type sourceStaticProvenance struct {
	Analyzer        string `json:"analyzer"`
	Rule            string `json:"rule"`
	RuleID          string `json:"rule_id"`
	CWE             string `json:"cwe,omitempty"`
	SnippetHash     string `json:"snippet_hash"`
	Fingerprint     string `json:"fingerprint"`
	Confidence      string `json:"confidence"`
	SinkKind        string `json:"sink_kind,omitempty"`
	Column          int    `json:"column"`
	SarifArtifactID string `json:"sarif_artifact_id"`
}

func parseCWE(s string) string {
	c := strings.TrimSpace(s)
	if builtinCWERE.MatchString(c) {
		return c
	}
	return ""
}

func normalizeStaticConfidence(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "high", "medium", "low", "heuristic":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "medium"
	}
}

func normalizeStaticSeverity(raw, level string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return severityFromSARIFLevel(strings.ToLower(strings.TrimSpace(level)))
}

func (s *StaticService) existingFindingFingerprints(ctx context.Context, assetID string) (map[string]domain.SourceFinding, error) {
	findings, err := s.Store.ListSourceFindingsByAsset(ctx, assetID)
	if err != nil {
		return nil, err
	}
	out := map[string]domain.SourceFinding{}
	for _, f := range findings {
		var prov struct {
			Fingerprint string `json:"fingerprint"`
		}
		if err := json.Unmarshal([]byte(f.ProvenanceJSON), &prov); err == nil && prov.Fingerprint != "" {
			out[prov.Fingerprint] = f
		}
	}
	return out, nil
}

type staticHypothesisContent struct {
	File               string  `json:"file"`
	Line               int     `json:"line"`
	Column             int     `json:"column"`
	FileLine           string  `json:"file_line"`
	Rule               string  `json:"rule"`
	CWE                string  `json:"cwe,omitempty"`
	SnippetHash        string  `json:"snippet_hash"`
	EvidenceArtifactID string  `json:"evidence_artifact_id"`
	SourceFindingID    string  `json:"source_finding_id"`
	SourceAssetID      string  `json:"source_asset_id"`
	Analyzer           string  `json:"analyzer"`
	Confidence         string  `json:"confidence"`
	Severity           string  `json:"severity"`
	Score              float64 `json:"score"`
	Reachable          bool    `json:"reachable"`
	AuthRequired       bool    `json:"auth_required"`
	PatchTouched       bool    `json:"patch_touched"`
	Reasoning          string  `json:"reasoning"`
}

type staticEvidenceProvenance struct {
	HypothesisID    string `json:"hypothesis_id"`
	SourceFindingID string `json:"source_finding_id"`
	Rule            string `json:"rule"`
	CWE             string `json:"cwe,omitempty"`
	File            string `json:"file"`
	Line            int    `json:"line"`
	Column          int    `json:"column"`
	SnippetHash     string `json:"snippet_hash"`
	Fingerprint     string `json:"fingerprint"`
	Analyzer        string `json:"analyzer"`
	SarifArtifactID string `json:"sarif_artifact_id"`
}

func isHighSignalFinding(f StaticFinding) bool {
	if f.Reachable {
		return true
	}
	switch f.Severity {
	case "critical", "high", "medium":
		return true
	}
	return false
}

func (s *StaticService) createHypothesesAndEvidence(ctx context.Context, req StaticRequest, assetID string, candidates []StaticFinding, artifactSHA map[string]string, now time.Time) (int, error) {
	created := 0
	redactor := s.redactor()
	for i := range candidates {
		if created >= maxStaticHypotheses {
			break
		}
		c := candidates[i]
		if !c.New || c.EvidenceArtifactID == "" || !isHighSignalFinding(c) {
			continue
		}
		if len(c.Fingerprint) < 32 {
			continue
		}
		hypID := "hyp_" + c.Fingerprint[:32]
		evID := "ev_" + c.Fingerprint[:32]
		fileLine := c.File + ":" + strconv.Itoa(c.Line)
		reasoning := sanitizeSARIFMessage(fmt.Sprintf(
			"advisory: static analyzer %s reported rule %s at %s; validate the source-to-sink flow manually or in a lab sandbox before verification.",
			c.Analyzer, c.RuleID, fileLine), redactor)
		content := staticHypothesisContent{
			File: c.File, Line: c.Line, Column: c.Column, FileLine: fileLine,
			Rule: c.RuleID, CWE: c.CWE, SnippetHash: c.SnippetHash,
			EvidenceArtifactID: c.EvidenceArtifactID, SourceFindingID: c.ID,
			SourceAssetID: assetID, Analyzer: c.Analyzer, Confidence: c.Confidence,
			Severity: c.Severity, Score: c.Score, Reachable: c.Reachable,
			AuthRequired: c.AuthRequired, PatchTouched: c.PatchTouched,
			Reasoning: reasoning,
		}
		contentJSON, err := json.Marshal(content)
		if err != nil {
			return created, err
		}
		title := sanitizeSARIFMessage("Static hypothesis: "+c.RuleID+" at "+fileLine, redactor)
		if title == "" {
			title = "Static hypothesis"
		}
		artifactRefs, _ := json.Marshal([]string{c.EvidenceArtifactID})

		caseExists := false
		if _, err := s.Store.GetCaseItem(ctx, hypID); err == nil {
			caseExists = true
		} else if !errors.Is(err, store.ErrNotFound) {
			return created, err
		}
		if !caseExists {
			item := domain.CaseItem{
				ID:               hypID,
				RunID:            req.RunID,
				Kind:             domain.CaseHypothesis,
				Trust:            domain.CaseTrustDerived,
				Status:           domain.CaseStatusOpen,
				Title:            title,
				ContentJSON:      string(contentJSON),
				ProvenanceNode:   req.NodeID,
				ProvenanceSource: "static:" + c.Analyzer,
				ArtifactRefsJSON: string(artifactRefs),
				CreatedAt:        now,
				UpdatedAt:        now,
			}
			if err := s.Store.CreateCaseItem(ctx, item); err != nil {
				return created, err
			}
		}
		evProv := staticEvidenceProvenance{
			HypothesisID: hypID, SourceFindingID: c.ID, Rule: c.RuleID, CWE: c.CWE,
			File: c.File, Line: c.Line, Column: c.Column, SnippetHash: c.SnippetHash,
			Fingerprint: c.Fingerprint, Analyzer: c.Analyzer, SarifArtifactID: c.EvidenceArtifactID,
		}
		provJSON, err := json.Marshal(evProv)
		if err != nil {
			return created, err
		}
		evTitle := sanitizeSARIFMessage("SARIF finding evidence: "+c.RuleID+" at "+fileLine, redactor)
		if evTitle == "" {
			evTitle = "SARIF finding evidence"
		}
		ev := domain.Evidence{
			ID:             evID,
			EngagementID:   req.EngagementID,
			RunID:          req.RunID,
			Kind:           domain.EvidenceKindArtifact,
			Title:          evTitle,
			ArtifactID:     c.EvidenceArtifactID,
			SHA256:         artifactSHA[c.EvidenceArtifactID],
			ProvenanceJSON: string(provJSON),
			Trust:          domain.EvidenceTrustDerived,
			Citation:       fileLine,
			CreatedAt:      now,
		}
		if err := s.Store.CreateEvidence(ctx, ev); err != nil {
			if !errors.Is(err, store.ErrConflict) {
				return created, err
			}
		}
		if !caseExists {
			created++
		}
	}
	return created, nil
}

type staticCompletedAnalyzer struct {
	Analyzer        string `json:"analyzer"`
	Status          string `json:"status"`
	Findings        int    `json:"findings"`
	NewFindings     int    `json:"new_findings"`
	SARIFArtifactID string `json:"sarif_artifact_id,omitempty"`
}

type staticCompletedPayload struct {
	EngagementID    string                    `json:"engagement_id"`
	RunID           string                    `json:"run_id,omitempty"`
	NodeID          string                    `json:"node_id,omitempty"`
	SourceAssetID   string                    `json:"source_asset_id"`
	Analyzer        string                    `json:"analyzer"`
	Status          string                    `json:"status"`
	Findings        int                       `json:"findings"`
	NewFindings     int                       `json:"new_findings"`
	DedupedFindings int                       `json:"deduped_findings"`
	Hypotheses      int                       `json:"hypotheses"`
	Analyzers       []staticCompletedAnalyzer `json:"analyzers"`
}

func (s *StaticService) appendCompletedEvent(ctx context.Context, payload staticCompletedPayload, ts time.Time) error {
	if s.Store == nil {
		return errors.New("research: static store is not configured")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(payload.EngagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if payload.RunID != "" {
		run := payload.RunID
		runPtr = &run
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          ts,
		Kind:        "research_source_static_completed",
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      payload.NodeID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append research_source_static_completed event: %w", err)
	}
	return nil
}

func aggregateStaticStatus(analyzers []StaticAnalyzerResult) string {
	okCount, unavailCount, errCount := 0, 0, 0
	for _, a := range analyzers {
		switch a.Status {
		case "ok":
			okCount++
		case "unavailable":
			unavailCount++
		case "error":
			errCount++
		}
	}
	switch {
	case errCount > 0:
		return "error"
	case okCount == len(analyzers) && okCount > 0:
		return "ok"
	case okCount > 0:
		return "partial"
	case unavailCount == len(analyzers) && unavailCount > 0:
		return "unavailable"
	default:
		return "unavailable"
	}
}

func sanitizeStaticError(err error, redactor *vault.Redactor) string {
	if err == nil {
		return ""
	}
	s := sanitizeSARIFPlainText(err.Error(), redactor, 512)
	if s == "" {
		return "analyzer_error"
	}
	return s
}

// RunStaticScan executes the requested analyzer(s) in the sandbox/embedded
// path, normalizes SARIF, dedupes/stores source_findings, ranks findings and
// optionally creates candidate hypotheses + derived evidence. It never invokes
// an LLM and never auto-creates verified findings.
func (s *StaticService) RunStaticScan(ctx context.Context, req StaticRequest) (*StaticResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: static store is not configured")
	}
	if s.Artifacts == nil {
		return nil, errors.New("research: static artifacts store is not configured")
	}
	req.Analyzer = strings.TrimSpace(req.Analyzer)
	switch req.Analyzer {
	case staticAnalyzerBuiltin, staticAnalyzerSemgrep, staticAnalyzerCodeQL, staticAnalyzerAll:
	default:
		return nil, fmt.Errorf("research: invalid static analyzer %q", req.Analyzer)
	}
	if err := validateStaticIDField("engagement id", req.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateStaticIDField("run id", req.RunID, false); err != nil {
		return nil, err
	}
	if err := validateStaticIDField("node id", req.NodeID, false); err != nil {
		return nil, err
	}
	if err := validateStaticIDField("source asset id", req.SourceAssetID, true); err != nil {
		return nil, err
	}
	now := s.nowUTC()
	eng, err := s.Store.GetEngagement(ctx, req.EngagementID)
	if err != nil || eng == nil || eng.Status != domain.EngagementActive || !eng.Authorized(now) {
		return nil, fmt.Errorf("%w: engagement unavailable for static scan", ErrEngagementNotAuthorized)
	}
	var asset *domain.SourceAsset
	if s.Source != nil {
		asset, err = s.Source.VerifyAssetScope(ctx, req.EngagementID, req.SourceAssetID)
		if err != nil {
			return nil, err
		}
	} else {
		asset, err = s.Store.GetSourceAsset(ctx, req.SourceAssetID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: source asset not found", ErrScopeDenied)
			}
			return nil, err
		}
		if asset == nil || asset.EngagementID != req.EngagementID {
			return nil, fmt.Errorf("%w: source asset outside engagement", ErrScopeDenied)
		}
	}
	if err := validateStaticAssetStatus(asset); err != nil {
		return nil, err
	}
	if s.Caps == nil {
		return nil, errors.New("research: static caps tracker is not configured")
	}
	if !capsAlreadyReserved(ctx, req.RunID, req.NodeID, domain.CapMetricActions) {
		if err := s.Caps.Consume(ctx, req.EngagementID, req.RunID, req.NodeID, domain.CapMetricActions, 1); err != nil {
			return nil, err
		}
	}

	snap, err := s.loadFileSnapshot(ctx, req.SourceAssetID)
	if err != nil {
		return nil, err
	}
	existing, err := s.existingFindingFingerprints(ctx, req.SourceAssetID)
	if err != nil {
		return nil, err
	}

	names := []string{req.Analyzer}
	if req.Analyzer == staticAnalyzerAll {
		names = []string{staticAnalyzerBuiltin, staticAnalyzerSemgrep, staticAnalyzerCodeQL}
	}
	analyzerResults := make([]StaticAnalyzerResult, 0, len(names))
	candidates := make([]StaticFinding, 0)
	artifactSHA := map[string]string{}
	redactor := s.redactor()

	for _, name := range names {
		var analyzer Analyzer
		switch name {
		case staticAnalyzerBuiltin:
			if s.Builtin != nil {
				analyzer = s.Builtin
			}
		default:
			if s.Analyzers != nil {
				analyzer = s.Analyzers[name]
			}
		}
		if analyzer == nil {
			if eventErr := AppendToolUnavailableEvent(ctx, s.Store, req.EngagementID, req.RunID, name, "not_configured"); eventErr != nil {
				return nil, eventErr
			}
			analyzerResults = append(analyzerResults, StaticAnalyzerResult{
				Analyzer: name, Status: "unavailable", Error: "not_configured",
			})
			continue
		}
		report, analyzeErr := analyzer.Analyze(ctx, AnalyzeRequest{
			EngagementID: req.EngagementID, RunID: req.RunID,
			SourceAssetID: req.SourceAssetID, Ruleset: req.Ruleset, Timeout: DefaultStaticTimeout,
		})
		if analyzeErr != nil {
			if errors.Is(analyzeErr, ErrToolUnavailable) {
				if name == staticAnalyzerBuiltin {
					if eventErr := AppendToolUnavailableEvent(ctx, s.Store, req.EngagementID, req.RunID, name, "unavailable"); eventErr != nil {
						return nil, eventErr
					}
				}
				analyzerResults = append(analyzerResults, StaticAnalyzerResult{
					Analyzer: name, Status: "unavailable",
					Error: sanitizeStaticError(analyzeErr, redactor),
				})
				continue
			}
			analyzerResults = append(analyzerResults, StaticAnalyzerResult{
				Analyzer: name, Status: "error",
				Error: sanitizeStaticError(analyzeErr, redactor),
			})
			continue
		}
		if err := ValidateSARIFReport(report, snap.infos); err != nil {
			analyzerResults = append(analyzerResults, StaticAnalyzerResult{
				Analyzer: name, Status: "error",
				Error: sanitizeStaticError(err, redactor),
			})
			continue
		}
		rawReport, marshalErr := json.Marshal(report)
		if marshalErr != nil {
			analyzerResults = append(analyzerResults, StaticAnalyzerResult{
				Analyzer: name, Status: "error", Error: "sarif_encode_failed",
			})
			continue
		}
		if int64(len(rawReport)) > MaxSARIFBytes {
			analyzerResults = append(analyzerResults, StaticAnalyzerResult{
				Analyzer: name, Status: "error", Error: "sarif_too_large",
			})
			continue
		}
		rawReport = redactor.RedactBytes(rawReport)
		art, putErr := s.Artifacts.Put(ctx, req.RunID,
			"research_source_static:"+req.SourceAssetID+":"+name,
			domain.ArtifactUntrusted, "application/sarif+json", rawReport)
		if putErr != nil {
			return nil, fmt.Errorf("research: store static SARIF evidence artifact: %w", putErr)
		}
		artifactSHA[art.ID] = art.SHA256

		ruleIndex := map[string]SARIFRule{}
		for _, run := range report.Runs {
			for _, rule := range run.Tool.Driver.Rules {
				if _, ok := ruleIndex[rule.ID]; !ok {
					ruleIndex[rule.ID] = rule
				}
			}
		}
		seenAnalyzerFP := map[string]bool{}
		aFindings, aNew, aDeduped := 0, 0, 0
		for _, run := range report.Runs {
			for _, result := range run.Results {
				if len(result.Locations) == 0 {
					continue
				}
				phys := result.Locations[0].PhysicalLocation
				file := phys.ArtifactLocation.URI
				line := phys.Region.StartLine
				col := phys.Region.StartColumn
				if col <= 0 {
					col = 1
				}
				ruleID := result.RuleID
				rule, ok := ruleIndex[ruleID]
				if !ok {
					rule = SARIFRule{
						ID: ruleID, Severity: normalizeStaticSeverity("", result.Level),
						Properties: SARIFProperties{},
					}
				}
				severity := normalizeStaticSeverity(rule.Severity, result.Level)
				title := sanitizeSARIFMessage(firstNonEmpty(rule.ShortDescription.Text, rule.Name, ruleID), redactor)
				if title == "" {
					title = sanitizeSARIFMessage(ruleID, redactor)
				}
				description := sanitizeSARIFMessage(result.Message.Text, redactor)
				if description == "" {
					description = "Static analysis finding"
				}
				confidence := normalizeStaticConfidence(firstNonEmpty(result.Confidence, result.Properties["confidence"]))
				cwe := parseCWE(firstNonEmpty(result.Properties["cwe"], rule.Properties["cwe"]))
				snippetHash := ""
				if line >= 1 && line <= len(snap.lines[file]) {
					snippetHash = sha256String(strings.TrimSpace(snap.lines[file][line-1]))
				} else if len(result.Properties["snippet_hash"]) == 64 {
					snippetHash = result.Properties["snippet_hash"]
				} else {
					snippetHash = sha256String("")
				}
				fingerprint := sha256String(req.SourceAssetID + "|" + name + "|" + ruleID + "|" +
					file + "|" + strconv.Itoa(line) + "|" + snippetHash)
				key := fingerprint
				if seenAnalyzerFP[key] {
					aDeduped++
					continue
				}
				seenAnalyzerFP[key] = true
				aFindings++

				sf, exists := existing[fingerprint]
				newFinding := false
				if !exists {
					prov := sourceStaticProvenance{
						Analyzer: name, Rule: ruleID, RuleID: ruleID, CWE: cwe,
						SnippetHash: snippetHash, Fingerprint: fingerprint,
						Confidence: confidence, SinkKind: result.Properties["sink_kind"],
						Column: col, SarifArtifactID: art.ID,
					}
					provJSON, encErr := json.Marshal(prov)
					if encErr != nil {
						return nil, encErr
					}
					fileRec := snap.files[file]
					sf = domain.SourceFinding{
						ID:             "sf_" + fingerprint,
						SourceAssetID:  req.SourceAssetID,
						FileID:         fileRec.ID,
						Path:           file,
						Kind:           "static",
						Severity:       severity,
						Title:          title,
						Description:    description,
						Confidence:     confidence,
						Status:         domain.SourceFindingStatusNew,
						ProvenanceJSON: string(provJSON),
						Line:           line,
						CreatedAt:      now,
						UpdatedAt:      now,
					}
					if createErr := s.Store.CreateSourceFinding(ctx, sf); createErr != nil {
						return nil, createErr
					}
					existing[fingerprint] = sf
					newFinding = true
					aNew++
				} else {
					aDeduped++
				}
				candidates = append(candidates, StaticFinding{
					ID:                 sf.ID,
					RuleID:             ruleID,
					Title:              title,
					Description:        description,
					Severity:           severity,
					Confidence:         confidence,
					CWE:                cwe,
					File:               file,
					Path:               file,
					Line:               line,
					Column:             col,
					SnippetHash:        snippetHash,
					Fingerprint:        fingerprint,
					Analyzer:           name,
					New:                newFinding,
					EvidenceArtifactID: art.ID,
				})
			}
		}
		analyzerResults = append(analyzerResults, StaticAnalyzerResult{
			Analyzer: name, Status: "ok", SARIFArtifactID: art.ID,
			Findings: aFindings, NewFindings: aNew, Deduped: aDeduped,
		})
	}

	if err := s.applyRanking(ctx, asset, snap, candidates); err != nil {
		return nil, err
	}
	newFindings, dedupedFindings := 0, 0
	for i := range candidates {
		if candidates[i].New {
			newFindings++
		}
	}
	for _, ar := range analyzerResults {
		dedupedFindings += ar.Deduped
	}
	hypothesesCreated := 0
	if req.CreateHypotheses {
		created, hypErr := s.createHypothesesAndEvidence(ctx, req, asset.ID, candidates, artifactSHA, now)
		if hypErr != nil {
			return nil, hypErr
		}
		hypothesesCreated = created
	}
	overallStatus := aggregateStaticStatus(analyzerResults)
	result := &StaticResult{
		EngagementID:      req.EngagementID,
		RunID:             req.RunID,
		NodeID:            req.NodeID,
		SourceAssetID:     req.SourceAssetID,
		Analyzer:          req.Analyzer,
		Status:            overallStatus,
		Analyzers:         analyzerResults,
		Findings:          candidates,
		NewFindings:       newFindings,
		DedupedFindings:   dedupedFindings,
		HypothesesCreated: hypothesesCreated,
	}
	if result.Findings == nil {
		result.Findings = []StaticFinding{}
	}
	eventAnalyzers := make([]staticCompletedAnalyzer, 0, len(analyzerResults))
	for _, ar := range analyzerResults {
		eventAnalyzers = append(eventAnalyzers, staticCompletedAnalyzer{
			Analyzer: ar.Analyzer, Status: ar.Status, Findings: ar.Findings,
			NewFindings: ar.NewFindings, SARIFArtifactID: ar.SARIFArtifactID,
		})
	}
	payload := staticCompletedPayload{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		SourceAssetID: req.SourceAssetID, Analyzer: req.Analyzer, Status: overallStatus,
		Findings: len(candidates), NewFindings: newFindings, DedupedFindings: dedupedFindings,
		Hypotheses: hypothesesCreated, Analyzers: eventAnalyzers,
	}
	if err := s.appendCompletedEvent(ctx, payload, now); err != nil {
		return nil, err
	}
	return result, nil
}
