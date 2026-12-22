package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/vault"
)

type staticTestRunner struct {
	mu         sync.Mutex
	reqs       []SandboxRunRequest
	probes     []string
	probeFn    func(image string) error
	runFn      func(req SandboxRunRequest) (SandboxRunResult, error)
	defaultRes SandboxRunResult
}

func (r *staticTestRunner) Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.mu.Unlock()
	if r.runFn != nil {
		return r.runFn(req)
	}
	return r.defaultRes, nil
}

func (r *staticTestRunner) ProbeImage(ctx context.Context, image string) error {
	r.mu.Lock()
	r.probes = append(r.probes, image)
	r.mu.Unlock()
	if r.probeFn != nil {
		return r.probeFn(image)
	}
	return nil
}

func (r *staticTestRunner) requests() []SandboxRunRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]SandboxRunRequest(nil), r.reqs...)
}

func (r *staticTestRunner) probesCalled() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.probes...)
}

func staticImageRef(name string) string {
	return name + "@sha256:" + strings.Repeat("a", 64)
}

type staticHarness struct {
	t        *testing.T
	env      *ingestEnv
	svc      *StaticService
	caps     *Caps
	q        *QueryService
	redactor *vault.Redactor
	runner   *staticTestRunner
	avail    *ToolAvailability
}

func newStaticHarness(t *testing.T) *staticHarness {
	t.Helper()
	env := newIngestEnv(t)
	clock := func() time.Time { return env.now }
	redactor := vault.NewRedactor()
	runner := &staticTestRunner{}
	avail := &ToolAvailability{Probe: runner.ProbeImage, Now: clock, CacheTTL: 30 * time.Second}
	q := &QueryService{Store: env.st, Artifacts: env.arts, Redactor: redactor, Now: clock}
	caps := &Caps{Tracker: &policy.CapTracker{Store: env.st, Now: clock}, Store: env.st, Now: clock}
	svc := &StaticService{
		Store:     env.st,
		Artifacts: env.arts,
		Redactor:  redactor,
		Source:    q,
		Builtin: &BuiltinAnalyzer{
			Store: env.st, Artifacts: env.arts, Redactor: redactor, Now: clock,
		},
		Analyzers:    map[string]Analyzer{},
		Availability: avail,
		Caps:         caps,
		Now:          clock,
	}
	return &staticHarness{
		t: t, env: env, svc: svc, caps: caps, q: q,
		redactor: redactor, runner: runner, avail: avail,
	}
}

func (h *staticHarness) ingestFiles(files map[string]string) *domain.SourceAsset {
	h.t.Helper()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	cloneFiles := make([]CloneFile, 0, len(paths))
	for _, p := range paths {
		cloneFiles = append(cloneFiles, CloneFile{Path: p, Content: []byte(files[p])})
	}
	allow, err := ParseRepoAllowlist([]string{"github.com/acme"})
	require.NoError(h.t, err)
	h.env.svc.Allowlist = allow
	h.env.svc.Cloner = &fakeCloner{res: CloneResult{
		RefCommit: "0123456789abcdef0123456789abcdef01234567",
		Files:     cloneFiles,
	}}
	asset, err := h.env.svc.IngestRepo(h.env.ctx, RepoRequest{
		EngagementID:      h.env.engID,
		URL:               "https://github.com/acme/static-fixture",
		Ref:               "main",
		License:           "MIT",
		AuthorizationNote: "operator lab fixture",
	})
	require.NoError(h.t, err)
	stats, err := newIndexService(h.env).IndexSource(h.env.ctx, asset.ID)
	require.NoError(h.t, err)
	require.Empty(h.t, stats.Warnings)
	updated, err := h.env.st.GetSourceAsset(h.env.ctx, asset.ID)
	require.NoError(h.t, err)
	return updated
}

func loadStaticFixtureMap(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join("testdata", "static-fixture")
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		out[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	require.NoError(t, err)
	return out
}

func (h *staticHarness) ingestFixture() *domain.SourceAsset {
	h.t.Helper()
	return h.ingestFiles(loadStaticFixtureMap(h.t))
}

func findStaticFinding(findings []StaticFinding, file, rule string, line int) *StaticFinding {
	for i := range findings {
		f := findings[i]
		if f.File == file && f.RuleID == rule && (line == 0 || f.Line == line) {
			return &findings[i]
		}
	}
	return nil
}

func TestBuiltinQueriesFindTaintGroundedEvidence(t *testing.T) {
	h := newStaticHarness(t)
	asset := h.ingestFixture()
	fixture := loadStaticFixtureMap(t)
	goSQLiteLine := lineNumberContaining(fixture["go/main.go"], `db.Query(query)`)
	goCommandLine := lineNumberContaining(fixture["go/main.go"], `exec.Command("sh", "-c"`)
	goSafeLine := lineNumberContaining(fixture["go/main.go"], `SELECT id, name FROM users WHERE id = ?`)
	pySQLLine := lineNumberContaining(fixture["py/handlers.py"], `SELECT * FROM items WHERE name = '%s'`)
	pyCommandLine := lineNumberContaining(fixture["py/handlers.py"], `subprocess.run("echo " + arg`)
	pySafeLine := lineNumberContaining(fixture["py/handlers.py"], `WHERE name = ?", (q,)`)
	pyDeserLine := lineNumberContaining(fixture["py/handlers.py"], `pickle.loads(payload)`)
	require.NotZero(t, goSQLiteLine)
	require.NotZero(t, goCommandLine)
	require.NotZero(t, goSafeLine)
	require.NotZero(t, pySQLLine)
	require.NotZero(t, pyCommandLine)
	require.NotZero(t, pySafeLine)
	require.NotZero(t, pyDeserLine)

	runID := "run-static-1"
	nodeID := "node-static-1"
	res, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: h.env.engID, RunID: runID, NodeID: nodeID,
		SourceAssetID: asset.ID, Analyzer: "builtin", CreateHypotheses: true,
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, h.env.engID, res.EngagementID)
	require.Equal(t, asset.ID, res.SourceAssetID)
	require.Equal(t, "builtin", res.Analyzer)
	require.Equal(t, "ok", res.Status)
	require.Len(t, res.Analyzers, 1)
	require.Equal(t, "builtin", res.Analyzers[0].Analyzer)
	require.Equal(t, "ok", res.Analyzers[0].Status)
	require.NotEmpty(t, res.Analyzers[0].SARIFArtifactID)
	require.Equal(t, 5, res.Analyzers[0].Findings)
	require.Equal(t, 5, res.Analyzers[0].NewFindings)
	require.Zero(t, res.Analyzers[0].Deduped)

	// Expected rules/lines and safe-parameterized misses.
	require.Len(t, res.Findings, 5)
	require.Equal(t, 5, res.NewFindings)
	require.Zero(t, res.DedupedFindings)
	require.Equal(t, 5, res.HypothesesCreated)
	sqlGo := findStaticFinding(res.Findings, "go/main.go", "sql-injection", goSQLiteLine)
	require.NotNil(t, sqlGo)
	require.Equal(t, "CWE-89", sqlGo.CWE)
	require.Equal(t, "high", sqlGo.Severity)
	require.Equal(t, "heuristic", sqlGo.Confidence)
	require.True(t, sqlGo.Reachable)
	require.False(t, sqlGo.AuthRequired)
	require.Equal(t, sha256String(strings.TrimSpace(strings.Split(fixture["go/main.go"], "\n")[goSQLiteLine-1])), sqlGo.SnippetHash)
	require.Len(t, sqlGo.Fingerprint, 64)
	require.Len(t, sqlGo.ID, len("sf_")+64)

	cmdGo := findStaticFinding(res.Findings, "go/main.go", "command-injection", goCommandLine)
	require.NotNil(t, cmdGo)
	require.Equal(t, "CWE-78", cmdGo.CWE)
	require.Equal(t, "critical", cmdGo.Severity)
	require.True(t, cmdGo.Reachable)
	require.True(t, cmdGo.AuthRequired)

	sqlPy := findStaticFinding(res.Findings, "py/handlers.py", "sql-injection", pySQLLine)
	require.NotNil(t, sqlPy)
	require.True(t, sqlPy.Reachable)
	require.False(t, sqlPy.AuthRequired)
	cmdPy := findStaticFinding(res.Findings, "py/handlers.py", "command-injection", pyCommandLine)
	require.NotNil(t, cmdPy)
	require.True(t, cmdPy.Reachable)
	require.True(t, cmdPy.AuthRequired)
	deserPy := findStaticFinding(res.Findings, "py/handlers.py", "unsafe-deserialize", pyDeserLine)
	require.NotNil(t, deserPy)
	require.Equal(t, "CWE-502", deserPy.CWE)
	require.False(t, deserPy.Reachable)
	require.Nil(t, findStaticFinding(res.Findings, "go/main.go", "sql-injection", goSafeLine))
	require.Nil(t, findStaticFinding(res.Findings, "py/handlers.py", "sql-injection", pySafeLine))

	// Deterministic ranking: reachable unauthenticated routes score highest,
	// authenticated routes next, unreachable findings last.
	type orderKey struct{ rule, file string }
	expectedOrder := []orderKey{
		{"sql-injection", "go/main.go"},
		{"sql-injection", "py/handlers.py"},
		{"command-injection", "go/main.go"},
		{"command-injection", "py/handlers.py"},
		{"unsafe-deserialize", "py/handlers.py"},
	}
	for i, want := range expectedOrder {
		require.Equal(t, want.rule, res.Findings[i].RuleID, "rank %d", i+1)
		require.Equal(t, want.file, res.Findings[i].File, "rank %d", i+1)
		require.Equal(t, i+1, res.Findings[i].Rank)
	}
	require.InDelta(t, 0.60, res.Findings[0].Score, 0.0001)
	require.InDelta(t, 0.55, res.Findings[2].Score, 0.0001)
	require.InDelta(t, 0.30, res.Findings[4].Score, 0.0001)

	// SourceSink rows exist and share the finding snippet hashes.
	sinks, err := h.env.st.ListSourceSinksByAsset(h.env.ctx, asset.ID)
	require.NoError(t, err)
	require.NotEmpty(t, sinks)
	for _, finding := range res.Findings {
		matched := false
		for _, sk := range sinks {
			if sk.Line == finding.Line && sk.SnippetHash == finding.SnippetHash {
				matched = true
				break
			}
		}
		require.True(t, matched, "finding %s:%d has matching source sink", finding.File, finding.Line)
	}

	// Stored source_findings records are deduped and grounded.
	stored := h.env.findingsByAsset(asset.ID)
	require.Len(t, stored, 5)
	for _, sf := range stored {
		require.Equal(t, "static", sf.Kind)
		require.Equal(t, domain.SourceFindingStatusNew, sf.Status)
		require.Equal(t, "", sf.FindingID)
		require.NotContains(t, sf.Title+sf.Description, "<")
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(sf.ProvenanceJSON), &prov))
		require.NotEmpty(t, prov["rule"])
		require.NotEmpty(t, prov["cwe"])
		require.NotEmpty(t, prov["fingerprint"])
		require.NotEmpty(t, prov["snippet_hash"])
		require.Equal(t, "builtin", prov["analyzer"])
		require.Equal(t, res.Analyzers[0].SARIFArtifactID, prov["sarif_artifact_id"])
	}

	// SARIF 2.1.0 evidence artifact is untrusted and parseable.
	rawSARIF, rec, err := h.env.arts.Read(h.env.ctx, res.Analyzers[0].SARIFArtifactID, MaxSARIFBytes+1024)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.Equal(t, "application/sarif+json", rec.MediaType)
	require.Contains(t, rec.Provenance, asset.ID)
	parsed, err := ParseSARIF(rawSARIF, MaxSARIFBytes)
	require.NoError(t, err)
	require.Equal(t, "2.1.0", parsed.Version)
	require.Len(t, parsed.Runs, 1)
	require.Len(t, parsed.Runs[0].Results, 5)
	require.Equal(t, "pwnix-builtin", parsed.Runs[0].Tool.Driver.Name)
	for _, result := range parsed.Runs[0].Results {
		require.Equal(t, "heuristic", result.Confidence)
		require.NotEmpty(t, result.Properties["cwe"])
		require.NotEmpty(t, result.Properties["snippet_hash"])
		require.NotContains(t, result.Message.Text, "<")
		require.Equal(t, "intraprocedural", result.Properties["taint_scope"])
	}

	// Hypotheses and evidence rows are derived/open (never verified findings).
	items, err := h.env.st.ListCaseItemsByRun(h.env.ctx, runID)
	require.NoError(t, err)
	require.Len(t, items, 5)
	hypothesisIDs := map[string]bool{}
	for _, item := range items {
		require.Equal(t, domain.CaseHypothesis, item.Kind)
		require.Equal(t, domain.CaseTrustDerived, item.Trust)
		require.Equal(t, domain.CaseStatusOpen, item.Status)
		require.Equal(t, nodeID, item.ProvenanceNode)
		require.Equal(t, "static:builtin", item.ProvenanceSource)
		require.NotContains(t, item.Title, "<")
		var content map[string]any
		require.NoError(t, json.Unmarshal([]byte(item.ContentJSON), &content))
		for _, key := range []string{"file", "line", "file_line", "rule", "snippet_hash", "evidence_artifact_id", "confidence", "reasoning"} {
			require.Contains(t, content, key)
		}
		fileLine, _ := content["file_line"].(string)
		require.Contains(t, fileLine, ":")
		require.Equal(t, res.Analyzers[0].SARIFArtifactID, content["evidence_artifact_id"])
		require.Equal(t, "heuristic", content["confidence"])
		reasoning, _ := content["reasoning"].(string)
		require.Contains(t, reasoning, "advisory")
		require.NotContains(t, item.ContentJSON, "<")
		require.Contains(t, item.ArtifactRefsJSON, res.Analyzers[0].SARIFArtifactID)
		hypothesisIDs[item.ID] = true
	}
	evs, err := h.env.st.ListEvidenceByRun(h.env.ctx, runID)
	require.NoError(t, err)
	require.Len(t, evs, 5)
	for _, ev := range evs {
		require.Equal(t, domain.EvidenceTrustDerived, ev.Trust)
		require.Equal(t, domain.EvidenceKindArtifact, ev.Kind)
		require.Equal(t, res.Analyzers[0].SARIFArtifactID, ev.ArtifactID)
		require.Equal(t, rec.SHA256, ev.SHA256)
		require.NotContains(t, ev.Title, "<")
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.ProvenanceJSON), &prov))
		hypID, _ := prov["hypothesis_id"].(string)
		require.True(t, hypothesisIDs[hypID], "evidence must link to a hypothesis")
		require.NotEmpty(t, prov["source_finding_id"])
		require.NotEmpty(t, prov["rule"])
		require.NotEmpty(t, prov["snippet_hash"])
	}
	var findingCount int
	require.NoError(t, h.env.st.DB().QueryRowContext(h.env.ctx, `SELECT COUNT(*) FROM findings`).Scan(&findingCount))
	require.Zero(t, findingCount, "static scan must not auto-create verified findings")

	// Caps consumed once and completion event is IDs/counts only.
	used, err := h.env.st.GetCapCounter(h.env.ctx, h.env.engID, runID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 1, used)
	completed := h.env.eventsByKind("research_source_static_completed", h.env.engID)
	require.Len(t, completed, 1)
	var completedPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(completed[0].PayloadJSON), &completedPayload))
	require.Equal(t, asset.ID, completedPayload["source_asset_id"])
	require.Equal(t, "builtin", completedPayload["analyzer"])
	require.Equal(t, "ok", completedPayload["status"])
	require.Equal(t, float64(5), completedPayload["findings"])
	require.Equal(t, float64(5), completedPayload["new_findings"])
	require.Equal(t, float64(5), completedPayload["hypotheses"])
	require.NotContains(t, completed[0].PayloadJSON, "SELECT")
	require.NotContains(t, completed[0].PayloadJSON, "db.Query")
	require.NotContains(t, completed[0].PayloadJSON, "exec.Command")
	require.NotContains(t, completed[0].PayloadJSON, "<")

	// Second run dedupes against existing source_findings and creates no
	// duplicate hypotheses, evidence or findings.
	run2 := "run-static-2"
	res2, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: h.env.engID, RunID: run2, NodeID: "node-static-2",
		SourceAssetID: asset.ID, Analyzer: "builtin", CreateHypotheses: true,
	})
	require.NoError(t, err)
	require.Equal(t, "ok", res2.Status)
	require.Len(t, res2.Findings, 5)
	require.Zero(t, res2.NewFindings)
	require.Equal(t, 5, res2.DedupedFindings)
	require.Zero(t, res2.HypothesesCreated)
	require.Len(t, res2.Analyzers, 1)
	require.Equal(t, "ok", res2.Analyzers[0].Status)
	require.Equal(t, 5, res2.Analyzers[0].Findings)
	require.Zero(t, res2.Analyzers[0].NewFindings)
	require.Equal(t, 5, res2.Analyzers[0].Deduped)
	require.Len(t, h.env.findingsByAsset(asset.ID), 5)
	items2, err := h.env.st.ListCaseItemsByRun(h.env.ctx, run2)
	require.NoError(t, err)
	require.Empty(t, items2)
	evs2, err := h.env.st.ListEvidenceByRun(h.env.ctx, run2)
	require.NoError(t, err)
	require.Empty(t, evs2)
	used2, err := h.env.st.GetCapCounter(h.env.ctx, h.env.engID, run2, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 1, used2)
}

func TestStaticRankingPatchTouchedFileHistory(t *testing.T) {
	h := newStaticHarness(t)
	asset := h.ingestFixture()
	_, err := h.env.st.DB().ExecContext(h.env.ctx,
		`UPDATE source_assets SET metadata_json=? WHERE id=?`,
		`{"patch_touched_files":["py/handlers.py"]}`, asset.ID)
	require.NoError(t, err)

	res, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: h.env.engID, RunID: "run-patch-rank", NodeID: "node-rank",
		SourceAssetID: asset.ID, Analyzer: "builtin", CreateHypotheses: false,
	})
	require.NoError(t, err)
	require.Equal(t, "ok", res.Status)
	require.Zero(t, res.HypothesesCreated)
	require.Len(t, res.Findings, 5)
	// Patch-touched weighting reorders reachable Python SQL/command first.
	require.Equal(t, "sql-injection", res.Findings[0].RuleID)
	require.Equal(t, "py/handlers.py", res.Findings[0].File)
	require.True(t, res.Findings[0].PatchTouched)
	require.InDelta(t, 0.70, res.Findings[0].Score, 0.0001)
	require.Equal(t, "command-injection", res.Findings[1].RuleID)
	require.Equal(t, "py/handlers.py", res.Findings[1].File)
	require.True(t, res.Findings[1].PatchTouched)
	require.InDelta(t, 0.65, res.Findings[1].Score, 0.0001)
	require.Equal(t, "go/main.go", res.Findings[2].File)
	require.False(t, res.Findings[2].PatchTouched)
	require.InDelta(t, 0.60, res.Findings[2].Score, 0.0001)
	// No hypotheses when explicitly disabled.
	items, err := h.env.st.ListCaseItemsByRun(h.env.ctx, "run-patch-rank")
	require.NoError(t, err)
	require.Empty(t, items)
}

type sarifFixtureSpec struct {
	Path        string
	Line        int
	Column      int
	RuleID      string
	Severity    string
	CWE         string
	Message     string
	Conf        string
	Fingerprint string
}

func buildFixtureSARIF(t *testing.T, specs ...sarifFixtureSpec) []byte {
	t.Helper()
	type jmsg struct {
		Text string `json:"text"`
	}
	type jrule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name,omitempty"`
		ShortDescription jmsg              `json:"shortDescription"`
		Properties       map[string]string `json:"properties,omitempty"`
	}
	type jregion struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn"`
	}
	type jartifact struct {
		URI string `json:"uri"`
	}
	type jphys struct {
		ArtifactLocation jartifact `json:"artifactLocation"`
		Region           jregion   `json:"region"`
	}
	type jlocation struct {
		PhysicalLocation jphys `json:"physicalLocation"`
	}
	type jresult struct {
		RuleID              string            `json:"ruleId"`
		Message             jmsg              `json:"message"`
		Level               string            `json:"level,omitempty"`
		Locations           []jlocation       `json:"locations"`
		Properties          map[string]string `json:"properties,omitempty"`
		PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	}
	rules := []jrule{}
	results := []jresult{}
	seenRule := map[string]bool{}
	for _, spec := range specs {
		if !seenRule[spec.RuleID] {
			seenRule[spec.RuleID] = true
			rules = append(rules, jrule{
				ID:               spec.RuleID,
				ShortDescription: jmsg{Text: spec.RuleID + " (" + spec.CWE + ")"},
				Properties:       map[string]string{"severity": spec.Severity, "cwe": spec.CWE},
			})
		}
		results = append(results, jresult{
			RuleID:  spec.RuleID,
			Message: jmsg{Text: spec.Message},
			Level:   "error",
			Locations: []jlocation{{PhysicalLocation: jphys{
				ArtifactLocation: jartifact{URI: spec.Path},
				Region:           jregion{StartLine: spec.Line, StartColumn: spec.Column},
			}}},
			Properties:          map[string]string{"confidence": spec.Conf, "cwe": spec.CWE, "sink_kind": "sql"},
			PartialFingerprints: map[string]string{"fixture/v1": spec.Fingerprint},
		})
	}
	doc := map[string]any{
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "fixture-analyzer", "rules": rules}},
			"results": results,
		}},
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return raw
}

func TestAnalyzerAdaptersExplicitAvailabilityAndSARIFSanitization(t *testing.T) {
	semgrepImage := staticImageRef("semgrep")
	codeqlImage := staticImageRef("codeql")

	buildAdapterSvc := func(t *testing.T, h *staticHarness, semgrepErr map[string]error) {
		t.Helper()
		t.Setenv("PWNIX_SEMGREP_IMAGE", semgrepImage)
		t.Setenv("PWNIX_CODEQL_IMAGE", codeqlImage)
		h.runner.probeFn = func(image string) error {
			if semgrepErr != nil {
				if err, ok := semgrepErr[image]; ok {
					return err
				}
			}
			return nil
		}
		avail := &ToolAvailability{Probe: h.runner.ProbeImage, Now: func() time.Time { return h.env.now }, CacheTTL: 30 * time.Second}
		h.avail = avail
		h.svc.Availability = avail
		h.svc.Analyzers = map[string]Analyzer{
			"semgrep": &SemgrepAdapter{
				Image: semgrepImage, Runner: h.runner, Availability: avail,
				Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor, Getenv: os.Getenv,
			},
			"codeql": &CodeQLAdapter{
				Image: codeqlImage, Runner: h.runner, Availability: avail,
				Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor, Getenv: os.Getenv,
				Language: "go", QuerySuite: "codeql/go-queries:codeql-suites/go-code-scanning.qls",
			},
		}
	}

	t.Run("unavailable semgrep is explicit status with event and no fake findings", func(t *testing.T) {
		h := newStaticHarness(t)
		buildAdapterSvc(t, h, map[string]error{semgrepImage: errors.New("probe failed password=ProbeSecret123")})
		asset := h.ingestFixture()
		runID := "run-semgrep-unavailable"
		res, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
			EngagementID: h.env.engID, RunID: runID, NodeID: "node-semgrep",
			SourceAssetID: asset.ID, Analyzer: "semgrep", CreateHypotheses: true,
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Equal(t, "unavailable", res.Status)
		require.Len(t, res.Analyzers, 1)
		require.Equal(t, "semgrep", res.Analyzers[0].Analyzer)
		require.Equal(t, "unavailable", res.Analyzers[0].Status)
		require.Empty(t, res.Analyzers[0].SARIFArtifactID)
		require.Empty(t, res.Findings)
		require.Zero(t, res.NewFindings)
		require.Zero(t, res.HypothesesCreated)
		require.Empty(t, h.runner.requests(), "unavailable tool must not run the sandbox")
		require.Empty(t, h.env.findingsByAsset(asset.ID))
		// Availability probe failure is an action-consumed attempt (caps before work).
		used, capErr := h.env.st.GetCapCounter(h.env.ctx, h.env.engID, runID, domain.CapMetricActions)
		require.NoError(t, capErr)
		require.Equal(t, 1, used)
		// research_tool_unavailable event contains IDs and masked labels only.
		unavail := h.env.eventsByKind("research_tool_unavailable", h.env.engID)
		require.NotEmpty(t, unavail)
		foundSemgrepEvent := false
		for _, ev := range unavail {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Equal(t, "semgrep", payload["tool"])
			require.NotContains(t, ev.PayloadJSON, "ProbeSecret123")
			require.NotContains(t, ev.PayloadJSON, "password=")
			if ev.RunID != nil && *ev.RunID == runID {
				foundSemgrepEvent = true
			}
		}
		require.True(t, foundSemgrepEvent)
		// Completed event records unavailable honestly.
		completed := h.env.eventsByKind("research_source_static_completed", h.env.engID)
		require.Len(t, completed, 1)
		var cp map[string]any
		require.NoError(t, json.Unmarshal([]byte(completed[0].PayloadJSON), &cp))
		require.Equal(t, "unavailable", cp["status"])
	})

	t.Run("Valid SARIF is sanitized redacted stored and grounded", func(t *testing.T) {
		h := newStaticHarness(t)
		buildAdapterSvc(t, h, nil)
		const exactSecret = "EXACTSECRET999"
		h.redactor.AddSecret(exactSecret)
		fixture := loadStaticFixtureMap(t)
		sqlLine := lineNumberContaining(fixture["go/main.go"], `db.Query(query)`)
		asset := h.ingestFixture()
		sarifDoc := buildFixtureSARIF(t, sarifFixtureSpec{
			Path: "go/main.go", Line: sqlLine, Column: 1,
			RuleID: "fixture/sql", Severity: "high", CWE: "CWE-89",
			Message: "<script>alert(1)</script><b>SQL</b> found password=SarifSecret123 and " + exactSecret,
			Conf:    "high", Fingerprint: "fixture-sql-1",
		})
		h.runner.runFn = func(req SandboxRunRequest) (SandboxRunResult, error) {
			return SandboxRunResult{ExitCode: 0, Stdout: sarifDoc}, nil
		}
		runID := "run-semgrep-ok"
		res, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
			EngagementID: h.env.engID, RunID: runID, NodeID: "node-semgrep-ok",
			SourceAssetID: asset.ID, Analyzer: "semgrep", CreateHypotheses: true,
		})
		require.NoError(t, err)
		require.Equal(t, "ok", res.Status)
		require.Len(t, res.Analyzers, 1)
		require.Equal(t, "ok", res.Analyzers[0].Status)
		require.NotEmpty(t, res.Analyzers[0].SARIFArtifactID)
		require.Len(t, res.Findings, 1)
		f := res.Findings[0]
		require.Equal(t, "fixture/sql", f.RuleID)
		require.Equal(t, "go/main.go", f.File)
		require.Equal(t, sqlLine, f.Line)
		require.Equal(t, "high", f.Severity)
		require.Equal(t, "high", f.Confidence)
		require.Equal(t, "CWE-89", f.CWE)
		require.Equal(t, "semgrep", f.Analyzer)
		require.Equal(t, sha256String(strings.TrimSpace(strings.Split(fixture["go/main.go"], "\n")[sqlLine-1])), f.SnippetHash)
		require.Len(t, f.Fingerprint, 64)
		require.True(t, f.Reachable)
		require.False(t, f.AuthRequired)
		require.Equal(t, res.Analyzers[0].SARIFArtifactID, f.EvidenceArtifactID)

		// Request shape: server-defined argv, network off, read-only staged source.
		reqs := h.runner.requests()
		require.Len(t, reqs, 1)
		req := reqs[0]
		require.Equal(t, "static", req.Kind)
		require.Equal(t, "none", req.NetworkMode)
		require.Equal(t, semgrepImage, req.ImageRef)
		require.Equal(t, []string{"semgrep", "scan", "--sarif", "--config", "/src/.pwnix/semgrep-rules.yml", "/src"}, req.Args)
		require.Equal(t, "semgrep", req.Labels["research.analyzer"])
		require.Equal(t, asset.ID, req.Labels["research.source_asset_id"])
		require.NotEmpty(t, req.SourceFiles)
		hasRules := false
		hasSource := false
		for _, sf := range req.SourceFiles {
			require.True(t, sf.ReadOnly, sf.Path)
			require.NotContains(t, string(sf.Content), exactSecret)
			if sf.Path == ".pwnix/semgrep-rules.yml" {
				hasRules = true
			}
			if sf.Path == "go/main.go" {
				hasSource = true
			}
		}
		require.True(t, hasRules)
		require.True(t, hasSource)
		require.Equal(t, []string{semgrepImage}, h.runner.probesCalled())

		// Stored SARIF artifact is untrusted, redacted, sanitized and parseable.
		raw, rec, err := h.env.arts.Read(h.env.ctx, res.Analyzers[0].SARIFArtifactID, MaxSARIFBytes+1024)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
		require.Equal(t, "application/sarif+json", rec.MediaType)
		rawText := string(raw)
		require.NotContains(t, rawText, "SarifSecret123")
		require.NotContains(t, rawText, exactSecret)
		require.NotContains(t, rawText, "alert(1)")
		require.NotContains(t, rawText, "<script")
		require.Contains(t, rawText, "[REDACTED]")
		parsed, err := ParseSARIF(raw, MaxSARIFBytes)
		require.NoError(t, err)
		require.Len(t, parsed.Runs[0].Results, 1)
		require.NotContains(t, parsed.Runs[0].Results[0].Message.Text, "<")
		require.NotContains(t, parsed.Runs[0].Results[0].Message.Text, exactSecret)
		// Source_findings provenance and hypotheses have no secrets/raw HTML.
		stored := h.env.findingsByAsset(asset.ID)
		require.Len(t, stored, 1)
		for _, sf := range stored {
			require.NotContains(t, sf.Title+sf.Description+sf.ProvenanceJSON, "SarifSecret123")
			require.NotContains(t, sf.Title+sf.Description+sf.ProvenanceJSON, exactSecret)
			require.NotContains(t, sf.Title+sf.Description, "<")
		}
		items, err := h.env.st.ListCaseItemsByRun(h.env.ctx, runID)
		require.NoError(t, err)
		require.Len(t, items, 1)
		require.NotContains(t, items[0].Title+items[0].ContentJSON+items[0].ArtifactRefsJSON, "SarifSecret123")
		require.NotContains(t, items[0].Title+items[0].ContentJSON+items[0].ArtifactRefsJSON, exactSecret)
		require.NotContains(t, items[0].Title, "<")
		var content map[string]any
		require.NoError(t, json.Unmarshal([]byte(items[0].ContentJSON), &content))
		require.Equal(t, res.Analyzers[0].SARIFArtifactID, content["evidence_artifact_id"])
		require.Equal(t, "go/main.go:"+fmt.Sprint(sqlLine), content["file_line"])
		evs, err := h.env.st.ListEvidenceByRun(h.env.ctx, runID)
		require.NoError(t, err)
		require.Len(t, evs, 1)
		require.Equal(t, domain.EvidenceTrustDerived, evs[0].Trust)
		require.Equal(t, res.Analyzers[0].SARIFArtifactID, evs[0].ArtifactID)
		require.NotContains(t, evs[0].Title+evs[0].ProvenanceJSON, "SarifSecret123")
		require.NotContains(t, evs[0].Title+evs[0].ProvenanceJSON, exactSecret)
		completed := h.env.eventsByKind("research_source_static_completed", h.env.engID)
		require.Len(t, completed, 1)
		require.NotContains(t, completed[0].PayloadJSON, "SarifSecret123")
		require.NotContains(t, completed[0].PayloadJSON, exactSecret)
		require.NotContains(t, completed[0].PayloadJSON, "<script")
	})

	t.Run("all returns per-analyzer statuses and never fakes unavailable ok", func(t *testing.T) {
		h := newStaticHarness(t)
		buildAdapterSvc(t, h, map[string]error{semgrepImage: errors.New("missing image")})
		asset := h.ingestFixture()
		fixture := loadStaticFixtureMap(t)
		pyCmdLine := lineNumberContaining(fixture["py/handlers.py"], `subprocess.run("echo " + arg`)
		codeqlSARIF := buildFixtureSARIF(t, sarifFixtureSpec{
			Path: "py/handlers.py", Line: pyCmdLine, Column: 1,
			RuleID: "codeql/command", Severity: "critical", CWE: "CWE-78",
			Message: "CodeQL command injection", Conf: "high", Fingerprint: "codeql-cmd-1",
		})
		h.runner.runFn = func(req SandboxRunRequest) (SandboxRunResult, error) {
			if req.Labels["research.analyzer"] == "codeql" {
				if len(req.Args) >= 3 && req.Args[2] == "create" {
					return SandboxRunResult{ExitCode: 0}, nil
				}
				if len(req.Args) >= 3 && req.Args[2] == "analyze" {
					return SandboxRunResult{ExitCode: 0, Stdout: codeqlSARIF}, nil
				}
			}
			return SandboxRunResult{}, errors.New("unexpected runner request")
		}
		runID := "run-all"
		res, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
			EngagementID: h.env.engID, RunID: runID, NodeID: "node-all",
			SourceAssetID: asset.ID, Analyzer: "all", CreateHypotheses: false,
		})
		require.NoError(t, err)
		require.Equal(t, "partial", res.Status)
		require.Len(t, res.Analyzers, 3)
		require.Equal(t, "builtin", res.Analyzers[0].Analyzer)
		require.Equal(t, "ok", res.Analyzers[0].Status)
		require.Equal(t, "semgrep", res.Analyzers[1].Analyzer)
		require.Equal(t, "unavailable", res.Analyzers[1].Status)
		require.Empty(t, res.Analyzers[1].SARIFArtifactID)
		require.Equal(t, "codeql", res.Analyzers[2].Analyzer)
		require.Equal(t, "ok", res.Analyzers[2].Status)
		require.NotEmpty(t, res.Analyzers[2].SARIFArtifactID)
		require.Len(t, res.Findings, 6)
		require.Equal(t, 6, res.NewFindings)
		require.Zero(t, res.HypothesesCreated)
		require.NotNil(t, findStaticFinding(res.Findings, "py/handlers.py", "command-injection", pyCmdLine))
		codeqlFinding := findStaticFinding(res.Findings, "py/handlers.py", "codeql/command", pyCmdLine)
		require.NotNil(t, codeqlFinding)
		require.Equal(t, "codeql", codeqlFinding.Analyzer)
		require.Equal(t, "critical", codeqlFinding.Severity)
		require.Equal(t, "high", codeqlFinding.Confidence)

		// CodeQL commands are fixed server-defined profiles; semgrep never ran.
		reqs := h.runner.requests()
		require.Len(t, reqs, 2)
		require.Equal(t, []string{"codeql", "database", "create", "/work/codeql-db", "--language=go", "--source-root=/src", "--overwrite"}, reqs[0].Args)
		require.Equal(t, []string{"codeql", "database", "analyze", "/work/codeql-db", "codeql/go-queries:codeql-suites/go-code-scanning.qls", "--format=sarif-latest", "--output=-"}, reqs[1].Args)
		for _, req := range reqs {
			require.Equal(t, "none", req.NetworkMode)
			require.Equal(t, "static", req.Kind)
			require.Equal(t, codeqlImage, req.ImageRef)
			require.Equal(t, "codeql", req.Labels["research.analyzer"])
		}
		// One actions cap for the whole scan, not one per analyzer.
		used, err := h.env.st.GetCapCounter(h.env.ctx, h.env.engID, runID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, used)
		// Semgrep unavailable event present; no hypothesis created.
		unavail := h.env.eventsByKind("research_tool_unavailable", h.env.engID)
		require.NotEmpty(t, unavail)
		items, err := h.env.st.ListCaseItemsByRun(h.env.ctx, runID)
		require.NoError(t, err)
		require.Empty(t, items)
	})

	t.Run("out-of-tree paths and out-of-range lines become analyzer error", func(t *testing.T) {
		cases := []struct {
			name string
			spec sarifFixtureSpec
		}{
			{"relative traversal", sarifFixtureSpec{Path: "../outside.go", Line: 1, Column: 1, RuleID: "fixture/t", Severity: "high", CWE: "CWE-89", Message: "x", Conf: "high", Fingerprint: "1"}},
			{"not indexed", sarifFixtureSpec{Path: "ghost/evil.go", Line: 1, Column: 1, RuleID: "fixture/t", Severity: "high", CWE: "CWE-89", Message: "x", Conf: "high", Fingerprint: "2"}},
			{"line over bounds", sarifFixtureSpec{Path: "go/main.go", Line: 9999, Column: 1, RuleID: "fixture/t", Severity: "high", CWE: "CWE-89", Message: "x", Conf: "high", Fingerprint: "3"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newStaticHarness(t)
				buildAdapterSvc(t, h, nil)
				asset := h.ingestFixture()
				doc := buildFixtureSARIF(t, tc.spec)
				h.runner.runFn = func(req SandboxRunRequest) (SandboxRunResult, error) {
					return SandboxRunResult{ExitCode: 0, Stdout: doc}, nil
				}
				res, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
					EngagementID: h.env.engID, RunID: "run-bad-sarif", NodeID: "node-bad",
					SourceAssetID: asset.ID, Analyzer: "semgrep", CreateHypotheses: true,
				})
				require.NoError(t, err)
				require.Equal(t, "error", res.Status)
				require.Len(t, res.Analyzers, 1)
				require.Equal(t, "error", res.Analyzers[0].Status)
				require.NotEmpty(t, res.Analyzers[0].Error)
				require.NotContains(t, res.Analyzers[0].Error, "outside.go")
				require.NotContains(t, res.Analyzers[0].Error, "ghost/evil.go")
				require.NotContains(t, res.Analyzers[0].Error, "<")
				require.Empty(t, res.Analyzers[0].SARIFArtifactID)
				require.Empty(t, res.Findings)
				require.Empty(t, h.env.findingsByAsset(asset.ID))
				items, err := h.env.st.ListCaseItemsByRun(h.env.ctx, "run-bad-sarif")
				require.NoError(t, err)
				require.Empty(t, items)
			})
		}
	})

	t.Run("agent-supplied ruleset and env image handling are fail closed", func(t *testing.T) {
		h := newStaticHarness(t)
		buildAdapterSvc(t, h, nil)
		asset := h.ingestFixture()
		semgrep := h.svc.Analyzers["semgrep"].(*SemgrepAdapter)
		codeql := h.svc.Analyzers["codeql"].(*CodeQLAdapter)
		_, err := semgrep.Analyze(h.env.ctx, AnalyzeRequest{
			EngagementID: h.env.engID, RunID: "run-inject", SourceAssetID: asset.ID,
			Ruleset: "--config=/tmp/evil;rm -rf /",
		})
		require.Error(t, err)
		_, err = codeql.Analyze(h.env.ctx, AnalyzeRequest{
			EngagementID: h.env.engID, RunID: "run-inject", SourceAssetID: asset.ID,
			Ruleset: "codeql/go-queries; curl evil.invalid",
		})
		require.Error(t, err)
		require.Empty(t, h.runner.requests(), "rejected rulesets must not reach the runner")

		// Missing image env is explicitly unavailable and records an event.
		t.Setenv("PWNIX_SEMGREP_IMAGE", "")
		unconfigured := &SemgrepAdapter{
			Runner: h.runner, Availability: h.avail,
			Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor, Getenv: os.Getenv,
		}
		err = unconfigured.Available(h.env.ctx)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Empty(t, h.runner.probesCalled())
		unavail, err := h.env.st.ListEventsByKindAndActor(h.env.ctx, "research_tool_unavailable", "research")
		require.NoError(t, err)
		require.NotEmpty(t, unavail)
		foundReason := false
		for _, ev := range unavail {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			if payload["tool"] == "semgrep" && payload["reason"] == "image_env_unset" {
				foundReason = true
			}
		}
		require.True(t, foundReason)
		// Missing runner fails closed as unavailable too.
		noRunner := &SemgrepAdapter{
			Image: semgrepImage, Availability: h.avail, Store: h.env.st,
			Artifacts: h.env.arts, Redactor: h.redactor, Getenv: os.Getenv,
		}
		require.ErrorIs(t, noRunner.Available(h.env.ctx), ErrToolUnavailable)
	})
}

func TestStaticServiceValidationCapsAndScope(t *testing.T) {
	h := newStaticHarness(t)
	asset := h.ingestFixture()

	// Invalid analyzer rejected before consuming caps.
	_, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: h.env.engID, RunID: "run-invalid", NodeID: "node-invalid",
		SourceAssetID: asset.ID, Analyzer: "not-a-real-analyzer",
	})
	require.Error(t, err)
	used, err := h.env.st.GetCapCounter(h.env.ctx, h.env.engID, "run-invalid", domain.CapMetricActions)
	require.NoError(t, err)
	require.Zero(t, used)

	// Unauthorized/missing engagement and out-of-scope asset fail before caps.
	_, err = h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: "missing-eng", RunID: "run-scope", SourceAssetID: asset.ID, Analyzer: "builtin",
	})
	require.ErrorIs(t, err, ErrEngagementNotAuthorized)
	_, err = h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: "other-engagement", RunID: "run-scope", SourceAssetID: asset.ID, Analyzer: "builtin",
	})
	require.Error(t, err)
	used, err = h.env.st.GetCapCounter(h.env.ctx, h.env.engID, "run-scope", domain.CapMetricActions)
	require.NoError(t, err)
	require.Zero(t, used)

	// Missing caps fails closed.
	savedCaps := h.svc.Caps
	h.svc.Caps = nil
	_, err = h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: h.env.engID, RunID: "run-nocaps", SourceAssetID: asset.ID, Analyzer: "builtin",
	})
	require.Error(t, err)
	h.svc.Caps = savedCaps
	// Missing builtin/adapter is explicit unavailable, not fake ok.
	savedBuiltin := h.svc.Builtin
	h.svc.Builtin = nil
	res, err := h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: h.env.engID, RunID: "run-nobuiltin", NodeID: "node-nb",
		SourceAssetID: asset.ID, Analyzer: "builtin",
	})
	require.NoError(t, err)
	require.Equal(t, "unavailable", res.Status)
	require.Empty(t, res.Findings)
	h.svc.Builtin = savedBuiltin
	require.NoError(t, h.env.st.UpsertEngagementPolicy(h.env.ctx, domain.EngagementPolicy{
		EngagementID: h.env.engID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON:     `{"max_actions":1}`,
		UpdatedAt:    h.env.now,
	}))
	require.NoError(t, h.caps.Consume(h.env.ctx, h.env.engID, "run-cap", "node-pre", domain.CapMetricActions, 1))
	artifactCountBefore := h.env.artifactRows()
	res, err = h.svc.RunStaticScan(h.env.ctx, StaticRequest{
		EngagementID: h.env.engID, RunID: "run-cap", NodeID: "node-cap",
		SourceAssetID: asset.ID, Analyzer: "builtin", CreateHypotheses: true,
	})
	require.Nil(t, res)
	require.ErrorIs(t, err, ErrCapReached)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	require.Equal(t, artifactCountBefore, h.env.artifactRows())
	require.Empty(t, h.env.findingsByAsset(asset.ID))
	capEvents := h.env.eventsByKind("cap_reached", h.env.engID)
	require.NotEmpty(t, capEvents)
}
