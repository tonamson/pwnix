package researchtools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/research"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	toolSentinelPassword = "ToolSentinelPass123!"
	toolSentinelAWS      = "AKIAIOSFODNN7EXAMPLE"
	toolSentinelJWT      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlbnRpbmVsIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)

type toolsFixtureCloner struct {
	files []research.CloneFile
}

func (c *toolsFixtureCloner) Clone(_ context.Context, _ research.CloneRequest) (research.CloneResult, error) {
	return research.CloneResult{RefCommit: "0123456789abcdef0123456789abcdef01234567", Files: c.files}, nil
}

type toolsEnv struct {
	t        *testing.T
	ctx      context.Context
	root     string
	st       *store.Store
	arts     *artifacts.Store
	query    *research.QueryService
	exec     *Default
	ingest   *research.IngestService
	engID    string
	otherEng string
	assetID  string
	now      time.Time
}

func newToolsEnv(t *testing.T) *toolsEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(root, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	engID := "eng-u5-tools"
	for _, id := range []string{engID, "eng-u5-tools-other"} {
		require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
			ID: id, Name: id, Client: "lab", AuthorizedBy: "operator",
			Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
			Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
			CreatedAt: now, UpdatedAt: now,
		}))
	}
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(root, "artifacts"), Now: func() time.Time { return now }}
	allow, err := research.ParseRepoAllowlist([]string{"github.com/acme"})
	require.NoError(t, err)
	ing := &research.IngestService{
		Store: st, Artifacts: arts, Redactor: vault.NewRedactor(),
		Allowlist: allow, Limits: research.DefaultLimits(),
		UploadTmpDir: filepath.Join(root, "tmp", "research-uploads"),
		Now:          func() time.Time { return now },
	}
	files, err := readFixtureFiles(filepath.Join("..", "research", "testdata", "src-fixture"))
	require.NoError(t, err)
	ing.Cloner = &toolsFixtureCloner{files: files}
	asset, err := ing.IngestRepo(ctx, research.RepoRequest{
		EngagementID: engID, URL: "https://github.com/acme/src-fixture", Ref: "main",
		License: "MIT", AuthorizationNote: "operator lab fixture",
	})
	require.NoError(t, err)
	idx := &research.IndexService{Store: st, Artifacts: arts, Now: func() time.Time { return now }}
	stats, err := idx.IndexSource(ctx, asset.ID)
	require.NoError(t, err)
	require.Greater(t, stats.Symbols, 0)
	query := &research.QueryService{Store: st, Artifacts: arts, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
	exec := &Default{
		Store: st, Query: query, Redactor: vault.NewRedactor(),
		MaxOutputBytes: MaxOutputBytes, Now: func() time.Time { return now },
	}
	return &toolsEnv{
		t: t, ctx: ctx, root: root, st: st, arts: arts, query: query, exec: exec,
		ingest: ing, engID: engID, otherEng: "eng-u5-tools-other", assetID: asset.ID, now: now,
	}
}

func readFixtureFiles(root string) ([]research.CloneFile, error) {
	out := []research.CloneFile{}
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
		out = append(out, research.CloneFile{Path: filepath.ToSlash(rel), Content: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (e *toolsEnv) extraAsset(extra research.CloneFile) *domain.SourceAsset {
	e.t.Helper()
	base, err := readFixtureFiles(filepath.Join("..", "research", "testdata", "src-fixture"))
	require.NoError(e.t, err)
	e.ingest.Cloner = &toolsFixtureCloner{files: append(base, extra)}
	asset, err := e.ingest.IngestRepo(e.ctx, research.RepoRequest{
		EngagementID: e.engID, URL: "https://github.com/acme/extra-fixture",
		License: "MIT", AuthorizationNote: "operator lab fixture",
	})
	require.NoError(e.t, err)
	idx := &research.IndexService{Store: e.st, Artifacts: e.arts, Now: func() time.Time { return e.now }}
	_, err = idx.IndexSource(e.ctx, asset.ID)
	require.NoError(e.t, err)
	return asset
}

func (e *toolsEnv) call(tool, role string, args any) (Result, error) {
	return e.callWith(e.exec, tool, e.engID, role, args)
}

func (e *toolsEnv) callWith(exec *Default, tool, engagementID, role string, args any) (Result, error) {
	e.t.Helper()
	raw, err := json.Marshal(args)
	require.NoError(e.t, err)
	return exec.Execute(e.ctx, Request{
		ToolName: tool, EngagementID: engagementID, RunID: "run-1", NodeID: "node-1",
		Role: role, Args: raw,
	})
}

type toolEnvelope struct {
	Trust     string          `json:"trust"`
	Truncated bool            `json:"truncated"`
	Data      json.RawMessage `json:"data"`
}

func decodeToolEnvelope(t *testing.T, output string, maxBytes int) toolEnvelope {
	t.Helper()
	require.LessOrEqual(t, len(output), maxBytes)
	require.True(t, json.Valid([]byte(output)), "output must be valid JSON: %q", output)
	var env toolEnvelope
	require.NoError(t, json.Unmarshal([]byte(output), &env))
	require.Equal(t, "untrusted", env.Trust)
	require.True(t, len(env.Data) > 0)
	return env
}

func TestSourceToolSpecsAndValidation(t *testing.T) {
	allSpecs := AllSpecs()
	require.Len(t, allSpecs, 26)
	specs := make([]Spec, 0, 9)
	for _, spec := range allSpecs {
		if strings.HasPrefix(spec.Name, "source_") {
			specs = append(specs, spec)
		}
	}
	require.Len(t, specs, 9)
	names := make([]string, 0, len(specs))
	wantNames := []string{
		"source_callgraph", "source_diff", "source_patch_variant", "source_read",
		"source_routes", "source_sbom", "source_search", "source_secret_scan", "source_symbol",
	}
	for _, spec := range specs {
		names = append(names, spec.Name)
		require.Equal(t, "research", spec.Pack)
		require.Equal(t, "internal", spec.Class)
		require.Equal(t, "low", spec.Risk)
		require.Equal(t, "local", spec.NetworkMode)
		require.Equal(t, "source_query", spec.ActionClass)
		require.Equal(t, "recon", spec.ApprovalClass)
		require.False(t, spec.RequiresApproval)
		require.Equal(t, []string{"code_analyst", "vuln_researcher", "exploit_dev"}, spec.AllowedRoles)
		require.True(t, json.Valid(spec.InputSchema))
		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.InputSchema, &schema))
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
		if spec.Name == ToolSourcePatchVariant {
			require.NotEmpty(t, schema["anyOf"], "patch variant requires at least one selector via anyOf")
		} else {
			require.NotEmpty(t, schema["required"])
		}
		got, ok := Get(spec.Name)
		require.True(t, ok)
		require.Equal(t, spec.Name, got.Name)
		require.True(t, IsTool(spec.Name))
		require.True(t, spec.AllowsRole("code_analyst"))
		require.True(t, spec.AllowsRole("vuln_researcher"))
		require.True(t, spec.AllowsRole("exploit_dev"))
		require.False(t, spec.AllowsRole("supervisor"))
	}
	require.Equal(t, wantNames, names)
	_, ok := Get("source_unknown")
	require.False(t, ok)
	require.False(t, IsTool("nope"))

	// Valid minimal args canonicalize deterministically.
	valid := map[string]json.RawMessage{
		"source_search":              json.RawMessage(`{"asset_id":"asset-1","query":"strcpy","limit":5}`),
		"source_read":                json.RawMessage(`{"asset_id":"asset-1","path":"go/main.go"}`),
		"source_symbol":              json.RawMessage(`{"asset_id":"asset-1","name":"GetUser"}`),
		"source_callgraph":           json.RawMessage(`{"asset_id":"asset-1","symbol":"GetUser","depth":2}`),
		"source_routes":              json.RawMessage(`{"asset_id":"asset-1"}`),
		"source_sbom":                json.RawMessage(`{"asset_id":"asset-1"}`),
		"source_secret_scan":         json.RawMessage(`{"asset_id":"asset-1"}`),
		"source_diff":                json.RawMessage(`{"from_source_id":"asset-1","to_source_id":"asset-2","path":"go/main.go"}`),
		"source_patch_variant":       json.RawMessage(`{"patch_id":"patch-1","source_asset_ids":["asset-1"]}`),
		"research_experiment_record": json.RawMessage(`{"status":"completed","summary":"bounded result"}`),
		"research_experiment_status": json.RawMessage(`{}`),
		"research_harness_write":     json.RawMessage(`{"name":"harness/fuzz.go","content":"package p\nfunc F() {}\n"}`),
		"research_verification_read": json.RawMessage(`{}`),
		"research_report_read":       json.RawMessage(`{}`),
		"research_case_read":         json.RawMessage(`{}`),
	}
	cveOnly, err := ValidateArgs("source_patch_variant", json.RawMessage(`{"cve_id":"CVE-2024-9001"}`))
	require.NoError(t, err)
	require.Equal(t, `{"cve_id":"CVE-2024-9001"}`, string(cveOnly))
	for name, raw := range valid {
		canon, err := ValidateArgs(name, raw)
		require.NoError(t, err, name)
		again, err := ValidateArgs(name, canon)
		require.NoError(t, err, name)
		require.Equal(t, string(canon), string(again), name)
		redacted, err := SanitizeArgsForExecution(name, canon, vault.NewRedactor())
		require.NoError(t, err, name)
		require.Equal(t, string(canon), string(redacted), name)
	}

	badArgs := []struct {
		name string
		raw  string
	}{
		{"source_search", `{}`},
		{"source_search", `{"asset_id":"a","query":"q","extra":1}`},
		{"source_search", `{"asset_id":"a","query":""}`},
		{"source_search", `{"asset_id":"a","query":"` + strings.Repeat("q", 257) + `"}`},
		{"source_search", `{"asset_id":"a","query":"q","limit":0}`},
		{"source_search", `{"asset_id":"a","query":"q","limit":21}`},
		{"source_search", `{"asset_id":"a","query":"q","limit":1.5}`},
		{"source_search", `[]`},
		{"source_search", `{"asset_id":"a","query":"q"} trailing`},
		{"source_read", `{"asset_id":"a","path":"../secret"}`},
		{"source_read", `{"asset_id":"a","path":"/etc/passwd"}`},
		{"source_read", `{"asset_id":"a","path":""}`},
		{"source_symbol", `{"asset_id":"a"}`},
		{"source_callgraph", `{"asset_id":"a","symbol":"s","depth":0}`},
		{"source_callgraph", `{"asset_id":"a","symbol":"s","depth":3}`},
		{"source_routes", `{"asset_id":"a","path":"x"}`},
		{"source_sbom", `{"asset_id":""}`},
		{"source_secret_scan", `{"asset_id":"` + strings.Repeat("a", 129) + `"}`},
		{"source_diff", `{"from_source_id":"a","to_source_id":"b","path":"../escape"}`},
		{"source_diff", `{"from_source_id":"a","to_source_id":"b","path":"/etc/passwd"}`},
		{"source_diff", `{"from_source_id":"a","to_source_id":"b","path":"a\b"}`},
		{"source_diff", `{"from_source_id":"a","to_source_id":"b","path":"x","extra":1}`},
		{"source_diff", `{"from_source_id":"","to_source_id":"b","path":"x"}`},
		{"source_diff", `{"from_source_id":"a","to_source_id":"b"}`},
		{"source_patch_variant", `{}`},
		{"source_patch_variant", `{"patch_id":"p","cve_id":"CVE-2024-9001"}`},
		{"source_patch_variant", `{"patch_id":""}`},
		{"source_patch_variant", `{"cve_id":"not-a-cve"}`},
		{"source_patch_variant", `{"patch_id":"p","extra":1}`},
		{"source_patch_variant", `{"patch_id":"p","source_asset_ids":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u"]}`},
		{"source_patch_variant", `{"patch_id":"p","source_asset_ids":[1]}`},
		{"source_patch_variant", `{"patch_id":"p\u0001"}`},
		{"unknown_tool", `{}`},
	}
	for _, tc := range badArgs {
		_, err := ValidateArgs(tc.name, json.RawMessage(tc.raw))
		require.Error(t, err, "%s %s", tc.name, tc.raw)
	}

	// Sanitization removes secret-shaped values from canonical args.
	raw := json.RawMessage(`{"asset_id":"asset-1","query":"password = \"` + toolSentinelPassword + `\"","limit":5}`)
	canon, err := ValidateArgs("source_search", raw)
	require.NoError(t, err)
	sanitized, err := SanitizeArgsForExecution("source_search", canon, vault.NewRedactor())
	require.NoError(t, err)
	require.NotContains(t, string(sanitized), toolSentinelPassword)
	require.Contains(t, string(sanitized), "[REDACTED]")
	sanitizedNil, err := SanitizeArgsForExecution("source_search", canon, nil)
	require.NoError(t, err)
	require.NotContains(t, string(sanitizedNil), toolSentinelPassword)
	_, err = SanitizeArgsForExecution("unknown_tool", canon, nil)
	require.Error(t, err)

	// Role allowlist (additive: H3 additional research tools follow the same
	// exact role matrix; source_* roles remain unchanged).
	wantByRole := map[string][]string{
		"recon": {"research_oast_session", "research_oast_interactions"},
		"code_analyst": append(append([]string(nil), wantNames...),
			"research_source_build", "research_static_scan", "research_patch_search", "research_variant_analyze"),
		"vuln_researcher": {
			"research_experiment_record", "research_experiment_status", "source_callgraph", "source_diff",
			"source_patch_variant", "source_read", "source_routes", "source_sbom", "source_search",
			"source_secret_scan", "source_symbol",
			"research_source_build", "research_static_scan", "research_patch_search", "research_variant_analyze",
			"research_fuzz_run", "research_crash_triage", "research_experiment_run",
			"research_oast_session", "research_oast_interactions", "research_candidate_report",
		},
		"exploit_dev": {
			"research_harness_write", "source_callgraph", "source_diff", "source_patch_variant",
			"source_read", "source_routes", "source_sbom", "source_search", "source_secret_scan", "source_symbol",
			"research_source_build", "research_static_scan", "research_patch_search", "research_variant_analyze",
			"research_fuzz_run", "research_crash_triage", "research_experiment_run",
			"research_oast_session", "research_oast_interactions",
		},
		"poc_verifier": {
			"research_report_read", "research_verification_read",
			"research_crash_triage", "research_verify_submit", "research_candidate_report",
		},
		"reporter": {"research_case_read", "research_report_read", "research_candidate_report"},
	}
	for role, want := range wantByRole {
		specs := ToolSpecsForRole(role)
		gotNames := make([]string, 0, len(specs))
		for _, s := range specs {
			gotNames = append(gotNames, s.Name)
			require.True(t, json.Valid(s.InputSchema))
		}
		require.ElementsMatch(t, want, gotNames, role)
	}
	for _, role := range []string{"supervisor", "planner", "curator", "", "unknown"} {
		require.Empty(t, ToolSpecsForRole(role), role)
	}
}

func TestSourceQueryToolsBoundsAndAllowlist(t *testing.T) {
	env := newToolsEnv(t)

	// IsInternalTool and unknown tool denial.
	for _, name := range []string{
		"source_search", "source_read", "source_symbol", "source_callgraph",
		"source_routes", "source_sbom", "source_secret_scan", "source_diff", "source_patch_variant",
	} {
		require.True(t, env.exec.IsInternalTool(name), name)
	}
	require.False(t, env.exec.IsInternalTool("unknown_tool"))
	_, err := env.call("unknown_tool", "code_analyst", map[string]any{"asset_id": env.assetID})
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrUnknownTool))

	// Role enforcement in Default.Execute (engine also filters via ToolSpecsForRole).
	for _, role := range []string{"supervisor", "planner", "reporter", "curator", "poc_verifier"} {
		_, err := env.call("source_routes", role, map[string]any{"asset_id": env.assetID})
		require.Error(t, err, role)
		require.True(t, errors.Is(err, ErrRoleDenied), role)
	}
	res, err := env.call("source_routes", "code_analyst", map[string]any{"asset_id": env.assetID})
	require.NoError(t, err)
	decodeToolEnvelope(t, res.Output, MaxOutputBytes)

	// Engagement scope must match asset engagement; unknown asset denied.
	for _, tc := range []struct {
		name         string
		engagementID string
		assetID      string
	}{
		{"wrong-engagement", env.otherEng, env.assetID},
		{"empty-engagement", "", env.assetID},
		{"missing-asset", env.engID, "missing-asset"},
		{"other-engagement-asset", env.engID, "asset-other-eng"},
	} {
		if tc.assetID == "asset-other-eng" {
			require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
				ID: "asset-other-eng", EngagementID: env.otherEng,
				Kind: domain.SourceKindArchive, Status: domain.SourceStatusUploaded,
			}))
		}
		_, err := env.callWith(env.exec, "source_routes", tc.engagementID, "code_analyst", map[string]any{"asset_id": tc.assetID})
		require.Error(t, err, tc.name)
		require.True(t, errors.Is(err, ErrScopeDenied), tc.name)
	}

	// source_search: FTS hits with bounded snippet; operator injection sanitized.
	res, err = env.call("source_search", "vuln_researcher", map[string]any{"asset_id": env.assetID, "query": "strcpy", "limit": 3})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var searchData struct {
		Hits []domain.SourceSearchHit `json:"hits"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &searchData))
	require.NotEmpty(t, searchData.Hits)
	require.Contains(t, searchData.Hits[0].Snippet, "strcpy")
	require.LessOrEqual(t, len([]rune(searchData.Hits[0].Snippet)), 240)
	for _, query := range []string{`strcpy" OR "1"="1`, `strcpy OR DROP TABLE`, `***`, `(((`} {
		res, err := env.call("source_search", "code_analyst", map[string]any{"asset_id": env.assetID, "query": query, "limit": 5})
		require.NoError(t, err, query)
		decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	}

	// source_read: valid path content, unknown/traversal denied.
	res, err = env.call("source_read", "exploit_dev", map[string]any{"asset_id": env.assetID, "path": "c/copy.c"})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var readData struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &readData))
	require.Equal(t, "c/copy.c", readData.Path)
	require.Contains(t, readData.Content, "strcpy")
	for _, badPath := range []string{"missing.c", "../escape", "/etc/passwd", `a\b`} {
		_, err := env.call("source_read", "code_analyst", map[string]any{"asset_id": env.assetID, "path": badPath})
		require.Error(t, err, badPath)
	}

	// source_symbol.
	res, err = env.call("source_symbol", "code_analyst", map[string]any{"asset_id": env.assetID, "name": "GetUser"})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var symData struct {
		Symbols []research.SymbolView `json:"symbols"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &symData))
	require.NotEmpty(t, symData.Symbols)
	found := false
	for _, sym := range symData.Symbols {
		if sym.Name == "GetUser" && sym.Path == "go/main.go" && sym.Kind == "function" {
			found = true
		}
	}
	require.True(t, found)

	// source_callgraph: depth schema bounds and node cap.
	_, err = env.call("source_callgraph", "code_analyst", map[string]any{"asset_id": env.assetID, "symbol": "GetUser", "depth": 3})
	require.Error(t, err)
	res, err = env.call("source_callgraph", "vuln_researcher", map[string]any{"asset_id": env.assetID, "symbol": "GetUser", "depth": 2})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var cgData research.CallgraphResult
	require.NoError(t, json.Unmarshal(envl.Data, &cgData))
	require.LessOrEqual(t, len(cgData.Nodes), 100)
	require.NotEmpty(t, cgData.Nodes)
	require.NotEmpty(t, cgData.Edges)

	// source_routes.
	res, err = env.call("source_routes", "code_analyst", map[string]any{"asset_id": env.assetID})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var routesData struct {
		Routes []research.RouteView `json:"routes"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &routesData))
	var goRoute *research.RouteView
	for i := range routesData.Routes {
		r := &routesData.Routes[i]
		if r.Method == "GET" && r.Path == "/users" {
			goRoute = r
		}
	}
	require.NotNil(t, goRoute)
	require.Equal(t, "GetUser", goRoute.Handler)
	require.True(t, goRoute.AuthRequired)
	require.Contains(t, goRoute.MetadataJSON, `"heuristic":true`)

	// source_sbom.
	res, err = env.call("source_sbom", "code_analyst", map[string]any{"asset_id": env.assetID})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var sbomData struct {
		Dependencies []domain.SourceDep `json:"dependencies"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &sbomData))
	require.NotEmpty(t, sbomData.Dependencies)
	foundGin := false
	for _, dep := range sbomData.Dependencies {
		require.Equal(t, "[]", dep.AdvisoryRefsJSON)
		if dep.Ecosystem == "go" && dep.Name == "github.com/gin-gonic/gin" {
			foundGin = true
		}
	}
	require.True(t, foundGin)

	// Secret asset: source_secret_scan returns masked findings only; no secret
	// appears in any tool output.
	secretContent := strings.Join([]string{
		"package app",
		`var password = "` + toolSentinelPassword + `"`,
		`const aws = "` + toolSentinelAWS + `"`,
		`const jwt = "` + toolSentinelJWT + `"`,
	}, "\n") + "\n"
	secretAsset := env.extraAsset(research.CloneFile{Path: "go/secrets.go", Content: []byte(secretContent)})
	sentinels := []string{toolSentinelPassword, toolSentinelAWS, toolSentinelJWT}
	checkNoSecrets := func(out string) {
		for _, sentinel := range sentinels {
			require.NotContains(t, out, sentinel)
		}
	}
	res, err = env.call("source_secret_scan", "vuln_researcher", map[string]any{"asset_id": secretAsset.ID})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	checkNoSecrets(res.Output)
	var secretData struct {
		Findings []research.MaskedSecretFinding `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &secretData))
	require.NotEmpty(t, secretData.Findings)
	for _, f := range secretData.Findings {
		require.Equal(t, "go/secrets.go", f.Path)
		require.Len(t, f.SnippetHash, 64)
		require.NotEmpty(t, f.MaskedPreview)
		visible := strings.ReplaceAll(strings.ReplaceAll(f.MaskedPreview, "*", ""), "…", "")
		require.LessOrEqual(t, len([]rune(visible)), 6)
	}
	res, err = env.call("source_read", "exploit_dev", map[string]any{"asset_id": secretAsset.ID, "path": "go/secrets.go"})
	require.NoError(t, err)
	decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	checkNoSecrets(res.Output)
	res, err = env.call("source_search", "exploit_dev", map[string]any{"asset_id": secretAsset.ID, "query": toolSentinelPassword})
	require.NoError(t, err)
	decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	checkNoSecrets(res.Output)

	// Output cap: small MaxOutputBytes keeps valid JSON envelope with trust
	// untrusted and bounded content.
	capped := *env.exec
	capped.MaxOutputBytes = 256
	res, err = env.callWith(&capped, "source_read", env.engID, "code_analyst", map[string]any{"asset_id": env.assetID, "path": "go/main.go"})
	require.NoError(t, err)
	decodeToolEnvelope(t, res.Output, 256)
	for _, tool := range []string{"source_symbol", "source_routes", "source_sbom", "source_search", "source_callgraph", "source_secret_scan"} {
		var args map[string]any
		switch tool {
		case "source_symbol":
			args = map[string]any{"asset_id": env.assetID, "name": "GetUser"}
		case "source_search":
			args = map[string]any{"asset_id": env.assetID, "query": "func", "limit": 20}
		case "source_callgraph":
			args = map[string]any{"asset_id": env.assetID, "symbol": "GetUser", "depth": 2}
		default:
			args = map[string]any{"asset_id": env.assetID}
		}
		res, err := env.callWith(&capped, tool, env.engID, "code_analyst", args)
		require.NoError(t, err, tool)
		decodeToolEnvelope(t, res.Output, 256)
	}

	// Patches/Variant are nil-safe in Task 3 and misconfigured executors fail closed.
	require.Nil(t, env.exec.Patches)
	require.Nil(t, env.exec.Variant)
	broken := &Default{Store: env.st}
	raw, err := json.Marshal(map[string]any{"asset_id": env.assetID})
	require.NoError(t, err)
	_, err = broken.Execute(env.ctx, Request{ToolName: "source_routes", EngagementID: env.engID, Role: "code_analyst", Args: raw})
	require.Error(t, err)
}

func TestSourceCallgraphToolLargeGraphCap(t *testing.T) {
	env := newToolsEnv(t)
	assetID := "asset-tool-graph"
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: assetID, EngagementID: env.engID, Kind: domain.SourceKindArchive,
		URI: "archive:graph.zip", License: "MIT", AuthorizationNote: "fixture", Status: domain.SourceStatusUploaded,
	}))
	file := domain.SourceFile{ID: "tool-graph-file", SourceAssetID: assetID, Path: "graph.go", Language: "go", SHA256: sha256HexStr("graph"), Size: 5, Content: "graph"}
	symbols := make([]domain.SourceSymbol, 0, 140)
	edges := make([]domain.SourceEdge, 0, 139)
	for i := 0; i < 140; i++ {
		id := "tool-sym-" + pad3(i)
		symbols = append(symbols, domain.SourceSymbol{
			ID: id, SourceAssetID: assetID, SourceFileID: file.ID, Name: "Fn" + pad3(i),
			Kind: "function", Language: "go", Line: i + 1, Col: 1,
		})
		if i > 0 {
			edges = append(edges, domain.SourceEdge{
				ID: "tool-edge-" + pad3(i), SourceAssetID: assetID,
				FromSymbolID: "tool-sym-000", ToSymbolID: id,
				Kind: "call", FileID: file.ID, Confidence: "heuristic", Line: i + 1,
			})
		}
	}
	require.NoError(t, env.st.ReplaceSourceIndex(env.ctx, assetID, []domain.SourceFile{file}, symbols, edges, nil, nil, nil))
	res, err := env.call("source_callgraph", "code_analyst", map[string]any{"asset_id": assetID, "symbol": "Fn000", "depth": 2})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var data research.CallgraphResult
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.Len(t, data.Nodes, 100)
	require.True(t, data.Truncated)
}

func pad3(n int) string {
	return string([]byte{byte('0' + (n/100)%10), byte('0' + (n/10)%10), byte('0' + n%10)})
}

func sha256HexStr(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestSourceDiffAndPatchVariantToolValidationAndScope(t *testing.T) {
	env := newToolsEnv(t)
	clock := func() time.Time { return env.now }
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON:     `{"max_actions":100}`,
		UpdatedAt:    env.now,
	}))
	patches := &research.PatchService{Store: env.st, Artifacts: env.arts, Redactor: vault.NewRedactor(), Now: clock}
	caps := &research.Caps{
		Tracker: &policy.CapTracker{Store: env.st, Now: clock},
		Store:   env.st,
		Now:     clock,
	}
	variants := &research.VariantService{
		Store: env.st, Source: env.query, Patches: patches, Caps: caps, Now: clock,
	}
	env.exec.Patches = patches
	env.exec.Variant = variants
	diff, err := os.ReadFile(filepath.Join("..", "research", "testdata", "variant-fixture", "patch.diff"))
	require.NoError(t, err)
	patch, err := patches.ImportPatch(env.ctx, research.PatchImport{
		CVEID: "CVE-2024-9001", Source: "advisory-fixture",
		Title: "Fix unsafe strcpy in copy_name", License: "MIT",
		ProvenanceJSON: `{"source":"fixture"}`, Diff: diff,
	})
	require.NoError(t, err)

	// Schema rejects extra fields, ambiguous selectors and oversized asset lists.
	for _, tc := range []struct {
		tool string
		raw  string
	}{
		{"source_diff", `{"from_source_id":"a","to_source_id":"b","path":"x","extra":1}`},
		{"source_diff", `{"from_source_id":"a","to_source_id":"b","path":"../x"}`},
		{"source_patch_variant", `{"patch_id":"p","cve_id":"CVE-2024-9001"}`},
		{"source_patch_variant", `{}`},
		{"source_patch_variant", `{"patch_id":"p","extra":true}`},
		{"source_patch_variant", `{"patch_id":"p","source_asset_ids":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u"]}`},
	} {
		_, err := ValidateArgs(tc.tool, json.RawMessage(tc.raw))
		require.Error(t, err, "%s %s", tc.tool, tc.raw)
	}

	// Role denial for both new tools.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"source_patch_variant", map[string]any{"patch_id": patch.ID}},
		{"source_diff", map[string]any{"from_source_id": env.assetID, "to_source_id": env.assetID, "path": "go/main.go"}},
	} {
		_, err := env.call(tc.tool, "supervisor", tc.args)
		require.ErrorIs(t, err, ErrRoleDenied, tc.tool)
		_, err = env.call(tc.tool, "poc_verifier", tc.args)
		require.ErrorIs(t, err, ErrRoleDenied, tc.tool)
	}

	// Engagement scope denial for explicit source assets and diff sources.
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: "asset-other-eng-tool", EngagementID: env.otherEng,
		Kind: domain.SourceKindArchive, Status: domain.SourceStatusUploaded,
	}))
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"other engagement asset", map[string]any{"patch_id": patch.ID, "source_asset_ids": []string{"asset-other-eng-tool"}}},
		{"missing asset", map[string]any{"patch_id": patch.ID, "source_asset_ids": []string{"asset-missing"}}},
	} {
		_, err := env.call("source_patch_variant", "code_analyst", tc.args)
		require.ErrorIs(t, err, ErrScopeDenied, tc.name)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"from other engagement", map[string]any{"from_source_id": "asset-other-eng-tool", "to_source_id": env.assetID, "path": "go/main.go"}},
		{"to other engagement", map[string]any{"from_source_id": env.assetID, "to_source_id": "asset-other-eng-tool", "path": "go/main.go"}},
		{"missing source", map[string]any{"from_source_id": "missing-asset", "to_source_id": env.assetID, "path": "go/main.go"}},
	} {
		_, err := env.call("source_diff", "code_analyst", tc.args)
		require.ErrorIs(t, err, ErrScopeDenied, tc.name)
	}

	// Execute also rejects extra fields/ambiguous selectors (defense in depth).
	_, err = env.call("source_patch_variant", "code_analyst", map[string]any{"patch_id": patch.ID, "cve_id": "CVE-2024-9001"})
	require.Error(t, err)
	_, err = env.call("source_diff", "code_analyst", map[string]any{
		"from_source_id": env.assetID, "to_source_id": env.assetID, "path": "go/main.go", "extra": 1,
	})
	require.Error(t, err)

	// Configured executor succeeds with patch_id and cve_id selectors.
	for _, args := range []map[string]any{
		{"patch_id": patch.ID},
		{"cve_id": "CVE-2024-9001", "source_asset_ids": []string{env.assetID}},
	} {
		res, err := env.call("source_patch_variant", "vuln_researcher", args)
		require.NoError(t, err)
		envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
		var vr research.VariantResult
		require.NoError(t, json.Unmarshal(envl.Data, &vr))
		require.Equal(t, patch.ID, vr.PatchID)
		require.Equal(t, "CVE-2024-9001", vr.CVEID)
		require.NotEmpty(t, vr.Hits)
		foundHigh := false
		for _, hit := range vr.Hits {
			if hit.SourceAssetID == env.assetID && hit.FilePath == "c/copy.c" && hit.Confidence == "high" {
				foundHigh = true
			}
		}
		require.True(t, foundHigh)
	}

	// source_patch_variant fails closed when Variant service is not configured.
	unconfigured := *env.exec
	unconfigured.Variant = nil
	raw, err := json.Marshal(map[string]any{"patch_id": patch.ID})
	require.NoError(t, err)
	_, err = unconfigured.Execute(env.ctx, Request{
		ToolName: "source_patch_variant", EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Role: "code_analyst", Args: raw,
	})
	require.Error(t, err)

	// source_diff returns a bounded untrusted diff with secrets redacted.
	extra := env.extraAsset(research.CloneFile{
		Path:    "go/secret.go",
		Content: []byte("package app\n\nvar password = \"ToolDiffSecret123!\"\n"),
	})
	res, err := env.call("source_diff", "code_analyst", map[string]any{
		"from_source_id": env.assetID, "to_source_id": extra.ID, "path": "go/secret.go",
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var dr research.DiffResult
	require.NoError(t, json.Unmarshal(envl.Data, &dr))
	require.Equal(t, env.assetID, dr.FromSourceID)
	require.Equal(t, extra.ID, dr.ToSourceID)
	require.Equal(t, "go/secret.go", dr.Path)
	require.Contains(t, dr.Diff, "+")
	require.Contains(t, dr.Diff, "secret.go")
	require.NotContains(t, res.Output, "ToolDiffSecret123!")
	require.Contains(t, res.Output, "[REDACTED")

	actions, err := env.st.GetCapCounter(env.ctx, env.engID, "run-1", domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 2, actions)
}
