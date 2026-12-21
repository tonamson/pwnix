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
	specs := AllSpecs()
	require.Len(t, specs, 7)
	names := make([]string, 0, len(specs))
	wantNames := []string{
		"source_callgraph", "source_read", "source_routes", "source_sbom",
		"source_search", "source_secret_scan", "source_symbol",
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
		require.NotEmpty(t, schema["required"])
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
	_, ok := Get("source_diff")
	require.False(t, ok)
	require.False(t, IsTool("nope"))

	// Valid minimal args canonicalize deterministically.
	valid := map[string]json.RawMessage{
		"source_search":      json.RawMessage(`{"asset_id":"asset-1","query":"strcpy","limit":5}`),
		"source_read":        json.RawMessage(`{"asset_id":"asset-1","path":"go/main.go"}`),
		"source_symbol":      json.RawMessage(`{"asset_id":"asset-1","name":"GetUser"}`),
		"source_callgraph":   json.RawMessage(`{"asset_id":"asset-1","symbol":"GetUser","depth":2}`),
		"source_routes":      json.RawMessage(`{"asset_id":"asset-1"}`),
		"source_sbom":        json.RawMessage(`{"asset_id":"asset-1"}`),
		"source_secret_scan": json.RawMessage(`{"asset_id":"asset-1"}`),
	}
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

	// Role allowlist.
	for _, role := range []string{"code_analyst", "vuln_researcher", "exploit_dev"} {
		specs := ToolSpecsForRole(role)
		require.Len(t, specs, 7, role)
		gotNames := make([]string, 0, len(specs))
		for _, s := range specs {
			gotNames = append(gotNames, s.Name)
			require.True(t, json.Valid(s.InputSchema))
		}
		require.Equal(t, wantNames, gotNames)
	}
	for _, role := range []string{"supervisor", "planner", "reporter", "curator", "poc_verifier", "", "unknown"} {
		require.Empty(t, ToolSpecsForRole(role), role)
	}
}

func TestSourceQueryToolsBoundsAndAllowlist(t *testing.T) {
	env := newToolsEnv(t)

	// IsInternalTool and unknown tool denial.
	for _, name := range []string{
		"source_search", "source_read", "source_symbol", "source_callgraph",
		"source_routes", "source_sbom", "source_secret_scan",
	} {
		require.True(t, env.exec.IsInternalTool(name), name)
	}
	require.False(t, env.exec.IsInternalTool("source_diff"))
	_, err := env.call("source_diff", "code_analyst", map[string]any{"asset_id": env.assetID})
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
