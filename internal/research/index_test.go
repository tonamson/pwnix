package research

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func fixtureFiles(t *testing.T) []CloneFile {
	t.Helper()
	root := filepath.Join("testdata", "src-fixture")
	out := []CloneFile{}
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
		out = append(out, CloneFile{Path: filepath.ToSlash(rel), Content: data})
		return nil
	})
	require.NoError(t, err)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func fixtureFileContent(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "src-fixture", filepath.FromSlash(rel)))
	require.NoError(t, err)
	return string(data)
}

func ingestFixtureAsset(t *testing.T, env *ingestEnv, url string, extra ...CloneFile) *domain.SourceAsset {
	t.Helper()
	allow, err := ParseRepoAllowlist([]string{"github.com/acme"})
	require.NoError(t, err)
	env.svc.Allowlist = allow
	files := append(fixtureFiles(t), extra...)
	env.svc.Cloner = &fakeCloner{res: CloneResult{RefCommit: "0123456789abcdef0123456789abcdef01234567", Files: files}}
	asset, err := env.svc.IngestRepo(env.ctx, RepoRequest{
		EngagementID: env.engID, URL: url, Ref: "main",
		License: "MIT", AuthorizationNote: "operator lab fixture",
	})
	require.NoError(t, err)
	return asset
}

func newIndexService(env *ingestEnv) *IndexService {
	return &IndexService{Store: env.st, Artifacts: env.arts, Now: func() time.Time { return env.now }}
}

type indexSnapshot struct {
	Files   []domain.SourceFile
	Symbols []domain.SourceSymbol
	Edges   []domain.SourceEdge
	Routes  []domain.SourceRoute
	Sinks   []domain.SourceSink
	Deps    []domain.SourceDep
}

func snapshotIndex(t *testing.T, env *ingestEnv, assetID string) indexSnapshot {
	t.Helper()
	files, err := env.st.ListSourceFilesByAsset(env.ctx, assetID)
	require.NoError(t, err)
	symbols, err := env.st.ListSourceSymbolsByAsset(env.ctx, assetID)
	require.NoError(t, err)
	edges, err := env.st.ListSourceEdgesByAsset(env.ctx, assetID)
	require.NoError(t, err)
	routes, err := env.st.ListSourceRoutesByAsset(env.ctx, assetID)
	require.NoError(t, err)
	sinks, err := env.st.ListSourceSinksByAsset(env.ctx, assetID)
	require.NoError(t, err)
	deps, err := env.st.ListSourceDepsByAsset(env.ctx, assetID)
	require.NoError(t, err)
	return indexSnapshot{Files: files, Symbols: symbols, Edges: edges, Routes: routes, Sinks: sinks, Deps: deps}
}

func findRoute(routes []domain.SourceRoute, method, routePath string) *domain.SourceRoute {
	for i := range routes {
		if routes[i].Method == method && routes[i].Path == routePath {
			return &routes[i]
		}
	}
	return nil
}

func findDep(deps []domain.SourceDep, ecosystem, name, version string) *domain.SourceDep {
	for i := range deps {
		if deps[i].Ecosystem == ecosystem && deps[i].Name == name && deps[i].Version == version {
			return &deps[i]
		}
	}
	return nil
}

func lineNumberContaining(content, needle string) int {
	for i, line := range splitSourceLines(content) {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 0
}

func TestIndexerBuildsDeterministicSymbolsRoutesSinksDeps(t *testing.T) {
	env := newIngestEnv(t)
	asset := ingestFixtureAsset(t, env, "https://github.com/acme/src-fixture")
	idx := newIndexService(env)

	stats, err := idx.IndexSource(env.ctx, asset.ID)
	require.NoError(t, err)
	require.Equal(t, asset.ID, stats.AssetID)
	require.Greater(t, stats.Files, 10)
	require.Greater(t, stats.Symbols, 20)
	require.Greater(t, stats.Edges, 5)
	require.Greater(t, stats.Routes, 5)
	require.Greater(t, stats.Sinks, 8)
	require.Greater(t, stats.Deps, 15)
	require.Empty(t, stats.Warnings)

	updated, err := env.st.GetSourceAsset(env.ctx, asset.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SourceStatusIndexed, updated.Status)

	snap := snapshotIndex(t, env, asset.ID)

	// Languages.
	langByPath := map[string]string{}
	for _, f := range snap.Files {
		langByPath[f.Path] = f.Language
		require.NotEmpty(t, f.ArtifactID)
		require.Len(t, f.SHA256, 64)
		require.Len(t, f.ID, 64)
	}
	require.Equal(t, "go", langByPath["go/main.go"])
	require.Equal(t, "python", langByPath["py/app.py"])
	require.Equal(t, "javascript", langByPath["js/app.js"])
	require.Equal(t, "typescript", langByPath["ts/routes.ts"])
	require.Equal(t, "c", langByPath["c/copy.c"])
	require.Equal(t, "java", langByPath["java/UserController.java"])
	require.Equal(t, "php", langByPath["php/index.php"])
	require.Equal(t, "ruby", langByPath["rb/app.rb"])
	require.Equal(t, "rust", langByPath["rust/lib.rs"])
	require.Equal(t, "csharp", langByPath["csharp/Program.cs"])
	require.Equal(t, "other", langByPath["docs/notes.txt"])
	var notesFileID string
	for _, f := range snap.Files {
		if f.Path == "docs/notes.txt" {
			notesFileID = f.ID
		}
	}
	require.NotEmpty(t, notesFileID)
	for _, sym := range snap.Symbols {
		require.NotEqual(t, notesFileID, sym.SourceFileID, "unknown language must produce no symbols")
	}

	// Symbols.
	symbolsByName := map[string][]domain.SourceSymbol{}
	for _, sym := range snap.Symbols {
		symbolsByName[sym.Name] = append(symbolsByName[sym.Name], sym)
		require.NotEmpty(t, sym.ID)
		require.NotEmpty(t, sym.SourceFileID)
		require.Greater(t, sym.Line, 0)
		require.Greater(t, sym.Col, 0)
	}
	findSymbol := func(name, kind string) *domain.SourceSymbol {
		for i := range snap.Symbols {
			if snap.Symbols[i].Name == name && snap.Symbols[i].Kind == kind {
				return &snap.Symbols[i]
			}
		}
		return nil
	}
	cCopy := findSymbol("copy_name", "function")
	require.NotNil(t, cCopy, "C function symbol missing")
	require.Equal(t, "c", cCopy.Language)
	require.NotEmpty(t, cCopy.Signature)
	goGetUser := findSymbol("GetUser", "function")
	require.NotNil(t, goGetUser)
	require.Equal(t, "go", goGetUser.Language)
	require.NotNil(t, findSymbol("UserStore", "class"))
	require.NotNil(t, findSymbol("find_user", "method"))
	require.NotNil(t, findSymbol("UserController", "class"))
	require.NotNil(t, findSymbol("getUser", "function"))
	require.NotNil(t, findSymbol("Program", "class"))
	require.NotNil(t, findSymbol("Config", "class"))
	require.NotNil(t, findSymbol("read_file", "function"))
	require.NotNil(t, findSymbol("load", "method"))
	require.NotNil(t, findSymbol("Controller", "class"))
	require.NotNil(t, findSymbol("renderProfile", "function"))
	require.NotNil(t, findSymbol("PostController", "class"))
	require.NotNil(t, findSymbol("index", "method"))
	require.NotNil(t, findSymbol("UserController", "class"))
	require.NotNil(t, findSymbol("getUser", "method"))
	for _, imports := range []string{"os/exec", "net/http", "flask", "express", "stdio.h", "org.springframework.web.bind.annotation.GetMapping", "Monolog\\Logger", "sinatra", "std::fs::File", "System.IO"} {
		found := false
		for _, sym := range snap.Symbols {
			if sym.Kind == "import" && sym.Name == imports {
				found = true
				break
			}
		}
		require.True(t, found, "import symbol %q missing", imports)
	}

	// Edges: import references and heuristic same-file/known-name calls.
	var importEdges, callEdges int
	for _, edge := range snap.Edges {
		switch edge.Kind {
		case "import":
			importEdges++
		case "call":
			callEdges++
			require.Equal(t, "heuristic", edge.Confidence)
		}
	}
	require.Greater(t, importEdges, 5)
	require.Greater(t, callEdges, 0)
	findCallEdge := func(from, to string) *domain.SourceEdge {
		fromID := symbolsByName[from][0].ID
		toID := symbolsByName[to][0].ID
		for i := range snap.Edges {
			if snap.Edges[i].Kind == "call" && snap.Edges[i].FromSymbolID == fromID && snap.Edges[i].ToSymbolID == toID {
				return &snap.Edges[i]
			}
		}
		return nil
	}
	require.NotNil(t, findCallEdge("GetUser", "helper"), "Go same-file call edge missing")
	require.NotNil(t, findCallEdge("main", "copy_name"), "C same-file call edge missing")

	// Routes.
	goRoute := findRoute(snap.Routes, "GET", "/users")
	require.NotNil(t, goRoute, "Go route missing")
	require.Equal(t, "GetUser", goRoute.Handler)
	require.True(t, goRoute.AuthRequired)
	require.Contains(t, goRoute.MetadataJSON, `"heuristic":true`)

	pyRoute := findRoute(snap.Routes, "GET", "/users/<user_id>")
	require.NotNil(t, pyRoute)
	require.Equal(t, "user_profile", pyRoute.Handler)
	require.False(t, pyRoute.AuthRequired)
	pyLogin := findRoute(snap.Routes, "POST", "/login")
	require.NotNil(t, pyLogin)
	require.Equal(t, "login", pyLogin.Handler)
	require.True(t, pyLogin.AuthRequired)
	pyFetch := findRoute(snap.Routes, "GET", "/fetch")
	require.NotNil(t, pyFetch)
	require.Equal(t, "fetch_remote", pyFetch.Handler)

	jsRoute := findRoute(snap.Routes, "GET", "/users/:id")
	require.NotNil(t, jsRoute)
	require.Equal(t, "getUser", jsRoute.Handler)
	require.True(t, jsRoute.AuthRequired)
	tsRoute := findRoute(snap.Routes, "POST", "/api/items")
	require.NotNil(t, tsRoute)
	require.Equal(t, "createItem", tsRoute.Handler)
	javaRoute := findRoute(snap.Routes, "GET", "/users/{id}")
	require.NotNil(t, javaRoute)
	require.Equal(t, "getUser", javaRoute.Handler)
	javaAdmin := findRoute(snap.Routes, "POST", "/admin/users")
	require.NotNil(t, javaAdmin)
	require.Equal(t, "createUser", javaAdmin.Handler)
	require.True(t, javaAdmin.AuthRequired)
	phpRoute := findRoute(snap.Routes, "GET", "/profile")
	require.NotNil(t, phpRoute)
	require.Equal(t, "Controller@show", phpRoute.Handler)
	require.True(t, phpRoute.AuthRequired)
	rbRoute := findRoute(snap.Routes, "GET", "/posts")
	require.NotNil(t, rbRoute)
	require.Equal(t, "posts#index", rbRoute.Handler)
	for _, route := range snap.Routes {
		require.Contains(t, route.MetadataJSON, `"heuristic":true`)
		require.Greater(t, route.ID, "")
		require.Greater(t, route.Line, 0)
	}

	// FTS finds fixture snippet (bounded sanitized plain text).
	hits, err := env.st.SearchSourceFilesFTS(env.ctx, asset.ID, "strcpy", 10)
	require.NoError(t, err)
	require.NotEmpty(t, hits)
	require.Contains(t, hits[0].Path, "copy.c")
	require.Contains(t, hits[0].Snippet, "strcpy")
	require.LessOrEqual(t, len([]rune(hits[0].Snippet)), 240)

	// Sinks: SQL sink line and hash, plus all required kinds.
	pyContent := fixtureFileContent(t, "py/app.py")
	sqlLine := lineNumberContaining(pyContent, `cursor.execute("SELECT`)
	require.Greater(t, sqlLine, 0)
	var pyFileID string
	for _, f := range snap.Files {
		if f.Path == "py/app.py" {
			pyFileID = f.ID
		}
	}
	require.NotEmpty(t, pyFileID)
	var sqlSink *domain.SourceSink
	kindsSeen := map[string]bool{}
	for i := range snap.Sinks {
		sink := &snap.Sinks[i]
		kindsSeen[sink.Kind] = true
		require.Equal(t, "heuristic", sink.Confidence)
		require.Equal(t, "builtin", sink.Analyzer)
		require.Contains(t, sink.MetadataJSON, `"heuristic":true`)
		require.Len(t, sink.SnippetHash, 64)
		if sink.SourceFileID == pyFileID && sink.Line == sqlLine && sink.Kind == "sql" {
			sqlSink = sink
		}
	}
	require.NotNil(t, sqlSink, "SQL sink at Python execute line missing")
	pyLines := splitSourceLines(pyContent)
	require.Equal(t, sha256Hex(strings.TrimSpace(pyLines[sqlLine-1])), sqlSink.SnippetHash)
	for _, kind := range []string{"sql", "command", "path", "template", "deserialize", "ssrf", "crypto", "eval"} {
		require.True(t, kindsSeen[kind], "sink kind %q missing", kind)
	}

	// Dependencies across manifests/locks.
	for _, want := range []struct {
		ecosystem, name, version, license string
		direct                            bool
	}{
		{"go", "github.com/gin-gonic/gin", "v1.10.0", "", true},
		{"go", "golang.org/x/text", "v0.14.0", "", false},
		{"npm", "express", "4.18.2", "MIT", true},
		{"npm", "debug", "2.6.9", "MIT", false},
		{"pypi", "flask", "3.0.0", "", true},
		{"pypi", "requests", "2.31.0", "", true},
		{"pypi", "fastapi", "0.110.0", "", true},
		{"pypi", "pytest", "8.0", "", true},
		{"maven", "org.springframework:spring-web", "6.1.0", "", true},
		{"maven", "org.junit.jupiter:junit-jupiter", "5.10.2", "", true},
		{"maven", "com.google.guava:guava", "33.0.0-jre", "", true},
		{"maven", "org.apache.commons:commons-lang3", "3.14.0", "", true},
		{"composer", "monolog/monolog", "3.0", "", true},
		{"rubygems", "rails", "7.1.0", "", true},
		{"rubygems", "rack", "2.2.8", "", true},
		{"rubygems", "nokogiri", "1.16.0", "", false},
		{"cargo", "serde", "1.0.197", "", true},
		{"cargo", "regex", "1.10.3", "MIT", true},
		{"cargo", "tokio", "1.36.0", "", true},
		{"cargo", "tempfile", "3.10.0", "", true},
	} {
		dep := findDep(snap.Deps, want.ecosystem, want.name, want.version)
		require.NotNilf(t, dep, "dep %s/%s@%s missing", want.ecosystem, want.name, want.version)
		require.Equal(t, want.license, dep.License, "%s/%s license", want.ecosystem, want.name)
		require.Equal(t, want.direct, dep.Direct, "%s/%s direct", want.ecosystem, want.name)
		require.Equal(t, "[]", dep.AdvisoryRefsJSON)
	}
	for _, dep := range snap.Deps {
		require.NotEqual(t, "php", strings.ToLower(dep.Name))
	}

	// Event carries counts only, never paths/source content.
	events := env.eventsByKind("research_source_indexed", env.engID)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, asset.ID, payload["asset_id"])
	require.Equal(t, float64(stats.Files), payload["files"])
	require.Equal(t, float64(stats.Symbols), payload["symbols"])
	require.Equal(t, float64(stats.Edges), payload["edges"])
	require.Equal(t, float64(stats.Routes), payload["routes"])
	require.Equal(t, float64(stats.Sinks), payload["sinks"])
	require.Equal(t, float64(stats.Deps), payload["deps"])
	require.Equal(t, float64(0), payload["warnings"])
	require.Len(t, payload, 8)
	for _, forbidden := range []string{"go/main.go", "SELECT", "strcpy", "exec.Command", "github.com"} {
		require.NotContains(t, events[0].PayloadJSON, forbidden)
	}

	// Running again is deterministic: identical IDs, order and sets.
	stats2, err := idx.IndexSource(env.ctx, asset.ID)
	require.NoError(t, err)
	require.Equal(t, stats, stats2)
	snap2 := snapshotIndex(t, env, asset.ID)
	require.Equal(t, snap.Files, snap2.Files)
	require.Equal(t, snap.Symbols, snap2.Symbols)
	require.Equal(t, snap.Edges, snap2.Edges)
	require.Equal(t, snap.Routes, snap2.Routes)
	require.Equal(t, snap.Sinks, snap2.Sinks)
	require.Equal(t, snap.Deps, snap2.Deps)
	require.Len(t, env.eventsByKind("research_source_indexed", env.engID), 2)

	// Replacing the index removes stale rows and FTS entries.
	staleFile := domain.SourceFile{
		ID: "stale-file", SourceAssetID: asset.ID, Path: "stale/old.go", Language: "go",
		SHA256: sha256Hex("stale"), Size: int64(len("staletoken")), Content: "staletoken",
	}
	require.NoError(t, env.st.ReplaceSourceIndex(env.ctx, asset.ID,
		[]domain.SourceFile{staleFile},
		[]domain.SourceSymbol{{ID: "stale-sym", SourceAssetID: asset.ID, SourceFileID: staleFile.ID, Name: "Old", Kind: "function", Language: "go", Line: 1, Col: 1}},
		nil, nil, nil, nil))
	staleHits, err := env.st.SearchSourceFilesFTS(env.ctx, asset.ID, "staletoken", 10)
	require.NoError(t, err)
	require.Len(t, staleHits, 1)
	_, err = idx.IndexSource(env.ctx, asset.ID)
	require.NoError(t, err)
	finalSnap := snapshotIndex(t, env, asset.ID)
	require.Equal(t, snap.Files, finalSnap.Files)
	require.Equal(t, snap.Symbols, finalSnap.Symbols)
	require.Equal(t, snap.Edges, finalSnap.Edges)
	require.Equal(t, snap.Routes, finalSnap.Routes)
	require.Equal(t, snap.Sinks, finalSnap.Sinks)
	require.Equal(t, snap.Deps, finalSnap.Deps)
	staleHits, err = env.st.SearchSourceFilesFTS(env.ctx, asset.ID, "staletoken", 10)
	require.NoError(t, err)
	require.Empty(t, staleHits)
	for _, f := range finalSnap.Files {
		require.NotEqual(t, "stale/old.go", f.Path)
		require.NotEqual(t, "stale-file", f.ID)
	}
	for _, sym := range finalSnap.Symbols {
		require.NotEqual(t, "stale-sym", sym.ID)
	}
}

func TestIndexerWarnsOversizeAndMissingArtifacts(t *testing.T) {
	env := newIngestEnv(t)
	ctx := env.ctx
	goodContent := "package good\n\nfunc Good() {}\n"
	goodArt, err := env.arts.Put(ctx, "", "source:asset-warn:good.go", domain.ArtifactUntrusted, "text/plain; charset=utf-8", []byte(goodContent))
	require.NoError(t, err)
	bigContent := strings.Repeat("A", domain.MaxSourceContentBytes+128)
	bigArt, err := env.arts.Put(ctx, "", "source:asset-warn:big.go", domain.ArtifactUntrusted, "text/plain; charset=utf-8", []byte(bigContent))
	require.NoError(t, err)
	manifest := sourceManifest{
		Files: []manifestFile{
			{Path: "good.go", SHA256: goodArt.SHA256, Size: goodArt.Size, ArtifactID: goodArt.ID},
			{Path: "big.go", SHA256: bigArt.SHA256, Size: bigArt.Size, ArtifactID: bigArt.ID},
			{Path: "missing.go", SHA256: sha256Hex("missing"), Size: 10, ArtifactID: "missing-artifact"},
		},
		SkippedBinary: []string{},
		Truncated:     []string{},
	}
	manifestJSON, err := json.Marshal(manifest)
	require.NoError(t, err)
	manifestArt, err := env.arts.Put(ctx, "", "source:asset-warn:manifest", domain.ArtifactUntrusted, "application/json", manifestJSON)
	require.NoError(t, err)
	asset := domain.SourceAsset{
		ID: "asset-warn", EngagementID: env.engID, Kind: domain.SourceKindArchive,
		URI: "archive:warn.zip", ArtifactID: manifestArt.ID, License: "MIT",
		AuthorizationNote: "operator lab fixture", Status: domain.SourceStatusUploaded,
	}
	require.NoError(t, env.st.CreateSourceAsset(ctx, asset))

	idx := newIndexService(env)
	stats, err := idx.IndexSource(ctx, asset.ID)
	require.NoError(t, err)
	require.Equal(t, 3, stats.Files)
	require.Len(t, stats.Warnings, 2)
	joined := strings.Join(stats.Warnings, "\n")
	require.Contains(t, joined, "big.go")
	require.Contains(t, joined, "artifact_truncated")
	require.Contains(t, joined, "missing.go")
	require.Contains(t, joined, "artifact_missing")
	for _, warning := range stats.Warnings {
		require.NotContains(t, warning, "AAAA")
		require.LessOrEqual(t, len([]rune(warning)), 512)
	}

	// The rest of the source is still indexed; FTS has bounded content.
	hits, err := env.st.SearchSourceFilesFTS(ctx, asset.ID, "Good", 10)
	require.NoError(t, err)
	require.NotEmpty(t, hits)
	require.Equal(t, "good.go", hits[0].Path)
	// Oversized content was truncated to the cap in FTS.
	var contentLen int
	require.NoError(t, env.st.DB().QueryRowContext(ctx, `SELECT length(content) FROM source_fts WHERE source_asset_id=? AND path='big.go'`, asset.ID).Scan(&contentLen))
	require.LessOrEqual(t, contentLen, domain.MaxSourceContentBytes)
	require.Greater(t, contentLen, 0)

	events := env.eventsByKind("research_source_indexed", env.engID)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, float64(2), payload["warnings"])
	for _, forbidden := range []string{"big.go", "missing.go", "AAAA"} {
		require.NotContains(t, events[0].PayloadJSON, forbidden)
	}
}

func TestIndexerCapsCallsAndSinks(t *testing.T) {
	env := newIngestEnv(t)
	ctx := env.ctx
	var b strings.Builder
	b.WriteString("package cap\n\nfunc g() {}\n\nfunc f() {\n")
	for i := 0; i < 6000; i++ {
		b.WriteString("\tg(); eval(\"x\")\n")
	}
	b.WriteString("}\n")
	content := b.String()
	art, err := env.arts.Put(ctx, "", "source:asset-cap:cap.go", domain.ArtifactUntrusted, "text/plain; charset=utf-8", []byte(content))
	require.NoError(t, err)
	manifest := sourceManifest{Files: []manifestFile{{Path: "cap.go", SHA256: art.SHA256, Size: art.Size, ArtifactID: art.ID}}}
	manifestJSON, err := json.Marshal(manifest)
	require.NoError(t, err)
	manifestArt, err := env.arts.Put(ctx, "", "source:asset-cap:manifest", domain.ArtifactUntrusted, "application/json", manifestJSON)
	require.NoError(t, err)
	require.NoError(t, env.st.CreateSourceAsset(ctx, domain.SourceAsset{
		ID: "asset-cap", EngagementID: env.engID, Kind: domain.SourceKindArchive,
		URI: "archive:cap.zip", ArtifactID: manifestArt.ID, License: "MIT",
		AuthorizationNote: "operator lab fixture", Status: domain.SourceStatusUploaded,
	}))

	idx := newIndexService(env)
	stats, err := idx.IndexSource(ctx, "asset-cap")
	require.NoError(t, err)
	require.Equal(t, 5000, stats.Sinks)
	edges, err := env.st.ListSourceEdgesByAsset(ctx, "asset-cap")
	require.NoError(t, err)
	callEdges := 0
	for _, edge := range edges {
		if edge.Kind == "call" {
			callEdges++
		}
	}
	require.Equal(t, 2000, callEdges)
	sinks, err := env.st.ListSourceSinksByAsset(ctx, "asset-cap")
	require.NoError(t, err)
	require.Len(t, sinks, 5000)
}

func TestDetectLanguageByExtensionAndShebang(t *testing.T) {
	cases := []struct {
		path, content, want string
	}{
		{"a.go", "", "go"},
		{"a.py", "", "python"},
		{"a.js", "", "javascript"},
		{"a.ts", "", "typescript"},
		{"a.c", "", "c"},
		{"a.cpp", "", "cpp"},
		{"a.java", "", "java"},
		{"a.php", "", "php"},
		{"a.rb", "", "ruby"},
		{"a.rs", "", "rust"},
		{"a.cs", "", "csharp"},
		{"script", "#!/usr/bin/env python3\nprint(1)\n", "python"},
		{"script", "#!/usr/bin/env node\nconsole.log(1)\n", "javascript"},
		{"script", "#!/usr/bin/env ruby\nputs 1\n", "ruby"},
		{"README", "plain text\n", "other"},
		{"a.txt", "", "other"},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, DetectLanguage(tc.path, tc.content), tc.path)
	}
}
