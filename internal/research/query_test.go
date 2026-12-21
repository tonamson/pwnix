package research

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/vault"
)

func newQueryService(env *ingestEnv) *QueryService {
	return &QueryService{
		Store: env.st, Artifacts: env.arts, Redactor: vault.NewRedactor(),
		Now: func() time.Time { return env.now },
	}
}

func TestQueryServiceSearchReadAndSymbols(t *testing.T) {
	env := newIngestEnv(t)
	asset := ingestFixtureAsset(t, env, "https://github.com/acme/src-fixture")
	stats, err := newIndexService(env).IndexSource(env.ctx, asset.ID)
	require.NoError(t, err)
	require.Greater(t, stats.Symbols, 0)
	q := newQueryService(env)

	// FTS search with sanitized snippets.
	hits, err := q.Search(env.ctx, asset.ID, "strcpy", 10)
	require.NoError(t, err)
	require.NotEmpty(t, hits)
	require.Contains(t, hits[0].Path, "copy.c")
	require.Contains(t, hits[0].Snippet, "strcpy")
	require.LessOrEqual(t, len([]rune(hits[0].Snippet)), 240)

	// FTS operator / quote injection is sanitized and never errors.
	for _, rawQuery := range []string{
		`strcpy" OR "1"="1`,
		`strcpy OR DROP TABLE`,
		`"strcpy" NEAR/5 "dst"`,
		`***`,
		`(((`,
	} {
		_, err := q.Search(env.ctx, asset.ID, rawQuery, 10)
		require.NoError(t, err, rawQuery)
	}
	// Limit is bounded.
	boundedHits, err := q.Search(env.ctx, asset.ID, "func", 999)
	require.NoError(t, err)
	require.LessOrEqual(t, len(boundedHits), 20)

	// source_read content resolves from sanitized artifact; unknown/traversal
	// paths fail closed.
	file, err := q.ReadFile(env.ctx, asset.ID, "c/copy.c", 0)
	require.NoError(t, err)
	require.Equal(t, "c/copy.c", file.Path)
	require.Equal(t, "c", file.Language)
	require.Contains(t, file.Content, "strcpy")
	require.False(t, file.Truncated)
	require.Len(t, file.SHA256, 64)

	short, err := q.ReadFile(env.ctx, asset.ID, "c/copy.c", 32)
	require.NoError(t, err)
	require.LessOrEqual(t, len(short.Content), 32)
	require.True(t, short.Truncated)

	for _, badPath := range []string{"", "missing.c", "../escape", "/etc/passwd", "a/../../b", `a\b`, "a//b"} {
		_, err := q.ReadFile(env.ctx, asset.ID, badPath, 0)
		require.Error(t, err, badPath)
	}

	// Indexed path whose sanitized artifact is missing fails closed.
	const missingAssetID = "asset-missing-artifact"
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: missingAssetID, EngagementID: env.engID, Kind: domain.SourceKindArchive,
		URI: "archive:missing.zip", License: "MIT", AuthorizationNote: "fixture",
		Status: domain.SourceStatusUploaded,
	}))
	require.NoError(t, env.st.ReplaceSourceIndex(env.ctx, missingAssetID, []domain.SourceFile{{
		ID: "ghost-file", SourceAssetID: missingAssetID, Path: "ghost.go", Language: "go",
		SHA256: sha256Hex("ghost"), Size: 5, ArtifactID: "missing-artifact",
	}}, nil, nil, nil, nil, nil))
	_, err = q.ReadFile(env.ctx, missingAssetID, "ghost.go", 0)
	require.Error(t, err)

	// Symbols by name (exact first, then case-insensitive fallback).
	syms, err := q.Symbols(env.ctx, asset.ID, "GetUser", 20)
	require.NoError(t, err)
	require.NotEmpty(t, syms)
	foundGo := false
	for _, sym := range syms {
		if sym.Name == "GetUser" && sym.Path == "go/main.go" && sym.Kind == "function" {
			foundGo = true
		}
	}
	require.True(t, foundGo)
	ci, err := q.Symbols(env.ctx, asset.ID, "getuser", 20)
	require.NoError(t, err)
	require.NotEmpty(t, ci)

	// Routes and SBOM service queries.
	routes, err := q.Routes(env.ctx, asset.ID)
	require.NoError(t, err)
	require.NotEmpty(t, routes)
	route := findRoute(domainRoutesToStore(routes), "GET", "/users")
	require.NotNil(t, route)
	require.Equal(t, "GetUser", route.Handler)
	require.True(t, route.AuthRequired)

	deps, err := q.Deps(env.ctx, asset.ID)
	require.NoError(t, err)
	require.NotNil(t, findDep(deps, "go", "github.com/gin-gonic/gin", "v1.10.0"))

	// Scope check.
	_, err = q.VerifyAssetScope(env.ctx, env.engID, asset.ID)
	require.NoError(t, err)
	_, err = q.VerifyAssetScope(env.ctx, "other-engagement", asset.ID)
	require.ErrorIs(t, err, ErrScopeDenied)
	_, err = q.VerifyAssetScope(env.ctx, env.engID, "missing-asset")
	require.ErrorIs(t, err, ErrScopeDenied)
	_, err = q.VerifyAssetScope(env.ctx, "", asset.ID)
	require.ErrorIs(t, err, ErrScopeDenied)

	// Nil-safe/fail-closed query service.
	var nilQ *QueryService
	_, err = nilQ.Search(env.ctx, asset.ID, "strcpy", 5)
	require.Error(t, err)
	_, err = (&QueryService{}).ReadFile(env.ctx, asset.ID, "c/copy.c", 0)
	require.Error(t, err)
	_, err = (&QueryService{Store: env.st}).ReadFile(env.ctx, asset.ID, "c/copy.c", 0)
	require.Error(t, err)
}

func domainRoutesToStore(routes []RouteView) []domain.SourceRoute {
	out := make([]domain.SourceRoute, 0, len(routes))
	for _, r := range routes {
		out = append(out, domain.SourceRoute{
			ID: r.ID, SourceAssetID: r.SourceAssetID, SourceFileID: r.SourceFileID,
			Method: r.Method, Path: r.Path, Handler: r.Handler,
			MetadataJSON: r.MetadataJSON, AuthRequired: r.AuthRequired, Line: r.Line,
		})
	}
	return out
}

func TestQueryServiceCallgraphBoundsAndDepth(t *testing.T) {
	env := newIngestEnv(t)
	asset := ingestFixtureAsset(t, env, "https://github.com/acme/src-fixture")
	_, err := newIndexService(env).IndexSource(env.ctx, asset.ID)
	require.NoError(t, err)
	q := newQueryService(env)

	cg, err := q.Callgraph(env.ctx, asset.ID, "GetUser", 1)
	require.NoError(t, err)
	require.NotNil(t, cg)
	require.LessOrEqual(t, len(cg.Nodes), 100)
	require.NotEmpty(t, cg.Nodes)
	require.NotEmpty(t, cg.Edges)
	foundHelper := false
	for _, node := range cg.Nodes {
		if node.Name == "helper" {
			foundHelper = true
		}
	}
	require.True(t, foundHelper)
	require.Equal(t, 1, cg.Depth)

	// Depth clamps to 1..2.
	cgDeep, err := q.Callgraph(env.ctx, asset.ID, "GetUser", 99)
	require.NoError(t, err)
	require.Equal(t, 2, cgDeep.Depth)
	cgZero, err := q.Callgraph(env.ctx, asset.ID, "GetUser", 0)
	require.NoError(t, err)
	require.Equal(t, 1, cgZero.Depth)

	// Synthetic 150-node chain caps nodes at 100.
	graphAssetID := "asset-graph-bounds"
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: graphAssetID, EngagementID: env.engID, Kind: domain.SourceKindArchive,
		URI: "archive:graph.zip", License: "MIT", AuthorizationNote: "fixture", Status: domain.SourceStatusUploaded,
	}))
	file := domain.SourceFile{ID: "graph-file", SourceAssetID: graphAssetID, Path: "graph.go", Language: "go", SHA256: sha256Hex("graph"), Size: 5, Content: "graph"}
	symbols := make([]domain.SourceSymbol, 0, 150)
	edges := make([]domain.SourceEdge, 0, 149)
	for i := 0; i < 150; i++ {
		symbols = append(symbols, domain.SourceSymbol{
			ID: "graph-sym-" + pad3(i), SourceAssetID: graphAssetID, SourceFileID: file.ID,
			Name: "Fn" + pad3(i), Kind: "function", Language: "go", Line: i + 1, Col: 1,
		})
		if i > 0 {
			edges = append(edges, domain.SourceEdge{
				ID: "graph-edge-" + pad3(i), SourceAssetID: graphAssetID,
				FromSymbolID: "graph-sym-000", ToSymbolID: "graph-sym-" + pad3(i),
				Kind: "call", FileID: file.ID, Confidence: "heuristic", Line: i + 1,
			})
		}
	}
	require.NoError(t, env.st.ReplaceSourceIndex(env.ctx, graphAssetID,
		[]domain.SourceFile{file}, symbols, edges, nil, nil, nil))

	big, err := q.Callgraph(env.ctx, graphAssetID, "Fn000", 2)
	require.NoError(t, err)
	require.Len(t, big.Nodes, 100)
	require.True(t, big.Truncated)
	require.LessOrEqual(t, len(big.Edges), 500)
}

func pad3(n int) string {
	return string([]byte{byte('0' + (n/100)%10), byte('0' + (n/10)%10), byte('0' + n%10)})
}

func TestQueryServiceSecretFindingsMasked(t *testing.T) {
	env := newIngestEnv(t)
	secretGo := strings.Join([]string{
		"package app",
		`var password = "` + testPassword + `"`,
		`const aws = "` + testAWSAccessKey + `"`,
		`const jwt = "` + testJWT + `"`,
	}, "\n") + "\n"
	asset := ingestFixtureAsset(t, env, "https://github.com/acme/secrets-fixture",
		CloneFile{Path: "go/secrets.go", Content: []byte(secretGo)})
	_, err := newIndexService(env).IndexSource(env.ctx, asset.ID)
	require.NoError(t, err)
	q := newQueryService(env)

	findings, err := q.SecretFindings(env.ctx, asset.ID)
	require.NoError(t, err)
	require.NotEmpty(t, findings)
	for _, f := range findings {
		require.Equal(t, "go/secrets.go", f.Path)
		require.Greater(t, f.Line, 0)
		require.NotEmpty(t, f.Type)
		require.Len(t, f.SnippetHash, 64)
		require.NotEmpty(t, f.MaskedPreview)
		visible := strings.ReplaceAll(strings.ReplaceAll(f.MaskedPreview, "*", ""), "…", "")
		require.LessOrEqual(t, len([]rune(visible)), 6)
	}
	raw, err := json.Marshal(findings)
	require.NoError(t, err)
	for _, sentinel := range []string{testPassword, testAWSAccessKey, testJWT} {
		require.NotContains(t, string(raw), sentinel)
	}

	// Reading/searching the file never returns raw secrets.
	file, err := q.ReadFile(env.ctx, asset.ID, "go/secrets.go", 0)
	require.NoError(t, err)
	require.Contains(t, file.Content, "[REDACTED_SECRET:")
	for _, sentinel := range []string{testPassword, testAWSAccessKey, testJWT} {
		require.NotContains(t, file.Content, sentinel)
		require.NotContains(t, string(raw), sentinel)
		hits, herr := q.Search(env.ctx, asset.ID, sentinel, 10)
		require.NoError(t, herr)
		require.Empty(t, hits)
	}
}
