package researchtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/research"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// Request is one validated source tool invocation dispatched by the engine.
type Request struct {
	ToolName     string
	EngagementID string
	RunID        string
	NodeID       string
	// Role is optional for direct callers. When non-empty Default.Execute
	// enforces the spec role allowlist fail-closed; engine dispatch also
	// filters via ToolSpecsForRole.
	Role string
	Args json.RawMessage
}

// Result is the serialized JSON output of a source tool invocation.
type Result struct {
	Output      string
	ArtifactIDs []string
}

// Executor is the shared internal-tool executor contract.
type Executor interface {
	IsInternalTool(name string) bool
	Execute(ctx context.Context, req Request) (Result, error)
}

// Default is the production source_* tool executor. It verifies engagement
// scope, enforces role allowlists when supplied, delegates reads to the
// local QueryService, redacts secrets and caps output to MaxOutputBytes.
type Default struct {
	Store          *store.Store
	Artifacts      *artifacts.Store
	Artifact       *artifacts.Store
	Query          *research.QueryService
	Patches        *research.PatchService
	Patch          *research.PatchService
	Variant        *research.VariantService
	Build          *research.BuildService
	Static         *research.StaticService
	Fuzz           *research.FuzzService
	Crash          *research.CrashService
	Hypothesis     *research.HypothesisService
	Experiment     *research.HypothesisService
	Differential   *research.DifferentialService
	OAST           *research.OASTAdapter
	Replica        *research.ReplicaService
	Verify         *research.ResearchVerifier
	Candidate      *research.ResearchVerifier
	VerifyService  *verify.Service
	POCs           *poc.Service
	Caps           *research.Caps
	Services       *research.Services
	Redactor       *vault.Redactor
	MaxOutputBytes int
	Now            func() time.Time
}

var _ Executor = (*Default)(nil)

// IsInternalTool reports whether name is a built-in source tool.
func (d *Default) IsInternalTool(name string) bool {
	return IsTool(name)
}

func (d *Default) redactor() *vault.Redactor {
	if d != nil && d.Redactor != nil {
		return d.Redactor
	}
	return vault.NewRedactor()
}

func (d *Default) maxOutputBytes() int {
	if d != nil && d.MaxOutputBytes > 0 {
		return d.MaxOutputBytes
	}
	return MaxOutputBytes
}

func (d *Default) queryService() (*research.QueryService, error) {
	if d == nil {
		return nil, errors.New("researchtools: query service is not configured")
	}
	var q *research.QueryService
	if d.Query != nil {
		cp := *d.Query
		q = &cp
	} else if d.Services != nil && d.Services.Query != nil {
		cp := *d.Services.Query
		q = &cp
	}
	if q == nil {
		return nil, errors.New("researchtools: query service is not configured")
	}
	if q.Store == nil {
		q.Store = d.baseStore()
	}
	if q.Store == nil {
		return nil, errors.New("researchtools: store is not configured")
	}
	if q.Artifacts == nil {
		q.Artifacts = d.baseArtifacts()
	}
	if q.Redactor == nil {
		q.Redactor = d.redactor()
	}
	return q, nil
}

func decodeStrict(raw json.RawMessage, out any) error {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return fmt.Errorf("args: %w", err)
	}
	return nil
}

type sourceSearchArgs struct {
	AssetID string `json:"asset_id"`
	Query   string `json:"query"`
	Limit   int    `json:"limit"`
}

type sourceReadArgs struct {
	AssetID string `json:"asset_id"`
	Path    string `json:"path"`
}

type sourceSymbolArgs struct {
	AssetID string `json:"asset_id"`
	Name    string `json:"name"`
}

type sourceCallgraphArgs struct {
	AssetID string `json:"asset_id"`
	Symbol  string `json:"symbol"`
	Depth   int    `json:"depth"`
}

type sourceAssetOnlyArgs struct {
	AssetID string `json:"asset_id"`
}

type sourceDiffArgs struct {
	FromSourceID string `json:"from_source_id"`
	ToSourceID   string `json:"to_source_id"`
	Path         string `json:"path"`
}

type sourcePatchVariantArgs struct {
	PatchID        string   `json:"patch_id"`
	CVEID          string   `json:"cve_id"`
	SourceAssetIDs []string `json:"source_asset_ids"`
}

// Execute validates/dispatches one source tool call, verifies the engagement
// scope of the source asset, and returns a bounded JSON envelope marked
// trust:"untrusted". Unknown tools, denied roles and out-of-scope assets fail
// closed.
func (d *Default) Execute(ctx context.Context, req Request) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if d == nil {
		return Result{}, errors.New("researchtools: executor is not configured")
	}
	spec, ok := Get(req.ToolName)
	if !ok {
		return Result{}, fmt.Errorf("%w: %q", ErrUnknownTool, req.ToolName)
	}
	if req.Role != "" && !spec.AllowsRole(req.Role) {
		return Result{}, fmt.Errorf("%w: %q", ErrRoleDenied, req.Role)
	}
	canonical, err := ValidateArgs(req.ToolName, req.Args)
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	sanitized, err := SanitizeArgsForExecution(req.ToolName, canonical, d.redactor())
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	if isRoleTool(req.ToolName) {
		return d.executeRoleTool(ctx, req, sanitized)
	}
	if isAdditionalTool(req.ToolName) {
		return d.executeAdditionalTool(ctx, req, sanitized)
	}
	q, err := d.queryService()
	if err != nil {
		return Result{}, err
	}

	var assetID string
	switch req.ToolName {
	case ToolSourceSearch:
		var args sourceSearchArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		assetID = strings.TrimSpace(args.AssetID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, assetID); err != nil {
			return Result{}, err
		}
		if args.Limit <= 0 {
			args.Limit = 10
		}
		hits, err := q.Search(ctx, assetID, args.Query, args.Limit)
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_search failed: %w", err)
		}
		if hits == nil {
			hits = []domain.SourceSearchHit{}
		}
		return d.encodeEnvelope(struct {
			Hits []domain.SourceSearchHit `json:"hits"`
		}{Hits: hits})
	case ToolSourceRead:
		var args sourceReadArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		assetID = strings.TrimSpace(args.AssetID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, assetID); err != nil {
			return Result{}, err
		}
		contentCap := d.maxOutputBytes() - 1024
		if contentCap < 64 {
			contentCap = 64
		}
		file, err := q.ReadFile(ctx, assetID, args.Path, contentCap)
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_read failed: %w", err)
		}
		return d.encodeEnvelope(file)
	case ToolSourceSymbol:
		var args sourceSymbolArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		assetID = strings.TrimSpace(args.AssetID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, assetID); err != nil {
			return Result{}, err
		}
		syms, err := q.Symbols(ctx, assetID, args.Name, 50)
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_symbol failed: %w", err)
		}
		if syms == nil {
			syms = []research.SymbolView{}
		}
		return d.encodeEnvelope(struct {
			Symbols []research.SymbolView `json:"symbols"`
		}{Symbols: syms})
	case ToolSourceCallgraph:
		var args sourceCallgraphArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		assetID = strings.TrimSpace(args.AssetID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, assetID); err != nil {
			return Result{}, err
		}
		depth := args.Depth
		if depth <= 0 {
			depth = 1
		}
		cg, err := q.Callgraph(ctx, assetID, args.Symbol, depth)
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_callgraph failed: %w", err)
		}
		if cg == nil {
			cg = &research.CallgraphResult{Nodes: []research.CallgraphNode{}, Edges: []research.CallgraphEdge{}}
		}
		return d.encodeEnvelope(cg)
	case ToolSourceRoutes:
		var args sourceAssetOnlyArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		assetID = strings.TrimSpace(args.AssetID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, assetID); err != nil {
			return Result{}, err
		}
		routes, err := q.Routes(ctx, assetID)
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_routes failed: %w", err)
		}
		if routes == nil {
			routes = []research.RouteView{}
		}
		return d.encodeEnvelope(struct {
			Routes []research.RouteView `json:"routes"`
		}{Routes: routes})
	case ToolSourceSBOM:
		var args sourceAssetOnlyArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		assetID = strings.TrimSpace(args.AssetID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, assetID); err != nil {
			return Result{}, err
		}
		deps, err := q.Deps(ctx, assetID)
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_sbom failed: %w", err)
		}
		if deps == nil {
			deps = []domain.SourceDep{}
		}
		return d.encodeEnvelope(struct {
			Dependencies []domain.SourceDep `json:"dependencies"`
		}{Dependencies: deps})
	case ToolSourceSecretScan:
		var args sourceAssetOnlyArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		assetID = strings.TrimSpace(args.AssetID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, assetID); err != nil {
			return Result{}, err
		}
		findings, err := q.SecretFindings(ctx, assetID)
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_secret_scan failed: %w", err)
		}
		if findings == nil {
			findings = []research.MaskedSecretFinding{}
		}
		return d.encodeEnvelope(struct {
			Findings []research.MaskedSecretFinding `json:"findings"`
		}{Findings: findings})
	case ToolSourceDiff:
		var args sourceDiffArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		fromID := strings.TrimSpace(args.FromSourceID)
		toID := strings.TrimSpace(args.ToSourceID)
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, fromID); err != nil {
			return Result{}, err
		}
		if _, err := q.VerifyAssetScope(ctx, req.EngagementID, toID); err != nil {
			return Result{}, err
		}
		diff, err := q.DiffSources(ctx, research.DiffRequest{
			FromSourceID: fromID, ToSourceID: toID, Path: args.Path,
		})
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_diff failed: %w", err)
		}
		return d.encodeEnvelope(diff)
	case ToolSourcePatchVariant:
		var args sourcePatchVariantArgs
		if err := decodeStrict(sanitized, &args); err != nil {
			return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
		}
		for _, rawID := range args.SourceAssetIDs {
			if _, err := q.VerifyAssetScope(ctx, req.EngagementID, strings.TrimSpace(rawID)); err != nil {
				return Result{}, err
			}
		}
		if d.Variant == nil {
			return Result{}, errors.New("researchtools: variant service is not configured")
		}
		variant := *d.Variant
		if variant.Store == nil {
			variant.Store = d.Store
		}
		if variant.Source == nil {
			variant.Source = q
		}
		if variant.Patches == nil && d.Patches != nil {
			variant.Patches = d.Patches
		}
		result, err := variant.FindVariants(ctx, research.VariantRequest{
			EngagementID:     req.EngagementID,
			RunID:            req.RunID,
			NodeID:           req.NodeID,
			PatchID:          strings.TrimSpace(args.PatchID),
			CVEID:            strings.TrimSpace(args.CVEID),
			SourceAssetIDs:   args.SourceAssetIDs,
			MaxHits:          research.DefaultVariantMaxHits,
			CreateHypotheses: false,
		})
		if err != nil {
			return Result{}, fmt.Errorf("researchtools: source_patch_variant failed: %w", err)
		}
		return d.encodeEnvelope(result)
	default:
		return Result{}, fmt.Errorf("%w: %q", ErrUnknownTool, req.ToolName)
	}
}

// redactedKeyMap maps original object keys to deterministic, collision-free
// redacted keys. Unchanged safe keys are reserved first so they keep their
// exact name; changed keys that collide get a deterministic numeric suffix
// instead of overwriting or merging another entry.
func redactedKeyMap(keys []string, redactor *vault.Redactor) map[string]string {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	redacted := make(map[string]string, len(sorted))
	used := make(map[string]bool, len(sorted))
	for _, k := range sorted {
		rk := redactPreservingMarkers(k, redactor)
		redacted[k] = rk
		if rk == k {
			used[rk] = true
		}
	}
	out := make(map[string]string, len(sorted))
	for _, k := range sorted {
		rk := redacted[k]
		if rk == k {
			out[k] = k
			continue
		}
		candidate := rk
		for suffix := 2; used[candidate]; suffix++ {
			candidate = fmt.Sprintf("%s#%d", rk, suffix)
		}
		used[candidate] = true
		out[k] = candidate
	}
	return out
}

func (d *Default) redactValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		keyMap := redactedKeyMap(keys, d.redactor())
		out := make(map[string]any, len(x))
		for _, k := range keys {
			out[keyMap[k]] = d.redactValue(x[k])
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = d.redactValue(val)
		}
		return out
	case string:
		return redactPreservingMarkers(x, d.redactor())
	default:
		return v
	}
}

var redactedToolMarkerRE = regexp.MustCompile(`\[REDACTED(?:_SECRET:[A-Za-z0-9_]+:[0-9]+)?\]`)

func redactPreservingMarkers(text string, redactor *vault.Redactor) string {
	if text == "" {
		return text
	}
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	locs := redactedToolMarkerRE.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return redactor.RedactString(text)
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, loc := range locs {
		if loc[0] > last {
			b.WriteString(redactor.RedactString(text[last:loc[0]]))
		}
		b.WriteString(text[loc[0]:loc[1]])
		last = loc[1]
	}
	if last < len(text) {
		b.WriteString(redactor.RedactString(text[last:]))
	}
	return b.String()
}

func (d *Default) encodeEnvelope(data any) (Result, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: encode result: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return Result{}, fmt.Errorf("researchtools: decode result: %w", err)
	}
	redacted := d.redactValue(generic)
	redactedRaw, err := json.Marshal(redacted)
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: encode result: %w", err)
	}
	envelope, err := json.Marshal(struct {
		Trust string          `json:"trust"`
		Data  json.RawMessage `json:"data"`
	}{
		Trust: "untrusted",
		Data:  redactedRaw,
	})
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: encode result: %w", err)
	}
	maxBytes := d.maxOutputBytes()
	if len(envelope) <= maxBytes {
		return Result{Output: string(envelope)}, nil
	}
	return Result{Output: boundedTruncatedEnvelope(string(redactedRaw), maxBytes)}, nil
}

func boundedTruncatedEnvelope(dataJSON string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = MaxOutputBytes
	}
	fallback := `{"trust":"untrusted","data":""}`
	minimal := `{"trust":"untrusted","truncated":true,"data":""}`
	if len(minimal) > maxBytes {
		if len(fallback) <= maxBytes {
			return fallback
		}
		if maxBytes < len(fallback) {
			return fallback[:maxBytes]
		}
		return fallback
	}
	best := minimal
	lo, hi := 0, len(dataJSON)
	for lo <= hi {
		mid := (lo + hi) / 2
		cut := mid
		for cut > 0 && cut < len(dataJSON) && !utf8.RuneStart(dataJSON[cut]) {
			cut--
		}
		partial := dataJSON[:cut]
		b, err := json.Marshal(map[string]any{
			"trust":     "untrusted",
			"truncated": true,
			"data":      partial,
		})
		if err == nil && len(b) <= maxBytes {
			best = string(b)
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}
