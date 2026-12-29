package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
)

// Worker attack-surface read tools. The engagement topology (assets, services,
// resolves-to edges) is populated by recon (subfinder/dnsx → see
// recon_topology.go) and by operator curation. list_assets and get_asset expose
// that inventory to the worker agents as bounded, engagement-scoped, read-only
// control-plane tools so recon/planner/exploit can query discovered subdomains
// and hosts and plan follow-up steps.
//
// Scope is reported, never bypassed: every asset carries an in_scope flag
// computed from the engagement's scope rules, and scope_only filters the list to
// in-scope assets. These tools only read — acting on an asset still passes the
// normal scope/policy/approval gates of the executing tool, so an out-of-scope
// asset surfaced here cannot be attacked.
const (
	ToolListAssets = "list_assets"
	ToolGetAsset   = "get_asset"
)

const (
	assetReadMaxArgsBytes   = 4096
	assetReadDefaultLimit   = 50
	assetReadMaxLimit       = 100
	assetReadMaxServices    = 50
	assetReadMaxEdges       = 100
	assetReadScopeReasonMax = 200
	assetReadBannerMax      = 256
)

const assetReadIDSchema = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}`

const assetReadKindSchema = `{"type":"string","enum":["host","domain","url","ip","cidr","cloud_resource","repo","vm"]}`

const listAssetsSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":` + assetReadIDSchema + `,"kind":` + assetReadKindSchema + `,"status":{"type":"string","minLength":1,"maxLength":64},"scope_only":{"type":"boolean"},"limit":{"type":"integer","minimum":1,"maximum":100}}}`

const getAssetSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","asset_id"],"properties":{"engagement_id":` + assetReadIDSchema + `,"asset_id":` + assetReadIDSchema + `}}`

var (
	errAssetReadNotFound = errors.New("not found")
	errAssetReadFailed   = errors.New("read failed")
)

func assetReadRoles() []string {
	return []string{
		agents.RoleRecon,
		agents.RoleAnalyst,
		agents.RoleExploit,
		agents.RoleVerifier,
		agents.RolePlanner,
	}
}

func assetReadRoleAllowed(role string) bool {
	for _, allowed := range assetReadRoles() {
		if role == allowed {
			return true
		}
	}
	return false
}

func assetReadRoleCheck(toolName string, req InternalToolRequest) error {
	if !assetReadRoleAllowed(strings.TrimSpace(req.Role)) {
		return fmt.Errorf("%s: role is not allowed", toolName)
	}
	return nil
}

func assetReadPolicyMeta(name string) policy.ToolMeta {
	return policy.ToolMeta{
		Name:             name,
		Pack:             "",
		Class:            policy.ClassInternal,
		Risk:             "low",
		RequiresApproval: false,
		NetworkMode:      "local",
		ApprovalClass:    "recon",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "recon"},
	}
}

func requireAssetReadEngine(ctx context.Context, name string) (*Engine, error) {
	eng := internalToolEngine(ctx)
	if eng == nil || eng.Store == nil {
		return nil, fmt.Errorf("%s: engine store is not configured", name)
	}
	return eng, nil
}

func authorizeAssetReadEngagement(ctx context.Context, eng *Engine, toolName, requestEngagement, argsEngagement string) error {
	if strings.TrimSpace(requestEngagement) == "" || argsEngagement != requestEngagement {
		return fmt.Errorf("%s: access denied", toolName)
	}
	engagement, err := eng.Store.GetEngagement(ctx, argsEngagement)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%s: access denied", toolName)
		}
		return fmt.Errorf("%s: read failed", toolName)
	}
	if engagement == nil || !engagement.Authorized(eng.now()) {
		return fmt.Errorf("%s: access denied", toolName)
	}
	return nil
}

func assetReadStoreError(toolName string, err error) error {
	if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, errAssetReadNotFound) {
		return fmt.Errorf("%s: %w", toolName, errAssetReadNotFound)
	}
	return fmt.Errorf("%s: %w", toolName, errAssetReadFailed)
}

func listAssetsSpec() InternalToolSpec {
	return InternalToolSpec{
		Name: ToolListAssets,
		Description: "List bounded, engagement-scoped topology assets discovered by recon or curated by the operator " +
			"(subdomains, hosts, IPs, URLs). Each asset carries an in_scope flag computed from the engagement scope rules; " +
			"scope_only limits the list to in-scope assets. Read-only local control-plane tool: it reports attack surface but " +
			"never attacks, mutates assets or bypasses scope. Never returns operator secrets.",
		Roles:             assetReadRoles(),
		AllowedRoles:      assetReadRoles(),
		Schema:            json.RawMessage(listAssetsSchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return assetReadPolicyMeta(ToolListAssets), nil
		},
		Validate: validateListAssetsArgs,
		Sanitize: sanitizeAssetReadArgs,
		Execute:  executeListAssetsTool,
	}
}

func getAssetSpec() InternalToolSpec {
	return InternalToolSpec{
		Name: ToolGetAsset,
		Description: "Read one bounded, engagement-scoped topology asset: its kind, name, resolved IP, status, source, in_scope " +
			"flag, listening services (port/protocol/banner) and outgoing resolves_to/links to other assets. Read-only local " +
			"control-plane tool: it reports attack surface but never attacks, mutates assets or bypasses scope. Never returns operator secrets.",
		Roles:             assetReadRoles(),
		AllowedRoles:      assetReadRoles(),
		Schema:            json.RawMessage(getAssetSchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return assetReadPolicyMeta(ToolGetAsset), nil
		},
		Validate: validateGetAssetArgs,
		Sanitize: sanitizeAssetReadArgs,
		Execute:  executeGetAssetTool,
	}
}

func init() {
	for _, spec := range []InternalToolSpec{listAssetsSpec(), getAssetSpec()} {
		if err := RegisterInternalTool(spec); err != nil {
			panic(fmt.Sprintf("engine: register %s internal tool: %v", spec.Name, err))
		}
	}
}

// --- strict argument validation -------------------------------------------

type listAssetsArgs struct {
	EngagementID string `json:"engagement_id"`
	Kind         string `json:"kind,omitempty"`
	Status       string `json:"status,omitempty"`
	ScopeOnly    bool   `json:"scope_only,omitempty"`
	Limit        *int   `json:"limit,omitempty"`
}

type getAssetArgs struct {
	EngagementID string `json:"engagement_id"`
	AssetID      string `json:"asset_id"`
}

func decodeAssetReadArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("arguments are required")
	}
	if len(trimmed) > assetReadMaxArgsBytes {
		return errors.New("arguments exceed 4KiB")
	}
	if trimmed[0] != '{' {
		return errors.New("arguments must be a JSON object")
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawFields); err != nil {
		return err
	}
	for field, value := range rawFields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("%s must not be null", field)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return err
	}
	return nil
}

func validateAssetReadID(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if !validListAvailableEngagementID(value) {
		return fmt.Errorf("%s is invalid", field)
	}
	return nil
}

func validateListAssetsArgs(raw json.RawMessage) (json.RawMessage, error) {
	var args listAssetsArgs
	if err := decodeAssetReadArgs(raw, &args); err != nil {
		return nil, fmt.Errorf("list_assets args: %w", err)
	}
	if err := validateAssetReadID("engagement_id", args.EngagementID, true); err != nil {
		return nil, err
	}
	if args.Kind != "" && !domain.AssetKind(args.Kind).Valid() {
		return nil, errors.New("kind is invalid")
	}
	if len(args.Status) > 64 {
		return nil, errors.New("status is too long")
	}
	limit := assetReadDefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	if limit < 1 || limit > assetReadMaxLimit {
		return nil, fmt.Errorf("limit must be between 1 and %d", assetReadMaxLimit)
	}
	args.Limit = &limit
	return json.Marshal(args)
}

func validateGetAssetArgs(raw json.RawMessage) (json.RawMessage, error) {
	var args getAssetArgs
	if err := decodeAssetReadArgs(raw, &args); err != nil {
		return nil, fmt.Errorf("get_asset args: %w", err)
	}
	if err := validateAssetReadID("engagement_id", args.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateAssetReadID("asset_id", args.AssetID, true); err != nil {
		return nil, err
	}
	return json.Marshal(args)
}

func sanitizeAssetReadArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	return append(json.RawMessage(nil), canonical...), nil
}

// --- bounded output views -------------------------------------------------

type assetReadView struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	IP          string `json:"ip,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Status      string `json:"status,omitempty"`
	Source      string `json:"source,omitempty"`
	SegmentID   string `json:"segment_id,omitempty"`
	InScope     bool   `json:"in_scope"`
	ScopeReason string `json:"scope_reason,omitempty"`
}

type assetReadServiceView struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Banner   string `json:"banner,omitempty"`
	Tech     string `json:"tech,omitempty"`
}

type assetReadEdgeView struct {
	ToAssetID string `json:"to_asset_id"`
	ToName    string `json:"to_name,omitempty"`
	Kind      string `json:"kind"`
}

// scopeChecker reports whether an asset is within the engagement scope. A nil
// matcher (empty/invalid scope) fails closed to out-of-scope.
func assetInScope(matcher *scope.Matcher, a domain.Asset) (bool, string) {
	target := strings.TrimSpace(a.Name)
	switch a.Kind {
	case domain.AssetIP:
		if a.IP != "" {
			target = a.IP
		}
	case domain.AssetDomain, domain.AssetHost:
		if target == "" {
			target = strings.TrimSpace(a.Hostname)
		}
	default:
		// url/cidr/cloud_resource/repo/vm are not host-checkable here; report
		// out-of-scope with a clear reason rather than guessing.
		return false, "scope not evaluated for this asset kind"
	}
	if target == "" {
		return false, "no host to evaluate"
	}
	res := matcher.CheckHostAnyPort(target)
	reason := res.Reason
	if len(reason) > assetReadScopeReasonMax {
		reason = reason[:assetReadScopeReasonMax]
	}
	return res.Allowed, reason
}

func newAssetScopeMatcher(ctx context.Context, eng *Engine, engagementID string) *scope.Matcher {
	rules, err := eng.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return nil
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return nil
	}
	return matcher
}

func executeListAssetsTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	if err := assetReadRoleCheck(ToolListAssets, req); err != nil {
		return InternalToolResult{}, err
	}
	eng, err := requireAssetReadEngine(ctx, ToolListAssets)
	if err != nil {
		return InternalToolResult{}, err
	}
	canonical, err := validateListAssetsArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, err
	}
	var args listAssetsArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: invalid arguments", ToolListAssets)
	}
	if err := authorizeAssetReadEngagement(ctx, eng, ToolListAssets, strings.TrimSpace(req.EngagementID), args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}

	all, err := eng.Store.ListAssetsByEngagement(ctx, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, assetReadStoreError(ToolListAssets, err)
	}
	matcher := newAssetScopeMatcher(ctx, eng, args.EngagementID)
	red := eng.effectiveRedactor()

	limit := assetReadDefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	views := make([]assetReadView, 0, len(all))
	matched := 0
	for _, a := range all {
		if args.Kind != "" && string(a.Kind) != args.Kind {
			continue
		}
		if args.Status != "" && a.Status != args.Status {
			continue
		}
		inScope, reason := assetInScope(matcher, a)
		if args.ScopeOnly && !inScope {
			continue
		}
		matched++
		if len(views) >= limit {
			continue
		}
		views = append(views, assetReadView{
			ID:          a.ID,
			Kind:        string(a.Kind),
			Name:        redactOutcomeText(red, a.Name),
			IP:          a.IP,
			Hostname:    redactOutcomeText(red, a.Hostname),
			Status:      a.Status,
			Source:      a.Source,
			SegmentID:   a.SegmentID,
			InScope:     inScope,
			ScopeReason: reason,
		})
	}

	payload := map[string]any{
		"trust":         "untrusted",
		"engagement_id": args.EngagementID,
		"total":         matched,
		"returned":      len(views),
		"truncated":     matched > len(views),
		"assets":        views,
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: encode result", ToolListAssets)
	}
	return InternalToolResult{Output: string(out)}, nil
}

func executeGetAssetTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	if err := assetReadRoleCheck(ToolGetAsset, req); err != nil {
		return InternalToolResult{}, err
	}
	eng, err := requireAssetReadEngine(ctx, ToolGetAsset)
	if err != nil {
		return InternalToolResult{}, err
	}
	canonical, err := validateGetAssetArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, err
	}
	var args getAssetArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: invalid arguments", ToolGetAsset)
	}
	if err := authorizeAssetReadEngagement(ctx, eng, ToolGetAsset, strings.TrimSpace(req.EngagementID), args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}

	asset, err := eng.Store.GetAsset(ctx, args.AssetID)
	if err != nil || asset == nil || asset.EngagementID != args.EngagementID {
		return InternalToolResult{}, assetReadStoreError(ToolGetAsset, err)
	}
	matcher := newAssetScopeMatcher(ctx, eng, args.EngagementID)
	red := eng.effectiveRedactor()

	inScope, reason := assetInScope(matcher, *asset)
	view := assetReadView{
		ID:          asset.ID,
		Kind:        string(asset.Kind),
		Name:        redactOutcomeText(red, asset.Name),
		IP:          asset.IP,
		Hostname:    redactOutcomeText(red, asset.Hostname),
		Status:      asset.Status,
		Source:      asset.Source,
		SegmentID:   asset.SegmentID,
		InScope:     inScope,
		ScopeReason: reason,
	}

	services := []assetReadServiceView{}
	if svcs, serr := eng.Store.ListServicesByAsset(ctx, asset.ID); serr == nil {
		for _, s := range svcs {
			if len(services) >= assetReadMaxServices {
				break
			}
			banner := s.Banner
			if len(banner) > assetReadBannerMax {
				banner = banner[:assetReadBannerMax]
			}
			services = append(services, assetReadServiceView{
				Port:     s.Port,
				Protocol: s.Protocol,
				Banner:   redactOutcomeText(red, banner),
				Tech:     redactOutcomeText(red, s.Tech),
			})
		}
	}

	edges := []assetReadEdgeView{}
	if allEdges, eerr := eng.Store.ListAssetEdgesByEngagement(ctx, args.EngagementID); eerr == nil {
		names := map[string]string{}
		for _, ed := range allEdges {
			if ed.FromAssetID != asset.ID {
				continue
			}
			if len(edges) >= assetReadMaxEdges {
				break
			}
			toName := names[ed.ToAssetID]
			if toName == "" {
				if to, terr := eng.Store.GetAsset(ctx, ed.ToAssetID); terr == nil && to != nil {
					toName = redactOutcomeText(red, to.Name)
					names[ed.ToAssetID] = toName
				}
			}
			edges = append(edges, assetReadEdgeView{ToAssetID: ed.ToAssetID, ToName: toName, Kind: ed.Kind})
		}
	}
	sort.SliceStable(services, func(i, j int) bool { return services[i].Port < services[j].Port })

	payload := map[string]any{
		"trust":    "untrusted",
		"asset":    view,
		"services": services,
		"edges":    edges,
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: encode result", ToolGetAsset)
	}
	return InternalToolResult{Output: string(out)}, nil
}
