package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/attackpaths"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

// ToolSuggestAttackPaths is the read-only internal tool that turns the
// engagement's discovered network topology into suggested next attack
// directions (exploitable services, credential-access targets, cross-segment
// pivots, lateral movement and segments to expand into). It reads only
// already-collected recon data, performs no network activity, executes
// nothing and returns no raw banners or secrets — every suggestion is an
// advisory MITRE ATT&CK-tagged next step the agent may choose to pursue.
const ToolSuggestAttackPaths = "suggest_attack_paths"

const (
	attackPathMaxArgsBytes = 4096
	attackPathTitleRunes   = 240
	attackPathTextRunes    = 600
)

const attackPathIDSchema = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}`

const suggestAttackPathsSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{` +
	`"engagement_id":` + attackPathIDSchema + `,` +
	`"asset_id":` + attackPathIDSchema + `,` +
	`"segment_id":` + attackPathIDSchema + `,` +
	`"limit":{"type":"integer","minimum":1,"maximum":100}}}`

func attackPathRoles() []string {
	return []string{
		agents.RoleRecon,
		agents.RoleAnalyst,
		agents.RoleExploit,
		agents.RoleVerifier,
		agents.RoleVulnResearcher,
		agents.RoleExploitDev,
	}
}

func attackPathRoleAllowed(role string) bool {
	for _, allowed := range attackPathRoles() {
		if role == allowed {
			return true
		}
	}
	return false
}

func attackPathPolicyMeta() policy.ToolMeta {
	return policy.ToolMeta{
		Name:             ToolSuggestAttackPaths,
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

func suggestAttackPathsSpec() InternalToolSpec {
	return InternalToolSpec{
		Name: ToolSuggestAttackPaths,
		Description: "Analyze the engagement's discovered network topology (segments, assets, services and edges) and return bounded, " +
			"prioritized next attack directions: exploitable services, likely domain controllers and databases, cross-segment pivot " +
			"opportunities, lateral movement within a segment, and undiscovered segments to expand into. Each suggestion names a MITRE " +
			"ATT&CK technique and a concrete next step. Read-only local control-plane tool: no network activity, no execution, and never " +
			"returns raw banners, evidence or secrets.",
		Roles:             attackPathRoles(),
		AllowedRoles:      attackPathRoles(),
		Schema:            json.RawMessage(suggestAttackPathsSchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		AttackTechniqueIDs: []string{
			"T1190", "T1210", "T1021", "T1090", "T1046", "T1558.003", "T1003.006",
		},
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return attackPathPolicyMeta(), nil
		},
		Validate: validateSuggestAttackPathsArgs,
		Sanitize: sanitizeAttackPathArgs,
		Execute:  executeSuggestAttackPathsTool,
	}
}

func init() {
	if err := RegisterInternalTool(suggestAttackPathsSpec()); err != nil {
		panic(fmt.Sprintf("engine: register %s internal tool: %v", ToolSuggestAttackPaths, err))
	}
}

type suggestAttackPathsArgs struct {
	EngagementID string `json:"engagement_id"`
	AssetID      string `json:"asset_id,omitempty"`
	SegmentID    string `json:"segment_id,omitempty"`
	Limit        *int   `json:"limit,omitempty"`
}

func decodeAttackPathArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("arguments are required")
	}
	if len(trimmed) > attackPathMaxArgsBytes {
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

func validateAttackPathID(field, value string, required bool) error {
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

func validateSuggestAttackPathsArgs(raw json.RawMessage) (json.RawMessage, error) {
	var args suggestAttackPathsArgs
	if err := decodeAttackPathArgs(raw, &args); err != nil {
		return nil, fmt.Errorf("%s args: %w", ToolSuggestAttackPaths, err)
	}
	if err := validateAttackPathID("engagement_id", args.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateAttackPathID("asset_id", args.AssetID, false); err != nil {
		return nil, err
	}
	if err := validateAttackPathID("segment_id", args.SegmentID, false); err != nil {
		return nil, err
	}
	limit := attackpaths.DefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
		if limit < 1 || limit > attackpaths.MaxLimit {
			return nil, fmt.Errorf("limit must be between 1 and %d", attackpaths.MaxLimit)
		}
	}
	args.Limit = &limit
	return json.Marshal(args)
}

func sanitizeAttackPathArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	return append(json.RawMessage(nil), canonical...), nil
}

type attackPathSuggestionView struct {
	Category     string   `json:"category"`
	Priority     string   `json:"priority"`
	Title        string   `json:"title"`
	Rationale    string   `json:"rationale"`
	NextStep     string   `json:"next_step"`
	TechniqueIDs []string `json:"technique_ids"`
	Tactic       string   `json:"tactic"`
	AssetID      string   `json:"asset_id,omitempty"`
	AssetName    string   `json:"asset_name,omitempty"`
	Target       string   `json:"target,omitempty"`
	Zone         string   `json:"zone,omitempty"`
	Segment      string   `json:"segment,omitempty"`
	Port         int      `json:"port,omitempty"`
	Protocol     string   `json:"protocol,omitempty"`
	Service      string   `json:"service,omitempty"`
	Toward       string   `json:"toward,omitempty"`
}

type suggestAttackPathsResponse struct {
	Trust        string                     `json:"trust"`
	EngagementID string                     `json:"engagement_id"`
	AssetCount   int                        `json:"asset_count"`
	ServiceCount int                        `json:"service_count"`
	SegmentCount int                        `json:"segment_count"`
	EdgeCount    int                        `json:"edge_count"`
	Count        int                        `json:"count"`
	Total        int                        `json:"total"`
	Truncated    bool                       `json:"truncated"`
	Suggestions  []attackPathSuggestionView `json:"suggestions"`
}

func executeSuggestAttackPathsTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	if !attackPathRoleAllowed(strings.TrimSpace(req.Role)) {
		return InternalToolResult{}, fmt.Errorf("%s: role is not allowed", ToolSuggestAttackPaths)
	}
	eng, err := requireChainReadEngine(ctx, ToolSuggestAttackPaths)
	if err != nil {
		return InternalToolResult{}, err
	}
	canonical, err := validateSuggestAttackPathsArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, err
	}
	var args suggestAttackPathsArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: invalid arguments", ToolSuggestAttackPaths)
	}
	if err := authorizeChainReadEngagement(ctx, eng, ToolSuggestAttackPaths, strings.TrimSpace(req.EngagementID), args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}
	topo, err := eng.Store.GetTopology(ctx, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, chainReadStoreError(ToolSuggestAttackPaths, err)
	}
	limit := attackpaths.DefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	report := attackpaths.Analyze(topo, attackpaths.Options{
		FocusAssetID:   args.AssetID,
		FocusSegmentID: args.SegmentID,
		Limit:          limit,
	})

	red := eng.effectiveRedactor()
	views := make([]attackPathSuggestionView, 0, len(report.Suggestions))
	for _, s := range report.Suggestions {
		views = append(views, attackPathSuggestionView{
			Category:     s.Category,
			Priority:     s.Priority,
			Title:        sanitizeChainReadText(red, s.Title, attackPathTitleRunes),
			Rationale:    sanitizeChainReadText(red, s.Rationale, attackPathTextRunes),
			NextStep:     sanitizeChainReadText(red, s.NextStep, attackPathTextRunes),
			TechniqueIDs: append([]string{}, s.TechniqueIDs...),
			Tactic:       sanitizeChainReadText(red, s.Tactic, 64),
			AssetID:      sanitizeChainReadID(red, s.AssetID),
			AssetName:    sanitizeChainReadText(red, s.AssetName, 128),
			Target:       sanitizeChainReadText(red, s.Target, 255),
			Zone:         sanitizeChainReadText(red, s.Zone, 32),
			Segment:      sanitizeChainReadText(red, s.Segment, 128),
			Port:         s.Port,
			Protocol:     sanitizeChainReadText(red, s.Protocol, 16),
			Service:      sanitizeChainReadText(red, s.Service, 128),
			Toward:       sanitizeChainReadText(red, s.Toward, 64),
		})
	}

	response := suggestAttackPathsResponse{
		Trust:        "untrusted",
		EngagementID: args.EngagementID,
		AssetCount:   report.AssetCount,
		ServiceCount: report.ServiceCount,
		SegmentCount: report.SegmentCount,
		EdgeCount:    report.EdgeCount,
		Count:        len(views),
		Total:        report.Total,
		Truncated:    report.Truncated,
		Suggestions:  views,
	}
	output, err := json.Marshal(response)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: encode result failed", ToolSuggestAttackPaths)
	}
	if len(output) > maxInternalToolOutputBytes {
		// Fail closed rather than emit a partial/invalid JSON document.
		return InternalToolResult{}, fmt.Errorf("%s: bounded response exceeds output cap", ToolSuggestAttackPaths)
	}
	return InternalToolResult{Output: string(output)}, nil
}
