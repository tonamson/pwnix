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
	"unicode/utf8"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/store"
)

// ToolListAvailableTools is the worker-facing, read-only, engagement-scoped
// tool catalog. It reuses the shared ToolMatrix builder; it is not a second
// registry and never duplicates the assistant's global list_tools tool.
const ToolListAvailableTools = "list_available_tools"

const listAvailableToolsSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}}}`

const maxToolMatrixSummaryBytes = 4096

func listAvailableToolsRoleList() []string {
	return []string{
		agents.RoleRecon,
		agents.RoleAnalyst,
		agents.RoleExploit,
		agents.RoleVerifier,
		agents.RoleLabReplay,
		agents.RoleREAAnalyst,
		agents.RoleReporter,
		agents.RoleCurator,
		researchtools.RoleCodeAnalyst,
		researchtools.RoleVulnResearcher,
		researchtools.RoleExploitDev,
		researchtools.RolePOCVerifier,
		agents.RoleAPTOperator,
		agents.RoleExploitResearcher,
	}
}

func listAvailableToolsRoleAllowed(role string) bool {
	role = strings.TrimSpace(role)
	for _, allowed := range listAvailableToolsRoleList() {
		if role == allowed {
			return true
		}
	}
	return false
}

func validListAvailableEngagementID(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if i == 0 {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
			continue
		}
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

func validateListAvailableToolsArgs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("engagement_id is required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var args struct {
		EngagementID string `json:"engagement_id"`
	}
	if err := dec.Decode(&args); err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return nil, fmt.Errorf("args: %w", err)
	}
	if !validListAvailableEngagementID(args.EngagementID) {
		return nil, errors.New("engagement_id is required and must match the engagement id pattern")
	}
	return json.Marshal(args)
}

func sanitizeListAvailableToolsArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	return append(json.RawMessage(nil), canonical...), nil
}

func listAvailableToolsPolicyMeta(json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             ToolListAvailableTools,
		Pack:             "",
		Class:            policy.ClassInternal,
		Risk:             "low",
		RequiresApproval: false,
		NetworkMode:      "local",
		ApprovalClass:    "recon",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "recon"},
	}, nil
}

func listAvailableToolsSpec() InternalToolSpec {
	return InternalToolSpec{
		Name:              ToolListAvailableTools,
		Description:       "Read the policy-filtered, role-filtered ToolMatrix catalog for one engagement. Operator-only tools are omitted; unavailable tools include an exact reason. Read-only local control-plane tool; no sandbox/target execution, no secrets.",
		Roles:             listAvailableToolsRoleList(),
		AllowedRoles:      listAvailableToolsRoleList(),
		Schema:            json.RawMessage(listAvailableToolsSchema),
		PolicyMeta:        listAvailableToolsPolicyMeta,
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		Validate:          validateListAvailableToolsArgs,
		Sanitize:          sanitizeListAvailableToolsArgs,
		Execute:           executeListAvailableTools,
	}
}

func init() {
	if err := RegisterInternalTool(listAvailableToolsSpec()); err != nil {
		panic(fmt.Sprintf("engine: register %s internal tool: %v", ToolListAvailableTools, err))
	}
}

// FilterToolMatrixForWorker removes operator-only entries completely from a
// worker-visible catalog (fail-closed: their existence is not disclosed) and
// returns a deep copy. Unavailable non-operator entries are preserved with
// their UnavailableReason.
func FilterToolMatrixForWorker(entries []ToolMatrixEntry) []ToolMatrixEntry {
	out := make([]ToolMatrixEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.OperatorOnly {
			continue
		}
		out = append(out, cloneToolMatrixEntry(entry))
	}
	return out
}

// FormatToolMatrixSummary renders a compact, deterministic, secret-free
// planner prompt-context summary. Only planner-selectable, non-operator-only
// tools are included; descriptions/schemas are omitted and output is bounded.
func FormatToolMatrixSummary(entries []ToolMatrixEntry) string {
	lines := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.OperatorOnly || !entry.PlannerSelectable {
			continue
		}
		line := fmt.Sprintf("- %s [%s] risk=%s approval=%s requires_approval=%t available=%t",
			sanitizeMatrixSummaryField(entry.Name), sanitizeMatrixSummaryField(string(entry.Source)),
			sanitizeMatrixSummaryField(entry.Risk), sanitizeMatrixSummaryField(entry.ApprovalClass),
			entry.RequiresApproval, entry.Available)
		if !entry.Available && strings.TrimSpace(entry.UnavailableReason) != "" {
			line += " unavailable=" + sanitizeMatrixSummaryField(inteltools.RedactText(entry.UnavailableReason))
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	out := strings.Join(lines, "\n")
	if len(out) <= maxToolMatrixSummaryBytes {
		return out
	}
	const suffix = "\n...[truncated]"
	limit := maxToolMatrixSummaryBytes - len(suffix)
	if limit < 0 {
		limit = 0
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return out[:cut] + suffix
}

func sanitizeMatrixSummaryField(value string) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	var b strings.Builder
	for _, r := range value {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
		if b.Len() >= 256 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func (e *Engine) toolMatrixImageProbe() func(context.Context, string) error {
	if e == nil {
		return nil
	}
	prober, ok := e.Tools.(interface {
		ProbeImage(context.Context, string) error
	})
	if !ok || prober == nil {
		return nil
	}
	return prober.ProbeImage
}

type listAvailableToolsResponse struct {
	Trust          string            `json:"trust"`
	EngagementID   string            `json:"engagement_id"`
	Role           string            `json:"role"`
	Count          int               `json:"count"`
	Tools          []ToolMatrixEntry `json:"tools"`
	Truncated      bool              `json:"truncated,omitempty"`
	OmittedCount   int               `json:"omitted_count,omitempty"`
	SchemasOmitted bool              `json:"schemas_omitted,omitempty"`
}

func executeListAvailableTools(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng := internalToolEngine(ctx)
	if eng == nil || eng.Store == nil {
		return InternalToolResult{}, errors.New("engine: list_available_tools requires an engine store")
	}
	role := strings.TrimSpace(req.Role)
	if !listAvailableToolsRoleAllowed(role) {
		return InternalToolResult{}, fmt.Errorf("engine: role %q is not allowed to call %s", role, ToolListAvailableTools)
	}
	canonical, err := validateListAvailableToolsArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("list_available_tools: %w", err)
	}
	var args struct {
		EngagementID string `json:"engagement_id"`
	}
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("list_available_tools: decode args: %w", err)
	}
	requestEngagement := strings.TrimSpace(req.EngagementID)
	if requestEngagement == "" || args.EngagementID != requestEngagement {
		return InternalToolResult{}, errors.New("list_available_tools: engagement_id does not match request engagement")
	}
	engagement, err := eng.Store.GetEngagement(ctx, args.EngagementID)
	if errors.Is(err, store.ErrNotFound) {
		return InternalToolResult{}, errors.New("list_available_tools: engagement not found")
	}
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("list_available_tools: load engagement: %w", err)
	}
	now := eng.now()
	if !engagement.Authorized(now) {
		return InternalToolResult{}, errors.New("list_available_tools: engagement is not active or is outside its authorized validity window")
	}
	pol, err := eng.Store.GetEngagementPolicy(ctx, engagement.ID)
	if errors.Is(err, store.ErrNotFound) {
		polValue := defaultPolicy(engagement.ID)
		pol = &polValue
	} else if err != nil {
		return InternalToolResult{}, fmt.Errorf("list_available_tools: load engagement policy: %w", err)
	}
	entries, err := BuildToolMatrixContext(ctx, eng.Store, engagement, *pol, role, now, eng.toolMatrixImageProbe())
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("list_available_tools: build tool matrix: %w", err)
	}
	entries = FilterToolMatrixForWorker(entries)
	response := listAvailableToolsResponse{
		Trust:        "untrusted",
		EngagementID: engagement.ID,
		Role:         role,
		Count:        len(entries),
		Tools:        entries,
	}
	output, err := encodeListAvailableToolsResponse(response)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("list_available_tools: encode result: %w", err)
	}
	return InternalToolResult{Output: output}, nil
}

func encodeListAvailableToolsResponse(response listAvailableToolsResponse) (string, error) {
	marshal := func(value listAvailableToolsResponse) ([]byte, error) {
		return json.Marshal(value)
	}
	raw, err := marshal(response)
	if err != nil {
		return "", err
	}
	if len(raw) <= maxInternalToolOutputBytes {
		return string(raw), nil
	}
	if response.Tools == nil {
		response.Tools = []ToolMatrixEntry{}
	}
	// Large schemas are omitted first while preserving every tool row.
	trimmed := response
	trimmed.SchemasOmitted = true
	trimmed.Tools = make([]ToolMatrixEntry, len(response.Tools))
	for i, entry := range response.Tools {
		entry.InputSchema = nil
		trimmed.Tools[i] = entry
	}
	raw, err = marshal(trimmed)
	if err != nil {
		return "", err
	}
	if len(raw) <= maxInternalToolOutputBytes {
		return string(raw), nil
	}
	// Deterministically bound the row count if the catalog is still too large.
	total := len(trimmed.Tools)
	for n := total - 1; n >= 0; n-- {
		candidate := trimmed
		candidate.Tools = trimmed.Tools[:n]
		if candidate.Tools == nil {
			candidate.Tools = []ToolMatrixEntry{}
		}
		candidate.Count = n
		candidate.Truncated = true
		candidate.OmittedCount = total - n
		raw, err = marshal(candidate)
		if err != nil {
			return "", err
		}
		if len(raw) <= maxInternalToolOutputBytes {
			return string(raw), nil
		}
	}
	candidate := trimmed
	candidate.Tools = []ToolMatrixEntry{}
	candidate.Count = 0
	candidate.Truncated = true
	candidate.OmittedCount = total
	raw, err = marshal(candidate)
	if err != nil {
		return "", err
	}
	if len(raw) > maxInternalToolOutputBytes {
		return "", errors.New("bounded catalog response exceeds output cap")
	}
	return string(raw), nil
}
