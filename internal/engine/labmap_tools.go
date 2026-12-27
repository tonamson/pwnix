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
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/owasplab"
	"pwnix/internal/policy"
)

const (
	// ToolLabmapQuery is the read-only embedded OWASP lab map query tool.
	ToolLabmapQuery = "labmap_query"
	// maxLabmapQueryOutputBytes bounds the agent-facing tool output.
	maxLabmapQueryOutputBytes = 48 * 1024
)

const labmapQuerySchema = `{"type":"object","additionalProperties":false,"required":["query"],"properties":{"query":{"type":"string","enum":["list","category","app","chain"]},"value":{"type":"string","maxLength":128},"json":{"type":"boolean"}}}`

func labmapQueryRoles() []string {
	return []string{
		agents.RolePlanner,
		agents.RoleRecon,
		agents.RoleAnalyst,
		agents.RoleExploit,
		agents.RoleVerifier,
		agents.RoleLabReplay,
		agents.RoleREAAnalyst,
		agents.RoleCodeAnalyst,
		agents.RoleVulnResearcher,
		agents.RoleExploitDev,
		agents.RolePOCVerifier,
		agents.RoleAPTOperator,
		agents.RoleExploitResearcher,
	}
}

type labmapQueryArgs struct {
	Query string `json:"query"`
	Value string `json:"value,omitempty"`
	JSON  bool   `json:"json,omitempty"`
}

func validateLabmapQueryArgs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 4096 {
		return nil, errors.New("arguments are required and must be <= 4KiB")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("arguments must be a JSON object")
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawFields); err != nil {
		return nil, err
	}
	for field, value := range rawFields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, fmt.Errorf("%s must not be null", field)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var args labmapQueryArgs
	if err := dec.Decode(&args); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return nil, err
	}
	args.Query = strings.ToLower(strings.TrimSpace(args.Query))
	args.Value = strings.TrimSpace(args.Value)
	if len(args.Value) > 128 {
		return nil, errors.New("value exceeds 128 characters")
	}
	if _, err := owasplab.QueryMap(owasplab.Query{Mode: args.Query, Value: args.Value, JSON: args.JSON}); err != nil {
		return nil, err
	}
	canonical := map[string]any{"query": args.Query}
	if args.Value != "" {
		canonical["value"] = args.Value
	}
	if args.JSON {
		canonical["json"] = true
	}
	return json.Marshal(canonical)
}

func sanitizeLabmapQueryArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	return append(json.RawMessage(nil), canonical...), nil
}

func labmapQueryPolicyMeta(json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             ToolLabmapQuery,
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

func labmapQuerySpec() InternalToolSpec {
	return InternalToolSpec{
		Name:              ToolLabmapQuery,
		Description:       "Read-only query over the embedded OWASP Top 10 validation-lab map. Required args: {\"query\":\"list\"}, {\"query\":\"category\",\"value\":\"A01\"}, {\"query\":\"app\",\"value\":\"juice-shop\"}, or {\"query\":\"chain\",\"value\":\"end_to_end_web_validation\"}. Always include the exact key \"query\" (not mode); no network, files, secrets or target data.",
		Roles:             labmapQueryRoles(),
		AllowedRoles:      labmapQueryRoles(),
		Schema:            json.RawMessage(labmapQuerySchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta:        labmapQueryPolicyMeta,
		Validate:          validateLabmapQueryArgs,
		Sanitize:          sanitizeLabmapQueryArgs,
		Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			_ = ctx
			var args labmapQueryArgs
			if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
				return InternalToolResult{}, errors.New("engine: labmap_query args invalid")
			}
			out, err := owasplab.QueryMap(owasplab.Query{Mode: args.Query, Value: args.Value, JSON: args.JSON})
			if err != nil {
				return InternalToolResult{}, err
			}
			raw, err := json.Marshal(out)
			if err != nil {
				return InternalToolResult{}, errors.New("engine: labmap_query encode failed")
			}
			if len(raw) > maxLabmapQueryOutputBytes {
				return InternalToolResult{}, errors.New("engine: labmap_query output exceeds bound")
			}
			return InternalToolResult{Output: string(raw)}, nil
		},
	}
}

func init() {
	if err := RegisterInternalTool(labmapQuerySpec()); err != nil {
		panic(fmt.Sprintf("engine: register %s internal tool: %v", ToolLabmapQuery, err))
	}
}
