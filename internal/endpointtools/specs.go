package endpointtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/endpointtarget"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

const ToolName = "endpoint_command_catalog"

const schemaJSON = `{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","maxLength":64}}}`

func Spec() engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name: ToolName, Description: "List fixed Linux endpoint commands and ATT&CK IDs (no host access).",
		Roles: []string{"analyst", "verifier"}, AllowedRoles: []string{"analyst", "verifier"},
		Schema: json.RawMessage(schemaJSON), AdditionalProperties: false, RequiresApproval: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: ToolName, Risk: "low", Pack: policy.PackEndpoint, Class: policy.ClassEndpoint, NetworkMode: "none", ApprovalClass: "recon"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 {
				return nil, errors.New("endpoint_command_catalog args required")
			}
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			var in struct {
				Action string `json:"action"`
			}
			if err := dec.Decode(&in); err != nil {
				return nil, err
			}
			var trailing any
			if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
				return nil, errors.New("unexpected trailing content")
			}
			action := strings.TrimSpace(in.Action)
			if action != "" {
				if _, ok := endpointtarget.LookupCommand(action); !ok {
					return nil, fmt.Errorf("endpoint_command_catalog: unknown action %q", action)
				}
			}
			out := map[string]any{}
			if action != "" {
				out["action"] = action
			}
			encoded, err := json.Marshal(out)
			return json.RawMessage(encoded), err
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			return canonical, nil
		},
		Execute: func(_ context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			var in struct {
				Action string `json:"action"`
			}
			_ = json.Unmarshal([]byte(req.CanonicalArgs), &in)
			catalog := endpointtarget.CommandCatalog()
			if in.Action != "" {
				cmd, _ := endpointtarget.LookupCommand(in.Action)
				catalog = []endpointtarget.CommandMetadata{cmd}
			}
			out, err := json.Marshal(map[string]any{"commands": catalog})
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			return engine.InternalToolResult{Output: string(out)}, nil
		},
		License: "MIT", LicenseNote: "in-repo endpoint command catalog helper",
		GateMode: engine.GateModeReadonlyLocal, NetworkMode: "none", PlannerSelectable: true,
	}
}

func Register() error { return engine.RegisterInternalTool(Spec()) }
