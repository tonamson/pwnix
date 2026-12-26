package identitytools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/identitytarget"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

const ToolName = "identity_target_validate"

const schemaJSON = `{"type":"object","additionalProperties":false,"required":["provider_kind","tenant_id","endpoint","allowed_hosts"],"properties":{"provider_kind":{"type":"string","enum":["entra","okta","google"]},"tenant_id":{"type":"string","minLength":1,"maxLength":255},"endpoint":{"type":"string","minLength":1,"maxLength":512},"allowed_hosts":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":32}}}`

type args struct {
	ProviderKind string   `json:"provider_kind"`
	TenantID     string   `json:"tenant_id"`
	Endpoint     string   `json:"endpoint"`
	AllowedHosts []string `json:"allowed_hosts"`
}

func decode(raw json.RawMessage) (args, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return args{}, errors.New("identity_target_validate args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var in args
	if err := dec.Decode(&in); err != nil {
		return args{}, fmt.Errorf("identity_target_validate args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return args{}, errors.New("identity_target_validate args: unexpected trailing content")
	}
	switch strings.ToLower(strings.TrimSpace(in.ProviderKind)) {
	case "entra", "okta", "google":
	default:
		return args{}, errors.New("identity_target_validate: provider_kind must be entra|okta|google")
	}
	if strings.TrimSpace(in.TenantID) == "" || len(in.TenantID) > 255 {
		return args{}, errors.New("identity_target_validate: tenant_id is required")
	}
	if err := identitytarget.ValidateEndpoint(in.Endpoint, in.AllowedHosts); err != nil {
		return args{}, err
	}
	return in, nil
}

func ValidateArgs(raw json.RawMessage) (json.RawMessage, error) {
	in, err := decode(raw)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(map[string]any{
		"provider_kind": strings.ToLower(strings.TrimSpace(in.ProviderKind)),
		"tenant_id":     in.TenantID,
		"endpoint":      in.Endpoint,
		"allowed_hosts": in.AllowedHosts,
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

func Spec() engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name:                 ToolName,
		Description:          "Validate an assigned identity target endpoint/provider/tenant against the explicit host allowlist (no DB, network or secrets).",
		Roles:                []string{"analyst", "verifier"},
		AllowedRoles:         []string{"analyst", "verifier"},
		Schema:               json.RawMessage(schemaJSON),
		AdditionalProperties: false,
		RequiresApproval:     false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{
				Name: ToolName, Risk: "low", Pack: policy.PackIdentity,
				Class: policy.ClassIdentity, NetworkMode: "none",
				ApprovalClass: "recon", RequiresApproval: false,
			}, nil
		},
		Validate: ValidateArgs,
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			if _, err := decode(canonical); err != nil {
				return nil, err
			}
			return canonical, nil
		},
		Execute: func(_ context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			in, err := decode(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			encoded, err := json.Marshal(map[string]any{
				"valid":         true,
				"host":          hostOf(in.Endpoint),
				"provider_kind": strings.ToLower(strings.TrimSpace(in.ProviderKind)),
				"tenant_id":     in.TenantID,
			})
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			return engine.InternalToolResult{Output: string(encoded)}, nil
		},
		License:           "MIT",
		LicenseNote:       "in-repo assigned identity target validation helper",
		GateMode:          engine.GateModeReadonlyLocal,
		NetworkMode:       "none",
		PlannerSelectable: true,
	}
}

func hostOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndex(raw, ":"); i >= 0 && strings.Count(raw, ":") == 1 {
		raw = raw[:i]
	}
	return strings.ToLower(strings.TrimSuffix(raw, "."))
}

func Register() error { return engine.RegisterInternalTool(Spec()) }
