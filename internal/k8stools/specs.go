package k8stools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/k8starget"
	"pwnix/internal/policy"
)

const (
	ToolFingerprint  = "k8s_kubeconfig_fingerprint"
	ToolScenarioList = "k8s_scenario_list"
)

const fingerprintSchema = `{"type":"object","additionalProperties":false,"required":["server","ca_data_b64","context_name"],"properties":{"server":{"type":"string","minLength":1,"maxLength":512},"ca_data_b64":{"type":"string","minLength":1,"maxLength":32768},"context_name":{"type":"string","minLength":1,"maxLength":255}}}`

const scenarioSchema = `{"type":"object","additionalProperties":false,"properties":{}}`

func decodeStrict(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("args required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing content")
	}
	return nil
}

func fingerprintSpec() engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name: ToolFingerprint, Description: "Compute the canonical assigned-cluster kubeconfig fingerprint (no network/secrets).",
		Roles: []string{"analyst", "verifier"}, AllowedRoles: []string{"analyst", "verifier"},
		Schema: json.RawMessage(fingerprintSchema), AdditionalProperties: false, RequiresApproval: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: ToolFingerprint, Risk: "low", Pack: policy.PackKubernetes, Class: policy.ClassKubernetes, NetworkMode: "none", ApprovalClass: "recon"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			var in struct {
				Server      string `json:"server"`
				CADataB64   string `json:"ca_data_b64"`
				ContextName string `json:"context_name"`
			}
			if err := decodeStrict(raw, &in); err != nil {
				return nil, err
			}
			if strings.TrimSpace(in.Server) == "" || len(in.Server) > 512 || strings.TrimSpace(in.ContextName) == "" || len(in.ContextName) > 255 {
				return nil, errors.New("k8s_kubeconfig_fingerprint: invalid server/context_name")
			}
			ca, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.CADataB64))
			if err != nil || len(ca) == 0 || len(in.CADataB64) > 32768 {
				return nil, errors.New("k8s_kubeconfig_fingerprint: invalid ca_data_b64")
			}
			encoded, err := json.Marshal(map[string]any{"server": in.Server, "ca_data_b64": strings.TrimSpace(in.CADataB64), "context_name": in.ContextName})
			return json.RawMessage(encoded), err
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			return canonical, nil
		},
		Execute: func(_ context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			var in struct {
				Server      string `json:"server"`
				CADataB64   string `json:"ca_data_b64"`
				ContextName string `json:"context_name"`
			}
			if err := decodeStrict(json.RawMessage(req.CanonicalArgs), &in); err != nil {
				return engine.InternalToolResult{}, err
			}
			ca, err := base64.StdEncoding.DecodeString(in.CADataB64)
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			out, err := json.Marshal(map[string]any{"fingerprint": k8starget.ClusterFingerprint(in.Server, ca, in.ContextName)})
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			return engine.InternalToolResult{Output: string(out)}, nil
		},
		License: "MIT", LicenseNote: "in-repo assigned cluster fingerprint helper",
		GateMode: engine.GateModeReadonlyLocal, NetworkMode: "none", PlannerSelectable: true,
	}
}

func scenarioSpec() engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name: ToolScenarioList, Description: "List allowlisted M10 Kubernetes scenario metadata and ATT&CK IDs (no cluster access).",
		Roles: []string{"analyst", "verifier"}, AllowedRoles: []string{"analyst", "verifier"},
		Schema: json.RawMessage(scenarioSchema), AdditionalProperties: false, RequiresApproval: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: ToolScenarioList, Risk: "low", Pack: policy.PackKubernetes, Class: policy.ClassKubernetes, NetworkMode: "none", ApprovalClass: "recon"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			var in map[string]any
			if err := decodeStrict(raw, &in); err != nil {
				return nil, err
			}
			if len(in) != 0 {
				return nil, errors.New("k8s_scenario_list: no arguments accepted")
			}
			return json.RawMessage(`{}`), nil
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			return canonical, nil
		},
		Execute: func(context.Context, engine.InternalToolRequest) (engine.InternalToolResult, error) {
			out, err := json.Marshal(map[string]any{"scenarios": k8starget.Scenarios()})
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			return engine.InternalToolResult{Output: string(out)}, nil
		},
		License: "MIT", LicenseNote: "in-repo assigned cluster scenario metadata helper",
		GateMode: engine.GateModeReadonlyLocal, NetworkMode: "none", PlannerSelectable: true,
	}
}

func Register() error {
	if err := engine.RegisterInternalTool(fingerprintSpec()); err != nil {
		return fmt.Errorf("k8stools: register %s: %w", ToolFingerprint, err)
	}
	return engine.RegisterInternalTool(scenarioSpec())
}
