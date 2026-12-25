package phase3tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/labservice"
	"pwnix/internal/policy"
)

type LabServiceStartArgs struct {
	Service string `json:"service"`
	RunID   string `json:"run_id"`
}

type LabServiceIDArgs struct {
	ServiceID string `json:"service_id"`
}

type LabServiceActionArgs struct {
	ServiceID string          `json:"service_id"`
	Action    string          `json:"action"`
	Params    json.RawMessage `json:"params"`
}

type LabServiceReconcileArgs struct {
	EngagementID string `json:"engagement_id"`
}

func decodeStrictObject(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("arguments are required")
	}
	if len(trimmed) > 64*1024 {
		return errors.New("arguments exceed 64KiB")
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

func decodeStrictParams(raw json.RawMessage) (map[string]any, json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("params is required")
	}
	if len(trimmed) > 64*1024 {
		return nil, nil, errors.New("params exceeds 64KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, nil, fmt.Errorf("params: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("params has trailing content")
	}
	obj, ok := value.(map[string]any)
	if !ok || obj == nil {
		return nil, nil, errors.New("params must be a JSON object")
	}
	canonical, err := json.Marshal(obj)
	if err != nil {
		return nil, nil, err
	}
	return obj, canonical, nil
}

type rawStartArgs struct {
	Service string `json:"service"`
	RunID   string `json:"run_id"`
}

type rawServiceIDArgs struct {
	ServiceID string `json:"service_id"`
}

type rawActionArgs struct {
	ServiceID string          `json:"service_id"`
	Action    string          `json:"action"`
	Params    json.RawMessage `json:"params"`
}

type rawReconcileArgs struct {
	EngagementID string `json:"engagement_id"`
}

func parseStartArgsStrict(raw json.RawMessage) (LabServiceStartArgs, error) {
	var in rawStartArgs
	if err := decodeStrictObject(raw, &in); err != nil {
		return LabServiceStartArgs{}, err
	}
	if !serviceIDPattern.MatchString(in.Service) {
		return LabServiceStartArgs{}, errors.New("service is required and must be a known descriptor name")
	}
	if _, ok := labservice.LookupDescriptor(in.Service); !ok {
		return LabServiceStartArgs{}, fmt.Errorf("unknown lab service %q", in.Service)
	}
	if !serviceIDPattern.MatchString(in.RunID) {
		return LabServiceStartArgs{}, errors.New("run_id is required and must be an identifier")
	}
	return LabServiceStartArgs{Service: in.Service, RunID: in.RunID}, nil
}

func parseStartArgs(raw json.RawMessage) (LabServiceStartArgs, error) {
	return parseStartArgsStrict(raw)
}

func parseServiceIDArgsStrict(raw json.RawMessage) (LabServiceIDArgs, error) {
	var in rawServiceIDArgs
	if err := decodeStrictObject(raw, &in); err != nil {
		return LabServiceIDArgs{}, err
	}
	if !serviceIDPattern.MatchString(in.ServiceID) {
		return LabServiceIDArgs{}, errors.New("service_id is required and must be an identifier")
	}
	return LabServiceIDArgs{ServiceID: in.ServiceID}, nil
}

func parseServiceIDArgs(raw json.RawMessage) (LabServiceIDArgs, error) {
	return parseServiceIDArgsStrict(raw)
}

func parseActionArgsStrict(raw json.RawMessage) (LabServiceActionArgs, map[string]any, error) {
	var in rawActionArgs
	if err := decodeStrictObject(raw, &in); err != nil {
		return LabServiceActionArgs{}, nil, err
	}
	if !serviceIDPattern.MatchString(in.ServiceID) {
		return LabServiceActionArgs{}, nil, errors.New("service_id is required and must be an identifier")
	}
	if !actionNameRe.MatchString(in.Action) {
		return LabServiceActionArgs{}, nil, errors.New("action is required and must be an allowlisted action name")
	}
	paramsObj, canonical, err := decodeStrictParams(in.Params)
	if err != nil {
		return LabServiceActionArgs{}, nil, err
	}
	return LabServiceActionArgs{ServiceID: in.ServiceID, Action: in.Action, Params: canonical}, paramsObj, nil
}

func parseActionArgs(raw json.RawMessage) (LabServiceActionArgs, map[string]any, error) {
	return parseActionArgsStrict(raw)
}

func canonicalActionArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, _, err := parseActionArgsStrict(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(args)
}

func parseReconcileArgsStrict(raw json.RawMessage) (LabServiceReconcileArgs, error) {
	var in rawReconcileArgs
	if err := decodeStrictObject(raw, &in); err != nil {
		return LabServiceReconcileArgs{}, err
	}
	if !serviceIDPattern.MatchString(in.EngagementID) {
		return LabServiceReconcileArgs{}, errors.New("engagement_id is required and must be an identifier")
	}
	return LabServiceReconcileArgs{EngagementID: in.EngagementID}, nil
}

func parseReconcileArgs(raw json.RawMessage) (LabServiceReconcileArgs, error) {
	return parseReconcileArgsStrict(raw)
}

func serviceEnumJSON() string {
	descs := labservice.Phase3Descriptors()
	names := make([]string, 0, len(descs))
	for _, d := range descs {
		names = append(names, d.Name)
	}
	b, _ := json.Marshal(names)
	return string(b)
}

func startSchema() json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"service":{"type":"string","enum":%s},
			"run_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"}
		},
		"required":["service","run_id"]
	}`, serviceEnumJSON()))
}

func serviceIDSchema() json.RawMessage {
	return json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"service_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"}
		},
		"required":["service_id"]
	}`)
}

func actionSchema() json.RawMessage {
	return json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"service_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"},
			"action":{"type":"string","minLength":2,"maxLength":64,"pattern":"^[a-z][a-z0-9_]{1,63}$"},
			"params":{"type":"object"}
		},
		"required":["service_id","action","params"]
	}`)
}

func reconcileSchema() json.RawMessage {
	return json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"}
		},
		"required":["engagement_id"]
	}`)
}

// Specs returns the five Phase 3 internal service tool specs bound to exec.
func Specs(exec *Executor) []engine.InternalToolSpec {
	return []engine.InternalToolSpec{
		phase3Spec(exec, ToolLabServiceStart, "Queue an approved Phase 3 lab service start (lab-only descriptor, global + engagement lab policy and runner/image gates fail closed).", []string{"exploit"}, startSchema()),
		phase3Spec(exec, ToolLabServiceStop, "Queue an approved stop/cleanup of a Phase 3 lab service with container, volume and network attestation.", []string{"exploit"}, serviceIDSchema()),
		phase3Spec(exec, ToolLabServiceStatus, "Return persisted metadata/status/health for a Phase 3 lab service (no secrets, no dind calls).", []string{"exploit", "verifier"}, serviceIDSchema()),
		phase3Spec(exec, ToolLabServiceAction, "Record a strictly validated allowlisted action for a Phase 3 lab service; chisel pivot targets are scope-checked (exclude wins) before approval (baseline action execution is record-only pending).", []string{"exploit"}, actionSchema()),
		phase3Spec(exec, ToolLabServiceReconcile, "Queue an approved Phase 3 lab reconcile that removes orphan containers/volumes/networks and refreshes availability (requires explicit global + engagement lab profile opt-in).", []string{"exploit"}, reconcileSchema()),
	}
}

func phase3Spec(exec *Executor, name, description string, roles []string, schema json.RawMessage) engine.InternalToolSpec {
	targetExtractor := engine.NoTargetExtractor()
	if name == ToolLabServiceAction {
		targetExtractor = labServiceActionTargetExtractor
	}
	return engine.InternalToolSpec{
		Name:              name,
		Description:       description,
		Roles:             append([]string(nil), roles...),
		Schema:            schema,
		GateMode:          engine.GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		Pack:              policy.PackPhase3,
		Class:             string(policy.ClassPhase3),
		TargetExtractor:   targetExtractor,
		NetworkMode:       "lab_isolated",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: false,
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			return exec.validateArgs(context.Background(), name, raw)
		},
		Sanitize: func(canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
			return exec.sanitizeArgs(context.Background(), name, canonical, eng, scopeRules, redactor)
		},
		PolicyMeta: func(validatedArgs json.RawMessage) (policy.ToolMeta, error) {
			return exec.policyMeta(context.Background(), name, validatedArgs)
		},
		ApprovalHash: func(engagementID string, validatedArgs json.RawMessage, meta policy.ToolMeta) (string, error) {
			return exec.approvalHash(context.Background(), engagementID, name, validatedArgs, meta)
		},
		ValidateContext: func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
			return exec.validateArgs(ctx, name, raw)
		},
		SanitizeContext: func(ctx context.Context, canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
			return exec.sanitizeArgs(ctx, name, canonical, eng, scopeRules, redactor)
		},
		PolicyMetaContext: func(ctx context.Context, validatedArgs json.RawMessage) (policy.ToolMeta, error) {
			return exec.policyMeta(ctx, name, validatedArgs)
		},
		ApprovalHashContext: func(ctx context.Context, engagementID string, validatedArgs json.RawMessage, meta policy.ToolMeta) (string, error) {
			return exec.approvalHash(ctx, engagementID, name, validatedArgs, meta)
		},
		ApprovalPreviewContext: func(ctx context.Context, validatedArgs json.RawMessage, meta policy.ToolMeta) (json.RawMessage, error) {
			return exec.approvalPreview(ctx, "", name, validatedArgs, meta)
		},
		Execute: func(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			return exec.execute(ctx, req)
		},
	}
}

// RegisterInternalTools installs the Phase 3 internal tool specs in the shared
// engine registry. Already-registered specs are left intact (idempotent).
func RegisterInternalTools(exec *Executor) error {
	for _, spec := range Specs(exec) {
		if _, exists := engine.LookupInternalTool(spec.Name); exists {
			continue
		}
		if err := engine.RegisterInternalTool(spec); err != nil {
			if _, exists := engine.LookupInternalTool(spec.Name); exists {
				continue
			}
			return fmt.Errorf("phase3tools: register %s: %w", spec.Name, err)
		}
	}
	return nil
}

// ToolRoles returns the registered roles for a Phase 3 tool name.
func ToolRoles(name string) []string {
	for _, spec := range Specs(&Executor{}) {
		if spec.Name == name {
			return append([]string(nil), spec.Roles...)
		}
	}
	return nil
}
