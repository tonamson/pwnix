package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/services"
	"pwnix/internal/store"
)

// U3 action tool names registered once in the shared internal tool registry.
// They are exposed as the dedicated U3 source in ToolMatrix; no duplicate
// registry, route or table is introduced.
const (
	ToolServiceProfilesList   = "service_profiles_list"
	ToolSessionCreate         = "session_create"
	ToolSessionAction         = "session_action"
	ToolSessionGet            = "session_get"
	ToolSessionActionsList    = "session_actions_list"
	ToolCloudResourcesList    = "cloud_resources_list"
	ToolCleanupAttestationGet = "cleanup_attestation_get"
)

const (
	u3ReadMaxOutputBytes   = maxInternalToolOutputBytes
	u3ReadMetadataMaxBytes = 16 * 1024
	u3ReadDefaultLimit     = 50
	u3ReadMaxLimit         = 100
	u3MaxActionInputBytes  = 64 * 1024
)

var (
	u3IDPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	u3ProfilePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	u3ActionPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	u3CredRefPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	u3ArtifactPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

const (
	u3IDSchema       = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}`
	u3ProfileSchema  = `{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}`
	u3ActionSchema   = `{"type":"string","minLength":2,"maxLength":64,"pattern":"^[a-z][a-z0-9_]{1,63}$"}`
	u3CredRefSchema  = `{"type":"string","minLength":1,"maxLength":256,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$"}`
	u3ArtifactSchema = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}`
)

const u3ServiceProfilesListSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":` + u3IDSchema + `,"profile":` + u3ProfileSchema + `}}`

const u3SessionCreateSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","service_profile","segment_id"],"properties":{"engagement_id":` + u3IDSchema + `,"service_profile":` + u3ProfileSchema + `,"kind":{"type":"string","enum":["service","c2","pivot"]},"image_ref":{"type":"string","minLength":1,"maxLength":256},"segment_id":` + u3IDSchema + `}}`

const u3SessionActionInputSchema = `{"type":"object","additionalProperties":false,"properties":{"cmd":{"type":"array","minItems":1,"maxItems":256,"items":{"type":"string","minLength":1,"maxLength":4096}},"path":{"type":"string","maxLength":512},"op":{"type":"string"},"protocol":{"type":"string"},"port":{},"segment_id":{"type":"string"},"listener_id":{"type":"string"},"credential_ref":{"type":"string"},"from_segment_id":{"type":"string"},"to_segment_id":{"type":"string"},"cidr":{"type":"string"},"target":{"type":"string"},"dc":{"type":"string"},"hostname":{"type":"string"},"targets":{"type":"array"},"module":{"type":"string"},"options":{"type":"object"},"payload":{"type":"string"},"run_as_job":{"type":"boolean"},"query":{"type":"string"},"adversary_id":{"type":"string"},"ability_ids":{"type":"array"},"planner":{"type":"string"},"group":{"type":"string"},"operation_id":{"type":"string"},"analyze":{"type":"boolean"},"interface":{"type":"string"},"reason":{"type":"string"}}}`

const u3SessionActionSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","session_id","op"],"properties":{"engagement_id":` + u3IDSchema + `,"session_id":` + u3IDSchema + `,"op":{"type":"string","enum":["start","health","rotate","stop","exec","file_upload","file_download","service_action","listener","route"]},"action":` + u3ActionSchema + `,"input":` + u3SessionActionInputSchema + `,"credential_ref":` + u3CredRefSchema + `,"path":{"type":"string","minLength":1,"maxLength":512},"artifact_id":` + u3ArtifactSchema + `}}`

const u3SessionGetSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","session_id"],"properties":{"engagement_id":` + u3IDSchema + `,"session_id":` + u3IDSchema + `}}`

const u3SessionActionsListSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","session_id"],"properties":{"engagement_id":` + u3IDSchema + `,"session_id":` + u3IDSchema + `,"limit":{"type":"integer","minimum":1,"maximum":100}}}`

const u3CloudResourcesListSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":` + u3IDSchema + `,"status":{"type":"string","enum":["discovered","created","deleted","orphaned"]},"provider":{"type":"string","enum":["aws","azure","gcp"]},"limit":{"type":"integer","minimum":1,"maximum":100}}}`

const u3CleanupAttestationGetSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","run_id"],"properties":{"engagement_id":` + u3IDSchema + `,"run_id":` + u3IDSchema + `,"limit":{"type":"integer","minimum":1,"maximum":100}}}`

func u3ReadRoles() []string {
	return []string{agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier}
}

func u3MutationRoles() []string {
	return []string{agents.RoleExploit}
}

func u3ReadPolicyMeta(name string) policy.ToolMeta {
	return policy.ToolMeta{
		Name:             name,
		Class:            policy.ClassInternal,
		Risk:             "low",
		RequiresApproval: false,
		NetworkMode:      "local",
		ApprovalClass:    "recon",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "recon"},
	}
}

func u3MutationPolicyMeta(name string) policy.ToolMeta {
	return policy.ToolMeta{
		Name:             name,
		Pack:             "phase3",
		Class:            policy.ClassInternal,
		Risk:             "high",
		RequiresApproval: true,
		NetworkMode:      "lab_isolated",
		ApprovalClass:    "destructive",
		ActionKey:        "session_action",
		ActionClasses:    map[string]string{"session_action": "session_action"},
	}
}

func u3CopyArgs(raw json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	return append(json.RawMessage(nil), raw...), nil
}

func u3MutationPolicyMetaContext(ctx context.Context, name string, raw json.RawMessage) policy.ToolMeta {
	meta := u3MutationPolicyMeta(name)
	e := internalToolEngine(ctx)
	if e == nil || e.Store == nil || e.Services == nil {
		return meta
	}
	registry := e.Services.Registry
	if registry == nil {
		registry = services.BuiltinRegistry()
	}
	profileName := ""
	switch name {
	case ToolSessionCreate:
		var args u3SessionCreateArgs
		if json.Unmarshal(raw, &args) == nil {
			profileName = strings.TrimSpace(args.ServiceProfile)
		}
	case ToolSessionAction:
		var args u3SessionActionArgs
		if json.Unmarshal(raw, &args) == nil && strings.TrimSpace(args.SessionID) != "" {
			if sess, err := e.Store.GetSession(ctx, args.SessionID); err == nil && sess != nil {
				profileName = domain.ServiceProfileFromSessionMetadata(sess.MetadataJSON)
			}
		}
	}
	if profileName == "" {
		return meta
	}
	if profile, ok := registry.Get(profileName); ok {
		// Preserve the exact phase3 tool profile policy while keeping the
		// session_action approval class for EvaluateV2/campaign rules.
		meta.Name = profile.Name
		meta.Pack = "phase3"
		meta.Class = policy.ClassInternal
		meta.Risk = "high"
		meta.RequiresApproval = true
		meta.ApprovalClass = "destructive"
		meta.ActionKey = "session_action"
		meta.ActionClasses = map[string]string{"session_action": "session_action"}
		meta.LabProfile = profile.LabProfile
		meta.LabOnly = profile.LabOnly
	}
	return meta
}

func u3ReadSpec(name, description, schema string, roles []string, capMetric string, validate func(json.RawMessage) (json.RawMessage, error), execute func(context.Context, InternalToolRequest) (InternalToolResult, error)) InternalToolSpec {
	return InternalToolSpec{
		Name:              name,
		Description:       description,
		Roles:             append([]string(nil), roles...),
		AllowedRoles:      append([]string(nil), roles...),
		Schema:            json.RawMessage(schema),
		PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return u3ReadPolicyMeta(name), nil },
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         capMetric,
		PlannerSelectable: true,
		Validate:          validate,
		Sanitize:          u3CopyArgs,
		Execute:           execute,
	}
}

func u3MutationSpec(name, description, schema string, capMetric string, targetExtractor TargetExtractor, validate func(json.RawMessage) (json.RawMessage, error), sanitize func(json.RawMessage, domain.Engagement, []domain.ScopeRule, intel.Redactor) (json.RawMessage, error), execute func(context.Context, InternalToolRequest) (InternalToolResult, error)) InternalToolSpec {
	var binding *ApprovalBinding
	if name == ToolSessionCreate {
		binding = &ApprovalBinding{
			Kind:         string(domain.ApprovalKindServiceAction),
			Consumer:     ApprovalConsumerService,
			BuildPayload: u3SessionCreateApprovalPayload,
			ComputeHash:  u3SessionCreateApprovalHash,
		}
	} else {
		binding = &ApprovalBinding{
			Kind:         string(domain.ApprovalKindServiceAction),
			Consumer:     ApprovalConsumerService,
			BuildPayload: u3SessionActionApprovalPayload,
			ComputeHash:  u3SessionActionApprovalHash,
		}
	}
	return InternalToolSpec{
		Name:         name,
		Description:  description,
		Roles:        u3MutationRoles(),
		AllowedRoles: u3MutationRoles(),
		Schema:       json.RawMessage(schema),
		PolicyMeta:   func(json.RawMessage) (policy.ToolMeta, error) { return u3MutationPolicyMeta(name), nil },
		PolicyMetaContext: func(ctx context.Context, raw json.RawMessage) (policy.ToolMeta, error) {
			return u3MutationPolicyMetaContext(ctx, name, raw), nil
		},
		GateMode:           GateModeGated,
		ApprovalKind:       domain.ApprovalKindServiceAction,
		ApprovalBinding:    binding,
		TargetExtractor:    targetExtractor,
		NetworkMode:        "lab_isolated",
		CapMetric:          capMetric,
		CapMetricCheckOnly: name == ToolSessionCreate,
		RequiresApproval:   true,
		OperatorOnly:       false,
		PlannerSelectable:  false,
		Validate:           validate,
		Sanitize:           sanitize,
		Execute:            execute,
	}
}

// u3ActionToolSpecs returns fresh specs for the seven H2 tools. Registration is
// performed once from init; repeated registration fails closed.
func u3ActionToolSpecs() []InternalToolSpec {
	return []InternalToolSpec{
		u3ReadSpec(
			ToolServiceProfilesList,
			"List engagement/role-filtered U3 service profiles, allowlisted actions and required capabilities with honest availability/UnavailableReason. Read-only local metadata; no secrets or credentials.",
			u3ServiceProfilesListSchema,
			u3ReadRoles(),
			"",
			validateU3ServiceProfilesListArgs,
			executeU3ServiceProfilesList,
		),
		u3MutationSpec(
			ToolSessionCreate,
			"Create a U3 service session through services.Manager (profile policy/LabOnly/capabilities/caps/step-up approval via the shared service_action bridge) and queue its start session_op job. Never accepts model approval IDs; no side effects before gate/approval.",
			u3SessionCreateSchema,
			domain.CapMetricSessions,
			u3SessionCreateTargetExtractor,
			validateU3SessionCreateArgs,
			u3CopyArgs,
			executeU3SessionCreate,
		),
		u3MutationSpec(
			ToolSessionAction,
			"Run one unified U3 session action (start|health|rotate|stop|exec|file_upload|file_download|service_action|listener|route) via services.Manager or the durable session_op queue. Requires a server-held service_action approval; file transfer uses bounded artifact refs, never raw content/secrets in results.",
			u3SessionActionSchema,
			domain.CapMetricActions,
			u3SessionActionTargetExtractor,
			validateU3SessionActionArgs,
			sanitizeU3SessionActionArgs,
			executeU3SessionAction,
		),
		u3ReadSpec(
			ToolSessionGet,
			"Read one engagement-scoped U3 session metadata/status view with redacted, bounded metadata. No secrets, logs or raw content.",
			u3SessionGetSchema,
			u3ReadRoles(),
			"",
			validateU3SessionGetArgs,
			executeU3SessionGet,
		),
		u3ReadSpec(
			ToolSessionActionsList,
			"List bounded, redacted U3 session action metadata for one engagement-scoped session (no raw content or secrets).",
			u3SessionActionsListSchema,
			u3ReadRoles(),
			"",
			validateU3SessionActionsListArgs,
			executeU3SessionActionsList,
		),
		u3ReadSpec(
			ToolCloudResourcesList,
			"List bounded, redacted U3 cloud resources for one engagement with optional status/provider filters. Never returns credentials, secrets or raw cloud payloads.",
			u3CloudResourcesListSchema,
			u3ReadRoles(),
			domain.CapMetricCloudResource,
			validateU3CloudResourcesListArgs,
			executeU3CloudResourcesList,
		),
		u3ReadSpec(
			ToolCleanupAttestationGet,
			"Read a run's cleanup attestation summary, cleanup actions, persistence rollback items and bounded ATT&CK/evidence references via the shared engine store helper. Read-only and redacted; never triggers cleanup.",
			u3CleanupAttestationGetSchema,
			u3ReadRoles(),
			"",
			validateU3CleanupAttestationGetArgs,
			executeU3CleanupAttestationGet,
		),
	}
}

var u3ActionToolsRegisterOnce sync.Once

func registerU3ActionTools() {
	u3ActionToolsRegisterOnce.Do(func() {
		for _, spec := range u3ActionToolSpecs() {
			if err := RegisterInternalTool(spec); err != nil {
				panic(fmt.Sprintf("engine: register U3 action tool %s: %v", spec.Name, err))
			}
		}
	})
}

func init() {
	registerU3ActionTools()
}

// --- strict argument validation -------------------------------------------

func decodeU3Strict(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("arguments are required")
	}
	if len(trimmed) > u3MaxActionInputBytes {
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

func u3ValidID(v string) bool { return u3IDPattern.MatchString(v) }

func u3ValidCredRef(v string) bool { return u3CredRefPattern.MatchString(v) }

func u3ValidLimit(limit *int) (int, error) {
	if limit == nil {
		return 0, nil
	}
	if *limit < 1 || *limit > u3ReadMaxLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", u3ReadMaxLimit)
	}
	return *limit, nil
}

type u3ServiceProfilesListArgs struct {
	EngagementID string `json:"engagement_id"`
	Profile      string `json:"profile,omitempty"`
}

func validateU3ServiceProfilesListArgs(raw json.RawMessage) (json.RawMessage, error) {
	var in u3ServiceProfilesListArgs
	if err := decodeU3Strict(raw, &in); err != nil {
		return nil, fmt.Errorf("service_profiles_list args: %w", err)
	}
	if !u3ValidID(in.EngagementID) {
		return nil, errors.New("engagement_id is required and must be a bounded identifier")
	}
	if in.Profile != "" && !u3ProfilePattern.MatchString(in.Profile) {
		return nil, errors.New("profile filter is invalid")
	}
	return json.Marshal(in)
}

type u3SessionCreateArgs struct {
	EngagementID   string `json:"engagement_id"`
	ServiceProfile string `json:"service_profile"`
	Kind           string `json:"kind,omitempty"`
	ImageRef       string `json:"image_ref,omitempty"`
	SegmentID      string `json:"segment_id"`
}

func validateU3SessionCreateArgs(raw json.RawMessage) (json.RawMessage, error) {
	var in u3SessionCreateArgs
	if err := decodeU3Strict(raw, &in); err != nil {
		return nil, fmt.Errorf("session_create args: %w", err)
	}
	if !u3ValidID(in.EngagementID) {
		return nil, errors.New("engagement_id is required and must be a bounded identifier")
	}
	if !u3ProfilePattern.MatchString(in.ServiceProfile) {
		return nil, errors.New("service_profile is required and must be a bounded profile name")
	}
	if !u3ValidID(in.SegmentID) {
		return nil, errors.New("segment_id is required and must be a bounded identifier")
	}
	switch in.Kind {
	case "", "service", "c2", "pivot":
	default:
		return nil, errors.New("kind must be service, c2 or pivot")
	}
	if in.ImageRef != "" {
		if strings.TrimSpace(in.ImageRef) != in.ImageRef || len(in.ImageRef) > 256 || strings.ContainsAny(in.ImageRef, " \t\r\n\x00") {
			return nil, errors.New("image_ref is invalid")
		}
	}
	return json.Marshal(in)
}

type u3SessionActionArgs struct {
	EngagementID  string          `json:"engagement_id"`
	SessionID     string          `json:"session_id"`
	Op            string          `json:"op"`
	Action        string          `json:"action,omitempty"`
	Input         json.RawMessage `json:"input,omitempty"`
	CredentialRef string          `json:"credential_ref,omitempty"`
	Path          string          `json:"path,omitempty"`
	ArtifactID    string          `json:"artifact_id,omitempty"`
}

var u3SessionActionOps = map[string]bool{
	SessionOpStart:         true,
	SessionOpHealth:        true,
	SessionOpRotate:        true,
	SessionOpStop:          true,
	SessionOpExec:          true,
	SessionOpFileUpload:    true,
	SessionOpFileDownload:  true,
	SessionOpServiceAction: true,
	SessionOpListener:      true,
	SessionOpRoute:         true,
}

var u3AllowedActionInputKeys = map[string]bool{
	"cmd": true, "path": true, "op": true, "protocol": true, "port": true,
	"segment_id": true, "listener_id": true, "credential_ref": true,
	"from_segment_id": true, "to_segment_id": true, "cidr": true,
	"target": true, "dc": true, "hostname": true, "targets": true,
	"module": true, "options": true, "payload": true, "run_as_job": true,
	"query": true, "adversary_id": true, "ability_ids": true, "planner": true,
	"group": true, "operation_id": true, "analyze": true, "interface": true,
	"reason": true,
}

func validateU3ActionInputShape(op string, input json.RawMessage) error {
	if len(bytes.TrimSpace(input)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return errors.New("input must be a JSON object")
	}
	if op == SessionOpExec {
		for key := range obj {
			if key != "cmd" {
				return fmt.Errorf("exec input contains unknown field %q", key)
			}
		}
		if _, err := parseSessionCommandInput(string(input)); err != nil {
			return err
		}
		return nil
	}
	for key := range obj {
		if !u3AllowedActionInputKeys[key] {
			return fmt.Errorf("%s input contains unknown field %q", op, key)
		}
	}
	return nil
}

func validateU3SessionActionArgs(raw json.RawMessage) (json.RawMessage, error) {
	var in u3SessionActionArgs
	if err := decodeU3Strict(raw, &in); err != nil {
		return nil, fmt.Errorf("session_action args: %w", err)
	}
	if !u3ValidID(in.EngagementID) {
		return nil, errors.New("engagement_id is required and must be a bounded identifier")
	}
	if !u3ValidID(in.SessionID) {
		return nil, errors.New("session_id is required and must be a bounded identifier")
	}
	if !u3SessionActionOps[in.Op] {
		return nil, errors.New("op must be one of start|health|rotate|stop|exec|file_upload|file_download|service_action|listener|route")
	}
	if in.Action != "" && !u3ActionPattern.MatchString(in.Action) {
		return nil, errors.New("action is invalid")
	}
	if in.CredentialRef != "" && !u3ValidCredRef(in.CredentialRef) {
		return nil, errors.New("credential_ref is invalid")
	}
	if in.ArtifactID != "" && !u3ArtifactPattern.MatchString(in.ArtifactID) {
		return nil, errors.New("artifact_id is invalid")
	}
	if in.Path != "" {
		rel, err := validateSessionRelativePath(in.Path)
		if err != nil {
			return nil, err
		}
		in.Path = rel
	}
	input, err := canonicalizeU3ActionInput(in.Input)
	if err != nil {
		return nil, err
	}
	if err := validateU3ActionInputShape(in.Op, input); err != nil {
		return nil, err
	}
	in.Input = input
	switch in.Op {
	case SessionOpStart, SessionOpHealth, SessionOpRotate, SessionOpStop:
		if in.Action != "" || len(in.Input) > 0 || in.CredentialRef != "" || in.Path != "" || in.ArtifactID != "" {
			return nil, fmt.Errorf("session op %q accepts only engagement_id, session_id and op", in.Op)
		}
	case SessionOpExec:
		if len(bytes.TrimSpace(in.Input)) == 0 {
			return nil, errors.New("exec op requires input object with cmd")
		}
		if in.Action != "" || in.Path != "" || in.ArtifactID != "" {
			return nil, errors.New("exec op accepts only input and optional credential_ref")
		}
	case SessionOpFileUpload:
		if in.Path == "" || in.ArtifactID == "" {
			return nil, errors.New("file_upload op requires path and artifact_id")
		}
		if in.Action != "" || len(in.Input) > 0 {
			return nil, errors.New("file_upload op uses path and artifact_id only (no inline content)")
		}
	case SessionOpFileDownload:
		if in.Path == "" {
			return nil, errors.New("file_download op requires path")
		}
		if in.Action != "" || len(in.Input) > 0 || in.ArtifactID != "" || in.CredentialRef != "" {
			return nil, errors.New("file_download op accepts only path")
		}
	case SessionOpServiceAction:
		if in.Action == "" {
			return nil, errors.New("service_action op requires action")
		}
		if in.Path != "" || in.ArtifactID != "" {
			return nil, errors.New("service_action op does not accept path or artifact_id")
		}
	case SessionOpListener, SessionOpRoute:
		if in.Action != "" || in.Path != "" || in.ArtifactID != "" {
			return nil, fmt.Errorf("%s op accepts input object only", in.Op)
		}
	default:
		return nil, fmt.Errorf("unsupported session op %q", in.Op)
	}
	return json.Marshal(in)
}

func canonicalizeU3ActionInput(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if len(trimmed) > u3MaxActionInputBytes {
		return nil, errors.New("input exceeds 64KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, errors.New("input must be a JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("input must be a single JSON object")
	}
	obj, ok := value.(map[string]any)
	if !ok || obj == nil {
		return nil, errors.New("input must be a JSON object")
	}
	if _, ok := obj["content"]; ok {
		return nil, errors.New("input.content is not allowed; use file_upload with artifact_id")
	}
	if err := validateU3InputValue(obj, 0); err != nil {
		return nil, err
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

func validateU3InputValue(value any, depth int) error {
	if depth > 16 {
		return errors.New("input exceeds maximum nesting depth")
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			lk := strings.ToLower(strings.TrimSpace(key))
			switch lk {
			case "approval_id", "approval_hash", "confirmation_approval_id", "confirmation_hash":
				return errors.New("input must not contain approval IDs or hashes")
			case "content":
				return errors.New("input.content is not allowed; use file_upload with artifact_id")
			}
			if isRawSecretKey(lk) {
				return fmt.Errorf("input contains raw secret-like argument %q; use credential_ref", key)
			}
			if err := validateU3InputValue(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := validateU3InputValue(child, depth+1); err != nil {
				return err
			}
		}
	case string:
		if len(v) > 4096 || strings.ContainsRune(v, '\x00') {
			return errors.New("input string is invalid or exceeds bounds")
		}
	}
	return nil
}

type u3SessionGetArgs struct {
	EngagementID string `json:"engagement_id"`
	SessionID    string `json:"session_id"`
}

func validateU3SessionGetArgs(raw json.RawMessage) (json.RawMessage, error) {
	var in u3SessionGetArgs
	if err := decodeU3Strict(raw, &in); err != nil {
		return nil, fmt.Errorf("session_get args: %w", err)
	}
	if !u3ValidID(in.EngagementID) || !u3ValidID(in.SessionID) {
		return nil, errors.New("engagement_id and session_id are required bounded identifiers")
	}
	return json.Marshal(in)
}

type u3SessionActionsListArgs struct {
	EngagementID string `json:"engagement_id"`
	SessionID    string `json:"session_id"`
	Limit        *int   `json:"limit,omitempty"`
}

func validateU3SessionActionsListArgs(raw json.RawMessage) (json.RawMessage, error) {
	var in u3SessionActionsListArgs
	if err := decodeU3Strict(raw, &in); err != nil {
		return nil, fmt.Errorf("session_actions_list args: %w", err)
	}
	if !u3ValidID(in.EngagementID) || !u3ValidID(in.SessionID) {
		return nil, errors.New("engagement_id and session_id are required bounded identifiers")
	}
	if _, err := u3ValidLimit(in.Limit); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

type u3CloudResourcesListArgs struct {
	EngagementID string `json:"engagement_id"`
	Status       string `json:"status,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Limit        *int   `json:"limit,omitempty"`
}

func validateU3CloudResourcesListArgs(raw json.RawMessage) (json.RawMessage, error) {
	var in u3CloudResourcesListArgs
	if err := decodeU3Strict(raw, &in); err != nil {
		return nil, fmt.Errorf("cloud_resources_list args: %w", err)
	}
	if !u3ValidID(in.EngagementID) {
		return nil, errors.New("engagement_id is required and must be a bounded identifier")
	}
	switch in.Status {
	case "", domain.CloudResourceStatusDiscovered, domain.CloudResourceStatusCreated,
		domain.CloudResourceStatusDeleted, domain.CloudResourceStatusOrphaned:
	default:
		return nil, errors.New("status must be discovered, created, deleted or orphaned")
	}
	switch in.Provider {
	case "", string(domain.CloudProviderAWS), string(domain.CloudProviderAzure), string(domain.CloudProviderGCP):
	default:
		return nil, errors.New("provider must be aws, azure or gcp")
	}
	if _, err := u3ValidLimit(in.Limit); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

type u3CleanupAttestationGetArgs struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Limit        *int   `json:"limit,omitempty"`
}

func validateU3CleanupAttestationGetArgs(raw json.RawMessage) (json.RawMessage, error) {
	var in u3CleanupAttestationGetArgs
	if err := decodeU3Strict(raw, &in); err != nil {
		return nil, fmt.Errorf("cleanup_attestation_get args: %w", err)
	}
	if !u3ValidID(in.EngagementID) || !u3ValidID(in.RunID) {
		return nil, errors.New("engagement_id and run_id are required bounded identifiers")
	}
	if _, err := u3ValidLimit(in.Limit); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

// --- sanitize / target extraction -----------------------------------------

func redactU3Value(value any, redactor intel.Redactor) any {
	switch v := value.(type) {
	case string:
		out := inteltools.RedactText(v)
		if redactor != nil {
			out = redactor.RedactString(out)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, child := range v {
			out[k] = redactU3Value(child, redactor)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = redactU3Value(child, redactor)
		}
		return out
	default:
		return value
	}
}

func sanitizeU3SessionActionArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	var in u3SessionActionArgs
	if err := decodeU3Strict(canonical, &in); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(in.Input)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(in.Input))
		dec.UseNumber()
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("input must be a JSON object")
		}
		redacted := redactU3Value(value, redactor)
		b, err := json.Marshal(redacted)
		if err != nil {
			return nil, err
		}
		in.Input = json.RawMessage(b)
	}
	return json.Marshal(in)
}

func u3SessionCreateTargetExtractor(canonical json.RawMessage) ([]InternalToolTarget, error) {
	var in u3SessionCreateArgs
	if err := json.Unmarshal(canonical, &in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.SegmentID) == "" {
		return nil, errors.New("segment_id is required")
	}
	return []InternalToolTarget{{SegmentID: strings.TrimSpace(in.SegmentID)}}, nil
}

func u3SessionActionTargetExtractor(canonical json.RawMessage) ([]InternalToolTarget, error) {
	var in u3SessionActionArgs
	if err := json.Unmarshal(canonical, &in); err != nil {
		return nil, err
	}
	targets := []InternalToolTarget{{SessionID: in.SessionID}}
	if len(bytes.TrimSpace(in.Input)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(in.Input))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return nil, fmt.Errorf("input: %w", err)
		}
		appendSegment := func(key string) {
			if raw, ok := obj[key].(string); ok && strings.TrimSpace(raw) != "" {
				targets = append(targets, InternalToolTarget{SegmentID: strings.TrimSpace(raw)})
			}
		}
		isRoute := in.Op == SessionOpRoute || (in.Op == SessionOpServiceAction && in.Action == SessionOpRoute)
		if isRoute {
			// A pivot route legitimately spans two same-engagement segments
			// (from == session segment -> to target segment). Present it as one
			// ordered segment group so the gate verifies both segments belong
			// to the engagement and the first matches the session segment,
			// while other multi-segment targets still fail closed.
			var routeSegments []string
			for _, key := range []string{"from_segment_id", "to_segment_id"} {
				if raw, ok := obj[key].(string); ok && strings.TrimSpace(raw) != "" {
					routeSegments = append(routeSegments, strings.TrimSpace(raw))
				}
			}
			if len(routeSegments) > 0 {
				targets = append(targets, InternalToolTarget{SegmentIDs: routeSegments})
			}
		} else {
			appendSegment("segment_id")
			appendSegment("from_segment_id")
			appendSegment("to_segment_id")
		}
		appendHost := func(key string) {
			if raw, ok := obj[key].(string); ok && strings.TrimSpace(raw) != "" {
				targets = append(targets, InternalToolTarget{Host: strings.TrimSpace(raw)})
			}
		}
		appendHost("target")
		appendHost("dc")
		appendHost("hostname")
		if arr, ok := obj["targets"].([]any); ok {
			for _, item := range arr {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					targets = append(targets, InternalToolTarget{Host: strings.TrimSpace(s)})
				}
			}
		}
	}
	return targets, nil
}

// --- approval bindings ----------------------------------------------------

func u3SessionCreateApprovalPayload(ctx context.Context, req InternalToolGateRequest, canonical json.RawMessage) (json.RawMessage, error) {
	binding, err := u3BindSessionCreate(ctx, req, canonical)
	if err != nil {
		return nil, err
	}
	return binding.CanonicalJSON, nil
}

func u3SessionCreateApprovalHash(ctx context.Context, req InternalToolGateRequest, canonical, _ json.RawMessage) (string, error) {
	binding, err := u3BindSessionCreate(ctx, req, canonical)
	if err != nil {
		return "", err
	}
	return binding.Hash, nil
}

func u3BindSessionCreate(ctx context.Context, req InternalToolGateRequest, canonical json.RawMessage) (*services.ToolCreateBinding, error) {
	e := internalToolEngine(ctx)
	if e == nil || e.Store == nil || e.Services == nil {
		return nil, errors.New("engine: service manager is not configured")
	}
	var args u3SessionCreateArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return nil, err
	}
	if args.EngagementID != req.Engagement.ID {
		return nil, errors.New("session_create: engagement_id does not match request engagement")
	}
	binding, err := e.Services.BindCreateForTool(ctx, services.CreateInput{
		EngagementID: args.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		Profile:      args.ServiceProfile,
		SegmentID:    args.SegmentID,
	})
	if err != nil {
		return nil, err
	}
	if args.Kind != "" && args.Kind != string(binding.Profile.Kind) {
		return nil, errors.New("session_create: kind does not match service_profile")
	}
	if args.ImageRef != "" && args.ImageRef != binding.Profile.ImageRef {
		return nil, errors.New("session_create: image_ref does not match service_profile")
	}
	return binding, nil
}

func u3SessionActionApprovalPayload(ctx context.Context, req InternalToolGateRequest, canonical json.RawMessage) (json.RawMessage, error) {
	prepared, err := u3PrepareSessionActionFromGate(ctx, req, canonical)
	if err != nil {
		return nil, err
	}
	return prepared.CanonicalPayload, nil
}

func u3SessionActionApprovalHash(ctx context.Context, req InternalToolGateRequest, canonical, _ json.RawMessage) (string, error) {
	prepared, err := u3PrepareSessionActionFromGate(ctx, req, canonical)
	if err != nil {
		return "", err
	}
	return prepared.ApprovalHash, nil
}

func u3PrepareSessionActionFromGate(ctx context.Context, req InternalToolGateRequest, canonical json.RawMessage) (*u3PreparedAction, error) {
	e := internalToolEngine(ctx)
	if e == nil || e.Store == nil {
		return nil, errors.New("engine: store is not configured")
	}
	var args u3SessionActionArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return nil, err
	}
	return u3PrepareSessionAction(ctx, e, req.Engagement.ID, req.RunID, req.NodeID, args)
}

type u3PreparedAction struct {
	Session            *domain.Session
	ServiceManaged     bool
	Action             string
	DisplayAction      string
	ManagerInputJSON   string
	SanitizedInputJSON string
	CredentialRef      string
	ApprovalHash       string
	CanonicalPayload   json.RawMessage
}

func u3DisplayAction(args u3SessionActionArgs, action string) string {
	if args.Op == SessionOpServiceAction {
		return action
	}
	return args.Op
}

func u3ActionForOp(args u3SessionActionArgs) string {
	switch args.Op {
	case SessionOpServiceAction:
		return args.Action
	case SessionOpListener:
		return SessionOpListener
	case SessionOpRoute:
		return SessionOpRoute
	default:
		return args.Op
	}
}

func u3VerifySessionBinary(ctx context.Context, e *Engine, sessionID, engagementID string) (*domain.Session, error) {
	if e == nil || e.Store == nil {
		return nil, errors.New("engine: store is not configured")
	}
	sess, err := e.Store.GetSession(ctx, sessionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("engine: session %q is not found", sessionID)
	}
	if err != nil {
		return nil, fmt.Errorf("engine: load session %s: %w", sessionID, err)
	}
	if sess == nil {
		return nil, fmt.Errorf("engine: session %q is not found", sessionID)
	}
	if sess.EngagementID != engagementID {
		return nil, fmt.Errorf("engine: session %q belongs to another engagement", sessionID)
	}
	if strings.TrimSpace(sess.SegmentID) == "" {
		return nil, fmt.Errorf("engine: session %q has no engagement segment", sessionID)
	}
	seg, serr := e.Store.GetSegment(ctx, sess.SegmentID)
	if errors.Is(serr, store.ErrNotFound) || (serr == nil && (seg == nil || seg.EngagementID != engagementID)) {
		return nil, fmt.Errorf("engine: session %q segment is not in engagement", sessionID)
	}
	if serr != nil {
		return nil, fmt.Errorf("engine: verify session segment: %w", serr)
	}
	return sess, nil
}

func u3PrepareSessionAction(ctx context.Context, e *Engine, engagementID, runID, nodeID string, args u3SessionActionArgs) (*u3PreparedAction, error) {
	sess, err := u3VerifySessionBinary(ctx, e, args.SessionID, engagementID)
	if err != nil {
		return nil, err
	}
	serviceManaged := services.IsManagedSessionMetadata(sess.MetadataJSON)
	if serviceManaged {
		if e.Services == nil {
			return nil, errors.New("engine: service manager is not configured")
		}
		if args.Op == SessionOpRoute {
			pol, perr := e.Store.GetEngagementPolicy(ctx, engagementID)
			if perr != nil {
				return nil, fmt.Errorf("route policy is unavailable: %w", perr)
			}
			if pol == nil || !pol.L3GatewayEnabled {
				return nil, errors.New("L3 gateway is disabled for this engagement")
			}
			if e.Services.Gateway == nil {
				return nil, errors.New("pivot gateway controller is not configured")
			}
		}
		action := u3ActionForOp(args)
		managerInput, err := u3BuildServiceActionInput(ctx, e, sess, args, action)
		if err != nil {
			return nil, err
		}
		if len(managerInput) > 64*1024 {
			return nil, errors.New("service action input exceeds 64KiB")
		}
		binding, err := e.Services.BindActionForTool(ctx, sess.ID, action, managerInput, args.CredentialRef)
		if err != nil {
			return nil, err
		}
		return &u3PreparedAction{
			Session:            sess,
			ServiceManaged:     true,
			Action:             action,
			DisplayAction:      u3DisplayAction(args, action),
			ManagerInputJSON:   managerInput,
			SanitizedInputJSON: binding.SanitizedInputJSON,
			CredentialRef:      binding.CredentialRef,
			ApprovalHash:       binding.Hash,
			CanonicalPayload:   binding.CanonicalJSON,
		}, nil
	}
	if !IsBaseSessionOp(args.Op) {
		return nil, fmt.Errorf("engine: session op %q requires a service session", args.Op)
	}
	if args.CredentialRef != "" {
		return nil, errors.New("engine: credential_ref requires a service session")
	}
	inputJSON := "{}"
	artifactSHA := ""
	switch args.Op {
	case SessionOpExec:
		if len(bytes.TrimSpace(args.Input)) == 0 {
			return nil, errors.New("engine: exec op requires input cmd")
		}
		if _, err := parseSessionCommandInput(string(args.Input)); err != nil {
			return nil, err
		}
		inputJSON = string(args.Input)
	case SessionOpFileUpload:
		data, rec, err := u3VerifyArtifactForEngagement(ctx, e, sess.EngagementID, args.ArtifactID, true)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		sha := hex.EncodeToString(sum[:])
		if rec == nil || strings.TrimSpace(rec.SHA256) == "" || !strings.EqualFold(rec.SHA256, sha) {
			return nil, fmt.Errorf("engine: artifact %q content hash verification failed", args.ArtifactID)
		}
		artifactSHA = sha
		b, _ := json.Marshal(map[string]any{
			"path":            args.Path,
			"artifact_id":     args.ArtifactID,
			"artifact_sha256": sha,
		})
		inputJSON = string(b)
	case SessionOpFileDownload:
		if e.Artifacts == nil || e.Artifacts.Records == nil {
			return nil, errors.New("engine: artifact store is not configured for file_download")
		}
		b, _ := json.Marshal(map[string]any{"path": args.Path})
		inputJSON = string(b)
	case SessionOpStart, SessionOpHealth, SessionOpRotate, SessionOpStop:
		inputJSON = "{}"
	default:
		return nil, fmt.Errorf("engine: unsupported session op %q", args.Op)
	}
	var inputValue any
	_ = json.Unmarshal([]byte(inputJSON), &inputValue)
	payloadMap := map[string]any{
		"kind":           string(domain.ApprovalKindServiceAction),
		"tool":           ToolSessionAction,
		"engagement_id":  args.EngagementID,
		"run_id":         runID,
		"node_id":        nodeID,
		"session_id":     sess.ID,
		"op":             args.Op,
		"session_action": args.Op,
		"input":          inputValue,
		"path":           args.Path,
		"artifact_id":    args.ArtifactID,
	}
	if artifactSHA != "" {
		payloadMap["artifact_sha256"] = artifactSHA
	}
	raw, err := json.Marshal(payloadMap)
	if err != nil {
		return nil, err
	}
	canonical, err := policy.CanonicalApprovalJSON(raw)
	if err != nil {
		return nil, err
	}
	hash, err := ComputeApprovalPayloadHash(domain.ApprovalKindServiceAction, json.RawMessage(canonical))
	if err != nil {
		return nil, err
	}
	return &u3PreparedAction{
		Session:            sess,
		ServiceManaged:     false,
		Action:             args.Op,
		DisplayAction:      args.Op,
		ManagerInputJSON:   inputJSON,
		SanitizedInputJSON: inputJSON,
		ApprovalHash:       hash,
		CanonicalPayload:   canonical,
	}, nil
}

func u3VerifyArtifactForEngagement(ctx context.Context, e *Engine, engagementID, artifactID string, needBytes bool) ([]byte, *domain.Artifact, error) {
	if e == nil || e.Artifacts == nil || e.Artifacts.Records == nil || e.Store == nil {
		return nil, nil, errors.New("engine: artifact store is not configured")
	}
	rec, err := e.Store.GetArtifact(ctx, artifactID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && rec == nil) {
		return nil, nil, fmt.Errorf("engine: artifact %q is not found", artifactID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("engine: load artifact %s: %w", artifactID, err)
	}
	// Fail closed for unowned artifacts: an artifact with an empty RunID has
	// no verifiable engagement binding and must never be uploaded into a
	// session. A non-empty RunID must resolve to a run in this engagement.
	if strings.TrimSpace(rec.RunID) == "" {
		return nil, nil, fmt.Errorf("engine: artifact %q is not bound to an engagement run", artifactID)
	}
	run, rerr := e.Store.GetRun(ctx, rec.RunID)
	if rerr != nil {
		return nil, nil, fmt.Errorf("engine: artifact %q run is unavailable", artifactID)
	}
	if run == nil || run.EngagementID != engagementID {
		return nil, nil, fmt.Errorf("engine: artifact %q belongs to another engagement", artifactID)
	}
	if rec.Size > maxSessionFileBytes {
		return nil, nil, fmt.Errorf("engine: artifact %q exceeds %d bytes", artifactID, maxSessionFileBytes)
	}
	if !needBytes {
		return nil, rec, nil
	}
	data, recRead, rerr := e.Artifacts.Read(ctx, artifactID, maxSessionFileBytes+1)
	if rerr != nil {
		return nil, nil, fmt.Errorf("engine: read artifact %q: %w", artifactID, rerr)
	}
	if len(data) > maxSessionFileBytes || (recRead != nil && recRead.Size > maxSessionFileBytes) {
		return nil, nil, fmt.Errorf("engine: artifact %q exceeds %d bytes", artifactID, maxSessionFileBytes)
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if strings.TrimSpace(rec.SHA256) == "" || !strings.EqualFold(rec.SHA256, actual) {
		return nil, nil, fmt.Errorf("engine: artifact %q content hash verification failed", artifactID)
	}
	if recRead != nil && strings.TrimSpace(recRead.SHA256) != "" && !strings.EqualFold(recRead.SHA256, actual) {
		return nil, nil, fmt.Errorf("engine: artifact %q content hash verification failed", artifactID)
	}
	return data, rec, nil
}

func u3BuildServiceActionInput(ctx context.Context, e *Engine, sess *domain.Session, args u3SessionActionArgs, action string) (string, error) {
	switch args.Op {
	case SessionOpFileUpload:
		data, rec, err := u3VerifyArtifactForEngagement(ctx, e, sess.EngagementID, args.ArtifactID, true)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		sha := hex.EncodeToString(sum[:])
		if rec == nil || strings.TrimSpace(rec.SHA256) == "" || !strings.EqualFold(rec.SHA256, sha) {
			return "", fmt.Errorf("engine: artifact %q content hash verification failed", args.ArtifactID)
		}
		// The internal job payload carries only the bounded artifact reference
		// and hash; Manager.Action loads and verifies the in-engagement bytes
		// at execution time (never persisting raw file content in jobs).
		b, err := json.Marshal(map[string]any{
			"path":            args.Path,
			"artifact_id":     args.ArtifactID,
			"artifact_sha256": sha,
		})
		if err != nil {
			return "", err
		}
		return string(b), nil
	case SessionOpFileDownload:
		b, _ := json.Marshal(map[string]any{"path": args.Path})
		return string(b), nil
	case SessionOpExec, SessionOpServiceAction, SessionOpListener, SessionOpRoute:
		if len(bytes.TrimSpace(args.Input)) > 0 {
			return string(args.Input), nil
		}
		return "{}", nil
	case SessionOpStart, SessionOpHealth, SessionOpRotate, SessionOpStop:
		return "{}", nil
	default:
		return "", fmt.Errorf("engine: unsupported service action op %q", args.Op)
	}
}

func u3RequireServiceGrant(ctx context.Context, e *Engine, req InternalToolRequest, expectedHash string) (*ApprovalGrant, error) {
	if e == nil || e.Store == nil {
		return nil, errors.New("engine: store is not configured")
	}
	grant := req.ApprovalGrant
	if ctxGrant, ok := ApprovalGrantFromContext(ctx); ok {
		if grant != nil && *grant != ctxGrant {
			return nil, errors.New("engine: approval grant mismatch between request and context")
		}
		if grant == nil {
			cp := ctxGrant
			grant = &cp
		}
	}
	if grant == nil || strings.TrimSpace(grant.ApprovalID) == "" || strings.TrimSpace(grant.ApprovalHash) == "" {
		return nil, errors.New("engine: service_action approval grant is required")
	}
	if grant.Kind != string(domain.ApprovalKindServiceAction) {
		return nil, fmt.Errorf("engine: approval %q kind %s does not match invocation", grant.ApprovalID, grant.Kind)
	}
	if expectedHash != "" && grant.ApprovalHash != expectedHash {
		return nil, fmt.Errorf("engine: approval %q does not match invocation", grant.ApprovalID)
	}
	apr, err := e.Store.GetApproval(ctx, grant.ApprovalID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("engine: approval %q not found", grant.ApprovalID)
	}
	if err != nil {
		return nil, fmt.Errorf("engine: load approval: %w", err)
	}
	if apr.Status != domain.ApprovalApproved {
		if apr.Status == domain.ApprovalExpired {
			return nil, fmt.Errorf("engine: approval %q expired", grant.ApprovalID)
		}
		return nil, fmt.Errorf("engine: approval %q is %s", grant.ApprovalID, apr.Status)
	}
	if apr.ApprovalKind != domain.ApprovalKindServiceAction {
		return nil, fmt.Errorf("engine: approval %q kind %s does not match invocation", grant.ApprovalID, apr.ApprovalKind)
	}
	if apr.EngagementID != req.EngagementID {
		return nil, fmt.Errorf("engine: approval %q belongs to another engagement", grant.ApprovalID)
	}
	if req.RunID != "" && apr.RunID != req.RunID {
		return nil, fmt.Errorf("engine: approval %q belongs to run %q", grant.ApprovalID, apr.RunID)
	}
	if req.NodeID != "" && apr.NodeID != req.NodeID {
		return nil, fmt.Errorf("engine: approval %q belongs to node %q", grant.ApprovalID, apr.NodeID)
	}
	if apr.InvocationHash != grant.ApprovalHash {
		return nil, fmt.Errorf("engine: approval %q does not match invocation", grant.ApprovalID)
	}
	if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
		return nil, fmt.Errorf("engine: approval %q was already used or consumed", grant.ApprovalID)
	}
	if !e.now().Before(apr.ExpiresAt) {
		return nil, fmt.Errorf("engine: approval %q expired", grant.ApprovalID)
	}
	return grant, nil
}

// --- mutations: session_create / session_action ---------------------------

type u3QueuedActionResult struct {
	Trust          string `json:"trust"`
	Status         string `json:"status"`
	JobID          string `json:"job_id"`
	ActionID       string `json:"action_id,omitempty"`
	SessionID      string `json:"session_id"`
	Op             string `json:"op,omitempty"`
	Action         string `json:"action,omitempty"`
	ServiceProfile string `json:"service_profile,omitempty"`
	Kind           string `json:"kind,omitempty"`
	SegmentID      string `json:"segment_id,omitempty"`
	SessionStatus  string `json:"session_status,omitempty"`
	ArtifactID     string `json:"artifact_id,omitempty"`
}

func executeU3SessionCreate(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	e := internalToolEngine(ctx)
	if e == nil || e.Store == nil {
		return InternalToolResult{}, errors.New("engine: store is not configured")
	}
	if e.Services == nil {
		return InternalToolResult{}, errors.New("engine: service manager is not configured")
	}
	if e.Queue == nil {
		return InternalToolResult{}, errors.New("engine: queue is not configured")
	}
	if !internalToolAllowsRole(u3MutationRoles(), req.Role) {
		return InternalToolResult{}, fmt.Errorf("engine: role %q is not allowed for role %s", req.Role, req.ToolName)
	}
	var args u3SessionCreateArgs
	if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("session_create: decode args: %w", err)
	}
	eng, err := u3RequireAuthorizedEngagement(ctx, e, req.EngagementID, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, err
	}
	_ = eng
	binding, err := e.Services.BindCreateForTool(ctx, services.CreateInput{
		EngagementID: args.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		Profile:      args.ServiceProfile,
		SegmentID:    args.SegmentID,
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	if args.Kind != "" && args.Kind != string(binding.Profile.Kind) {
		return InternalToolResult{}, errors.New("session_create: kind does not match service_profile")
	}
	if args.ImageRef != "" && args.ImageRef != binding.Profile.ImageRef {
		return InternalToolResult{}, errors.New("session_create: image_ref does not match service_profile")
	}
	grant, err := u3RequireServiceGrant(ctx, e, req, binding.Hash)
	if err != nil {
		return InternalToolResult{}, err
	}
	session, err := e.Services.Create(ctx, services.CreateInput{
		EngagementID: args.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		Profile:      args.ServiceProfile,
		SegmentID:    args.SegmentID,
		ApprovalID:   grant.ApprovalID,
		ApprovalHash: grant.ApprovalHash,
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	jobID, err := e.EnqueueSessionOp(ctx, SessionOpPayload{
		Op:           SessionOpStart,
		SessionID:    session.ID,
		ApprovalID:   grant.ApprovalID,
		ApprovalHash: grant.ApprovalHash,
		CapsReserved: true,
	})
	if err != nil {
		_ = e.Store.UpdateSessionStatus(ctx, session.ID, domain.SessionStatusFailed, "", "")
		// Roll back the sessions/vms reservation Manager.Create made and mark
		// the not-started session cleanup obligation skipped so an enqueue
		// failure does not leak caps or leave a pending cleanup action.
		tracker := e.effectiveCapTracker()
		if tracker == nil && e.Services != nil {
			tracker = e.Services.Caps
		}
		if tracker != nil && tracker.Store != nil {
			_ = tracker.Store.ReleaseCapCounter(context.WithoutCancel(ctx), session.EngagementID, req.RunID, domain.CapMetricSessions, 1, e.now())
			if session.Provider == domain.SessionProviderQemu {
				_ = tracker.Store.ReleaseCapCounter(context.WithoutCancel(ctx), session.EngagementID, req.RunID, domain.CapMetricVMs, 1, e.now())
			}
		}
		if cleanupActions, lerr := e.Store.ListCleanupActionsByRun(context.WithoutCancel(ctx), req.RunID); lerr == nil {
			for _, ca := range cleanupActions {
				if ca.TargetRef == "session:"+session.ID && ca.Status == domain.CleanupStatusPending {
					_ = e.Store.UpdateCleanupAction(context.WithoutCancel(ctx), ca.ID, domain.CleanupStatusSkipped, "", `{"status":"skipped","reason":"session_start_enqueue_failed"}`)
				}
			}
		}
		return InternalToolResult{}, fmt.Errorf("session_create: enqueue session start: %w", err)
	}
	if fresh, gerr := e.Store.GetSession(ctx, session.ID); gerr == nil && fresh != nil {
		session = fresh
	}
	out, err := json.Marshal(u3QueuedActionResult{
		Trust:          ToolResultTrustUntrusted,
		Status:         "queued",
		JobID:          jobID,
		SessionID:      session.ID,
		Op:             "create",
		ServiceProfile: args.ServiceProfile,
		Kind:           string(session.Kind),
		SegmentID:      args.SegmentID,
		SessionStatus:  string(session.Status),
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}

func u3ServiceOpUsesManagerAction(op string) bool {
	switch op {
	case SessionOpExec, SessionOpFileUpload, SessionOpFileDownload,
		SessionOpServiceAction, SessionOpListener, SessionOpRoute:
		return true
	}
	return false
}

func u3ReleaseReservedActionCap(ctx context.Context, e *Engine, engagementID, runID string) {
	if e == nil || strings.TrimSpace(engagementID) == "" || strings.TrimSpace(runID) == "" {
		return
	}
	tracker := e.effectiveCapTracker()
	if tracker == nil && e.Services != nil {
		tracker = e.Services.Caps
	}
	if tracker == nil || tracker.Store == nil {
		return
	}
	_ = tracker.Store.ReleaseCapCounter(context.WithoutCancel(ctx), engagementID, runID, domain.CapMetricActions, 1, e.now())
}

func executeU3SessionAction(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	e := internalToolEngine(ctx)
	if e == nil || e.Store == nil {
		return InternalToolResult{}, errors.New("engine: store is not configured")
	}
	if !internalToolAllowsRole(u3MutationRoles(), req.Role) {
		return InternalToolResult{}, fmt.Errorf("engine: role %q is not allowed for role %s", req.Role, req.ToolName)
	}
	var args u3SessionActionArgs
	if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("session_action: decode args: %w", err)
	}
	if _, err := u3RequireAuthorizedEngagement(ctx, e, req.EngagementID, args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}
	prepared, err := u3PrepareSessionAction(ctx, e, req.EngagementID, req.RunID, req.NodeID, args)
	if err != nil {
		return InternalToolResult{}, err
	}
	grant, err := u3RequireServiceGrant(ctx, e, req, prepared.ApprovalHash)
	if err != nil {
		return InternalToolResult{}, err
	}
	if prepared.ServiceManaged && args.Op == SessionOpRoute && (e.Services == nil || e.Services.Gateway == nil) {
		return InternalToolResult{}, errors.New("engine: pivot gateway controller is not configured")
	}
	managerActionCharged := prepared.ServiceManaged && u3ServiceOpUsesManagerAction(args.Op)
	reservedLocalActionCap := false
	actionCapRunID := prepared.Session.RunID
	if actionCapRunID == "" {
		actionCapRunID = req.RunID
	}
	releaseLocalActionCap := func() {
		if reservedLocalActionCap {
			reservedLocalActionCap = false
			u3ReleaseReservedActionCap(ctx, e, prepared.Session.EngagementID, actionCapRunID)
		}
	}
	if managerActionCharged {
		tracker := e.effectiveCapTracker()
		if tracker == nil || tracker.Store == nil {
			return InternalToolResult{}, errors.New("engine: cap tracker is not configured for action")
		}
		if req.ActionsReserved {
			// The engine worker already charged this tool attempt; verify the
			// duplicated run and session run counters are within caps before
			// approval consumption. Manager.Action will skip its own second
			// reservation because the attempt is already accounted for.
			if err := tracker.Check(ctx, prepared.Session.EngagementID, req.RunID); err != nil {
				return InternalToolResult{}, fmt.Errorf("session_action cap: %w", err)
			}
			if actionCapRunID != "" && actionCapRunID != req.RunID {
				if err := tracker.Check(ctx, prepared.Session.EngagementID, actionCapRunID); err != nil {
					return InternalToolResult{}, fmt.Errorf("session_action cap: %w", err)
				}
			}
		} else {
			if err := tracker.IncrementAndCheck(ctx, prepared.Session.EngagementID, actionCapRunID, domain.CapMetricActions, 1); err != nil {
				return InternalToolResult{}, fmt.Errorf("session_action cap: %w", err)
			}
			reservedLocalActionCap = true
		}
	} else if tracker := e.effectiveCapTracker(); tracker != nil && tracker.Store != nil {
		// Lifecycle/generic operations have no Manager.Action action-cap
		// reservation, but the gate/engine still verify caps are not exceeded
		// before approval consumption.
		if err := tracker.Check(ctx, prepared.Session.EngagementID, req.RunID); err != nil {
			return InternalToolResult{}, fmt.Errorf("session_action cap: %w", err)
		}
	}
	actionID := uuid.NewString()
	svc := e.effectiveApprovals()
	if svc == nil {
		releaseLocalActionCap()
		return InternalToolResult{}, errors.New("engine: approval service is not configured")
	}
	act := domain.SessionAction{
		ID:         actionID,
		SessionID:  prepared.Session.ID,
		RunID:      prepared.Session.RunID,
		NodeID:     prepared.Session.NodeID,
		ApprovalID: grant.ApprovalID,
		Action:     prepared.DisplayAction,
		InputJSON:  prepared.SanitizedInputJSON,
		Status:     domain.SessionActionPending,
		CreatedAt:  e.now(),
	}
	if err := act.Validate(); err != nil {
		releaseLocalActionCap()
		return InternalToolResult{}, fmt.Errorf("session_action: invalid action record: %w", err)
	}
	if err := e.Store.CreateSessionAction(ctx, act); err != nil {
		releaseLocalActionCap()
		return InternalToolResult{}, fmt.Errorf("session_action: create action record: %w", err)
	}
	consumeRef := "session_action:" + actionID
	consumeApproval := func() error {
		if _, cerr := svc.Consume(ctx, grant.ApprovalID, grant.ApprovalHash, "service", consumeRef); cerr != nil {
			// Tolerate only an already-consumed exact approval/ref (one
			// successful service consume); keep all other errors fail-closed.
			if approval, aerr := e.Store.GetApproval(ctx, grant.ApprovalID); aerr == nil && approval != nil &&
				!approval.ConsumedAt.IsZero() && approval.ConsumedRef == consumeRef &&
				approval.InvocationHash == grant.ApprovalHash {
				return nil
			}
			_ = e.Store.UpdateSessionAction(context.WithoutCancel(ctx), act.ID, domain.SessionActionFailed, "", "approval validation failed")
			releaseLocalActionCap()
			return fmt.Errorf("session_action approval: %w", cerr)
		}
		return nil
	}
	opPayload := SessionOpPayload{
		Op:           args.Op,
		SessionID:    prepared.Session.ID,
		ActionID:     actionID,
		ApprovalID:   grant.ApprovalID,
		ApprovalHash: grant.ApprovalHash,
	}
	if prepared.ServiceManaged {
		opPayload.ActionCapsReserved = managerActionCharged
	}
	if prepared.ServiceManaged {
		switch args.Op {
		case SessionOpExec, SessionOpFileUpload, SessionOpFileDownload:
			// U1 base session_op payloads reject extension fields, while
			// services.Manager.Action needs the redacted action input (for
			// example upload artifact refs) and credential_ref. Route these
			// through the additive service_action op with the exact action
			// name; the persisted session_action row keeps only the sanitized
			// input (never raw file content).
			opPayload.Op = SessionOpServiceAction
			opPayload.Action = prepared.Action
			opPayload.InputJSON = prepared.ManagerInputJSON
			opPayload.CredentialRef = prepared.CredentialRef
		case SessionOpServiceAction, SessionOpListener, SessionOpRoute:
			opPayload.InputJSON = prepared.ManagerInputJSON
			opPayload.CredentialRef = prepared.CredentialRef
			if args.Op == SessionOpServiceAction {
				opPayload.Action = prepared.Action
			}
		default:
			// Lifecycle start/health/rotate/stop route through Manager.HandleOp
			// directly and accept only the base payload fields.
		}
	}
	// Consume the single-use approval after all validation and cap checks but
	// before enqueueing. A consume failure must never leave an executable
	// queued job behind (Manager.Action would otherwise run with
	// ActionCapsReserved=true and skip its own reservation).
	if err := consumeApproval(); err != nil {
		return InternalToolResult{}, err
	}
	jobID, err := e.EnqueueSessionOp(ctx, opPayload)
	if err != nil {
		_ = e.Store.UpdateSessionAction(context.WithoutCancel(ctx), act.ID, domain.SessionActionFailed, "", "failed to enqueue session op")
		releaseLocalActionCap()
		return InternalToolResult{}, fmt.Errorf("session_action: enqueue session op: %w", err)
	}
	result := u3QueuedActionResult{
		Trust:     ToolResultTrustUntrusted,
		Status:    "queued",
		JobID:     jobID,
		ActionID:  actionID,
		SessionID: prepared.Session.ID,
		Op:        args.Op,
		Action:    prepared.Action,
	}
	if args.Op == SessionOpFileUpload {
		result.ArtifactID = args.ArtifactID
	}
	out, err := json.Marshal(result)
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}

func u3RequireAuthorizedEngagement(ctx context.Context, e *Engine, requestEngagementID, argsEngagementID string) (*domain.Engagement, error) {
	if e == nil || e.Store == nil {
		return nil, errors.New("engine: store is not configured")
	}
	if requestEngagementID == "" || argsEngagementID != requestEngagementID {
		return nil, errors.New("engagement_id does not match request engagement")
	}
	eng, err := e.Store.GetEngagement(ctx, argsEngagementID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errors.New("engagement not found")
	}
	if err != nil {
		return nil, fmt.Errorf("load engagement: %w", err)
	}
	if !eng.Authorized(e.now()) {
		return nil, errors.New("engagement is not active or is outside its authorized validity window")
	}
	return eng, nil
}

func u3RequireReadEngineAndRole(ctx context.Context, req InternalToolRequest, argsEngagementID string) (*Engine, *domain.Engagement, error) {
	e := internalToolEngine(ctx)
	if e == nil || e.Store == nil {
		return nil, nil, errors.New("engine: store is not configured")
	}
	if !internalToolAllowsRole(u3ReadRoles(), req.Role) {
		return nil, nil, fmt.Errorf("engine: role %q is not allowed for role %s", req.Role, req.ToolName)
	}
	eng, err := u3RequireAuthorizedEngagement(ctx, e, req.EngagementID, argsEngagementID)
	if err != nil {
		return nil, nil, err
	}
	return e, eng, nil
}

// --- read tools -----------------------------------------------------------

type u3ProfileActionView struct {
	Name             string `json:"name"`
	Risk             string `json:"risk"`
	RequiresApproval bool   `json:"requires_approval"`
	ApprovalClass    string `json:"approval_class,omitempty"`
	Tactic           string `json:"tactic,omitempty"`
}

type u3ServiceProfileView struct {
	Name                 string                `json:"name"`
	Kind                 string                `json:"kind"`
	Provider             string                `json:"provider,omitempty"`
	ImageRef             string                `json:"image_ref"`
	TTLMinutes           int                   `json:"ttl_minutes"`
	LabOnly              bool                  `json:"lab_only"`
	RequiresLabDefault   bool                  `json:"requires_lab_default"`
	RequiresCapabilities []string              `json:"requires_capabilities"`
	StepUpClass          string                `json:"step_up_class"`
	AllowedActions       []string              `json:"allowed_actions"`
	Actions              []u3ProfileActionView `json:"actions"`
	LicenseNote          string                `json:"license_note,omitempty"`
	Available            bool                  `json:"available"`
	UnavailableReason    string                `json:"unavailable_reason,omitempty"`
	LaunchAllowedForRole bool                  `json:"launch_allowed_for_role"`
}

type u3ServiceProfilesResponse struct {
	Trust        string                 `json:"trust"`
	EngagementID string                 `json:"engagement_id"`
	Role         string                 `json:"role"`
	Count        int                    `json:"count"`
	Profiles     []u3ServiceProfileView `json:"profiles"`
	Truncated    bool                   `json:"truncated,omitempty"`
}

func executeU3ServiceProfilesList(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	var args u3ServiceProfilesListArgs
	if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("service_profiles_list: decode args: %w", err)
	}
	e, _, err := u3RequireReadEngineAndRole(ctx, req, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, err
	}
	eng, err := e.Store.GetEngagement(ctx, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, err
	}
	polPtr, err := e.Store.GetEngagementPolicy(ctx, args.EngagementID)
	if errors.Is(err, store.ErrNotFound) {
		p := defaultPolicy(args.EngagementID)
		polPtr = &p
	} else if err != nil {
		return InternalToolResult{}, fmt.Errorf("service_profiles_list: load engagement policy: %w", err)
	}
	pol := *polPtr
	registry := services.BuiltinRegistry()
	managerConfigured := e.Services != nil
	if managerConfigured && e.Services.Registry != nil {
		registry = e.Services.Registry
	}
	probe := e.toolMatrixImageProbe()
	profiles := registry.List()
	out := make([]u3ServiceProfileView, 0, len(profiles))
	for _, p := range profiles {
		if args.Profile != "" && p.Name != args.Profile {
			continue
		}
		available, reason := u3ProfileAvailability(ctx, e, eng, pol, p, probe, managerConfigured)
		actions := make([]u3ProfileActionView, 0, len(p.Actions))
		for _, a := range p.Actions {
			actions = append(actions, u3ProfileActionView{
				Name:             u3BoundText(e, a.Name, 64),
				Risk:             u3BoundText(e, a.Risk, 16),
				RequiresApproval: a.RequiresApproval,
				ApprovalClass:    u3BoundText(e, a.ApprovalClass, 64),
			})
		}
		caps := append([]string(nil), p.RequiresCapabilities...)
		if caps == nil {
			caps = []string{}
		}
		allowed := append([]string(nil), p.AllowedActions...)
		if allowed == nil {
			allowed = []string{}
		}
		out = append(out, u3ServiceProfileView{
			Name:                 u3BoundText(e, p.Name, 64),
			Kind:                 u3BoundText(e, string(p.Kind), 32),
			Provider:             u3BoundText(e, string(p.Provider), 32),
			ImageRef:             u3BoundText(e, p.ImageRef, 256),
			TTLMinutes:           p.TTLMinutes,
			LabOnly:              p.LabOnly,
			RequiresLabDefault:   p.RequiresLabDefault,
			RequiresCapabilities: caps,
			StepUpClass:          u3BoundText(e, p.StepUpClass, 64),
			AllowedActions:       allowed,
			Actions:              actions,
			LicenseNote:          u3BoundText(e, p.LicenseNote, 256),
			Available:            available,
			UnavailableReason:    u3BoundText(e, reason, 256),
			LaunchAllowedForRole: internalToolAllowsRole(u3MutationRoles(), req.Role),
		})
	}
	resp := u3ServiceProfilesResponse{
		Trust:        ToolResultTrustUntrusted,
		EngagementID: args.EngagementID,
		Role:         req.Role,
		Count:        len(out),
		Profiles:     out,
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return InternalToolResult{}, err
	}
	if len(raw) > u3ReadMaxOutputBytes {
		// Bound the response deterministically while preserving rows in order.
		total := len(resp.Profiles)
		for n := total - 1; n >= 0; n-- {
			candidate := resp
			candidate.Profiles = append([]u3ServiceProfileView(nil), resp.Profiles[:n]...)
			candidate.Count = n
			candidate.Truncated = true
			raw, err = json.Marshal(candidate)
			if err != nil {
				return InternalToolResult{}, err
			}
			if len(raw) <= u3ReadMaxOutputBytes {
				return InternalToolResult{Output: string(raw)}, nil
			}
		}
		return InternalToolResult{}, errors.New("service_profiles_list: bounded response exceeds output cap")
	}
	return InternalToolResult{Output: string(raw)}, nil
}

func u3ProfileAvailability(ctx context.Context, e *Engine, eng *domain.Engagement, pol domain.EngagementPolicy, p domain.ServiceProfile, probe func(context.Context, string) error, managerConfigured bool) (bool, string) {
	if !managerConfigured {
		return false, "service manager is not configured"
	}
	if !eng.Authorized(e.now()) {
		return false, "engagement is not active or is outside its authorized validity window"
	}
	if !pol.Phase3Enabled {
		return false, "phase3 is not enabled for this engagement"
	}
	env := eng.Environment.Effective()
	if p.LabOnly && env != domain.EnvironmentLab {
		return false, "lab-only service denied outside lab"
	}
	if p.RequiresLabDefault && env != domain.EnvironmentLab {
		ok, _ := policy.ExplicitPermitRule(*eng, pol, p.Name, p.StepUpClass, "high", "", "", e.now())
		if !ok {
			return false, "requires an explicit production campaign rule"
		}
	}
	if p.LabProfile != "" {
		enabled := false
		for _, lp := range pol.LabProfiles {
			if lp == p.LabProfile {
				enabled = true
				break
			}
		}
		if !enabled {
			return false, fmt.Sprintf("lab profile %q is not enabled for this engagement", p.LabProfile)
		}
	}
	if len(pol.AllowedPacksTools) > 0 {
		listed := false
		for _, entry := range pol.AllowedPacksTools {
			entry = strings.TrimSpace(entry)
			if entry == p.Name || entry == "phase3" {
				listed = true
				break
			}
		}
		if !listed {
			return false, "service profile is outside the engagement allowed packs/tools"
		}
	}
	if len(p.RequiresCapabilities) > 0 {
		if env != domain.EnvironmentLab {
			return false, "requested capabilities require environment=lab"
		}
		var allowed []string
		raw := strings.TrimSpace(pol.AllowedCapabilitiesJSON)
		if raw == "" || raw == "null" {
			raw = "[]"
		}
		if err := json.Unmarshal([]byte(raw), &allowed); err != nil {
			return false, "engagement allowed capabilities policy is invalid"
		}
		if err := runtime.ValidateCapabilities(env, allowed, p.RequiresCapabilities); err != nil {
			return false, "required service capabilities are not allowed for this engagement"
		}
	}
	// Run the same full EvaluateToolV2 path Manager.Create uses so campaign
	// deny rules and malformed policy (caps/step-up/lab profiles) are reported
	// as unavailable rather than advertised available.
	decision := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool:             p.Name,
		Pack:             "phase3",
		ActionClass:      p.StepUpClass,
		ApprovalClass:    p.StepUpClass,
		Risk:             "high",
		LabProfile:       p.LabProfile,
		LabOnly:          p.LabOnly,
		NetworkMode:      "lab_isolated",
		RequiresApproval: true,
		Engagement:       *eng,
		Policy:           pol,
		Now:              e.now(),
	})
	if decision.Decision == policy.DecisionDeny {
		reason := strings.TrimSpace(decision.Reason)
		if reason == "" {
			reason = "service profile is denied by engagement policy"
		}
		return false, reason
	}
	if probe != nil && strings.TrimSpace(p.ImageRef) != "" {
		if err := probe(ctx, p.ImageRef); err != nil {
			return false, "image unavailable: " + p.ImageRef
		}
	}
	return true, ""
}

type u3SessionView struct {
	ID             string         `json:"id"`
	EngagementID   string         `json:"engagement_id"`
	RunID          string         `json:"run_id,omitempty"`
	NodeID         string         `json:"node_id,omitempty"`
	Provider       string         `json:"provider"`
	Kind           string         `json:"kind"`
	Status         string         `json:"status"`
	NetworkID      string         `json:"network_id,omitempty"`
	SegmentID      string         `json:"segment_id,omitempty"`
	ImageRef       string         `json:"image_ref,omitempty"`
	ContainerID    string         `json:"container_id,omitempty"`
	VMID           string         `json:"vmid,omitempty"`
	ExpiresAt      time.Time      `json:"expires_at,omitempty"`
	LogsArtifactID string         `json:"logs_artifact_id,omitempty"`
	Metadata       map[string]any `json:"metadata"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	StoppedAt      time.Time      `json:"stopped_at,omitempty"`
	Truncated      bool           `json:"truncated,omitempty"`
}

func executeU3SessionGet(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	var args u3SessionGetArgs
	if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("session_get: decode args: %w", err)
	}
	e, _, err := u3RequireReadEngineAndRole(ctx, req, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, err
	}
	sess, err := e.Store.GetSession(ctx, args.SessionID)
	if errors.Is(err, store.ErrNotFound) {
		return InternalToolResult{}, fmt.Errorf("session_get: session %q not found", args.SessionID)
	}
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("session_get: load session: %w", err)
	}
	if sess == nil || sess.EngagementID != args.EngagementID {
		return InternalToolResult{}, errors.New("session_get: session not found in engagement")
	}
	metadata, truncated := u3SanitizeSessionMetadata(e, sess.MetadataJSON)
	view := u3SessionView{
		ID:             u3BoundText(e, sess.ID, 128),
		EngagementID:   sess.EngagementID,
		RunID:          u3BoundText(e, sess.RunID, 128),
		NodeID:         u3BoundText(e, sess.NodeID, 128),
		Provider:       u3BoundText(e, string(sess.Provider), 32),
		Kind:           u3BoundText(e, string(sess.Kind), 32),
		Status:         u3BoundText(e, string(sess.Status), 32),
		NetworkID:      u3BoundText(e, sess.NetworkID, 128),
		SegmentID:      u3BoundText(e, sess.SegmentID, 128),
		ImageRef:       u3BoundText(e, sess.ImageRef, 256),
		ContainerID:    u3BoundText(e, sess.ContainerID, 128),
		VMID:           u3BoundText(e, sess.VMID, 128),
		ExpiresAt:      sess.ExpiresAt,
		LogsArtifactID: sess.LogsArtifactID,
		Metadata:       metadata,
		CreatedAt:      sess.CreatedAt,
		UpdatedAt:      sess.UpdatedAt,
		StoppedAt:      sess.StoppedAt,
		Truncated:      truncated,
	}
	raw, err := json.Marshal(map[string]any{
		"trust":         ToolResultTrustUntrusted,
		"engagement_id": args.EngagementID,
		"session":       view,
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	if len(raw) > u3ReadMaxOutputBytes {
		view.Metadata = map[string]any{"truncated": true}
		view.Truncated = true
		raw, err = json.Marshal(map[string]any{
			"trust":         ToolResultTrustUntrusted,
			"engagement_id": args.EngagementID,
			"session":       view,
		})
		if err != nil {
			return InternalToolResult{}, err
		}
		if len(raw) > u3ReadMaxOutputBytes {
			return InternalToolResult{}, errors.New("session_get: bounded response exceeds output cap")
		}
	}
	return InternalToolResult{Output: string(raw)}, nil
}

func u3SanitizeSessionMetadata(e *Engine, raw string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return map[string]any{}, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return map[string]any{}, true
	}
	obj, ok := value.(map[string]any)
	if !ok || obj == nil {
		return map[string]any{}, true
	}
	for _, key := range []string{"base_url_internal", "internal_url", "replica_base_url_internal"} {
		delete(obj, key)
	}
	out, _ := redactU3Object(obj, e).(map[string]any)
	b, err := json.Marshal(out)
	if err != nil || len(b) > u3ReadMetadataMaxBytes {
		return map[string]any{"truncated": true}, true
	}
	return out, false
}

func redactU3Object(value any, e *Engine) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, child := range v {
			if u3SecretLikeKey(strings.ToLower(k)) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = redactU3Object(child, e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = redactU3Object(child, e)
		}
		return out
	case string:
		return u3RedactText(e, v)
	default:
		return value
	}
}

func u3SecretLikeKey(lk string) bool {
	switch lk {
	case "secret_refs", "credential_ref", "credential_refs", "token_ref", "ticket_ref":
		return false
	}
	return isRawSecretKey(lk)
}

type u3SessionActionView struct {
	ID               string    `json:"id"`
	SessionID        string    `json:"session_id"`
	RunID            string    `json:"run_id,omitempty"`
	NodeID           string    `json:"node_id,omitempty"`
	ApprovalID       string    `json:"approval_id,omitempty"`
	Action           string    `json:"action"`
	InputJSON        string    `json:"input_json"`
	OutputArtifactID string    `json:"output_artifact_id,omitempty"`
	Status           string    `json:"status"`
	Error            string    `json:"error,omitempty"`
	StartedAt        time.Time `json:"started_at,omitempty"`
	EndedAt          time.Time `json:"ended_at,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

type u3SessionActionsListResponse struct {
	Trust        string                `json:"trust"`
	EngagementID string                `json:"engagement_id"`
	SessionID    string                `json:"session_id"`
	Count        int                   `json:"count"`
	Total        int                   `json:"total"`
	Truncated    bool                  `json:"truncated,omitempty"`
	Actions      []u3SessionActionView `json:"actions"`
}

func executeU3SessionActionsList(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	var args u3SessionActionsListArgs
	if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("session_actions_list: decode args: %w", err)
	}
	e, _, err := u3RequireReadEngineAndRole(ctx, req, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, err
	}
	sess, err := e.Store.GetSession(ctx, args.SessionID)
	if errors.Is(err, store.ErrNotFound) {
		return InternalToolResult{}, fmt.Errorf("session_actions_list: session %q not found", args.SessionID)
	}
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("session_actions_list: load session: %w", err)
	}
	if sess == nil || sess.EngagementID != args.EngagementID {
		return InternalToolResult{}, errors.New("session_actions_list: session not found in engagement")
	}
	actions, err := e.Store.ListSessionActionsBySession(ctx, args.SessionID)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("session_actions_list: list actions: %w", err)
	}
	limit := u3ReadDefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	if limit > len(actions) {
		limit = len(actions)
	}
	views := make([]u3SessionActionView, 0, limit)
	for i := 0; i < limit; i++ {
		a := actions[i]
		views = append(views, u3SessionActionView{
			ID:               u3BoundText(e, a.ID, 128),
			SessionID:        u3BoundText(e, a.SessionID, 128),
			RunID:            u3BoundText(e, a.RunID, 128),
			NodeID:           u3BoundText(e, a.NodeID, 128),
			ApprovalID:       u3BoundText(e, a.ApprovalID, 128),
			Action:           u3BoundText(e, a.Action, 128),
			InputJSON:        u3RedactJSONText(e, a.InputJSON, 2048),
			OutputArtifactID: u3BoundText(e, a.OutputArtifactID, 128),
			Status:           u3BoundText(e, string(a.Status), 32),
			Error:            u3BoundText(e, a.Error, 512),
			StartedAt:        a.StartedAt,
			EndedAt:          a.EndedAt,
			CreatedAt:        a.CreatedAt,
		})
	}
	resp := u3SessionActionsListResponse{
		Trust:        ToolResultTrustUntrusted,
		EngagementID: args.EngagementID,
		SessionID:    args.SessionID,
		Count:        len(views),
		Total:        len(actions),
		Truncated:    len(views) < len(actions),
		Actions:      views,
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return InternalToolResult{}, err
	}
	if len(raw) > u3ReadMaxOutputBytes {
		total := len(resp.Actions)
		for n := total - 1; n >= 0; n-- {
			candidate := resp
			candidate.Actions = append([]u3SessionActionView(nil), resp.Actions[:n]...)
			candidate.Count = n
			candidate.Truncated = true
			raw, err = json.Marshal(candidate)
			if err != nil {
				return InternalToolResult{}, err
			}
			if len(raw) <= u3ReadMaxOutputBytes {
				return InternalToolResult{Output: string(raw)}, nil
			}
		}
		return InternalToolResult{}, errors.New("session_actions_list: bounded response exceeds output cap")
	}
	return InternalToolResult{Output: string(raw)}, nil
}

type u3CloudResourceView struct {
	ID                  string         `json:"id"`
	EngagementID        string         `json:"engagement_id"`
	RunID               string         `json:"run_id,omitempty"`
	Provider            string         `json:"provider"`
	Account             string         `json:"account,omitempty"`
	Region              string         `json:"region,omitempty"`
	ResourceID          string         `json:"resource_id"`
	ARN                 string         `json:"arn,omitempty"`
	Kind                string         `json:"kind,omitempty"`
	Name                string         `json:"name,omitempty"`
	Tags                map[string]any `json:"tags"`
	Status              string         `json:"status"`
	CleanupActionID     string         `json:"cleanup_action_id,omitempty"`
	CleanupActionStatus string         `json:"cleanup_action_status,omitempty"`
	FirstSeen           time.Time      `json:"first_seen,omitempty"`
	LastSeen            time.Time      `json:"last_seen,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

type u3CloudResourcesListResponse struct {
	Trust        string                `json:"trust"`
	EngagementID string                `json:"engagement_id"`
	Status       string                `json:"status,omitempty"`
	Provider     string                `json:"provider,omitempty"`
	Count        int                   `json:"count"`
	Total        int                   `json:"total"`
	Truncated    bool                  `json:"truncated,omitempty"`
	Resources    []u3CloudResourceView `json:"resources"`
}

func executeU3CloudResourcesList(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	var args u3CloudResourcesListArgs
	if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("cloud_resources_list: decode args: %w", err)
	}
	e, _, err := u3RequireReadEngineAndRole(ctx, req, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, err
	}
	resources, err := e.Store.ListCloudResourcesByEngagement(ctx, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("cloud_resources_list: list resources: %w", err)
	}
	statusFilter := strings.ToLower(strings.TrimSpace(args.Status))
	providerFilter := strings.ToLower(strings.TrimSpace(args.Provider))
	filtered := make([]domain.CloudResource, 0, len(resources))
	for _, res := range resources {
		if res.EngagementID != args.EngagementID {
			continue
		}
		if statusFilter != "" && strings.ToLower(res.Status) != statusFilter {
			continue
		}
		if providerFilter != "" && strings.ToLower(res.Provider) != providerFilter {
			continue
		}
		filtered = append(filtered, res)
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].ID < filtered[j].ID })
	limit := u3ReadDefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	if limit > len(filtered) {
		limit = len(filtered)
	}
	views := make([]u3CloudResourceView, 0, limit)
	for i := 0; i < limit; i++ {
		res := filtered[i]
		tags := u3SafeJSONObject(e, res.TagsJSON, 2048)
		cleanupStatus := ""
		cleanupActionID := ""
		if strings.TrimSpace(res.CleanupActionID) != "" {
			if act, aerr := e.Store.GetCleanupAction(ctx, res.CleanupActionID); aerr == nil && act != nil &&
				act.EngagementID == args.EngagementID && act.RunID == res.RunID {
				cleanupStatus = string(act.Status)
				cleanupActionID = u3BoundText(e, res.CleanupActionID, 128)
			}
		}
		views = append(views, u3CloudResourceView{
			ID:                  u3BoundText(e, res.ID, 128),
			EngagementID:        res.EngagementID,
			RunID:               u3BoundText(e, res.RunID, 128),
			Provider:            u3BoundText(e, res.Provider, 32),
			Account:             u3BoundText(e, res.Account, 128),
			Region:              u3BoundText(e, res.Region, 64),
			ResourceID:          u3BoundText(e, res.ResourceID, 256),
			ARN:                 u3BoundText(e, res.ARN, 512),
			Kind:                u3BoundText(e, res.Kind, 128),
			Name:                u3BoundText(e, res.Name, 256),
			Tags:                tags,
			Status:              u3BoundText(e, res.Status, 32),
			CleanupActionID:     cleanupActionID,
			CleanupActionStatus: cleanupStatus,
			FirstSeen:           res.FirstSeen,
			LastSeen:            res.LastSeen,
			CreatedAt:           res.CreatedAt,
			UpdatedAt:           res.UpdatedAt,
		})
	}
	resp := u3CloudResourcesListResponse{
		Trust:        ToolResultTrustUntrusted,
		EngagementID: args.EngagementID,
		Status:       args.Status,
		Provider:     args.Provider,
		Count:        len(views),
		Total:        len(filtered),
		Truncated:    len(views) < len(filtered),
		Resources:    views,
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return InternalToolResult{}, err
	}
	if len(raw) > u3ReadMaxOutputBytes {
		total := len(resp.Resources)
		for n := total - 1; n >= 0; n-- {
			candidate := resp
			candidate.Resources = append([]u3CloudResourceView(nil), resp.Resources[:n]...)
			candidate.Count = n
			candidate.Truncated = true
			raw, err = json.Marshal(candidate)
			if err != nil {
				return InternalToolResult{}, err
			}
			if len(raw) <= u3ReadMaxOutputBytes {
				return InternalToolResult{Output: string(raw)}, nil
			}
		}
		return InternalToolResult{}, errors.New("cloud_resources_list: bounded response exceeds output cap")
	}
	return InternalToolResult{Output: string(raw)}, nil
}

type u3CleanupActionView struct {
	ID               string         `json:"id"`
	Kind             string         `json:"kind"`
	TargetRef        string         `json:"target_ref"`
	Command          map[string]any `json:"command"`
	Status           string         `json:"status"`
	ResultArtifactID string         `json:"result_artifact_id,omitempty"`
	Attestation      map[string]any `json:"attestation"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

type u3PersistenceView struct {
	ID                  string         `json:"id"`
	TechniqueID         string         `json:"technique_id"`
	TechniqueName       string         `json:"technique_name,omitempty"`
	Tactic              string         `json:"tactic,omitempty"`
	Target              string         `json:"target"`
	Description         string         `json:"description,omitempty"`
	ArtifactID          string         `json:"artifact_id,omitempty"`
	CleanupActionID     string         `json:"cleanup_action_id,omitempty"`
	CleanupActionStatus string         `json:"cleanup_action_status,omitempty"`
	CleanupAttestation  map[string]any `json:"cleanup_attestation"`
	RollbackStatus      string         `json:"rollback_status"`
	DetectionGuidance   string         `json:"detection_guidance,omitempty"`
	InstalledAt         time.Time      `json:"installed_at,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

type u3AttackStepView struct {
	ID            string    `json:"id"`
	TechniqueID   string    `json:"technique_id"`
	TechniqueName string    `json:"technique_name,omitempty"`
	Tactic        string    `json:"tactic,omitempty"`
	Target        string    `json:"target,omitempty"`
	Outcome       string    `json:"outcome,omitempty"`
	EvidenceRefs  []string  `json:"evidence_refs"`
	Timestamp     time.Time `json:"timestamp"`
}

type u3CleanupAttestationResponse struct {
	Trust        string                `json:"trust"`
	EngagementID string                `json:"engagement_id"`
	RunID        string                `json:"run_id"`
	AllDone      bool                  `json:"all_done"`
	Total        int                   `json:"total"`
	Pending      int                   `json:"pending"`
	Running      int                   `json:"running"`
	Done         int                   `json:"done"`
	Failed       int                   `json:"failed"`
	Skipped      int                   `json:"skipped"`
	Actions      []u3CleanupActionView `json:"actions"`
	Attestation  map[string]any        `json:"attestation"`
	Persistence  []u3PersistenceView   `json:"persistence"`
	AttackSteps  []u3AttackStepView    `json:"attack_steps"`
	AttackRefs   []string              `json:"attack_refs"`
	Truncated    bool                  `json:"truncated,omitempty"`
}

func executeU3CleanupAttestationGet(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	var args u3CleanupAttestationGetArgs
	if err := json.Unmarshal([]byte(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("cleanup_attestation_get: decode args: %w", err)
	}
	e, _, err := u3RequireReadEngineAndRole(ctx, req, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, err
	}
	snapshot, err := LoadRunCleanupAttestation(ctx, e.Store, args.RunID)
	if errors.Is(err, store.ErrNotFound) {
		return InternalToolResult{}, fmt.Errorf("cleanup_attestation_get: run %q not found", args.RunID)
	}
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("cleanup_attestation_get: %w", err)
	}
	if snapshot.EngagementID != args.EngagementID {
		return InternalToolResult{}, errors.New("cleanup_attestation_get: run not found in engagement")
	}
	limit := u3ReadDefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	truncated := false
	actions := snapshot.Actions
	if len(actions) > limit {
		actions = actions[:limit]
		truncated = true
	}
	items := snapshot.PersistenceItems
	if len(items) > limit {
		items = items[:limit]
		truncated = true
	}
	steps := snapshot.AttackSteps
	if len(steps) > limit {
		steps = steps[:limit]
		truncated = true
	}
	actionByID := map[string]domain.CleanupAction{}
	for _, a := range snapshot.Actions {
		actionByID[a.ID] = a
	}
	actionViews := make([]u3CleanupActionView, 0, len(actions))
	techniqueSet := map[string]bool{}
	for _, a := range actions {
		att := u3SafeJSONObject(e, a.AttestationJSON, 2048)
		if tid, ok := att["technique_id"].(string); ok && domain.ValidAttackTechniqueID(tid) {
			techniqueSet[tid] = true
		}
		actionViews = append(actionViews, u3CleanupActionView{
			ID:               u3BoundText(e, a.ID, 128),
			Kind:             u3BoundText(e, string(a.Kind), 64),
			TargetRef:        u3BoundText(e, a.TargetRef, 256),
			Command:          u3SafeJSONObject(e, a.CommandJSON, 1024),
			Status:           u3BoundText(e, string(a.Status), 32),
			ResultArtifactID: u3BoundText(e, a.ResultArtifactID, 128),
			Attestation:      att,
			CreatedAt:        a.CreatedAt,
			UpdatedAt:        a.UpdatedAt,
		})
	}
	persistenceViews := make([]u3PersistenceView, 0, len(items))
	for _, item := range items {
		techniqueSet[item.TechniqueID] = true
		cleanupStatus := ""
		cleanupAtt := map[string]any{}
		cleanupActionID := ""
		if strings.TrimSpace(item.CleanupActionID) != "" {
			var action *domain.CleanupAction
			if a, ok := actionByID[item.CleanupActionID]; ok {
				cp := a
				action = &cp
			} else if a, aerr := e.Store.GetCleanupAction(ctx, item.CleanupActionID); aerr == nil && a != nil {
				action = a
			}
			if action != nil && action.EngagementID == snapshot.EngagementID && action.RunID == snapshot.RunID {
				cleanupStatus = string(action.Status)
				cleanupAtt = u3SafeJSONObject(e, action.AttestationJSON, 2048)
				cleanupActionID = u3BoundText(e, item.CleanupActionID, 128)
			}
		}
		tactic, techniqueName := "", ""
		if tech, found := playbooks.LookupTechnique(item.TechniqueID); found {
			tactic = u3BoundText(e, tech.Tactic, 64)
			techniqueName = u3BoundText(e, tech.Name, 128)
		}
		persistenceViews = append(persistenceViews, u3PersistenceView{
			ID:                  u3BoundText(e, item.ID, 128),
			TechniqueID:         u3BoundText(e, item.TechniqueID, 32),
			TechniqueName:       techniqueName,
			Tactic:              tactic,
			Target:              u3BoundText(e, item.Target, 512),
			Description:         u3BoundText(e, item.Description, 512),
			ArtifactID:          u3BoundText(e, item.ArtifactID, 128),
			CleanupActionID:     cleanupActionID,
			CleanupActionStatus: cleanupStatus,
			CleanupAttestation:  cleanupAtt,
			RollbackStatus:      u3BoundText(e, string(item.RollbackStatus), 32),
			DetectionGuidance:   u3BoundText(e, item.DetectionGuidance, 512),
			InstalledAt:         item.InstalledAt,
			CreatedAt:           item.CreatedAt,
			UpdatedAt:           item.UpdatedAt,
		})
	}
	stepViews := make([]u3AttackStepView, 0, len(steps))
	for _, step := range steps {
		techniqueSet[step.TechniqueID] = true
		tactic := u3BoundText(e, step.Tactic, 64)
		techniqueName := u3BoundText(e, step.TechniqueName, 128)
		if tech, found := playbooks.LookupTechnique(step.TechniqueID); found {
			if tactic == "" {
				tactic = u3BoundText(e, tech.Tactic, 64)
			}
			if techniqueName == "" {
				techniqueName = u3BoundText(e, tech.Name, 128)
			}
		}
		stepViews = append(stepViews, u3AttackStepView{
			ID:            u3BoundText(e, step.ID, 128),
			TechniqueID:   u3BoundText(e, step.TechniqueID, 32),
			TechniqueName: techniqueName,
			Tactic:        tactic,
			Target:        u3BoundText(e, step.Target, 512),
			Outcome:       u3BoundText(e, step.Outcome, 128),
			EvidenceRefs:  u3EvidenceRefIDs(e, step.EvidenceRefJSON),
			Timestamp:     step.Timestamp,
		})
	}
	attackRefs := make([]string, 0, len(techniqueSet))
	for id := range techniqueSet {
		if domain.ValidAttackTechniqueID(id) {
			attackRefs = append(attackRefs, id)
		}
	}
	sort.Strings(attackRefs)
	attestation := map[string]any{
		"run_id":        snapshot.RunID,
		"engagement_id": snapshot.EngagementID,
		"all_done":      snapshot.AllDone,
		"total":         len(snapshot.Actions),
		"pending":       snapshot.Counts[domain.CleanupStatusPending],
		"running":       snapshot.Counts[domain.CleanupStatusRunning],
		"done":          snapshot.Counts[domain.CleanupStatusDone],
		"failed":        snapshot.Counts[domain.CleanupStatusFailed],
		"skipped":       snapshot.Counts[domain.CleanupStatusSkipped],
		"generated_at":  e.now(),
		"actions":       u3CleanupAttestationActions(snapshot.Actions),
	}
	resp := u3CleanupAttestationResponse{
		Trust:        ToolResultTrustUntrusted,
		EngagementID: args.EngagementID,
		RunID:        snapshot.RunID,
		AllDone:      snapshot.AllDone,
		Total:        len(snapshot.Actions),
		Pending:      snapshot.Counts[domain.CleanupStatusPending],
		Running:      snapshot.Counts[domain.CleanupStatusRunning],
		Done:         snapshot.Counts[domain.CleanupStatusDone],
		Failed:       snapshot.Counts[domain.CleanupStatusFailed],
		Skipped:      snapshot.Counts[domain.CleanupStatusSkipped],
		Actions:      actionViews,
		Attestation:  attestation,
		Persistence:  persistenceViews,
		AttackSteps:  stepViews,
		AttackRefs:   attackRefs,
		Truncated:    truncated,
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return InternalToolResult{}, err
	}
	if len(raw) > u3ReadMaxOutputBytes {
		// Deterministically drop trailing rows from the largest list until the
		// response fits the bounded output cap.
		for len(raw) > u3ReadMaxOutputBytes {
			switch {
			case len(resp.AttackSteps) > 0:
				resp.AttackSteps = resp.AttackSteps[:len(resp.AttackSteps)-1]
			case len(resp.Persistence) > 0:
				resp.Persistence = resp.Persistence[:len(resp.Persistence)-1]
			case len(resp.Actions) > 0:
				resp.Actions = resp.Actions[:len(resp.Actions)-1]
			default:
				return InternalToolResult{}, errors.New("cleanup_attestation_get: bounded response exceeds output cap")
			}
			resp.Truncated = true
			raw, err = json.Marshal(resp)
			if err != nil {
				return InternalToolResult{}, err
			}
		}
	}
	return InternalToolResult{Output: string(raw)}, nil
}

func u3CleanupAttestationActions(actions []domain.CleanupAction) []map[string]any {
	out := make([]map[string]any, 0, len(actions))
	for _, a := range actions {
		out = append(out, map[string]any{
			"id":     a.ID,
			"kind":   string(a.Kind),
			"status": string(a.Status),
		})
	}
	return out
}

// --- redaction / bounding helpers -----------------------------------------

func u3RedactText(e *Engine, raw string) string {
	out := inteltools.RedactText(strings.TrimSpace(raw))
	if e != nil {
		if red := e.effectiveRedactor(); red != nil {
			out = red.RedactString(out)
		}
	}
	return out
}

func u3BoundText(e *Engine, raw string, maxRunes int) string {
	out := u3RedactText(e, raw)
	if maxRunes > 0 && len([]rune(out)) > maxRunes {
		out = truncateRunes(out, maxRunes)
	}
	return out
}

func u3SafeJSONObject(e *Engine, raw string, maxBytes int) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return map[string]any{}
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return map[string]any{}
	}
	obj, ok := value.(map[string]any)
	if !ok || obj == nil {
		return map[string]any{}
	}
	redacted, _ := redactU3Object(obj, e).(map[string]any)
	if redacted == nil {
		return map[string]any{}
	}
	b, err := json.Marshal(redacted)
	if err != nil {
		return map[string]any{}
	}
	if maxBytes > 0 && len(b) > maxBytes {
		return map[string]any{"truncated": true}
	}
	return redacted
}

func u3RedactJSONText(e *Engine, raw string, maxBytes int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}"
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return truncateRunes(u3RedactText(e, trimmed), maxBytes)
	}
	redacted := redactU3Object(value, e)
	b, err := json.Marshal(redacted)
	if err != nil {
		return `{"truncated":true}`
	}
	if maxBytes > 0 && len(b) > maxBytes {
		// A compact redacted placeholder guarantees no raw content escapes
		// through a bounded field.
		return `{"truncated":true}`
	}
	return string(b)
}

func u3EvidenceRefIDs(e *Engine, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var refs []string
	if err := json.Unmarshal([]byte(trimmed), &refs); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		out = append(out, u3BoundText(e, ref, 128))
		if len(out) >= 100 {
			break
		}
	}
	return out
}
