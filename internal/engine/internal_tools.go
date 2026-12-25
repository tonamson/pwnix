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
	"sort"
	"strings"
	"sync"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/attackkb"
	"pwnix/internal/datatools"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/kbtools"
	"pwnix/internal/oast"
	"pwnix/internal/osinttools"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/researchtools"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

const (
	// InternalToolDefaultTimeoutMaxS is the nominal timeout advertised in
	// internal tool metadata.
	InternalToolDefaultTimeoutMaxS = inteltools.DefaultTimeoutMaxS
	// InternalToolMaxOutputBytes is the default cap for internal tool output.
	InternalToolMaxOutputBytes = inteltools.MaxOutputBytes
)

// InternalToolSpec is the unified registry entry for a control-plane internal
// tool (CVE/web research, KB, payload lookup, OAST poll, future lab/research
// tools). Internal tools never use the sandbox manifest pipeline.
type InternalToolSpec struct {
	Name        string
	Description string
	Roles       []string
	// AllowedRoles is an additive alias mirrored with Roles for V5 crypto
	// tool specs and callers that use the manifest naming. Registration keeps
	// both in sync fail-closed.
	AllowedRoles []string
	Schema       json.RawMessage
	// AdditionalProperties mirrors the strict schema contract and must always
	// be false (registration rejects true and schemas declare false).
	AdditionalProperties bool
	// RequiresApproval mirrors the policy metadata approval requirement for
	// callers that inspect the registered spec directly.
	RequiresApproval bool
	PolicyMeta       func(validatedArgs json.RawMessage) (policy.ToolMeta, error)
	Validate         func(raw json.RawMessage) (json.RawMessage, error)
	Sanitize         func(canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error)
	ApprovalHash     func(engagementID string, validatedArgs json.RawMessage, meta policy.ToolMeta) (string, error)
	// ApprovalPayload optionally returns extra canonical payload fields bound
	// by approval.ComputeInvocationHash, sharing the U2 sandbox invocation hash
	// structure for internal tools (e.g. pinned dataset digest metadata).
	ApprovalPayload func(ctx context.Context, engagementID string, validatedArgs json.RawMessage, meta policy.ToolMeta) (map[string]any, error)
	Execute         func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error)
	// Optional context-aware variants used instead of the pure hooks when set.
	// They allow control-plane tools (for example Phase 3 lab service tools)
	// to resolve persisted descriptors and engagement scope before approval
	// while keeping the original pure hook contract for existing tools.
	PolicyMetaContext      func(ctx context.Context, validatedArgs json.RawMessage) (policy.ToolMeta, error)
	ValidateContext        func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error)
	SanitizeContext        func(ctx context.Context, canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error)
	ApprovalHashContext    func(ctx context.Context, engagementID string, validatedArgs json.RawMessage, meta policy.ToolMeta) (string, error)
	ApprovalPreviewContext func(ctx context.Context, validatedArgs json.RawMessage, meta policy.ToolMeta) (json.RawMessage, error)
	// Optional metadata surfaced by /api/v1/tools for registered internal tools
	// (pack tools such as interactsh_poll). Empty values are omitted by the API.
	License            string
	LicenseNote        string
	AttackTechniqueIDs []string
	// Optional static pack/class metadata used by /api/v1/tools when a spec's
	// PolicyMeta needs invocation arguments and cannot resolve without them.
	Pack  string
	Class string

	// H6 internal-tool gate, approval bridge and matrix metadata. Every
	// registered spec must declare GateMode; gated specs must declare
	// TargetExtractor, NetworkMode and CapMetric. ApprovalKind/ApprovalBinding
	// select the shared approval kind and payload builder. All fields are
	// additive to preserve existing tools.
	GateMode               GateMode
	ApprovalKind           domain.ApprovalKind
	ApprovalBinding        *ApprovalBinding
	ApprovalPayloadBuilder func(ctx context.Context, req InternalToolGateRequest, canonicalArgs json.RawMessage) (json.RawMessage, error)
	BuildApprovalPayload   func(ctx context.Context, req InternalToolGateRequest, canonicalArgs json.RawMessage) (json.RawMessage, error)
	TargetExtractor        TargetExtractor
	NetworkMode            string
	CapMetric              string
	// CapMetricCheckOnly makes the gate verify cap availability atomically
	// (increment then release in the same call) when the underlying executor
	// owns the authoritative reservation before its side effect (for example
	// services.Manager.Create reserves sessions/vms before creating a row).
	CapMetricCheckOnly bool
	OperatorOnly       bool
	PlannerSelectable  bool
}

// InternalToolRequest is the execution context passed to an internal tool.
type InternalToolRequest struct {
	EngagementID  string
	RunID         string
	NodeID        string
	Role          string
	ToolName      string
	CanonicalArgs string
	ApprovalID    string
	// Server-held approval proof passed only in-process (never JSON args).
	ApprovalGrant *ApprovalGrant
	// CredentialRefs are staged credential reference IDs (never raw secrets).
	CredentialRefs []string
	// ActionsReserved reports that the engine worker already charged the
	// current tool attempt against the run actions cap before execution.
	ActionsReserved bool
}

// InternalToolResult is the output of an internal tool execution.
type InternalToolResult struct {
	Output      string
	ArtifactIDs []string
	EvidenceIDs []string
}

var (
	internalToolsMu       sync.RWMutex
	internalToolsRegistry = map[string]InternalToolSpec{}
)

// RegisterInternalTool registers an internal tool spec. Duplicate and
// incomplete specs fail closed.
func RegisterInternalTool(spec InternalToolSpec) error {
	if strings.TrimSpace(spec.Name) == "" || spec.Name != strings.TrimSpace(spec.Name) {
		return errors.New("engine: internal tool name is required")
	}
	if strings.TrimSpace(spec.Description) == "" {
		return fmt.Errorf("engine: internal tool %q description is required", spec.Name)
	}
	if spec.Roles == nil && len(spec.AllowedRoles) > 0 {
		spec.Roles = append([]string(nil), spec.AllowedRoles...)
	}
	if spec.AllowedRoles == nil && len(spec.Roles) > 0 {
		spec.AllowedRoles = append([]string(nil), spec.Roles...)
	}
	if len(spec.Roles) == 0 && len(spec.AllowedRoles) == 0 {
		return fmt.Errorf("engine: internal tool %q roles must not be empty", spec.Name)
	}
	if len(spec.Roles) != len(spec.AllowedRoles) {
		return fmt.Errorf("engine: internal tool %q roles and allowed_roles must match", spec.Name)
	}
	for i := range spec.Roles {
		if spec.Roles[i] != spec.AllowedRoles[i] {
			return fmt.Errorf("engine: internal tool %q roles and allowed_roles must match", spec.Name)
		}
	}
	if spec.AdditionalProperties {
		return fmt.Errorf("engine: internal tool %q additionalProperties must be false", spec.Name)
	}
	seenRoles := map[string]bool{}
	for _, role := range spec.Roles {
		if strings.TrimSpace(role) == "" || role != strings.TrimSpace(role) {
			return fmt.Errorf("engine: internal tool %q contains an empty/malformed role", spec.Name)
		}
		if seenRoles[role] {
			return fmt.Errorf("engine: internal tool %q contains duplicate role %q", spec.Name, role)
		}
		seenRoles[role] = true
	}
	if err := validateInternalToolSchema(spec.Schema); err != nil {
		return fmt.Errorf("engine: internal tool %q schema: %w", spec.Name, err)
	}
	if err := ValidateInternalToolGateMetadata(spec); err != nil {
		return err
	}
	if spec.PolicyMeta == nil && spec.PolicyMetaContext == nil {
		return fmt.Errorf("engine: internal tool %q PolicyMeta is required", spec.Name)
	}
	if spec.Validate == nil && spec.ValidateContext == nil {
		return fmt.Errorf("engine: internal tool %q Validate is required", spec.Name)
	}
	if spec.Sanitize == nil && spec.SanitizeContext == nil {
		return fmt.Errorf("engine: internal tool %q Sanitize is required", spec.Name)
	}
	if spec.Execute == nil {
		return fmt.Errorf("engine: internal tool %q Execute is required", spec.Name)
	}
	internalToolsMu.Lock()
	defer internalToolsMu.Unlock()
	if _, exists := internalToolsRegistry[spec.Name]; exists {
		return fmt.Errorf("engine: duplicate internal tool %q", spec.Name)
	}
	internalToolsRegistry[spec.Name] = cloneInternalToolSpec(spec)
	return nil
}

func validateInternalToolSchema(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("schema is required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return err
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return errors.New("top-level value must be an object")
	}
	if typ, _ := obj["type"].(string); typ != "object" {
		return fmt.Errorf("top-level type must be object; got %q", typ)
	}
	if ap, ok := obj["additionalProperties"].(bool); !ok || ap {
		return errors.New("additionalProperties must be false")
	}
	return nil
}

// LookupInternalTool returns a copy of the named internal tool spec.
func LookupInternalTool(name string) (InternalToolSpec, bool) {
	internalToolsMu.RLock()
	defer internalToolsMu.RUnlock()
	spec, ok := internalToolsRegistry[name]
	if !ok {
		return InternalToolSpec{}, false
	}
	return cloneInternalToolSpec(spec), true
}

// ListInternalTools returns internal tool specs compatible with role, sorted
// by name. An empty role returns all registered internal tools.
func ListInternalTools(role string) []InternalToolSpec {
	internalToolsMu.RLock()
	out := make([]InternalToolSpec, 0, len(internalToolsRegistry))
	for _, spec := range internalToolsRegistry {
		if role != "" {
			if spec.OperatorOnly || !internalToolAllowsRole(spec.Roles, role) {
				continue
			}
		}
		out = append(out, cloneInternalToolSpec(spec))
	}
	internalToolsMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// InternalToolSpecsForRole returns LLM provider tool specs for registered
// internal tools allowed for role, sorted by name.
func InternalToolSpecsForRole(role string) []providers.ToolSpec {
	specs := ListInternalTools(role)
	out := make([]providers.ToolSpec, 0, len(specs))
	for _, spec := range specs {
		if spec.OperatorOnly {
			continue
		}
		var schema json.RawMessage
		if len(spec.Schema) > 0 {
			schema = append(json.RawMessage(nil), spec.Schema...)
		}
		out = append(out, providers.ToolSpec{
			Name:        spec.Name,
			Description: spec.Description,
			InputSchema: schema,
		})
	}
	return out
}

func cloneInternalToolSpec(spec InternalToolSpec) InternalToolSpec {
	if spec.Roles != nil {
		roles := make([]string, len(spec.Roles))
		copy(roles, spec.Roles)
		spec.Roles = roles
	}
	if spec.AllowedRoles != nil {
		roles := make([]string, len(spec.AllowedRoles))
		copy(roles, spec.AllowedRoles)
		spec.AllowedRoles = roles
	}
	if spec.Schema != nil {
		spec.Schema = append(json.RawMessage(nil), spec.Schema...)
	}
	if spec.AttackTechniqueIDs != nil {
		ids := make([]string, len(spec.AttackTechniqueIDs))
		copy(ids, spec.AttackTechniqueIDs)
		spec.AttackTechniqueIDs = ids
	}
	if spec.ApprovalBinding != nil {
		binding := *spec.ApprovalBinding
		spec.ApprovalBinding = &binding
	}
	return spec
}

func internalToolAllowsRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

func internalToolPolicyMeta(spec InternalToolSpec, canonicalArgs json.RawMessage) (policy.ToolMeta, error) {
	return internalToolPolicyMetaContext(context.Background(), spec, canonicalArgs)
}

func internalToolPolicyMetaContext(ctx context.Context, spec InternalToolSpec, canonicalArgs json.RawMessage) (policy.ToolMeta, error) {
	raw := canonicalArgs
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	var (
		meta policy.ToolMeta
		err  error
	)
	if spec.PolicyMetaContext != nil {
		meta, err = spec.PolicyMetaContext(ctx, raw)
	} else {
		meta, err = spec.PolicyMeta(raw)
	}
	if err != nil {
		return policy.ToolMeta{}, err
	}
	if meta.Name == "" {
		meta.Name = spec.Name
	}
	return meta, nil
}

func internalToolValidateArgsContext(ctx context.Context, spec InternalToolSpec, raw json.RawMessage) (json.RawMessage, error) {
	if spec.ValidateContext != nil {
		return spec.ValidateContext(ctx, raw)
	}
	return spec.Validate(raw)
}

func internalToolSanitizeArgsContext(ctx context.Context, spec InternalToolSpec, canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	var (
		sanitized json.RawMessage
		err       error
	)
	if spec.SanitizeContext != nil {
		sanitized, err = spec.SanitizeContext(ctx, canonical, eng, scopeRules, redactor)
	} else {
		sanitized, err = spec.Sanitize(canonical, eng, scopeRules, redactor)
	}
	if err != nil {
		return nil, err
	}
	// Tool-specific sanitizers may not apply the exact operator/vault redactor
	// to free-text string values. Apply an idempotent exact-secret pass to the
	// final canonical args so SanitizedArguments, invocation ArgsJSON, approval
	// previews and persisted awaiting-approval state never retain exact secrets.
	var vr *vault.Redactor
	switch r := redactor.(type) {
	case *vault.Redactor:
		vr = r
	}
	if vr == nil && ctx != nil {
		if set, ok := ctx.Value(internalToolExecutorKey{}).(internalToolExecutorSet); ok && set.engine != nil {
			vr = set.engine.effectiveRedactor()
		}
	}
	if vr != nil {
		redacted, rerr := redactExactSecretsInJSON(sanitized, vr)
		if rerr != nil {
			return nil, rerr
		}
		sanitized = redacted
	}
	return sanitized, nil
}

// redactExactSecretsInJSON replaces registered exact operator/vault secrets in
// every string value of a canonical JSON object/array without touching values
// that contain no exact secret (preserving existing canonical args output).
// Existing [REDACTED] markers are preserved by vault.Redactor idempotence.
func redactExactSecretsInJSON(raw json.RawMessage, redactor *vault.Redactor) (json.RawMessage, error) {
	if redactor == nil {
		return append(json.RawMessage(nil), raw...), nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return append(json.RawMessage(nil), raw...), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("redact args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("redact args: unexpected trailing content")
	}
	changed := false
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			out := make(map[string]any, len(x))
			for k, child := range x {
				out[k] = walk(child)
			}
			return out
		case []any:
			out := make([]any, len(x))
			for i, child := range x {
				out[i] = walk(child)
			}
			return out
		case string:
			if redactor.ContainsExactSecret(x) {
				changed = true
				return redactor.RedactString(x)
			}
			return x
		default:
			return v
		}
	}
	redacted := walk(value)
	if !changed {
		return append(json.RawMessage(nil), raw...), nil
	}
	b, err := json.Marshal(redacted)
	if err != nil {
		return nil, fmt.Errorf("redact args: encode: %w", err)
	}
	return json.RawMessage(b), nil
}

func internalEffectivePolicyFromMeta(meta policy.ToolMeta) toolcatalog.ResolvedActionPolicy {
	actionKey := meta.ActionKey
	if actionKey == "" {
		actionKey = "_default"
	}
	actionClass := ""
	if meta.ActionClasses != nil {
		if class, ok := meta.ActionClasses[actionKey]; ok {
			actionClass = class
		} else if class, ok := meta.ActionClasses["_default"]; ok {
			actionClass = class
		}
	}
	if actionClass == "" {
		actionClass = meta.ApprovalClass
	}
	return toolcatalog.ResolvedActionPolicy{
		ActionClass:      actionClass,
		ApprovalClass:    meta.ApprovalClass,
		ActionKey:        actionKey,
		Risk:             meta.Risk,
		Class:            string(meta.Class),
		LabProfile:       meta.LabProfile,
		LabOnly:          meta.LabOnly,
		NetworkMode:      meta.NetworkMode,
		RequiresApproval: meta.RequiresApproval,
	}
}

func computeInternalApprovalHash(spec InternalToolSpec, engagementID, toolName string, canonicalArgs json.RawMessage, meta policy.ToolMeta) (string, error) {
	return computeInternalApprovalHashContext(context.Background(), spec, engagementID, toolName, canonicalArgs, meta)
}

func computeInternalApprovalHashContext(ctx context.Context, spec InternalToolSpec, engagementID, toolName string, canonicalArgs json.RawMessage, meta policy.ToolMeta) (string, error) {
	extra := map[string]any{}
	if spec.ApprovalHashContext != nil {
		specHash, err := spec.ApprovalHashContext(ctx, engagementID, canonicalArgs, meta)
		if err != nil {
			return "", err
		}
		if specHash != "" {
			extra["spec_approval_hash"] = specHash
		}
	} else if spec.ApprovalHash != nil {
		specHash, err := spec.ApprovalHash(engagementID, canonicalArgs, meta)
		if err != nil {
			return "", err
		}
		if specHash != "" {
			extra["spec_approval_hash"] = specHash
		}
	}
	if spec.ApprovalPayload != nil {
		fields, err := spec.ApprovalPayload(ctx, engagementID, canonicalArgs, meta)
		if err != nil {
			return "", err
		}
		for k, v := range fields {
			if k == "" || k == "spec_approval_hash" {
				continue
			}
			extra[k] = v
		}
	}
	validatedAny, err := approval.DecodeInvocationJSON(canonicalArgs)
	if err != nil {
		return "", fmt.Errorf("engine: decode internal tool args for approval hash: %w", err)
	}
	actionRefs := []string{}
	if meta.ActionKey != "" && meta.ActionKey != "_default" {
		actionRefs = append(actionRefs, meta.ActionKey)
	}
	payload := approval.InvocationPayload{
		EngagementID:         engagementID,
		ToolName:             toolName,
		ResolvedActionPolicy: internalEffectivePolicyFromMeta(meta),
		ValidatedArgs:        validatedAny,
		ImageRef:             "",
		ImageDigest:          "",
		NetworkMode:          meta.NetworkMode,
		L3Policy:             map[string]any{},
		CredentialScope:      []any{},
		AccountScope:         "",
		ServiceActionRefs: map[string]any{
			"action_refs":  actionRefs,
			"service_refs": []string{},
		},
		Extra: extra,
	}
	kind := domain.ApprovalKindToolInvocation
	if resolved, err := resolveInternalToolApprovalBinding(spec); err == nil && resolved.Kind != "" {
		kind = resolved.Kind
	}
	if kind != domain.ApprovalKindToolInvocation {
		extra["approval_kind"] = string(kind)
	}
	hash, err := approval.ComputeInvocationHash(string(kind), payload)
	if err != nil {
		return "", fmt.Errorf("engine: compute internal approval hash: %w", err)
	}
	return hash, nil
}

// computeInternalInvocationHash preserves the historical test/helper
// signature while computing the canonical approval hash through the registry.
func computeInternalInvocationHash(engagementID, toolName, canonicalArgs string) string {
	if spec, ok := LookupInternalTool(toolName); ok {
		meta, err := internalToolPolicyMeta(spec, json.RawMessage(canonicalArgs))
		if err == nil {
			if hash, hashErr := computeInternalApprovalHash(spec, engagementID, toolName, json.RawMessage(canonicalArgs), meta); hashErr == nil {
				return hash
			}
		}
	}
	sum := sha256.Sum256([]byte(engagementID + "\n" + toolName + "\n" + canonicalArgs))
	return hex.EncodeToString(sum[:])
}

// runPlaybookInternalSchema is the M6 shared registry schema for the
// supervisor-only run_playbook orchestration tool.
const runPlaybookInternalSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","playbook"],"properties":{"engagement_id":{"type":"string","minLength":1},"playbook":{"type":"string","minLength":1,"maxLength":128},"params":{"type":"object","additionalProperties":{"type":"string","maxLength":256}}}}`

var supervisorToolsRegistered sync.Once

// registerSupervisorInternalTools exposes run_playbook in the shared internal
// tool registry for /api/v1/tools with supervisor-only roles. Worker role
// filtering therefore never sees it, and Execute fails closed if ever invoked
// outside the supervisor handler path.
func registerSupervisorInternalTools() {
	supervisorToolsRegistered.Do(func() {
		_ = RegisterInternalTool(InternalToolSpec{
			Name:              agents.ToolRunPlaybook,
			Description:       "Start an enabled ATT&CK playbook for an engagement (supervisor orchestration; creates a run, never executes sandbox tools directly).",
			Roles:             []string{agents.RoleSupervisor},
			Schema:            json.RawMessage(runPlaybookInternalSchema),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   NoTargetExtractor(),
			NetworkMode:       "local",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: false,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return policy.ToolMeta{
					Name:          agents.ToolRunPlaybook,
					Pack:          policy.PackAPTInternal,
					Class:         policy.ClassInternal,
					ApprovalClass: "recon",
					Risk:          "low",
					NetworkMode:   "local",
				}, nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args struct {
					EngagementID string            `json:"engagement_id"`
					Playbook     string            `json:"playbook"`
					Params       map[string]string `json:"params"`
				}
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&args); err != nil {
					return nil, fmt.Errorf("run_playbook args: %w", err)
				}
				args.EngagementID = strings.TrimSpace(args.EngagementID)
				args.Playbook = strings.TrimSpace(args.Playbook)
				if args.EngagementID == "" || args.Playbook == "" || len(args.Playbook) > 128 {
					return nil, errors.New("run_playbook args: engagement_id and playbook (1-128) are required")
				}
				return json.Marshal(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			ApprovalHash: func(engagementID string, canonical json.RawMessage, meta policy.ToolMeta) (string, error) {
				sum := sha256.Sum256(append([]byte(engagementID+"\x00"), []byte(canonical)...))
				return hex.EncodeToString(sum[:]), nil
			},
			Execute: func(context.Context, InternalToolRequest) (InternalToolResult, error) {
				return InternalToolResult{}, errors.New("engine: run_playbook is a supervisor orchestration tool, not a worker tool")
			},
		})
	})
}

func init() {
	registerSupervisorInternalTools()
}

// --- built-in intel/kb adapters -------------------------------------------

type internalToolExecutorSet struct {
	engine        *Engine
	intel         inteltools.Executor
	kb            kbtools.Executor
	attack        attackkb.Executor
	payloadLookup *datatools.Service
	oast          *oast.Service
	osint         *osinttools.Service
	research      researchtools.Executor
}

func internalToolEngine(ctx context.Context) *Engine {
	if ctx == nil {
		return nil
	}
	set, _ := ctx.Value(internalToolExecutorKey{}).(internalToolExecutorSet)
	return set.engine
}

type internalToolExecutorKey struct{}

type internalToolCallInfoKey struct{}

type internalToolCallInfo struct {
	RunID  string
	NodeID string
}

func withInternalToolExecutors(ctx context.Context, e *Engine) context.Context {
	if e == nil {
		return ctx
	}
	return context.WithValue(ctx, internalToolExecutorKey{}, internalToolExecutorSet{
		engine:        e,
		intel:         e.InternalTools,
		kb:            e.KBTools,
		attack:        e.AttackKB,
		payloadLookup: e.PayloadLookup,
		oast:          e.OAST,
		osint:         e.OSINT,
		research:      e.ResearchTools,
	})
}

func withInternalToolCallInfo(ctx context.Context, runID, nodeID string) context.Context {
	return context.WithValue(ctx, internalToolCallInfoKey{}, internalToolCallInfo{RunID: runID, NodeID: nodeID})
}

// InternalToolRunInfo returns the active run/node identifiers available to
// context-aware internal tool hooks invoked by the engine. It returns empty
// strings when called outside an engine internal tool dispatch.
func InternalToolRunInfo(ctx context.Context) (runID, nodeID string) {
	info, _ := ctx.Value(internalToolCallInfoKey{}).(internalToolCallInfo)
	return info.RunID, info.NodeID
}

// internalToolProposedActionJSON builds the approval preview JSON for an
// internal tool call, merging any tool-specific preview fields returned by
// ApprovalPreviewContext at the top level without allowing tools to override
// the canonical tool/args fields.
func internalToolProposedActionJSON(ctx context.Context, spec InternalToolSpec, toolName string, canonicalArgs json.RawMessage, meta policy.ToolMeta) ([]byte, error) {
	base := map[string]any{
		"tool": toolName,
		"args": canonicalArgs,
	}
	if spec.ApprovalPreviewContext != nil {
		raw, err := spec.ApprovalPreviewContext(ctx, canonicalArgs, meta)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var extra map[string]any
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&extra); err != nil {
				return nil, fmt.Errorf("approval preview is invalid JSON: %w", err)
			}
			for k, v := range extra {
				if k == "tool" || k == "args" {
					return nil, fmt.Errorf("approval preview must not override %q", k)
				}
				base[k] = v
			}
		}
	}
	b, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func executeAdaptedBuiltin(ctx context.Context, family string, req InternalToolRequest) (InternalToolResult, error) {
	set, _ := ctx.Value(internalToolExecutorKey{}).(internalToolExecutorSet)
	if family == internalFamilyKB {
		if set.kb == nil {
			return InternalToolResult{}, errors.New("engine: kb tool runner is not configured")
		}
		res, err := set.kb.Execute(ctx, kbtools.Request{
			ToolName:     req.ToolName,
			EngagementID: req.EngagementID,
			Args:         json.RawMessage(req.CanonicalArgs),
		})
		if err != nil {
			return InternalToolResult{}, err
		}
		return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
	}
	if family == internalFamilyAttack {
		if set.attack == nil {
			return InternalToolResult{}, errors.New("engine: attack knowledge tool runner is not configured")
		}
		runID, nodeID := InternalToolRunInfo(ctx)
		if runID == "" {
			runID = req.RunID
		}
		if nodeID == "" {
			nodeID = req.NodeID
		}
		res, err := set.attack.Execute(ctx, attackkb.Request{
			ToolName:     req.ToolName,
			Args:         json.RawMessage(req.CanonicalArgs),
			RunID:        runID,
			NodeID:       nodeID,
			Role:         req.Role,
			EngagementID: req.EngagementID,
		})
		if err != nil {
			return InternalToolResult{}, err
		}
		return InternalToolResult{Output: res.Output}, nil
	}
	if family == internalFamilyResearch {
		if set.research == nil {
			return InternalToolResult{}, errors.New("engine: research tool executor is not configured")
		}
		runID, nodeID := InternalToolRunInfo(ctx)
		if runID == "" {
			runID = req.RunID
		}
		if nodeID == "" {
			nodeID = req.NodeID
		}
		res, err := set.research.Execute(ctx, researchtools.Request{
			ToolName:     req.ToolName,
			EngagementID: req.EngagementID,
			RunID:        runID,
			NodeID:       nodeID,
			Role:         req.Role,
			Args:         json.RawMessage(req.CanonicalArgs),
		})
		if err != nil {
			return InternalToolResult{}, err
		}
		return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
	}
	if set.intel == nil {
		return InternalToolResult{}, errors.New("engine: internal tool runner is not configured")
	}
	res, err := set.intel.Execute(ctx, inteltools.Request{
		ToolName:     req.ToolName,
		EngagementID: req.EngagementID,
		Args:         json.RawMessage(req.CanonicalArgs),
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
}

func registerBuiltinInternalTools() {
	for _, base := range inteltools.List() {
		ispec := base
		name := ispec.Name
		targetExtractor, gateMode, networkMode, capMetric, plannerSelectable := builtinIntelToolGateMeta(name)
		err := RegisterInternalTool(InternalToolSpec{
			Name:              name,
			Description:       ispec.Description,
			Roles:             append([]string(nil), ispec.AllowedRoles...),
			Schema:            append(json.RawMessage(nil), ispec.InputSchema...),
			GateMode:          gateMode,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   targetExtractor,
			NetworkMode:       networkMode,
			CapMetric:         capMetric,
			PlannerSelectable: plannerSelectable,
			PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return ispec.PolicyMeta(), nil },
			Validate:          func(raw json.RawMessage) (json.RawMessage, error) { return inteltools.ValidateArgs(name, raw) },
			Sanitize: func(canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
				return inteltools.SanitizeArgsForExecution(name, canonical, eng, scopeRules, redactor)
			},
			Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
				return executeAdaptedBuiltin(ctx, internalFamilyIntel, req)
			},
		})
		if err != nil {
			panic(fmt.Sprintf("engine: register builtin intel tool %s: %v", name, err))
		}
	}
	for _, base := range kbtools.List() {
		kspec := base
		name := kspec.Name
		gateMode, networkMode, capMetric, _, plannerSelectable := builtinReadonlyToolGateMeta()
		err := RegisterInternalTool(InternalToolSpec{
			Name:              name,
			Description:       kspec.Description,
			Roles:             append([]string(nil), kspec.AllowedRoles...),
			Schema:            append(json.RawMessage(nil), kspec.InputSchema...),
			GateMode:          gateMode,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			NetworkMode:       networkMode,
			CapMetric:         capMetric,
			PlannerSelectable: plannerSelectable,
			PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return kspec.PolicyMeta(), nil },
			Validate:          func(raw json.RawMessage) (json.RawMessage, error) { return kbtools.ValidateArgs(name, raw) },
			Sanitize: func(canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
				return kbtools.SanitizeArgsForExecution(name, canonical, redactor)
			},
			Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
				return executeAdaptedBuiltin(ctx, internalFamilyKB, req)
			},
		})
		if err != nil {
			panic(fmt.Sprintf("engine: register builtin kb tool %s: %v", name, err))
		}
	}
	for _, base := range attackkb.List() {
		aspec := base
		name := aspec.Name
		gateMode, networkMode, capMetric, _, plannerSelectable := builtinReadonlyToolGateMeta()
		err := RegisterInternalTool(InternalToolSpec{
			Name:              name,
			Description:       aspec.Description,
			Roles:             append([]string(nil), aspec.AllowedRoles...),
			Schema:            append(json.RawMessage(nil), aspec.InputSchema...),
			GateMode:          gateMode,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			NetworkMode:       networkMode,
			CapMetric:         capMetric,
			PlannerSelectable: plannerSelectable,
			PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return aspec.PolicyMeta(), nil },
			Validate:          func(raw json.RawMessage) (json.RawMessage, error) { return attackkb.ValidateArgs(name, raw) },
			Sanitize: func(canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
				return attackkb.SanitizeArgsForExecution(name, canonical, redactor)
			},
			Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
				return executeAdaptedBuiltin(ctx, internalFamilyAttack, req)
			},
		})
		if err != nil {
			panic(fmt.Sprintf("engine: register builtin attack corpus tool %s: %v", name, err))
		}
	}
}

var researchToolsRegistered sync.Once

// registerResearchInternalTools adapts the U5 source_* researchtools specs
// into the shared M6 internal-tool registry exactly once. Dispatch goes
// through Engine.ResearchTools via the research executor family; role
// allowlists and strict schema validation come from the researchtools specs.
func registerResearchInternalTools() {
	researchToolsRegistered.Do(func() {
		for _, base := range researchtools.AllSpecs() {
			spec := base
			name := spec.Name
			targetExtractor, gateMode, networkMode, capMetric, plannerSelectable := builtinResearchToolGateMeta(name)
			err := RegisterInternalTool(InternalToolSpec{
				Name:              name,
				Description:       spec.Description,
				Roles:             append([]string(nil), spec.AllowedRoles...),
				AllowedRoles:      append([]string(nil), spec.AllowedRoles...),
				Schema:            append(json.RawMessage(nil), spec.InputSchema...),
				GateMode:          gateMode,
				ApprovalKind:      domain.ApprovalKindToolInvocation,
				TargetExtractor:   targetExtractor,
				NetworkMode:       networkMode,
				CapMetric:         capMetric,
				PlannerSelectable: plannerSelectable,
				RequiresApproval:  spec.RequiresApproval,
				PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return spec.PolicyMeta(), nil },
				Validate:          func(raw json.RawMessage) (json.RawMessage, error) { return researchtools.ValidateArgs(name, raw) },
				Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
					var vr *vault.Redactor
					if r, ok := redactor.(*vault.Redactor); ok {
						vr = r
					}
					return researchtools.SanitizeArgsForExecution(name, canonical, vr)
				},
				ApprovalHash: func(engagementID string, canonical json.RawMessage, meta policy.ToolMeta) (string, error) {
					h := sha256.New()
					h.Write([]byte(engagementID))
					h.Write([]byte{0})
					h.Write([]byte(name))
					h.Write([]byte{0})
					h.Write([]byte(meta.ActionKey))
					h.Write([]byte{0})
					h.Write([]byte(meta.ApprovalClass))
					h.Write([]byte{0})
					h.Write([]byte(meta.LabProfile))
					h.Write([]byte{0})
					h.Write(canonical)
					return hex.EncodeToString(h.Sum(nil)), nil
				},
				Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
					return executeAdaptedBuiltin(ctx, internalFamilyResearch, req)
				},
			})
			if err != nil {
				panic(fmt.Sprintf("engine: register research internal tool %s: %v", name, err))
			}
		}
	})
}

func init() {
	if err := EnsureInternalToolsRegistered(); err != nil {
		panic(err.Error())
	}
}
