package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// V4 platform job dispatch and internal tool registration (Task 13).
//
// Platform lab replay reuses the V3 campaign_lab_replay job / ExecuteLabReplay
// path and the same campaign_labs store; there is no second lab runner.

const (
	PlatformToolEvidenceCapture = "platform_evidence_capture"
	PlatformToolImpactProof     = "platform_impact_proof"
	PlatformToolLabPlan         = "platform_lab_plan"
)

// PlatformEvidenceCaptureRequest is the server-side backend request for the
// platform_evidence_capture tool. Raw target proof values are supplied by the
// server-side backend and never pass through model-visible tool arguments.
type PlatformEvidenceCaptureRequest struct {
	EngagementID  string
	RunID         string
	NodeID        string
	ToolName      string
	CaptureSource string
	Kind          domain.EvidenceKind
	ScopeRef      string
	ArtifactID    string
	LabID         string
	LabKind       string
	Step          int
	ApprovalID    string
}

// PlatformToolBackend performs server-side target evidence capture for the
// platform_evidence_capture tool. Implementations capture through
// internal/evidence and return the encrypted evidence ID.
type PlatformToolBackend interface {
	CapturePlatformEvidence(ctx context.Context, req PlatformEvidenceCaptureRequest) (string, error)
}

func isPlatformLabSpec(raw string) bool {
	_, err := campaign.ParsePlatformLabSpec(raw)
	return err == nil
}

func (e *Engine) effectivePlatformChainHandler() *campaign.PlatformChainHandler {
	if e == nil {
		return nil
	}
	if e.PlatformLabs != nil {
		cp := *e.PlatformLabs
		if cp.Store == nil {
			cp.Store = e.Store
		}
		if cp.Evidence == nil && cp.EvidenceStore == nil {
			cp.EvidenceStore = e.reaEvidenceStore()
		}
		if cp.Notifier == nil {
			cp.Notifier = e.campaignNotifier()
		}
		if cp.Redactor == nil {
			cp.Redactor = e.effectiveRedactor()
		}
		if cp.Now == nil {
			cp.Now = e.Now
		}
		if cp.Runner == nil {
			cp.Runner = e.PlatformRunner
		}
		if cp.Cleaner == nil {
			cp.Cleaner = e.PlatformCleaner
		}
		return &cp
	}
	return &campaign.PlatformChainHandler{
		Store:        e.Store,
		Evidence:     e.reaEvidenceStore(),
		Notifier:     e.campaignNotifier(),
		Redactor:     e.effectiveRedactor(),
		Now:          e.Now,
		Runner:       e.PlatformRunner,
		Cleaner:      e.PlatformCleaner,
		EngagementID: "",
	}
}

func (e *Engine) executePlatformLabReplay(ctx context.Context, svc *LabService, lab domain.CampaignLab, eng domain.Engagement, payload LabReplayPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	spec, err := campaign.ParsePlatformLabSpec(lab.SpecJSON)
	if err != nil {
		return platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab spec")
	}
	if payload.LabKind != "" && spec.Kind != payload.LabKind {
		return platform.Errorf(platform.CodeLabReplayUnavailable, "platform lab kind %q does not match payload lab_kind %q", spec.Kind, payload.LabKind)
	}
	if payload.PlatformSpecJSON != "" {
		canonical, mErr := campaign.MarshalPlatformLabSpec(spec)
		if mErr != nil || canonical != payload.PlatformSpecJSON {
			return platform.NewError(platform.CodeLabReplayUnavailable, "platform lab spec does not match payload platform_spec_json")
		}
	}
	handler := e.effectivePlatformChainHandler()
	if handler == nil {
		return platform.NewError(platform.CodeLabReplayUnavailable, "platform lab handler is not configured")
	}
	switch payload.Action {
	case "start":
		return handler.Prepare(ctx, lab.ID)
	case "replay":
		res, err := handler.Replay(ctx, lab.ID)
		if err != nil {
			return err
		}
		if res.Status != campaign.PlatformChainStatusVerified && res.FailureCode != "" {
			return platform.Errorf(res.FailureCode, "platform lab replay status %s", res.Status)
		}
		return nil
	case "stop":
		return handler.Stop(ctx, lab.ID)
	default:
		return platform.Errorf(platform.CodeLabReplayUnavailable, "unsupported platform lab action %q", payload.Action)
	}
}

// --- Platform internal tool schemas ---

const (
	platformEvidenceCaptureSchema = `{"type":"object","additionalProperties":false,"required":["capture_source","kind","scope_ref","artifact_id"],"properties":{"capture_source":{"type":"string","enum":["mitm_capture","lab-xenforo","iap_fixture","platform_evidence_capture"]},"kind":{"type":"string","enum":["private_key","seed_phrase","keystore","flag","db_dump","source_dump","env_dump","session_token","auth_token","private_message","user_data","crypto_balance","tx_proof","receipt","ledger_state","other"]},"scope_ref":{"type":"string","minLength":1,"maxLength":256},"artifact_id":{"type":"string","minLength":1,"maxLength":128},"lab_id":{"type":"string","minLength":1,"maxLength":128},"lab_kind":{"type":"string","enum":["mobile","desktop","iap","xenforo"]},"step":{"type":"integer","minimum":0,"maximum":64}}}`
	platformImpactProofSchema     = `{"type":"object","additionalProperties":false,"required":["impact_proof_id","scope_ref"],"properties":{"impact_proof_id":{"type":"string","minLength":1,"maxLength":128},"goal":{"type":"string","minLength":1,"maxLength":64},"scope_ref":{"type":"string","minLength":1,"maxLength":256},"lab_kind":{"type":"string","enum":["mobile","desktop","iap","xenforo"]},"evidence_ids":{"type":"array","maxItems":256,"items":{"type":"string","minLength":1,"maxLength":128}}}}`
	platformLabPlanSchema         = `{"type":"object","additionalProperties":false,"required":["lab_kind","scope_ref"],"properties":{"lab_kind":{"type":"string","enum":["mobile","desktop","iap","xenforo"]},"profile":{"type":"string","minLength":1,"maxLength":64},"target_id":{"type":"string","minLength":1,"maxLength":128},"app_artifact_id":{"type":"string","minLength":1,"maxLength":128},"iap_fixture_id":{"type":"string","minLength":1,"maxLength":128},"scope_ref":{"type":"string","minLength":1,"maxLength":256},"steps":{"type":"array","maxItems":32,"items":{"type":"object","additionalProperties":false,"required":["role"],"properties":{"role":{"type":"string","enum":["exploit","verifier"]},"tool":{"type":"string","minLength":1,"maxLength":64},"action":{"type":"string","minLength":1,"maxLength":128},"script_id":{"type":"string","minLength":1,"maxLength":128},"flow_id":{"type":"string","minLength":1,"maxLength":128},"evidence_kind":{"type":"string","minLength":1,"maxLength":64},"expect":{"type":"string","minLength":1,"maxLength":512}}}},"required_goals":{"type":"array","maxItems":16,"items":{"type":"string","minLength":1,"maxLength":64}}}}`
)

type platformEvidenceCaptureArgs struct {
	CaptureSource string `json:"capture_source"`
	Kind          string `json:"kind"`
	ScopeRef      string `json:"scope_ref"`
	ArtifactID    string `json:"artifact_id"`
	LabID         string `json:"lab_id,omitempty"`
	LabKind       string `json:"lab_kind,omitempty"`
	Step          int    `json:"step,omitempty"`
}

type platformImpactProofArgs struct {
	ImpactProofID string   `json:"impact_proof_id"`
	Goal          string   `json:"goal,omitempty"`
	ScopeRef      string   `json:"scope_ref"`
	LabKind       string   `json:"lab_kind,omitempty"`
	EvidenceIDs   []string `json:"evidence_ids,omitempty"`
}

type platformLabPlanArgs struct {
	LabKind       string             `json:"lab_kind"`
	Profile       string             `json:"profile,omitempty"`
	TargetID      string             `json:"target_id,omitempty"`
	AppArtifactID string             `json:"app_artifact_id,omitempty"`
	IAPFixtureID  string             `json:"iap_fixture_id,omitempty"`
	ScopeRef      string             `json:"scope_ref"`
	Steps         []campaign.LabStep `json:"steps,omitempty"`
	RequiredGoals []string           `json:"required_goals,omitempty"`
}

func platformApprovalClassForKind(kind string) string {
	switch strings.TrimSpace(kind) {
	case campaign.PlatformLabKindIAP:
		return "iap_replay"
	case campaign.PlatformLabKindDesktop:
		return "desktop_dynamic"
	default:
		return "mobile_dynamic"
	}
}

func platformApprovalClassForCaptureSource(source string) string {
	lower := strings.ToLower(strings.TrimSpace(source))
	switch {
	case strings.HasPrefix(lower, "iap_fixture"):
		return "iap_replay"
	case lower == "lab-xenforo":
		return "mobile_dynamic"
	case strings.HasPrefix(lower, "mitm_capture"):
		return "mitm_capture"
	default:
		return "mobile_dynamic"
	}
}

func platformToolPolicyMeta(name, class string) policy.ToolMeta {
	return policy.ToolMeta{
		Name:             name,
		Pack:             reaToolPack,
		Class:            policy.ClassInternal,
		Risk:             "high",
		RequiresApproval: true,
		NetworkMode:      "lab_isolated",
		ApprovalClass:    class,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": class},
	}
}

func validatePlatformToolIDField(name, value string) error {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 128 {
		return fmt.Errorf("%s is invalid", name)
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%s contains invalid characters", name)
		}
	}
	return nil
}

func validatePlatformToolScopeRef(scope string) error {
	if scope == "" {
		return platform.Errorf(platform.CodeScopeDenied, "scope_ref binding is required")
	}
	if strings.TrimSpace(scope) != scope || len(scope) > 256 || strings.Contains(scope, "*") {
		return platform.Errorf(platform.CodeScopeDenied, "scope_ref binding is invalid")
	}
	for _, r := range scope {
		if r < 0x20 || r == 0x7f {
			return platform.Errorf(platform.CodeScopeDenied, "scope_ref binding contains a control character")
		}
	}
	return nil
}

func scopeRefInEngagement(ctx context.Context, st *store.Store, engagementID, scopeRef string) (bool, error) {
	rules, err := st.ListScopeRules(ctx, engagementID)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		if rule.ID == scopeRef {
			return true, nil
		}
	}
	brief, err := st.GetCampaignBrief(ctx, scopeRef)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return brief.EngagementID == engagementID && brief.Status == domain.CampaignBriefApproved, nil
}

func validatePlatformPlanScope(ctx context.Context, eng *Engine, engagementID, scopeRef string) error {
	if err := validatePlatformToolScopeRef(scopeRef); err != nil {
		return err
	}
	ok, err := scopeRefInEngagement(ctx, eng.Store, engagementID, scopeRef)
	if err != nil {
		return err
	}
	if !ok {
		return platform.Errorf(platform.CodeScopeDenied, "scope_ref %q is not a scope rule or approved brief in engagement %q", scopeRef, engagementID)
	}
	return nil
}

func RegisterPlatformInternalTools() error {
	specs := []InternalToolSpec{
		{
			Name:              PlatformToolEvidenceCapture,
			Description:       "Capture authorized lab target proof into the encrypted evidence store (exploit/verifier; explicit approval and scope binding; server-side backend only).",
			Roles:             []string{agents.RoleExploit, agents.RoleVerifier},
			Schema:            json.RawMessage(platformEvidenceCaptureSchema),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   ExtractScopeRefTarget(),
			NetworkMode:       "lab_isolated",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: false,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return platformToolPolicyMeta(PlatformToolEvidenceCapture, "mobile_dynamic"), nil
			},
			PolicyMetaContext: func(ctx context.Context, raw json.RawMessage) (policy.ToolMeta, error) {
				var args platformEvidenceCaptureArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return policy.ToolMeta{}, err
				}
				class := platformApprovalClassForCaptureSource(args.CaptureSource)
				if strings.TrimSpace(args.CaptureSource) == "platform_evidence_capture" && strings.TrimSpace(args.LabKind) != "" {
					class = platformApprovalClassForKind(args.LabKind)
				}
				return platformToolPolicyMeta(PlatformToolEvidenceCapture, class), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args platformEvidenceCaptureArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				args.CaptureSource = strings.TrimSpace(args.CaptureSource)
				switch {
				case args.CaptureSource == "mitm_capture", args.CaptureSource == "lab-xenforo",
					strings.HasPrefix(args.CaptureSource, "iap_fixture"),
					args.CaptureSource == "platform_evidence_capture":
				default:
					return nil, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "capture_source %q is not an allowed lab source", args.CaptureSource)
				}
				args.LabKind = strings.TrimSpace(args.LabKind)
				if args.LabKind != "" && !campaign.ValidPlatformLabKind(args.LabKind) {
					return nil, platform.Errorf(platform.CodeUnsupportedTargetKind, "lab_kind %q is not supported", args.LabKind)
				}
				if args.CaptureSource == "platform_evidence_capture" && args.LabKind == "" {
					return nil, platform.Errorf(platform.CodeScopeDenied, "platform_evidence_capture requires lab_kind for approval class binding")
				}
				args.Kind = strings.TrimSpace(args.Kind)
				if !domain.EvidenceKind(args.Kind).ValidTargetEvidenceKind() {
					return nil, platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence kind %q is invalid", args.Kind)
				}
				if err := validatePlatformToolIDField("artifact_id", args.ArtifactID); err != nil {
					return nil, err
				}
				if args.LabID != "" {
					if err := validatePlatformToolIDField("lab_id", args.LabID); err != nil {
						return nil, err
					}
				}
				if err := validatePlatformToolScopeRef(args.ScopeRef); err != nil {
					return nil, err
				}
				if args.Step < 0 || args.Step > 64 {
					return nil, errors.New("step is out of bounds")
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			ApprovalPreviewContext: func(_ context.Context, canonical json.RawMessage, meta policy.ToolMeta) (json.RawMessage, error) {
				return platformApprovalPreview(canonical, meta)
			},
			Execute: executePlatformEvidenceCaptureTool,
		},
		{
			Name:              PlatformToolImpactProof,
			Description:       "Verify server-side target evidence and record a verified impact proof row (verifier only; explicit approval and scope binding).",
			Roles:             []string{agents.RoleVerifier},
			Schema:            json.RawMessage(platformImpactProofSchema),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   ExtractScopeRefTarget(),
			NetworkMode:       "lab_isolated",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: false,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return platformToolPolicyMeta(PlatformToolImpactProof, "mobile_dynamic"), nil
			},
			PolicyMetaContext: func(ctx context.Context, raw json.RawMessage) (policy.ToolMeta, error) {
				var args platformImpactProofArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return policy.ToolMeta{}, err
				}
				return platformToolPolicyMeta(PlatformToolImpactProof, platformApprovalClassForKind(args.LabKind)), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args platformImpactProofArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				if err := validatePlatformToolIDField("impact_proof_id", args.ImpactProofID); err != nil {
					return nil, err
				}
				if err := validatePlatformToolScopeRef(args.ScopeRef); err != nil {
					return nil, err
				}
				args.Goal = strings.TrimSpace(args.Goal)
				if args.Goal != "" && !domain.ImpactGoalV4(args.Goal).Valid() {
					return nil, fmt.Errorf("goal %q is not a valid V4 impact goal", args.Goal)
				}
				args.LabKind = strings.TrimSpace(args.LabKind)
				if args.LabKind != "" && !campaign.ValidPlatformLabKind(args.LabKind) {
					return nil, platform.Errorf(platform.CodeUnsupportedTargetKind, "lab_kind %q is not supported", args.LabKind)
				}
				if len(args.EvidenceIDs) > 256 {
					return nil, errors.New("evidence_ids exceed 256")
				}
				for _, id := range args.EvidenceIDs {
					if err := validatePlatformToolIDField("evidence_id", id); err != nil {
						return nil, err
					}
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			ApprovalPreviewContext: func(_ context.Context, canonical json.RawMessage, meta policy.ToolMeta) (json.RawMessage, error) {
				return platformApprovalPreview(canonical, meta)
			},
			Execute: executePlatformImpactProofTool,
		},
		{
			Name:              PlatformToolLabPlan,
			Description:       "Validate and return a proposal-only platform lab plan (lab_replay role; no execution, scope + approval gated).",
			Roles:             []string{agents.RoleLabReplay},
			Schema:            json.RawMessage(platformLabPlanSchema),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   ExtractScopeRefTarget(),
			NetworkMode:       "lab_isolated",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: false,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return platformToolPolicyMeta(PlatformToolLabPlan, "mobile_dynamic"), nil
			},
			PolicyMetaContext: func(ctx context.Context, raw json.RawMessage) (policy.ToolMeta, error) {
				var args platformLabPlanArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return policy.ToolMeta{}, err
				}
				return platformToolPolicyMeta(PlatformToolLabPlan, platformApprovalClassForKind(args.LabKind)), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args platformLabPlanArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				args.LabKind = strings.TrimSpace(args.LabKind)
				if !campaign.ValidPlatformLabKind(args.LabKind) {
					return nil, platform.Errorf(platform.CodeUnsupportedTargetKind, "lab_kind %q is not supported", args.LabKind)
				}
				if err := validatePlatformToolScopeRef(args.ScopeRef); err != nil {
					return nil, err
				}
				spec := campaign.PlatformLabSpec{
					Kind: args.LabKind, TargetID: args.TargetID, AppArtifactID: args.AppArtifactID,
					Profile: args.Profile, IAPFixtureID: args.IAPFixtureID,
					Steps: args.Steps, RequiredGoals: args.RequiredGoals,
				}
				if err := campaign.ValidatePlatformLabSpec(spec); err != nil {
					return nil, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab plan")
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			ApprovalPreviewContext: func(_ context.Context, canonical json.RawMessage, meta policy.ToolMeta) (json.RawMessage, error) {
				return platformApprovalPreview(canonical, meta)
			},
			Execute: executePlatformLabPlanTool,
		},
	}
	for _, spec := range specs {
		if err := RegisterInternalTool(spec); err != nil {
			return fmt.Errorf("engine: register platform internal tool %q: %w", spec.Name, err)
		}
	}
	return nil
}

func init() {
	if err := RegisterPlatformInternalTools(); err != nil {
		panic(err.Error())
	}
}

func requirePlatformToolEngine(ctx context.Context, name string) (*Engine, error) {
	eng := internalToolEngine(ctx)
	if eng == nil || eng.Store == nil {
		return nil, fmt.Errorf("engine: %s requires an engine store", name)
	}
	return eng, nil
}

func requirePlatformRole(req InternalToolRequest, allowed ...string) error {
	role := strings.TrimSpace(req.Role)
	for _, candidate := range allowed {
		if role == candidate {
			return nil
		}
	}
	return platform.Errorf(platform.CodeScopeDenied, "role %q is not allowed to call %s", role, req.ToolName)
}

func requirePlatformToolApproval(ctx context.Context, eng *Engine, engID string, req InternalToolRequest, class, scopeRef, artifactID string, requireArtifact bool) error {
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" || approvalID != req.ApprovalID {
		return platform.Errorf(platform.CodeApprovalRequired, "%s requires an approved invocation", req.ToolName)
	}
	apr, err := eng.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeApprovalRequired, "approval %q is not registered", approvalID)
		}
		return err
	}
	if apr.EngagementID != engID {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q belongs to another engagement", approvalID)
	}
	if apr.Status != domain.ApprovalApproved {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is %s (approved required)", approvalID, apr.Status)
	}
	if !apr.ExpiresAt.IsZero() && !eng.now().Before(apr.ExpiresAt.UTC()) {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is expired", approvalID)
	}
	raw := strings.TrimSpace(apr.ProposedActionJSON)
	if raw == "" || raw == "{}" || raw == "null" {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q has no bound proposed action", approvalID)
	}
	var proposed map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&proposed); err != nil || proposed == nil {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q proposal is invalid", approvalID)
	}
	objects := []map[string]any{proposed}
	if args, ok := proposed["args"].(map[string]any); ok && args != nil {
		objects = append(objects, args)
	}
	if !platformToolObjectsFieldEquals(objects, []string{"approval_class", "approvalClass", "action_class", "actionClass"}, class, true) {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is not a %s approval", approvalID, class)
	}
	toolFound := false
	for _, obj := range objects {
		if tool, ok := obj["tool"].(string); ok && strings.TrimSpace(tool) != "" {
			toolFound = true
			if !strings.EqualFold(strings.TrimSpace(tool), req.ToolName) {
				return platform.Errorf(platform.CodeApprovalRequired, "approval %q is bound to another tool", approvalID)
			}
		}
	}
	if !toolFound {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is not bound to tool %s", approvalID, req.ToolName)
	}
	if scopeRef != "" && !platformToolObjectsFieldEquals(objects, []string{"scope_ref", "scopeRef"}, scopeRef, true) {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is bound to another scope", approvalID)
	}
	if requireArtifact {
		if !platformToolObjectsFieldEquals(objects, []string{"artifact_id", "artifactID", "app_artifact_id", "appArtifactID"}, artifactID, true) {
			return platform.Errorf(platform.CodeApprovalRequired, "approval %q is bound to another artifact", approvalID)
		}
	} else if artifactID != "" && !platformToolObjectsFieldEquals(objects, []string{"artifact_id", "artifactID", "app_artifact_id", "appArtifactID"}, artifactID, false) {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is bound to another artifact", approvalID)
	}
	return nil
}

func platformToolObjectsFieldEquals(objects []map[string]any, fields []string, want string, required bool) bool {
	found := false
	for _, obj := range objects {
		for _, field := range fields {
			raw, exists := obj[field]
			if !exists {
				continue
			}
			value, ok := raw.(string)
			if !ok || strings.TrimSpace(value) == "" {
				return false
			}
			found = true
			if value != want {
				return false
			}
		}
	}
	if required && !found {
		return false
	}
	return true
}

func platformApprovalPreview(canonical json.RawMessage, meta policy.ToolMeta) (json.RawMessage, error) {
	var args map[string]any
	if err := decodeREAToolArgs(canonical, &args); err != nil {
		return nil, err
	}
	preview := map[string]any{"approval_class": meta.ApprovalClass}
	for _, key := range []string{"scope_ref", "artifact_id", "lab_id", "lab_kind", "capture_source"} {
		if value, ok := args[key]; ok {
			preview[key] = value
		}
	}
	return json.Marshal(preview)
}

func executePlatformEvidenceCaptureTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requirePlatformToolEngine(ctx, PlatformToolEvidenceCapture)
	if err != nil {
		return InternalToolResult{}, err
	}
	if err := requirePlatformRole(req, agents.RoleExploit, agents.RoleVerifier); err != nil {
		return InternalToolResult{}, err
	}
	var args platformEvidenceCaptureArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	class := platformApprovalClassForCaptureSource(args.CaptureSource)
	if strings.TrimSpace(args.CaptureSource) == "platform_evidence_capture" && strings.TrimSpace(args.LabKind) != "" {
		class = platformApprovalClassForKind(args.LabKind)
	}
	if err := validatePlatformPlanScope(ctx, eng, req.EngagementID, args.ScopeRef); err != nil {
		return InternalToolResult{}, err
	}
	if err := requirePlatformToolApproval(ctx, eng, req.EngagementID, req, class, args.ScopeRef, args.ArtifactID, true); err != nil {
		return InternalToolResult{}, err
	}
	app, err := eng.Store.GetAppArtifact(ctx, args.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "app artifact %q is not bound to engagement %q", args.ArtifactID, req.EngagementID)
		}
		return InternalToolResult{}, err
	}
	if app.EngagementID != req.EngagementID || app.Status != domain.AppArtifactValidated {
		return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "app artifact %q is not a validated artifact in this engagement", args.ArtifactID)
	}
	if args.LabID != "" {
		lab, lerr := eng.Store.GetCampaignLab(ctx, args.LabID)
		if lerr != nil || lab == nil || lab.EngagementID != req.EngagementID {
			return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "platform lab %q does not belong to this engagement", args.LabID)
		}
	}
	kind := domain.EvidenceKind(args.Kind)
	if !kind.ValidTargetEvidenceKind() {
		return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence kind %q is invalid", args.Kind)
	}
	if eng.PlatformToolBackend == nil {
		return InternalToolResult{}, platform.NewError(platform.CodeLabReplayUnavailable, "platform evidence capture backend is not configured")
	}
	evidenceID, err := eng.PlatformToolBackend.CapturePlatformEvidence(ctx, PlatformEvidenceCaptureRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		ToolName: req.ToolName, CaptureSource: args.CaptureSource, Kind: kind,
		ScopeRef: args.ScopeRef, ArtifactID: args.ArtifactID, LabID: args.LabID,
		LabKind: args.LabKind, Step: args.Step, ApprovalID: req.ApprovalID,
	})
	if err != nil {
		code := platform.Code(err)
		if code == "" {
			code = platform.CodeLabReplayUnavailable
		}
		detail := eng.effectiveRedactor().RedactString(err.Error())
		if len(detail) > 512 {
			detail = detail[:512]
		}
		return InternalToolResult{}, platform.Wrap(code, nil, detail)
	}
	if strings.TrimSpace(evidenceID) == "" {
		return InternalToolResult{}, platform.NewError(platform.CodeTargetEvidenceMissing, "platform evidence capture returned no evidence id")
	}
	out, err := json.Marshal(map[string]any{
		"evidence_id":  evidenceID,
		"kind":         string(kind),
		"secret_class": string(domain.SecretClassTargetEvidence),
		"masked":       true,
		"raw":          "encrypted",
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}

func executePlatformImpactProofTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requirePlatformToolEngine(ctx, PlatformToolImpactProof)
	if err != nil {
		return InternalToolResult{}, err
	}
	if err := requirePlatformRole(req, agents.RoleVerifier); err != nil {
		return InternalToolResult{}, err
	}
	var args platformImpactProofArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	class := platformApprovalClassForKind(args.LabKind)
	if err := validatePlatformPlanScope(ctx, eng, req.EngagementID, args.ScopeRef); err != nil {
		return InternalToolResult{}, err
	}
	if err := requirePlatformToolApproval(ctx, eng, req.EngagementID, req, class, args.ScopeRef, "", false); err != nil {
		return InternalToolResult{}, err
	}
	proof, err := eng.Store.GetImpactProof(ctx, args.ImpactProofID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof %q was not found", args.ImpactProofID)
		}
		return InternalToolResult{}, err
	}
	if proof.EngagementID != req.EngagementID {
		return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "impact proof %q belongs to another engagement", proof.ID)
	}
	if args.Goal != "" && string(proof.Goal) != args.Goal {
		return InternalToolResult{}, platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof goal %s does not match %s", proof.Goal, args.Goal)
	}
	if len(args.EvidenceIDs) > 0 {
		want := map[string]bool{}
		for _, id := range proof.EvidenceIDs {
			want[id] = true
		}
		for _, id := range args.EvidenceIDs {
			if !want[id] {
				return InternalToolResult{}, platform.Errorf(platform.CodeEvidenceProofRequired, "evidence %q is not bound to impact proof %q", id, proof.ID)
			}
		}
	}
	if proof.Status == domain.ImpactProofVerified {
		out, merr := json.Marshal(map[string]any{
			"impact_proof_id": proof.ID, "goal": string(proof.Goal),
			"status": string(proof.Status), "proof_sha256": proof.ProofSHA256,
			"verified_by": proof.VerifiedBy, "evidence_ids": proof.EvidenceIDs,
		})
		if merr != nil {
			return InternalToolResult{}, merr
		}
		return InternalToolResult{Output: string(out)}, nil
	}
	if proof.Status != domain.ImpactProofDraft {
		return InternalToolResult{}, platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof %q is %s", proof.ID, proof.Status)
	}
	if err := proof.Validate(); err != nil {
		return InternalToolResult{}, platform.Wrap(platform.CodeEvidenceProofRequired, err, "impact proof is invalid")
	}
	evStore := eng.reaEvidenceStore()
	requiredKinds := proof.Goal.RequiredEvidence()
	for _, evID := range proof.EvidenceIDs {
		ev, gerr := eng.Store.GetTargetEvidence(ctx, evID)
		if gerr != nil || ev == nil {
			return InternalToolResult{}, platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof evidence %q was not found", evID)
		}
		if ev.EngagementID != req.EngagementID || ev.SecretClass != domain.SecretClassTargetEvidence {
			return InternalToolResult{}, platform.NewError(platform.CodeEvidenceProofRequired, "impact proof evidence is not authorized target evidence")
		}
		if err := ev.Validate(); err != nil {
			return InternalToolResult{}, platform.Wrap(platform.CodeEvidenceProofRequired, err, "impact proof evidence is invalid")
		}
		kindOK := false
		for _, kind := range requiredKinds {
			if ev.Kind == kind {
				kindOK = true
				break
			}
		}
		if !kindOK {
			return InternalToolResult{}, platform.Errorf(platform.CodeEvidenceProofRequired, "evidence kind %s does not prove goal %s", ev.Kind, proof.Goal)
		}
		switch ev.Custody {
		case domain.CustodyVerified:
		case domain.CustodyCaptured:
			if evStore == nil {
				return InternalToolResult{}, platform.NewError(platform.CodeEvidenceProofRequired, "evidence store is not configured to verify custody")
			}
			if err := evStore.TransitionCustody(ctx, evID, "verifier", domain.CustodyVerified); err != nil {
				return InternalToolResult{}, err
			}
		default:
			return InternalToolResult{}, platform.Errorf(platform.CodeEvidenceProofRequired, "evidence %s custody %s cannot prove an impact goal", ev.ID, ev.Custody)
		}
	}
	if err := eng.Store.UpdateImpactProofStatus(ctx, proof.ID, domain.ImpactProofVerified, agents.RoleVerifier); err != nil {
		return InternalToolResult{}, platform.Wrap(platform.CodeEvidenceProofRequired, err, "impact proof could not be verified")
	}
	verified, err := eng.Store.GetImpactProof(ctx, proof.ID)
	if err != nil {
		return InternalToolResult{}, err
	}
	_ = eng.appendEvent(ctx, nil, req.NodeID, "impact_goal_verified", domain.EventActorSystem, req.EngagementID, map[string]any{
		"impact_proof_id": verified.ID,
		"goal":            string(verified.Goal),
		"proof_sha256":    verified.ProofSHA256,
		"evidence_count":  len(verified.EvidenceIDs),
	})
	if cov := eng.effectiveCoverageService(); cov != nil {
		goals := []domain.ImpactGoalV4{verified.Goal}
		if addErr := cov.AddPlatformGoals(ctx, req.EngagementID, goals); addErr == nil {
			if item, ierr := eng.Store.GetCampaignCoverageItemByDedupe(ctx, req.EngagementID, domain.CoverageImpactGoal, string(verified.Goal)); ierr == nil && item != nil {
				_ = cov.UpdateStatus(ctx, req.EngagementID, item.ID, domain.CoverageVerified, "", "", "verifier", verified.EvidenceIDs, nil)
			}
		}
	}
	out, err := json.Marshal(map[string]any{
		"impact_proof_id": verified.ID,
		"goal":            string(verified.Goal),
		"status":          string(verified.Status),
		"proof_sha256":    verified.ProofSHA256,
		"verified_by":     verified.VerifiedBy,
		"evidence_ids":    verified.EvidenceIDs,
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}

func executePlatformLabPlanTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requirePlatformToolEngine(ctx, PlatformToolLabPlan)
	if err != nil {
		return InternalToolResult{}, err
	}
	if err := requirePlatformRole(req, agents.RoleLabReplay); err != nil {
		return InternalToolResult{}, err
	}
	var args platformLabPlanArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	spec := campaign.PlatformLabSpec{
		Kind: args.LabKind, TargetID: args.TargetID, AppArtifactID: args.AppArtifactID,
		Profile: args.Profile, IAPFixtureID: args.IAPFixtureID,
		Steps: args.Steps, RequiredGoals: args.RequiredGoals,
	}
	if err := campaign.ValidatePlatformLabSpec(spec); err != nil {
		return InternalToolResult{}, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab plan")
	}
	if err := validatePlatformPlanScope(ctx, eng, req.EngagementID, args.ScopeRef); err != nil {
		return InternalToolResult{}, err
	}
	class := platformApprovalClassForKind(args.LabKind)
	if err := requirePlatformToolApproval(ctx, eng, req.EngagementID, req, class, args.ScopeRef, "", false); err != nil {
		return InternalToolResult{}, err
	}
	if spec.TargetID != "" {
		target, terr := eng.Store.GetPlatformTarget(ctx, spec.TargetID)
		if terr != nil || target == nil || target.EngagementID != req.EngagementID {
			return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "platform target %q does not belong to this engagement", spec.TargetID)
		}
	}
	if spec.AppArtifactID != "" {
		app, aerr := eng.Store.GetAppArtifact(ctx, spec.AppArtifactID)
		if aerr != nil || app == nil || app.EngagementID != req.EngagementID || app.Status != domain.AppArtifactValidated {
			return InternalToolResult{}, platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q is not validated for this engagement", spec.AppArtifactID)
		}
	}
	if spec.IAPFixtureID != "" {
		fixture, ferr := eng.Store.GetIAPFixture(ctx, spec.IAPFixtureID)
		if ferr != nil || fixture == nil || fixture.EngagementID != req.EngagementID {
			return InternalToolResult{}, platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture %q does not belong to this engagement", spec.IAPFixtureID)
		}
	}
	canonical, err := campaign.MarshalPlatformLabSpec(spec)
	if err != nil {
		return InternalToolResult{}, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab plan")
	}
	sum := sha256.Sum256([]byte(canonical))
	out, err := json.Marshal(map[string]any{
		"proposal_only":                  true,
		"requires_operator_confirmation": true,
		"lab_kind":                       spec.Kind,
		"profile":                        spec.Profile,
		"scope_ref":                      args.ScopeRef,
		"step_count":                     len(spec.Steps),
		"required_goals":                 spec.RequiredGoals,
		"spec_hash":                      "sha256:" + hex.EncodeToString(sum[:]),
		"executed":                       false,
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}
