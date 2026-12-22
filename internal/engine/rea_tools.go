package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/intel"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

const (
	reaToolAnalyzeArtifact  = "rea_analyze_artifact"
	reaToolQueryEvidence    = "rea_query_evidence"
	reaToolCapabilityStatus = "app_capability_status"
	reaToolCoverageImport   = "coverage_import"
	reaToolEvidenceImport   = "evidence_import"
	reaToolPack             = "v4-platform"
)

const (
	reaAnalyzeArtifactSchema = `{"type":"object","additionalProperties":false,"required":["artifact_id","scope_ref"],"properties":{"artifact_id":{"type":"string","minLength":1,"maxLength":128},"target_kind":{"type":"string","enum":["mobile_android","mobile_ios","desktop_electron","desktop_native","game_iap"]},"scope_ref":{"type":"string","minLength":1,"maxLength":256}}}`
	reaQueryEvidenceSchema   = `{"type":"object","additionalProperties":false,"properties":{"analysis_id":{"type":"string","minLength":1,"maxLength":128},"evidence_id":{"type":"string","minLength":1,"maxLength":128},"limit":{"type":"integer","minimum":1,"maximum":100}}}`
	reaCapabilitySchema      = `{"type":"object","additionalProperties":false,"properties":{"capability":{"type":"string","minLength":1,"maxLength":64}}}`
	reaCoverageImportSchema  = `{"type":"object","additionalProperties":false,"required":["analysis_id"],"properties":{"analysis_id":{"type":"string","minLength":1,"maxLength":128},"hypotheses":{"type":"array","maxItems":50,"items":{"type":"object","additionalProperties":false,"required":["dedupe_key","title"],"properties":{"dedupe_key":{"type":"string","minLength":1,"maxLength":512},"title":{"type":"string","minLength":1,"maxLength":255}}}}}}`
	reaEvidenceImportSchema  = `{"type":"object","additionalProperties":false,"required":["analysis_id"],"properties":{"analysis_id":{"type":"string","minLength":1,"maxLength":128},"evidence_ids":{"type":"array","maxItems":256,"items":{"type":"string","minLength":1,"maxLength":128}}}}`
)

type reaAnalyzeArtifactArgs struct {
	ArtifactID string `json:"artifact_id"`
	TargetKind string `json:"target_kind,omitempty"`
	ScopeRef   string `json:"scope_ref"`
}

type reaQueryEvidenceArgs struct {
	AnalysisID string `json:"analysis_id,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

type reaCapabilityArgs struct {
	Capability string `json:"capability,omitempty"`
}

type reaCoverageHypothesisArg struct {
	DedupeKey string `json:"dedupe_key"`
	Title     string `json:"title"`
}

type reaCoverageImportArgs struct {
	AnalysisID string                     `json:"analysis_id"`
	Hypotheses []reaCoverageHypothesisArg `json:"hypotheses,omitempty"`
}

type reaEvidenceImportArgs struct {
	AnalysisID  string   `json:"analysis_id"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
}

func decodeREAToolArgs(raw json.RawMessage, out any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON")
		}
		return err
	}
	return nil
}

func validateREAToolID(field, value string) error {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 128 {
		return fmt.Errorf("%s is invalid", field)
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%s contains invalid characters", field)
		}
	}
	return nil
}

func canonicalREAToolArgs(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

func reaToolPolicyMeta(name string, risk string, requiresApproval bool, approvalClass string) policy.ToolMeta {
	return policy.ToolMeta{
		Name:             name,
		Pack:             reaToolPack,
		Class:            policy.ClassInternal,
		Risk:             risk,
		RequiresApproval: requiresApproval,
		NetworkMode:      "offline",
		ApprovalClass:    approvalClass,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": approvalClass},
	}
}

func registerREAInternalTools() error {
	specs := []InternalToolSpec{
		{
			Name:              reaToolAnalyzeArtifact,
			Description:       "Analyze an owner-authorized app artifact with the pinned offline REA adapter (approval rea_static; offline artifact only).",
			Roles:             []string{agents.RoleREAAnalyst},
			Schema:            json.RawMessage(reaAnalyzeArtifactSchema),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   ExtractScopeRefTarget(),
			NetworkMode:       "offline",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: true,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return reaToolPolicyMeta(reaToolAnalyzeArtifact, "medium", true, "rea_static"), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args reaAnalyzeArtifactArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				if err := validateREAToolID("artifact_id", args.ArtifactID); err != nil {
					return nil, err
				}
				args.TargetKind = strings.TrimSpace(args.TargetKind)
				if args.TargetKind != "" && !domain.AppTargetKind(args.TargetKind).Valid() {
					return nil, platform.Errorf(platform.CodeUnsupportedTargetKind, "target kind %q is not supported", args.TargetKind)
				}
				if args.ScopeRef == "" {
					return nil, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "scope_ref binding is required")
				}
				scope := args.ScopeRef
				if strings.TrimSpace(scope) != scope || len(scope) > 256 || strings.Contains(scope, "*") || !utf8.ValidString(scope) {
					return nil, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "scope_ref binding is invalid")
				}
				for _, r := range scope {
					if r < 0x20 || r == 0x7f {
						return nil, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "scope_ref binding contains a control character")
					}
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			Execute: executeREAAnalyzeArtifactTool,
		},
		{
			Name:              reaToolQueryEvidence,
			Description:       "Query REA analysis/evidence metadata and bounded masked summaries (read-only; raw target proof is never returned to the role).",
			Roles:             []string{agents.RoleREAAnalyst, agents.RoleAnalyst},
			Schema:            json.RawMessage(reaQueryEvidenceSchema),
			GateMode:          GateModeReadonlyLocal,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			NetworkMode:       "offline",
			PlannerSelectable: true,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return reaToolPolicyMeta(reaToolQueryEvidence, "low", false, "recon"), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args reaQueryEvidenceArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				if args.AnalysisID != "" {
					if err := validateREAToolID("analysis_id", args.AnalysisID); err != nil {
						return nil, err
					}
				}
				if args.EvidenceID != "" {
					if err := validateREAToolID("evidence_id", args.EvidenceID); err != nil {
						return nil, err
					}
				}
				if args.AnalysisID == "" && args.EvidenceID == "" {
					return nil, errors.New("analysis_id or evidence_id is required")
				}
				if args.AnalysisID != "" && args.EvidenceID != "" {
					return nil, errors.New("provide either analysis_id or evidence_id")
				}
				if args.Limit <= 0 {
					args.Limit = 20
				}
				if args.Limit > 100 {
					args.Limit = 100
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			Execute: executeREAQueryEvidenceTool,
		},
		{
			Name:        reaToolCapabilityStatus,
			Description: "Read persisted V4 platform capability status and honest unavailable/license-gated/skip reasons (read-only).",
			Roles: []string{
				agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit,
				agents.RoleVerifier, agents.RoleLabReplay, agents.RoleREAAnalyst,
			},
			Schema:            json.RawMessage(reaCapabilitySchema),
			GateMode:          GateModeReadonlyLocal,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			NetworkMode:       "offline",
			PlannerSelectable: true,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return reaToolPolicyMeta(reaToolCapabilityStatus, "low", false, "recon"), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args reaCapabilityArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				args.Capability = strings.TrimSpace(args.Capability)
				if args.Capability != "" && !platform.KnownCapability(platform.CapabilityName(args.Capability)) {
					return nil, fmt.Errorf("unknown capability %q", args.Capability)
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			Execute: executeREACapabilityStatusTool,
		},
		{
			Name:              reaToolCoverageImport,
			Description:       "Import bounded REA coverage hypotheses in untested status only (never verified; approval rea_static).",
			Roles:             []string{agents.RoleREAAnalyst},
			Schema:            json.RawMessage(reaCoverageImportSchema),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   ExtractAnalysisScopeTarget(),
			NetworkMode:       "offline",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: true,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return reaToolPolicyMeta(reaToolCoverageImport, "medium", true, "rea_static"), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args reaCoverageImportArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				if err := validateREAToolID("analysis_id", args.AnalysisID); err != nil {
					return nil, err
				}
				if len(args.Hypotheses) > 50 {
					return nil, errors.New("hypotheses exceed 50")
				}
				for i := range args.Hypotheses {
					h := &args.Hypotheses[i]
					if strings.TrimSpace(h.DedupeKey) == "" || len(h.DedupeKey) > 512 || strings.TrimSpace(h.Title) == "" || len(h.Title) > 255 {
						return nil, fmt.Errorf("hypotheses[%d] is invalid", i)
					}
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			Execute: executeREACoverageImportTool,
		},
		{
			Name:              reaToolEvidenceImport,
			Description:       "Bind owned target evidence IDs to an analysis row (bounded metadata update only; never captures raw proof and never writes verified status).",
			Roles:             []string{agents.RoleREAAnalyst},
			Schema:            json.RawMessage(reaEvidenceImportSchema),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   ExtractAnalysisScopeTarget(),
			NetworkMode:       "offline",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: true,
			PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
				return reaToolPolicyMeta(reaToolEvidenceImport, "medium", true, "rea_static"), nil
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				var args reaEvidenceImportArgs
				if err := decodeREAToolArgs(raw, &args); err != nil {
					return nil, err
				}
				if err := validateREAToolID("analysis_id", args.AnalysisID); err != nil {
					return nil, err
				}
				if len(args.EvidenceIDs) > 256 {
					return nil, errors.New("evidence_ids exceed 256")
				}
				for i, id := range args.EvidenceIDs {
					if err := validateREAToolID(fmt.Sprintf("evidence_ids[%d]", i), id); err != nil {
						return nil, err
					}
				}
				return canonicalREAToolArgs(args)
			},
			Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
				return append(json.RawMessage(nil), canonical...), nil
			},
			Execute: executeREAEvidenceImportTool,
		},
	}
	for _, spec := range specs {
		if err := RegisterInternalTool(spec); err != nil {
			return fmt.Errorf("engine: register REA internal tool %q: %w", spec.Name, err)
		}
	}
	return nil
}

func init() {
	if err := registerREAInternalTools(); err != nil {
		panic(err.Error())
	}
}

func requireREAToolEngine(ctx context.Context, name string) (*Engine, error) {
	eng := internalToolEngine(ctx)
	if eng == nil || eng.Store == nil {
		return nil, fmt.Errorf("engine: %s requires an engine store", name)
	}
	return eng, nil
}

func executeREAAnalyzeArtifactTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requireREAToolEngine(ctx, reaToolAnalyzeArtifact)
	if err != nil {
		return InternalToolResult{}, err
	}
	var args reaAnalyzeArtifactArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	if err := validateREAToolID("artifact_id", args.ArtifactID); err != nil {
		return InternalToolResult{}, err
	}
	if args.ScopeRef == "" {
		return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "scope_ref binding is required")
	}
	if strings.TrimSpace(req.ApprovalID) == "" || strings.TrimSpace(req.ApprovalID) != req.ApprovalID {
		return InternalToolResult{}, platform.NewError(platform.CodeApprovalRequired, "rea_analyze_artifact requires an approved rea_static invocation")
	}
	app, err := eng.Store.GetAppArtifact(ctx, args.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q does not exist", args.ArtifactID)
		}
		return InternalToolResult{}, err
	}
	if app.EngagementID != req.EngagementID {
		return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "app artifact %q belongs to another engagement", app.ID)
	}
	if app.Status != domain.AppArtifactValidated {
		return InternalToolResult{}, platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q is not validated", app.ID)
	}
	targetKind := strings.TrimSpace(args.TargetKind)
	if targetKind == "" {
		targetKind = string(app.TargetKind)
	}
	if domain.AppTargetKind(targetKind) != app.TargetKind {
		return InternalToolResult{}, platform.Errorf(platform.CodeAppArtifactInvalid, "artifact target kind %s does not match %s", app.TargetKind, targetKind)
	}
	// Validate the full approval/scope/artifact/run/node binding up front so a
	// deterministic later capture failure is rejected before creating the
	// analysis row or enqueueing the job.
	binder := &evidence.ScopeCaptureBinder{Store: eng.Store, Now: eng.now}
	if bindErr := binder.ValidateCaptureBinding(ctx, evidence.Capture{
		EngagementID:  req.EngagementID,
		RunID:         req.RunID,
		NodeID:        req.NodeID,
		ArtifactID:    app.ID,
		CaptureSource: reaAnalysisCaptureSource,
		ScopeRef:      args.ScopeRef,
		ApprovalID:    req.ApprovalID,
		Class:         domain.SecretClassTargetEvidence,
		Kind:          domain.EvidenceKindOther,
		Raw:           []byte("rea_static_binding_validation"),
	}); bindErr != nil {
		return InternalToolResult{}, bindErr
	}
	provider, err := eng.resolveREAProvider(ctx, REAAnalysisPayload{}, &domain.REAAnalysis{ProviderID: ""})
	if err != nil {
		return InternalToolResult{}, err
	}
	if eng.REAAnalyzer == nil {
		return InternalToolResult{}, platform.NewError(platform.CodeREAProviderUnavailable, "REA adapter is not configured")
	}
	now := eng.now()
	requestParams := map[string]any{
		"run_id":      req.RunID,
		"node_id":     req.NodeID,
		"scope_ref":   args.ScopeRef,
		"approval_id": req.ApprovalID,
	}
	requestJSON, err := json.Marshal(requestParams)
	if err != nil {
		return InternalToolResult{}, err
	}
	analysis := domain.REAAnalysis{
		ID:           "an_" + uuid.NewString(),
		EngagementID: req.EngagementID,
		ArtifactID:   app.ID,
		ProviderID:   provider.ID,
		TargetKind:   app.TargetKind,
		Status:       domain.REAAnalysisQueued,
		RequestJSON:  string(requestJSON),
		CoverageJSON: "{}",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := eng.Store.CreateREAAnalysis(ctx, analysis); err != nil {
		return InternalToolResult{}, err
	}
	payload := REAAnalysisPayload{
		EngagementID: req.EngagementID,
		AnalysisID:   analysis.ID,
		ProviderID:   provider.ID,
		ArtifactID:   app.ID,
		TargetKind:   string(app.TargetKind),
		RunID:        req.RunID,
		NodeID:       req.NodeID,
	}
	jobID, err := eng.EnqueueREAAnalysis(ctx, payload)
	if err != nil {
		return InternalToolResult{}, err
	}
	out, err := json.Marshal(map[string]any{
		"analysis_id": analysis.ID,
		"job_id":      jobID,
		"status":      string(domain.REAAnalysisQueued),
		"artifact_id": app.ID,
		"provider_id": provider.ID,
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}

func executeREAQueryEvidenceTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requireREAToolEngine(ctx, reaToolQueryEvidence)
	if err != nil {
		return InternalToolResult{}, err
	}
	var args reaQueryEvidenceArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	if args.AnalysisID != "" {
		analysis, err := eng.Store.GetREAAnalysis(ctx, args.AnalysisID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceMissing, "rea analysis %q was not found", args.AnalysisID)
			}
			return InternalToolResult{}, err
		}
		if analysis.EngagementID != req.EngagementID {
			return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "rea analysis %q belongs to another engagement", analysis.ID)
		}
		limitations := make([]string, 0, len(analysis.Limitations))
		for _, lim := range analysis.Limitations {
			if len(limitations) >= 20 {
				break
			}
			limitations = append(limitations, eng.effectiveRedactor().RedactString(truncateRunes(lim, 200)))
		}
		out, err := json.Marshal(map[string]any{
			"analysis_id":      analysis.ID,
			"status":           string(analysis.Status),
			"target_kind":      string(analysis.TargetKind),
			"artifact_id":      analysis.ArtifactID,
			"evidence_ids":     append([]string(nil), analysis.EvidenceIDs...),
			"evidence_count":   len(analysis.EvidenceIDs),
			"limitation_count": len(analysis.Limitations),
			"limitations":      limitations,
			"raw_evidence":     "masked",
		})
		if err != nil {
			return InternalToolResult{}, err
		}
		return InternalToolResult{Output: string(out)}, nil
	}
	if args.EvidenceID != "" {
		ev, err := eng.Store.GetTargetEvidence(ctx, args.EvidenceID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", args.EvidenceID)
			}
			return InternalToolResult{}, err
		}
		if ev.EngagementID != req.EngagementID {
			return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "target evidence %q belongs to another engagement", ev.ID)
		}
		out, err := json.Marshal(map[string]any{
			"evidence_id":      ev.ID,
			"secret_class":     string(ev.SecretClass),
			"kind":             string(ev.Kind),
			"custody_status":   string(ev.Custody),
			"size_bytes":       ev.SizeBytes,
			"plaintext_sha256": ev.PlaintextSHA256,
			"masked_preview":   "[MASKED]",
		})
		if err != nil {
			return InternalToolResult{}, err
		}
		return InternalToolResult{Output: string(out)}, nil
	}
	return InternalToolResult{}, errors.New("analysis_id or evidence_id is required")
}

func executeREACapabilityStatusTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requireREAToolEngine(ctx, reaToolCapabilityStatus)
	if err != nil {
		return InternalToolResult{}, err
	}
	var args reaCapabilityArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	if args.Capability != "" {
		c, err := eng.Store.GetCapability(ctx, args.Capability)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return InternalToolResult{}, fmt.Errorf("capability %q is not registered", args.Capability)
			}
			return InternalToolResult{}, err
		}
		out, err := json.Marshal(map[string]any{
			"name": c.Name, "status": string(c.Status), "reason": c.Reason,
			"probe_hash": c.ProbeHash, "verified_at": c.VerifiedAt,
		})
		if err != nil {
			return InternalToolResult{}, err
		}
		return InternalToolResult{Output: string(out)}, nil
	}
	rows, err := eng.Store.ListCapabilities(ctx)
	if err != nil {
		return InternalToolResult{}, err
	}
	items := make([]map[string]any, 0, len(rows))
	for _, c := range rows {
		items = append(items, map[string]any{
			"name": c.Name, "status": string(c.Status), "reason": c.Reason,
			"probe_hash": c.ProbeHash, "verified_at": c.VerifiedAt,
		})
	}
	out, err := json.Marshal(map[string]any{"capabilities": items})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}

func executeREACoverageImportTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requireREAToolEngine(ctx, reaToolCoverageImport)
	if err != nil {
		return InternalToolResult{}, err
	}
	var args reaCoverageImportArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	analysis, err := eng.Store.GetREAAnalysis(ctx, args.AnalysisID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceMissing, "rea analysis %q was not found", args.AnalysisID)
		}
		return InternalToolResult{}, err
	}
	if analysis.EngagementID != req.EngagementID {
		return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "rea analysis %q belongs to another engagement", analysis.ID)
	}
	cov := eng.effectiveCoverageService()
	if cov == nil {
		return InternalToolResult{}, errors.New("engine: coverage service is not configured")
	}
	ids := make([]string, 0, len(args.Hypotheses))
	for _, h := range args.Hypotheses {
		item, addErr := cov.AddCandidate(ctx, campaign.CoverageCandidate{
			EngagementID: analysis.EngagementID,
			RunID:        req.RunID,
			NodeID:       req.NodeID,
			Kind:         domain.CoverageHypothesis,
			DedupeKey:    h.DedupeKey,
			Title:        h.Title,
			Source:       "engine",
			Metadata: map[string]any{
				"origin":      "rea_coverage_import",
				"analysis_id": analysis.ID,
				"artifact_id": analysis.ArtifactID,
			},
		})
		if addErr != nil {
			return InternalToolResult{}, addErr
		}
		ids = append(ids, item.ID)
	}
	out, err := json.Marshal(map[string]any{"analysis_id": analysis.ID, "status": string(domain.CoverageUntested), "coverage_item_ids": ids})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}

func executeREAEvidenceImportTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requireREAToolEngine(ctx, reaToolEvidenceImport)
	if err != nil {
		return InternalToolResult{}, err
	}
	var args reaEvidenceImportArgs
	if err := decodeREAToolArgs(json.RawMessage(req.CanonicalArgs), &args); err != nil {
		return InternalToolResult{}, err
	}
	analysis, err := eng.Store.GetREAAnalysis(ctx, args.AnalysisID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceMissing, "rea analysis %q was not found", args.AnalysisID)
		}
		return InternalToolResult{}, err
	}
	if analysis.EngagementID != req.EngagementID {
		return InternalToolResult{}, platform.Errorf(platform.CodeScopeDenied, "rea analysis %q belongs to another engagement", analysis.ID)
	}
	refs := make([]string, 0, len(analysis.EvidenceIDs)+len(args.EvidenceIDs))
	seen := make(map[string]struct{}, len(analysis.EvidenceIDs)+len(args.EvidenceIDs))
	for _, id := range analysis.EvidenceIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		refs = append(refs, id)
	}
	for _, id := range args.EvidenceIDs {
		if strings.TrimSpace(id) != id || id == "" {
			return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence id is invalid")
		}
		if _, exists := seen[id]; exists {
			continue
		}
		ev, getErr := eng.Store.GetTargetEvidence(ctx, id)
		if getErr != nil {
			if errors.Is(getErr, store.ErrNotFound) {
				return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", id)
			}
			return InternalToolResult{}, getErr
		}
		if ev.EngagementID != analysis.EngagementID {
			return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence %q belongs to another engagement", id)
		}
		if len(refs) >= reaAnalysisMaxEvidenceIDs {
			return InternalToolResult{}, platform.Errorf(platform.CodeTargetEvidenceTooLarge, "analysis evidence_ids exceed %d entries", reaAnalysisMaxEvidenceIDs)
		}
		seen[id] = struct{}{}
		refs = append(refs, id)
	}
	status := "unchanged"
	if len(refs) != len(analysis.EvidenceIDs) {
		updated := *analysis
		updated.EvidenceIDs = refs
		if err := eng.Store.UpdateREAAnalysis(ctx, updated); err != nil {
			return InternalToolResult{}, err
		}
		status = "updated"
	}
	out, err := json.Marshal(map[string]any{
		"analysis_id":    analysis.ID,
		"status":         status,
		"evidence_ids":   refs,
		"evidence_count": len(refs),
		"raw_evidence":   "masked",
		"verified":       false,
	})
	if err != nil {
		return InternalToolResult{}, err
	}
	return InternalToolResult{Output: string(out)}, nil
}
