package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/researchtools"
	"pwnix/internal/toolctx"
)

// additionalResearchToolGateMeta resolves the declared H6 gate metadata for
// the H3 additional researchtools without duplicating source_* registration.
// The boolean result distinguishes the H3 tools from existing U5 role tools.
func additionalResearchToolGateMeta(name string) (TargetExtractor, GateMode, string, string, bool, bool) {
	switch name {
	case researchtools.ToolResearchPatchSearch,
		researchtools.ToolResearchOASTInteractions,
		researchtools.ToolResearchCandidateReport:
		return nil, GateModeReadonlyLocal, "local", "", true, true
	case researchtools.ToolResearchSourceBuild,
		researchtools.ToolResearchStaticScan,
		researchtools.ToolResearchVariantAnalyze,
		researchtools.ToolResearchFuzzRun,
		researchtools.ToolResearchCrashTriage,
		researchtools.ToolResearchExperimentRun,
		researchtools.ToolResearchOASTSession,
		researchtools.ToolResearchVerifySubmit:
		// Local control-plane actions whose services validate scope/assets and
		// run only in the pinned sandbox/runtime; they declare an explicit
		// no-target extractor, actions cap metric and gated pipeline.
		plannerSelectable := name != researchtools.ToolResearchVerifySubmit &&
			name != researchtools.ToolResearchOASTSession
		return NoTargetExtractor(), GateModeGated, "local", domain.CapMetricActions, plannerSelectable, true
	default:
		return nil, "", "", "", false, false
	}
}

// withAdditionalResearchToolExecution attaches server-held engine execution
// proof for H3 research tool calls. The action cap was already reserved by the
// engine before internal dispatch; approval proof is copied only from the
// validated ApprovalGrant attached by the approval bridge (never from tool
// arguments). Direct executor callers receive no marker and therefore remain
// governed by service-side approval/cap enforcement.
func withAdditionalResearchToolExecution(ctx context.Context, req InternalToolRequest) context.Context {
	if !researchtools.IsAdditionalTool(req.ToolName) {
		return ctx
	}
	exec := toolctx.EngineExecution{
		RunID:           strings.TrimSpace(req.RunID),
		NodeID:          strings.TrimSpace(req.NodeID),
		ActionsReserved: true,
	}
	if req.ApprovalGrant != nil {
		ctxGrant, ok := ApprovalGrantFromContext(ctx)
		if !ok || ctxGrant != *req.ApprovalGrant {
			// Mismatched server-held proof fails closed by omitting approval.
		} else {
			exec.Approval = &toolctx.ApprovalGrant{
				ApprovalID:   strings.TrimSpace(req.ApprovalGrant.ApprovalID),
				ApprovalHash: strings.TrimSpace(req.ApprovalGrant.ApprovalHash),
				Kind:         strings.TrimSpace(req.ApprovalGrant.Kind),
				RunID:        strings.TrimSpace(req.ApprovalGrant.RunID),
				NodeID:       strings.TrimSpace(req.ApprovalGrant.NodeID),
			}
		}
	} else if ctxGrant, ok := ApprovalGrantFromContext(ctx); ok {
		exec.Approval = &toolctx.ApprovalGrant{
			ApprovalID:   strings.TrimSpace(ctxGrant.ApprovalID),
			ApprovalHash: strings.TrimSpace(ctxGrant.ApprovalHash),
			Kind:         strings.TrimSpace(ctxGrant.Kind),
			RunID:        strings.TrimSpace(ctxGrant.RunID),
			NodeID:       strings.TrimSpace(ctxGrant.NodeID),
		}
	}
	return toolctx.WithEngineExecution(ctx, exec)
}

func enginePOCService(e *Engine) *poc.Service {
	if e == nil {
		return nil
	}
	if e.POCs != nil {
		return e.POCs
	}
	if d, ok := e.ResearchTools.(*researchtools.Default); ok {
		if d.POCs != nil {
			return d.POCs
		}
		if d.Verify != nil && d.Verify.POC != nil {
			return d.Verify.POC
		}
		if d.Candidate != nil && d.Candidate.POC != nil {
			return d.Candidate.POC
		}
	}
	if e.ResearchVerifier != nil && e.ResearchVerifier.POC != nil {
		return e.ResearchVerifier.POC
	}
	return nil
}

// additionalResearchToolApprovalBinding returns H6 approval bridge bindings
// that differ from the default tool_invocation kind. verify_submit performs an
// actual PoC replay, so it binds the shared poc_replay approval payload and
// lets poc.Service.Replay consume the same approval exactly once.
func additionalResearchToolApprovalBinding(name string) (ApprovalBinding, bool) {
	if strings.TrimSpace(name) != researchtools.ToolResearchVerifySubmit {
		return ApprovalBinding{}, false
	}
	return ApprovalBinding{
		Kind:     string(domain.ApprovalKindPocReplay),
		Consumer: ApprovalConsumerService,
		BuildPayload: func(ctx context.Context, gateReq InternalToolGateRequest, canonicalArgs json.RawMessage) (json.RawMessage, error) {
			var args struct {
				EngagementID  string `json:"engagement_id"`
				FindingID     string `json:"finding_id"`
				POCArtifactID string `json:"poc_artifact_id"`
				LabReplay     bool   `json:"lab_replay"`
			}
			if err := json.Unmarshal(canonicalArgs, &args); err != nil {
				return nil, fmt.Errorf("researchtools: invalid verify_submit arguments: %w", err)
			}
			e := internalToolEngine(ctx)
			pocSvc := enginePOCService(e)
			if pocSvc == nil {
				return nil, errors.New("researchtools: poc replay service is not configured")
			}
			if pocSvc.Executor == nil {
				return nil, errors.New("researchtools: poc replay runner is not configured")
			}
			plan, err := researchtools.ResolveVerifyReplayApprovalPlan(ctx, pocSvc, args.EngagementID,
				gateReq.RunID, args.FindingID, args.POCArtifactID, args.LabReplay)
			if err != nil {
				return nil, err
			}
			return json.Marshal(plan.Payload)
		},
		ComputeHash: func(_ context.Context, _ InternalToolGateRequest, _ json.RawMessage, payload json.RawMessage) (string, error) {
			var p poc.ReplayApprovalPayload
			if err := json.Unmarshal(payload, &p); err != nil {
				return "", fmt.Errorf("researchtools: decode replay approval payload: %w", err)
			}
			return poc.ReplayApprovalHash(p)
		},
	}, true
}
