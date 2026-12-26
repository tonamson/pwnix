package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"pwnix/internal/collection"
	"pwnix/internal/collectiontools"
	"pwnix/internal/detectiontools"
	"pwnix/internal/domain"
	"pwnix/internal/exfittools"
	"pwnix/internal/impacttools"
	"pwnix/internal/initialaccesstools"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
	"pwnix/internal/stealthtools"
)

func m9Engine(ctx context.Context) (*Engine, error) {
	eng := internalToolEngine(ctx)
	if eng == nil {
		return nil, errors.New("engine: internal tool execution context is missing the engine")
	}
	return eng, nil
}

func m9GatedSpec(name, description string, roles []string, schema string,
	metaFn func(json.RawMessage) (policy.ToolMeta, error),
	validate func(json.RawMessage) (json.RawMessage, error),
	sanitize func(json.RawMessage, domain.Engagement, []domain.ScopeRule, intel.Redactor) (json.RawMessage, error),
	execute func(context.Context, InternalToolRequest) (InternalToolResult, error)) InternalToolSpec {
	return InternalToolSpec{
		Name:              name,
		Description:       description,
		Roles:             append([]string(nil), roles...),
		AllowedRoles:      append([]string(nil), roles...),
		Schema:            json.RawMessage(schema),
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   NoTargetExtractor(),
		NetworkMode:       "local",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: false,
		RequiresApproval:  true,
		PolicyMeta:        metaFn,
		Validate:          validate,
		Sanitize:          sanitize,
		Execute:           execute,
	}
}

// registerM9InternalTools registers the M9 assigned-target control-plane
// tools created by Tasks 2–8 (session_collect, stage_data, exfil_stage,
// defense_impairment, impact_simulate, phishing_simulate,
// remote_access_check, supply_chain_simulate) in the shared internal-tool
// registry so /api/v1/tools and playbook validation see the complete catalog.
func registerM9InternalTools() {
	register := func(spec InternalToolSpec) {
		if err := RegisterInternalTool(spec); err != nil {
			panic(fmt.Sprintf("engine: register M9 internal tool %s: %v", spec.Name, err))
		}
	}

	register(m9GatedSpec(
		collectiontools.ToolName,
		"Collect one allowlisted file from an existing assigned-target U1 session with provenance, redaction and loot registration.",
		collectiontools.Roles,
		collectiontools.SchemaJSON,
		collectiontools.PolicyMeta,
		collectiontools.ValidateArgs,
		collectiontools.Sanitize,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.Collection == nil {
				return InternalToolResult{}, errors.New("engine: collection service is not configured")
			}
			exec := &collectiontools.Executor{Service: eng.Collection}
			res, err := exec.Execute(ctx, collectiontools.Request{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
		},
	))

	register(m9GatedSpec(
		collectiontools.StageDataToolName,
		"Stage up to 64 existing artifacts into a deterministic redacted archive plus per-entry SHA-256 manifest (local, no network).",
		collectiontools.Roles,
		collectiontools.StageDataSchemaJSON,
		collectiontools.StageDataPolicyMeta,
		collectiontools.ValidateStageDataArgs,
		collectiontools.SanitizeStageDataArgs,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			svc := eng.Collection
			if svc == nil {
				svc = &collection.Service{Store: eng.Store, Artifacts: eng.Artifacts, Redactor: eng.Redactor}
			}
			exec := &collectiontools.StageDataExecutor{Service: svc}
			res, err := exec.Execute(ctx, collectiontools.StageDataRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
		},
	))

	register(m9GatedSpec(
		exfittools.StageToolName,
		"Generate a synthetic RT-CANARY payload and channel plans/manifest artifact locally (no network; sending is approval-gated).",
		exfittools.StageRoles,
		exfittools.StageSchemaJSON,
		exfittools.StagePolicyMeta,
		exfittools.ValidateStageArgs,
		exfittools.SanitizeStageArgs,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			exec := &exfittools.StageExecutor{Store: eng.Store, Artifacts: eng.Artifacts}
			res, err := exec.Execute(ctx, exfittools.StageRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
		},
	))

	register(m9GatedSpec(
		exfittools.C2ToolName,
		"Upload a staged synthetic canary through an assigned C2 session with approval, T1041/bytes evidence, cleanup deletion and attestation.",
		exfittools.C2Roles,
		exfittools.C2SchemaJSON,
		exfittools.C2PolicyMeta,
		exfittools.ValidateC2Args,
		exfittools.SanitizeC2Args,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.ExfilC2 == nil {
				return InternalToolResult{}, errors.New("engine: exfil C2 service is not configured")
			}
			exec := &exfittools.C2Executor{Service: eng.ExfilC2}
			res, err := exec.Execute(ctx, exfittools.C2ToolRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output}, nil
		},
	))

	register(m9GatedSpec(
		detectiontools.ToolName,
		"Run bounded composition: assigned-target atomics, telemetry collection, Sigma matching and coverage report + Navigator artifacts.",
		detectiontools.Roles,
		detectiontools.SchemaJSON,
		detectiontools.PolicyMeta,
		detectiontools.ValidateArgs,
		detectiontools.Sanitize,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.Coverage == nil {
				return InternalToolResult{}, errors.New("engine: coverage validation runner is not configured")
			}
			exec := &detectiontools.Executor{Runner: eng.Coverage}
			res, err := exec.Execute(ctx, detectiontools.Request{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output}, nil
		},
	))

	register(m9GatedSpec(
		stealthtools.ToolName,
		"Run one allowlisted pinned defense-impairment atomic against the assigned Windows endpoint with step-up approval, cleanup registration and restore attestation.",
		stealthtools.Roles,
		stealthtools.SchemaJSON,
		stealthtools.PolicyMeta,
		stealthtools.ValidateArgs,
		stealthtools.Sanitize,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.Stealth == nil {
				return InternalToolResult{}, errors.New("engine: defense-impairment service is not configured")
			}
			exec := &stealthtools.Executor{Service: eng.Stealth}
			res, err := exec.Execute(ctx, stealthtools.ToolRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output}, nil
		},
	))

	register(m9GatedSpec(
		impacttools.ToolName,
		"Run one allowlisted assigned-target impact simulation (backup, fixed command, restore verification, attestation; destructive requires two-key owner confirmation).",
		impacttools.Roles,
		impacttools.SchemaJSON,
		impacttools.PolicyMeta,
		impacttools.ValidateArgs,
		impacttools.Sanitize,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.Impact == nil {
				return InternalToolResult{}, errors.New("engine: impact service is not configured")
			}
			exec := &impacttools.Executor{Service: eng.Impact}
			res, err := exec.Execute(ctx, impacttools.ToolRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output}, nil
		},
	))

	register(m9GatedSpec(
		initialaccesstools.PhishingToolName,
		"Run an inert marker phishing simulation through operator-assigned SMTP/landing/capture services; never stores passwords or executable payloads.",
		initialaccesstools.Roles,
		initialaccesstools.PhishingSchemaJSON,
		initialaccesstools.PhishingPolicyMeta,
		initialaccesstools.ValidatePhishingArgs,
		initialaccesstools.SanitizePhishingArgs,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.InitialAccess == nil {
				return InternalToolResult{}, errors.New("engine: initial-access service is not configured")
			}
			exec := &initialaccesstools.Executor{Service: eng.InitialAccess}
			res, err := exec.ExecutePhishing(ctx, initialaccesstools.ToolRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output}, nil
		},
	))

	register(m9GatedSpec(
		initialaccesstools.RemoteToolName,
		"Run a bounded curated credential check (users-small/passwords-small, max 20 attempts, 1/s) against the assigned target endpoint.",
		initialaccesstools.Roles,
		initialaccesstools.RemoteSchemaJSON,
		initialaccesstools.RemotePolicyMeta,
		initialaccesstools.ValidateRemoteArgs,
		initialaccesstools.SanitizeRemoteArgs,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.InitialAccess == nil {
				return InternalToolResult{}, errors.New("engine: initial-access service is not configured")
			}
			exec := &initialaccesstools.Executor{Service: eng.InitialAccess}
			res, err := exec.ExecuteRemote(ctx, initialaccesstools.ToolRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output}, nil
		},
	))

	register(m9GatedSpec(
		initialaccesstools.SupplyChainToolName,
		"Run resolve/download/verify against an operator-assigned package-registry service only; no publish endpoint and no third-party registry contact.",
		initialaccesstools.Roles,
		initialaccesstools.SupplyChainSchemaJSON,
		initialaccesstools.SupplyChainPolicyMeta,
		initialaccesstools.ValidateSupplyChainArgs,
		initialaccesstools.SanitizeSupplyChainArgs,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.InitialAccess == nil {
				return InternalToolResult{}, errors.New("engine: initial-access service is not configured")
			}
			exec := &initialaccesstools.Executor{Service: eng.InitialAccess}
			res, err := exec.ExecuteSupplyChain(ctx, initialaccesstools.ToolRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Args: json.RawMessage(req.CanonicalArgs),
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output}, nil
		},
	))
}
