package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

const partnerOperationStartToolName = "partner_operation_start"

type PartnerOperationRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Kind         string
	TargetID     string
	ApprovalID   string
	ApprovalHash string
}

type PartnerOperationResult struct {
	OperationID          string
	Plane                string
	Status               string
	AnonymityProfileHash string
}

type PartnerOperationStarter interface {
	StartPartnerOperation(ctx context.Context, req PartnerOperationRequest) (PartnerOperationResult, error)
}

const partnerOperationStartSchema = `{"type":"object","additionalProperties":false,"required":["target_id","kind"],"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"kind":{"type":"string","enum":["recon","collection","source_capture","impact","validation"]}}}`

func decodePartnerOperationArgs(raw json.RawMessage) (targetID, kind, approvalID, approvalHash string, err error) {
	var in struct {
		TargetID string `json:"target_id"`
		Kind     string `json:"kind"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return "", "", "", "", err
	}
	targetID = strings.TrimSpace(in.TargetID)
	kind = strings.TrimSpace(in.Kind)
	if targetID == "" || len(targetID) > 128 {
		return "", "", "", "", errors.New("target_id is required")
	}
	switch kind {
	case "recon", "collection", "source_capture", "impact", "validation":
	default:
		return "", "", "", "", errors.New("kind must be recon|collection|source_capture|impact|validation")
	}
	return targetID, kind, approvalID, approvalHash, nil
}

func registerPartnerInternalTools() {
	spec := InternalToolSpec{
		Name: partnerOperationStartToolName, Description: "Start one M11 partner operation through plane selection, Tor/jump preflight and single-use approval.",
		Roles: []string{"exploit", "verifier"}, AllowedRoles: []string{"exploit", "verifier"},
		Schema: json.RawMessage(partnerOperationStartSchema), AdditionalProperties: false, RequiresApproval: true,
		GateMode: GateModeGated, ApprovalKind: domain.ApprovalKindPartnerOperation,
		ApprovalPayloadBuilder: func(_ context.Context, _ InternalToolGateRequest, canonicalArgs json.RawMessage) (json.RawMessage, error) {
			return append(json.RawMessage(nil), canonicalArgs...), nil
		},
		TargetExtractor: NoTargetExtractor(), NetworkMode: "local", CapMetric: domain.CapMetricActions,
		PlannerSelectable: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: partnerOperationStartToolName, Risk: "high", Pack: "partner-ops", Class: "active", NetworkMode: "local", ApprovalClass: "partner_action"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			targetID, kind, _, _, err := decodePartnerOperationArgs(raw)
			if err != nil {
				return nil, err
			}
			out, _ := json.Marshal(map[string]any{"target_id": targetID, "kind": kind})
			return json.RawMessage(out), nil
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			if _, _, _, _, err := decodePartnerOperationArgs(canonical); err != nil {
				return nil, err
			}
			return canonical, nil
		},
		Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng := internalToolEngine(ctx)
			if eng == nil {
				return InternalToolResult{}, errors.New("engine: internal tool execution context is missing the engine")
			}
			if eng.PartnerOperations == nil {
				return InternalToolResult{}, errors.New("engine: partner operation starter is not configured")
			}
			targetID, kind, _, _, err := decodePartnerOperationArgs(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return InternalToolResult{}, err
			}
			approvalID := req.ApprovalID
			approvalHash := ""
			if req.ApprovalGrant != nil {
				if approvalID == "" {
					approvalID = req.ApprovalGrant.ApprovalID
				}
				approvalHash = req.ApprovalGrant.ApprovalHash
			}
			res, err := eng.PartnerOperations.StartPartnerOperation(ctx, PartnerOperationRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				Kind: kind, TargetID: targetID, ApprovalID: approvalID, ApprovalHash: approvalHash,
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			out, _ := json.Marshal(map[string]any{
				"operation_id": res.OperationID, "plane": res.Plane, "status": res.Status,
				"anonymity_profile_hash": res.AnonymityProfileHash,
			})
			return InternalToolResult{Output: string(out)}, nil
		},
		License: "MIT", LicenseNote: "in-repo M11 partner operation tool",
	}
	if err := RegisterInternalTool(spec); err != nil {
		panic(fmt.Sprintf("engine: register M11 partner tool: %v", err))
	}
}
