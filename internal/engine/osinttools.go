package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/osinttools"
	"pwnix/internal/policy"
)

var osintInternalToolOnce sync.Once

// registerOsintInternalTool registers the M8 osint_lookup internal tool in the
// shared registry (roles recon/analyst). The tool is gated (no engagement
// network target; research network mode), uses the shared canonical approval
// hash and delegates execution to the engine's *osinttools.Service.
func registerOsintInternalTool() {
	osintInternalToolOnce.Do(func() {
		err := RegisterInternalTool(InternalToolSpec{
			Name:              osinttools.ToolName,
			Description:       "Look up passive OSINT observations for a validated domain through a configured encrypted OSINT provider (crtsh, urlscan, shodan, censys, securitytrails). Bounded untrusted results, cache/quota aware, no sandbox execution.",
			Roles:             []string{"recon", "analyst"},
			Schema:            json.RawMessage(osinttools.SchemaJSON),
			GateMode:          GateModeGated,
			ApprovalKind:      domain.ApprovalKindToolInvocation,
			TargetExtractor:   NoTargetExtractor(),
			NetworkMode:       "research",
			CapMetric:         domain.CapMetricActions,
			PlannerSelectable: true,
			RequiresApproval:  true,
			PolicyMeta: func(validatedArgs json.RawMessage) (policy.ToolMeta, error) {
				return osinttools.PolicyMeta(validatedArgs)
			},
			Validate: func(raw json.RawMessage) (json.RawMessage, error) {
				return osinttools.ValidateArgs(raw)
			},
			Sanitize: func(canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
				return osinttools.Sanitize(canonical, eng, scopeRules, redactor)
			},
			ApprovalHash: func(engagementID string, canonical json.RawMessage, meta policy.ToolMeta) (string, error) {
				return policy.CanonicalApprovalHash(osinttools.ToolName, map[string]any{
					"engagement_id":     engagementID,
					"tool":              osinttools.ToolName,
					"args":              json.RawMessage(canonical),
					"pack":              meta.Pack,
					"risk":              meta.Risk,
					"approval_class":    meta.ApprovalClass,
					"passive_source":    meta.PassiveSource,
					"network_mode":      meta.NetworkMode,
					"requires_approval": meta.RequiresApproval,
				})
			},
			Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
				var svc *osinttools.Service
				if set, ok := ctx.Value(internalToolExecutorKey{}).(internalToolExecutorSet); ok {
					svc = set.osint
				}
				if svc == nil {
					if eng := internalToolEngine(ctx); eng != nil {
						svc = eng.OSINT
					}
				}
				if svc == nil {
					return InternalToolResult{}, errors.New("osint service is not configured")
				}
				runID, nodeID := InternalToolRunInfo(ctx)
				reqRunID := strings.TrimSpace(req.RunID)
				if reqRunID == "" {
					reqRunID = runID
				}
				reqNodeID := strings.TrimSpace(req.NodeID)
				if reqNodeID == "" {
					reqNodeID = nodeID
				}
				res, err := svc.Execute(ctx, osinttools.Request{
					EngagementID: req.EngagementID,
					RunID:        reqRunID,
					NodeID:       reqNodeID,
					Args:         json.RawMessage(req.CanonicalArgs),
				})
				if err != nil {
					return InternalToolResult{}, err
				}
				return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
			},
		})
		if err != nil {
			panic(fmt.Sprintf("engine: register osint_lookup internal tool: %v", err))
		}
	})
}
