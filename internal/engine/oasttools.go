package engine

import (
	"context"
	"encoding/json"
	"fmt"

	"pwnix/internal/domain"
	"pwnix/internal/oasttools"
)

func registerOASTInternalTool() error {
	return RegisterInternalTool(InternalToolSpec{
		Name:               oasttools.ToolName,
		Description:        "Register or poll a self-hosted interactsh OAST session in the rtw control plane (no sandbox container, no L3 gateway rules). Returns structured statuses (oast_registered/oast_polled/oast_disabled/oast_unavailable/oast_allowlist_denied); interactions are bounded, redacted and untrusted with citations. The OAST token is never passed in arguments, sandbox containers, or audit events.",
		Roles:              oasttools.Roles(),
		Schema:             oasttools.Schema(),
		GateMode:           GateModeGated,
		ApprovalKind:       domain.ApprovalKindToolInvocation,
		TargetExtractor:    NoTargetExtractor(),
		NetworkMode:        "local",
		CapMetric:          domain.CapMetricActions,
		PlannerSelectable:  false,
		PolicyMeta:         oasttools.PolicyMeta,
		Validate:           oasttools.ValidateToolArgs,
		Sanitize:           oasttools.SanitizeToolArgs,
		License:            oasttools.License,
		LicenseNote:        oasttools.LicenseNote,
		AttackTechniqueIDs: oasttools.AttackTechniqueIDs(),
		Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			args, err := oasttools.ParseCanonicalArgs(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return InternalToolResult{}, fmt.Errorf("engine: interactsh_poll args: %w", err)
			}
			set, _ := ctx.Value(internalToolExecutorKey{}).(internalToolExecutorSet)
			svc := &oasttools.Service{OAST: set.oast}
			output, err := svc.Execute(ctx, req.EngagementID, args)
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: output}, nil
		},
	})
}

func init() {
	if err := registerOASTInternalTool(); err != nil {
		panic(fmt.Sprintf("engine: register interactsh_poll internal tool: %v", err))
	}
}
