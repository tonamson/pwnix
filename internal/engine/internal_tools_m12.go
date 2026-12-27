package engine

import (
	"context"
	"errors"
	"fmt"

	"pwnix/internal/policy"
	"pwnix/internal/stealthtools"
)

// registerM12InternalTools registers the M12 autonomous APT control-plane
// tools. The M9 defense_impairment/internal tool remains intact; M12 adds
// fixed-allowlist profile-bound actions through the shared internal-tool
// registry.
func registerM12InternalTools() {
	register := func(spec InternalToolSpec) {
		if err := RegisterInternalTool(spec); err != nil {
			panic(fmt.Sprintf("engine: register M12 internal tool %s: %v", spec.Name, err))
		}
	}

	spec := m9GatedSpec(
		stealthtools.StealthActionToolName,
		"Run one fixed-allowlist defense-evasion/in-memory execution action (stealth_action) through an assigned-target session under the operator-confirmed autonomous_apt profile with optional/required restore and attestation.",
		stealthtools.StealthActionRoles,
		stealthtools.StealthActionSchemaJSON,
		stealthtools.StealthActionPolicyMeta,
		stealthtools.ValidateStealthActionArgs,
		stealthtools.SanitizeStealthActionArgs,
		func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			eng, err := m9Engine(ctx)
			if err != nil {
				return InternalToolResult{}, err
			}
			if eng.M12Stealth == nil || eng.M12Profiles == nil {
				return InternalToolResult{}, errors.New("engine: M12 stealth service or autonomous profile resolver is not configured")
			}
			exec := &stealthtools.M12Executor{Service: eng.M12Stealth, Profiles: eng.M12Profiles}
			res, err := exec.Execute(ctx, stealthtools.M12ToolRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				CanonicalArgs: req.CanonicalArgs, ApprovalID: req.ApprovalID,
			})
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: res.Output, ArtifactIDs: append([]string(nil), res.ArtifactIDs...)}, nil
		},
	)
	spec.Pack = policy.PackAutonomousAPT
	spec.Class = string(policy.ClassStealthEvasion)
	spec.AttackTechniqueIDs = []string{"T1562.001", "T1055", "T1070", "T1070.001", "T1059.001", "T1027"}
	register(spec)
}
