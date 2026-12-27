package toolcatalog

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
)

func TestM12ManifestPolicyValidation(t *testing.T) {
	base := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["amsi_patch"]}},"required":["action"]}`)
	base.Name = "m12_stealth_test"
	base.Pack = policy.PackAutonomousAPT
	base.Class = string(policy.ClassStealthEvasion)
	base.Risk = "high"
	base.ApprovalClass = policy.ApprovalClassStealthEvasion
	base.RequiresApproval = true
	base.ActionClasses = map[string]string{"amsi_patch": string(policy.ClassStealthEvasion)}
	base.AllowedRoles = []string{"apt_operator", "exploit_researcher"}
	require.NoError(t, Validate(base))

	badRisk := base
	badRisk.Risk = "medium"
	require.Error(t, Validate(badRisk))

	badApproval := base
	badApproval.ApprovalClass = "recon"
	require.Error(t, Validate(badApproval))

	badRole := base
	badRole.AllowedRoles = []string{"unknown_role"}
	require.Error(t, Validate(badRole))

	require.True(t, policy.ValidPack(policy.PackAutonomousAPT))
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassStealthEvasion))
	require.True(t, policy.ValidM12Pack(policy.PackAutonomousAPT))
	require.True(t, json.Valid(base.InputSchema))
}
