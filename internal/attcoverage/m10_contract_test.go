package attcoverage_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"pwnix/internal/attack"
	"pwnix/internal/attcoverage"
	"pwnix/internal/domain"
	"pwnix/internal/hardening"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/toolexec"
)

// TestM10PostM9Contracts is the execution-time post-M9 contract re-verification
// gate. It asserts the exported contracts M10 builds on exist with the expected
// shapes, that the M9 guide keeps its non-goal wording, and that the platform
// registry is wired before any M10 platform task starts.
func TestM10PostM9Contracts(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)

	// Target mode: only assigned_sandbox exists; lab/production fail closed.
	m, err := domain.ParseTargetMode("assigned_sandbox")
	require.NoError(t, err)
	require.True(t, m.Valid())
	for _, bad := range []string{"lab", "production", "unknown"} {
		_, err := domain.ParseTargetMode(bad)
		require.ErrorIs(t, err, domain.ErrUnsupportedTargetMode, bad)
	}

	// Policy/step-up contract.
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassMobileDynamic))
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassIdentityCloud))
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassKubernetesAccess))
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassEndpointAccess))
	require.False(t, policy.IsDangerousApprovalClass(policy.ApprovalClassMobileStatic))
	stepUp := domain.DefaultStepUpClasses()
	for _, c := range []string{"mobile_dynamic", "identity_cloud", "kubernetes_access", "endpoint_access"} {
		require.Contains(t, stepUp, c)
	}

	// ATT&CK registry contract: M9 DocumentedSkips feed AllDocumentedSkips.
	require.NotEmpty(t, attcoverage.Techniques())
	require.NotEmpty(t, attcoverage.DocumentedSkips())
	all := attcoverage.AllDocumentedSkips()
	names := map[string]bool{}
	for _, s := range all {
		names[s.Name] = true
	}
	require.True(t, names["clipboard_capture"], "M9 skips must be wrapped into AllDocumentedSkips")
	require.Len(t, attcoverage.Tactics(attcoverage.PlatformEnterprise), 15)
	require.Len(t, attcoverage.Tactics(attcoverage.PlatformMobile), 12)

	// Attack verified-technique map + M10 adapter compile-time contract.
	require.True(t, playbooks.IsVerifiedTechnique("T1610"))
	require.True(t, playbooks.IsVerifiedTechnique("T1611"))
	var _ func(attack.Recorder) toolexec.AttackStepHook = attack.M10Hooks
	var _ attack.Recorder
	var _ interface {
		RecordStep(context.Context, domain.AttackStep) error
	} = (*attack.Recorder)(nil)

	// Tool execution seams.
	var _ func(string, toolexec.InputPreparer) error = toolexec.RegisterInputPreparer
	var _ func(context.Context, toolexec.PrepareRequest) (toolexec.PrepareResult, error) = toolexec.PrepareToolInput

	// Catalog, migrations, hardening pins, yaml dependency.
	manifests, err := toolcatalog.Load()
	require.NoError(t, err)
	require.NotEmpty(t, manifests)
	files, err := os.ReadDir(filepath.Join(root, "internal", "store", "migrations"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	var _ func(string) ([]hardening.PinViolation, error) = hardening.CheckImagePins
	var probe map[string]any
	require.NoError(t, yaml.Unmarshal([]byte("m10: true"), &probe))
	require.Equal(t, true, probe["m10"])

	// M9 guide keeps required boundary/non-goal wording.
	guide, err := os.ReadFile(filepath.Join(root, "docs", "guides", "attack-coverage.md"))
	require.NoError(t, err)
	text := string(guide)
	for _, want := range []string{"No lab target mode", "No irreversible real-system destruction", "ICS/OT/IoT is a permanent non-goal", "No real third-party exfiltration is allowed"} {
		require.Contains(t, text, want)
	}
	require.False(t, strings.Contains(text, "lab target mode is supported"))
}
