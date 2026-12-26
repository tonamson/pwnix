package attack_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
)

func TestM10MobileMappingsAndSteps(t *testing.T) {
	require.Equal(t, []string{"T1521.003"}, attack.M10StepTechniques("frida_action", "", "ssl-pinning-bypass", ""))
	require.Equal(t, []string{"T1426"}, attack.M10StepTechniques("objection_action", "env_info", "", ""))
	require.Equal(t, []string{"T1623.001", "T1418"}, attack.M10StepTechniques("adb_action", "package_info", "", ""))
	require.Empty(t, attack.M10StepTechniques("apk_static", "manifest", "", ""))

	ctx := context.Background()
	now := time.Now().UTC()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "m10mobile.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-m10m", Name: "M10 Mobile", Client: "Assigned", ContractRef: "C-M10M", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-m10m", EngagementID: "eng-m10m", Goal: "mobile hook", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	rec := attack.NewRecorder(st, func() time.Time { return now })
	hook := attack.M10Hooks(*rec)
	require.NoError(t, hook(ctx, toolexec.AttackStepInput{
		EngagementID: "eng-m10m", RunID: "run-m10m", NodeID: "node-1", InvocationID: "inv-1",
		Tool: "adb_action", Action: "package_info", Target: "assigned-device", Outcome: "success",
	}))
	steps, err := st.ListAttackStepsByRun(ctx, "run-m10m")
	require.NoError(t, err)
	require.Len(t, steps, 2)
	ids := []string{steps[0].TechniqueID, steps[1].TechniqueID}
	require.ElementsMatch(t, []string{"T1623.001", "T1418"}, ids)

	// Static analysis is mapped-only: no executable ATT&CK step is recorded.
	require.NoError(t, hook(ctx, toolexec.AttackStepInput{
		EngagementID: "eng-m10m", RunID: "run-m10m", NodeID: "node-1", InvocationID: "inv-2",
		Tool: "apk_static", Action: "manifest", Target: "assigned-app", Outcome: "success",
	}))
	steps, err = st.ListAttackStepsByRun(ctx, "run-m10m")
	require.NoError(t, err)
	require.Len(t, steps, 2)
}
