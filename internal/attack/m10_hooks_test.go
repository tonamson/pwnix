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

func TestM10RecorderMapping(t *testing.T) {
	require.Error(t, attack.RegisterM10StepMapping(attack.M10StepMapping{}))
	m := attack.M10StepMapping{Tool: "kubectl_test_tool", Action: "apply_scenario", Scenario: "privileged_escape", TechniqueIDs: []string{"T1611"}}
	require.NoError(t, attack.RegisterM10StepMapping(m))
	require.Error(t, attack.RegisterM10StepMapping(m), "duplicate mapping fails closed")
	defaultM := attack.M10StepMapping{Tool: "kubectl_test_tool", Action: "apply_scenario", TechniqueIDs: []string{"T1610"}}
	require.NoError(t, attack.RegisterM10StepMapping(defaultM))
	require.Equal(t, []string{"T1611"}, attack.M10StepTechniques("kubectl_test_tool", "apply_scenario", "", "privileged_escape"))
	require.Equal(t, []string{"T1610"}, attack.M10StepTechniques("kubectl_test_tool", "apply_scenario", "", "other"))
	require.Empty(t, attack.M10StepTechniques("unknown", "x", "", ""))

	ctx := context.Background()
	now := time.Now().UTC()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hooks.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "M10", Client: "Assigned", ContractRef: "C-M10", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-1", EngagementID: "eng-1", Goal: "m10 hooks", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	rec := attack.NewRecorder(st, func() time.Time { return now })
	hook := attack.M10Hooks(*rec)
	require.NoError(t, hook(ctx, toolexec.AttackStepInput{
		EngagementID: "eng-1", RunID: "run-1", Tool: "kubectl_test_tool", Action: "apply_scenario",
		Scenario: "privileged_escape", Outcome: "success",
	}))
	steps, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "T1611", steps[0].TechniqueID)
	require.Equal(t, attack.OutcomeSuccess, steps[0].Outcome)
	_ = domain.ValidAttackTechniqueID
}
