package stealthtools_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/stealthtools"
)

func TestM9EvasionE2ESecurity(t *testing.T) {
	// Fixed five-action allowlist; arbitrary commands/process-kill rejected.
	actions := stealthtools.Actions()
	require.Len(t, actions, 5)
	for _, forbidden := range []string{"process_kill", "edr_tamper_sim", "cmd", "shell"} {
		_, ok := stealthtools.LookupAction(forbidden)
		require.False(t, ok, forbidden)
	}
	env := newStealthEnv(t, envOpts{})
	// Missing approval means no WinRM call and no cleanup row.
	_, err := env.svc.Execute(context.Background(), stealthtools.Request{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "amsi_patch",
	})
	var step *stealthtools.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Empty(t, env.winrm.snapshot())
	cleanups, err := env.st.ListCleanupActionsByRun(context.Background(), env.runID)
	require.NoError(t, err)
	require.Empty(t, cleanups)
	// Schema does not accept free-form commands.
	_, err = stealthtools.ValidateArgs([]byte(`{"target_id":"t","endpoint_ref":"e","action":"amsi_patch","command":"whoami"}`))
	require.Error(t, err)
	require.False(t, strings.Contains("amsi_patch", "kill"))
	_ = domain.CleanupKindOther
}
