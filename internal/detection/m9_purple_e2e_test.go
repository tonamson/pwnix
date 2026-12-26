package detection_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/detection"
	"pwnix/internal/domain"
)

func TestM9PurpleE2EDetectedAndMissed(t *testing.T) {
	runner, st, approvals, engID, runID, _ := newCoverageEnv(t)
	req := detection.RunRequest{
		EngagementID: engID, RunID: runID, TargetID: "tgt-1",
		TechniqueIDs: []string{"T1059.001", "T1003.006"},
		Sources:      []string{"syslog"},
	}
	_, err := runner.Run(context.Background(), req)
	var step *detection.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, err = approvals.Decide(context.Background(), step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req.ApprovalID, req.ApprovalHash = step.ApprovalID, step.ApprovalHash
	res, err := runner.Run(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, 1, res.Report.Summary.Detected)
	require.Equal(t, 1, res.Report.Summary.Missed)
	require.NotEmpty(t, res.NavigatorArtifactID)
	events, err := st.ListEvents(context.Background(), &runID, 0, 100)
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		if ev.Kind == "coverage_validation_completed" {
			found = true
			require.NotContains(t, ev.PayloadJSON, "powershell")
		}
	}
	require.True(t, found)
}
