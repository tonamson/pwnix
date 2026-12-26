package detectiontools_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/detectiontools"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func TestCoverageValidateTool(t *testing.T) {
	require.Equal(t, "coverage_validate", detectiontools.ToolName)
	require.Equal(t, []string{"exploit", "vuln_researcher", "verifier"}, detectiontools.Roles)
	canonical, err := detectiontools.ValidateArgs(json.RawMessage(`{"target_id":"tgt-1","technique_ids":["T1059.001","T1003"],"sources":["winlog","syslog"],"gated":true}`))
	require.NoError(t, err)
	a, err := detectiontools.DecodeArgs(canonical)
	require.NoError(t, err)
	require.Equal(t, []string{"T1059.001", "T1003"}, a.TechniqueIDs)
	require.True(t, a.Gated)
	for _, raw := range []string{
		`{}`,
		`{"target_id":"t","technique_ids":[],"sources":["syslog"]}`,
		`{"target_id":"t","technique_ids":["T1059.001"],"sources":["siem"]}`,
		`{"target_id":"t","technique_ids":["T1059.001"],"sources":["syslog"],"approval_id":"a"}`,
		`{"target_id":"t","technique_ids":["T1059.001"],"sources":["syslog"],"unknown":1}`,
	} {
		_, err := detectiontools.ValidateArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
	meta, err := detectiontools.PolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, policy.PackAttackValidation, meta.Pack)
	require.Equal(t, policy.ClassActive, meta.Class)
	require.Equal(t, "high", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, "research", meta.ApprovalClass)
	require.True(t, meta.RequiresApproval)
	require.False(t, meta.LabOnly)
	_, err = detectiontools.Sanitize(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}, nil, nil)
	require.NoError(t, err)
	_, err = detectiontools.Sanitize(canonical, domain.Engagement{}, nil, nil)
	require.Error(t, err)
	_, err = (&detectiontools.Executor{}).Execute(context.Background(), detectiontools.Request{EngagementID: "eng-1", Args: canonical})
	require.Error(t, err)
}
