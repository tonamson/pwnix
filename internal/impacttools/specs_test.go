package impacttools_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/impacttools"
	"pwnix/internal/policy"
)

func TestImpactTools(t *testing.T) {
	require.Equal(t, "impact_simulate", impacttools.ToolName)
	require.Equal(t, []string{"exploit", "verifier"}, impacttools.Roles)

	canonical, err := impacttools.ValidateArgs(json.RawMessage(`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","action":"canary_create"}`))
	require.NoError(t, err)
	args, err := impacttools.DecodeArgs(canonical)
	require.NoError(t, err)
	require.Equal(t, "tgt-1", args.TargetID)
	require.False(t, args.Destructive)
	require.Equal(t, 60, args.TimeoutS)

	_, err = impacttools.ValidateArgs(json.RawMessage(`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","action":"canary_delete_restore","destructive":true,"target_path":"/tmp/rt-impact/x.bin","confirmation_approval_id":"c1","confirmation_hash":"h1","approval_id":"a1","approval_hash":"h2","timeout_s":120}`))
	require.NoError(t, err)

	for _, raw := range []string{
		`{}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","action":"wiper"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","action":"canary_create","command":"rm -rf /"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","action":"canary_create","approval_id":"a1"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","action":"canary_create","timeout_s":121}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","action":"canary_create"} trailing`,
	} {
		_, err := impacttools.ValidateArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}

	meta, err := impacttools.PolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, policy.PackImpact, meta.Pack)
	require.Equal(t, policy.ClassImpact, meta.Class)
	require.Equal(t, "critical", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, policy.ApprovalClassImpact, meta.ApprovalClass)
	require.True(t, meta.RequiresApproval)
	require.False(t, meta.LabOnly)
	require.Empty(t, meta.LabProfile)

	_, err = impacttools.Sanitize(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}, nil, nil)
	require.NoError(t, err)
	_, err = impacttools.Sanitize(canonical, domain.Engagement{}, nil, nil)
	require.Error(t, err)
	_, err = impacttools.Sanitize(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementArchived}, nil, nil)
	require.Error(t, err)

	_, err = (&impacttools.Executor{}).Execute(context.Background(), impacttools.ToolRequest{EngagementID: "eng-1", Args: canonical})
	require.Error(t, err)
}
