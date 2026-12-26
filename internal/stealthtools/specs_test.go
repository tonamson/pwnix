package stealthtools_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/stealthtools"
)

func TestDefenseImpairmentSpecs(t *testing.T) {
	require.Equal(t, "defense_impairment", stealthtools.ToolName)
	require.Equal(t, []string{"exploit"}, stealthtools.Roles)

	canonical, err := stealthtools.ValidateArgs(json.RawMessage(`{"target_id":"tgt-1","endpoint_ref":"ep-1","action":"amsi_patch"}`))
	require.NoError(t, err)
	args, err := stealthtools.DecodeArgs(canonical)
	require.NoError(t, err)
	require.Equal(t, "tgt-1", args.TargetID)
	require.Equal(t, "ep-1", args.EndpointRef)
	require.Equal(t, "amsi_patch", args.Action)

	_, err = stealthtools.ValidateArgs(json.RawMessage(`{"target_id":"tgt-1","endpoint_ref":"ep-1","action":"amsi_patch","approval_id":"a","approval_hash":"h"}`))
	require.NoError(t, err)

	for _, raw := range []string{
		`{}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","action":"process_kill"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","action":"amsi_patch","command":"whoami"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","action":"amsi_patch","approval_id":"a"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","action":"amsi_patch"} trailing`,
	} {
		_, err := stealthtools.ValidateArgs(json.RawMessage(raw))
		require.Error(t, err, "args %s must be rejected", raw)
	}

	meta, err := stealthtools.PolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, "defense_impairment", meta.Name)
	require.Equal(t, policy.PackDefenseImpairment, meta.Pack)
	require.Equal(t, policy.ClassDefenseImpairment, meta.Class)
	require.Equal(t, "critical", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, policy.ApprovalClassDefenseImpairment, meta.ApprovalClass)
	require.Equal(t, "_default", meta.ActionKey)
	require.Equal(t, map[string]string{"_default": policy.ApprovalClassDefenseImpairment}, meta.ActionClasses)
	require.True(t, meta.RequiresApproval)
	require.False(t, meta.LabOnly)
	require.Empty(t, meta.LabProfile)

	// Policy-only check: defense_impairment is a step-up class in both modes.
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassDefenseImpairment))
	require.Contains(t, domain.DefaultStepUpClasses(), policy.ApprovalClassDefenseImpairment)

	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	_, err = stealthtools.Sanitize(canonical, eng, nil, nil)
	require.NoError(t, err)
	_, err = stealthtools.Sanitize(canonical, domain.Engagement{}, nil, nil)
	require.Error(t, err)
	_, err = stealthtools.Sanitize(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementArchived}, nil, nil)
	require.Error(t, err)

	// Executor fails closed without a service and propagates validation.
	_, err = (&stealthtools.Executor{}).Execute(context.Background(), stealthtools.ToolRequest{EngagementID: "eng-1", Args: canonical})
	require.Error(t, err)
}
