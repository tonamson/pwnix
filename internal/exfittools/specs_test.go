package exfittools_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/exfittools"
	"pwnix/internal/policy"
)

func TestExfilStageToolSpecs(t *testing.T) {
	require.Equal(t, "exfil_stage", exfittools.StageToolName)
	require.Equal(t, []string{"exploit", "verifier"}, exfittools.StageRoles)

	canonical, err := exfittools.ValidateStageArgs(json.RawMessage(`{"channels":["http","dns"]}`))
	require.NoError(t, err)
	args, err := exfittools.DecodeStageArgs(canonical)
	require.NoError(t, err)
	require.Equal(t, []string{"http", "dns"}, args.Channels)
	require.Equal(t, int64(65536), args.MaxBytes)
	require.Equal(t, 30, args.TTLMinutes)

	// Boundary sizes and TTLs accepted.
	_, err = exfittools.ValidateStageArgs(json.RawMessage(`{"channels":["http"],"max_bytes":1024,"ttl_minutes":1}`))
	require.NoError(t, err)
	_, err = exfittools.ValidateStageArgs(json.RawMessage(`{"channels":["http"],"max_bytes":1048576,"ttl_minutes":120}`))
	require.NoError(t, err)

	for _, raw := range []string{
		`{}`,
		`{"channels":[]}`,
		`{"channels":["ftp"]}`,
		`{"channels":["http","http"]}`,
		`{"channels":["http"],"data":"caller-bytes"}`,
		`{"channels":["http"],"url":"https://evil.example"}`,
		`{"channels":["http"],"max_bytes":1023}`,
		`{"channels":["http"],"max_bytes":1048577}`,
		`{"channels":["http"],"ttl_minutes":0}`,
		`{"channels":["http"],"ttl_minutes":121}`,
		`{"channels":["http"]} trailing`,
	} {
		_, err := exfittools.ValidateStageArgs(json.RawMessage(raw))
		require.Error(t, err, "args %s must be rejected", raw)
	}

	meta, err := exfittools.StagePolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, "exfil_stage", meta.Name)
	require.Equal(t, policy.PackExfiltration, meta.Pack)
	require.Equal(t, policy.ClassInternal, meta.Class)
	require.Equal(t, "low", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, policy.ApprovalClassCollection, meta.ApprovalClass)
	require.Equal(t, "_default", meta.ActionKey)
	require.Equal(t, map[string]string{"_default": policy.ApprovalClassCollection}, meta.ActionClasses)
	require.False(t, meta.RequiresApproval)
	require.False(t, meta.LabOnly)
	require.Empty(t, meta.LabProfile)

	// Sanitize re-validates and requires an active engagement.
	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	_, err = exfittools.SanitizeStageArgs(canonical, eng, nil, nil)
	require.NoError(t, err)
	_, err = exfittools.SanitizeStageArgs(canonical, domain.Engagement{}, nil, nil)
	require.Error(t, err)
	_, err = exfittools.SanitizeStageArgs(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementArchived}, nil, nil)
	require.Error(t, err)
}
