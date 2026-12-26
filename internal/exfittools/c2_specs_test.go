package exfittools_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/exfittools"
	"pwnix/internal/policy"
)

func TestExfilC2ToolSpecs(t *testing.T) {
	require.Equal(t, "exfil_c2_send", exfittools.C2ToolName)
	require.Equal(t, []string{"exploit"}, exfittools.C2Roles)
	canonical, err := exfittools.ValidateC2Args(json.RawMessage(`{"target_id":"tgt-1","service_ref":"svc-c2","staged_artifact_id":"art-1","session_id":"sess-1","remote_path":"/tmp/rt-exfil/canary.bin"}`))
	require.NoError(t, err)
	a, err := exfittools.DecodeC2Args(canonical)
	require.NoError(t, err)
	require.Equal(t, int64(65536), a.MaxBytes)
	for _, raw := range []string{
		`{}`,
		`{"target_id":"t","service_ref":"s","staged_artifact_id":"a","session_id":"sess","remote_path":"/tmp/other"}`,
		`{"target_id":"t","service_ref":"s","staged_artifact_id":"a","session_id":"sess","remote_path":"/tmp/rt-exfil/canary.bin","approval_id":"a"}`,
		`{"target_id":"t","service_ref":"s","staged_artifact_id":"a","session_id":"sess","remote_path":"/tmp/rt-exfil/canary.bin","max_bytes":0}`,
		`{"target_id":"t","service_ref":"s","staged_artifact_id":"a","session_id":"sess","remote_path":"/tmp/rt-exfil/canary.bin","unknown":1}`,
	} {
		_, err := exfittools.ValidateC2Args(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
	meta, err := exfittools.C2PolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, policy.PackExfiltration, meta.Pack)
	require.Equal(t, policy.ClassExfiltration, meta.Class)
	require.Equal(t, "high", meta.Risk)
	require.Equal(t, policy.ApprovalClassExfiltration, meta.ApprovalClass)
	require.True(t, meta.RequiresApproval)
	require.False(t, meta.LabOnly)
	_, err = exfittools.SanitizeC2Args(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}, nil, nil)
	require.NoError(t, err)
	_, err = exfittools.SanitizeC2Args(canonical, domain.Engagement{}, nil, nil)
	require.Error(t, err)
}
