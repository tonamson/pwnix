package collectiontools_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/collection"
	"pwnix/internal/collectiontools"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func TestSessionCollectToolSpecs(t *testing.T) {
	var schema map[string]any
	require.NoError(t, json.Unmarshal([]byte(collectiontools.SchemaJSON), &schema))
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])

	raw := json.RawMessage(`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"evidence"}`)
	canonical, err := collectiontools.ValidateArgs(raw)
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(canonical, &parsed))
	require.Equal(t, float64(collection.DefaultMaxBytes), parsed["max_bytes"])
	require.Equal(t, "tgt-1", parsed["target_id"])
	require.NotContains(t, parsed, "approval_id")

	// Strict schema rejections.
	bad := []string{
		`{}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"other"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"relative/a.txt","purpose":"evidence"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/../etc/passwd","purpose":"evidence"}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"evidence","max_bytes":0}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"evidence","max_bytes":8388609}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"evidence","unknown":true}`,
		`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"evidence","approval_id":"a"}`,
		`{"target_id":"bad id","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"evidence"}`,
	}
	for _, b := range bad {
		_, err := collectiontools.ValidateArgs(json.RawMessage(b))
		require.Error(t, err, b)
	}
	// Approval pair accepted and canonicalized.
	withApproval := json.RawMessage(`{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/a.txt","purpose":"config","max_bytes":123,"approval_id":"apr-1","approval_hash":"` + strings.Repeat("a", 64) + `"}`)
	out, err := collectiontools.ValidateArgs(withApproval)
	require.NoError(t, err)
	require.Contains(t, string(out), `"approval_id":"apr-1"`)

	// Fixed policy metadata, no lab profile/LabOnly.
	meta, err := collectiontools.PolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, "session_collect", meta.Name)
	require.Equal(t, policy.PackCollection, meta.Pack)
	require.Equal(t, policy.ClassCollection, meta.Class)
	require.Equal(t, "high", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, policy.ApprovalClassCollection, meta.ApprovalClass)
	require.Equal(t, "_default", meta.ActionKey)
	require.True(t, meta.RequiresApproval)
	require.Empty(t, meta.LabProfile)
	require.False(t, meta.LabOnly)
	require.Equal(t, map[string]string{"_default": policy.ApprovalClassCollection}, meta.ActionClasses)

	// Sanitize re-validates and checks engagement ownership/active status.
	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	sanitized, err := collectiontools.Sanitize(canonical, eng, nil, nil)
	require.NoError(t, err)
	require.JSONEq(t, string(canonical), string(sanitized))
	_, err = collectiontools.Sanitize(canonical, domain.Engagement{}, nil, nil)
	require.Error(t, err)
	_, err = collectiontools.Sanitize(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementArchived}, nil, nil)
	require.Error(t, err)
	_ = time.Now
}
