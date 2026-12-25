package collectiontools_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/collection"
	"pwnix/internal/collectiontools"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func TestStageDataToolSpecsAndExecution(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 16, 30, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "stagedata.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-stage", Name: "M9 staging", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-stage", EngagementID: "eng-stage", Goal: "stage", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	redactor := vault.NewRedactor()
	redactor.AddSecret("stage-tool-secret-xyz")
	svc := &collection.Service{Store: st, Artifacts: arts, Redactor: redactor, Now: func() time.Time { return now }}
	exec := &collectiontools.StageDataExecutor{Service: svc}

	// Schema and metadata.
	var schema map[string]any
	require.NoError(t, json.Unmarshal([]byte(collectiontools.StageDataSchemaJSON), &schema))
	require.Equal(t, false, schema["additionalProperties"])
	require.Equal(t, "stage_data", collectiontools.StageDataToolName)

	raw := json.RawMessage(`{"artifact_ids":["art-1"]}`)
	canonical, err := collectiontools.ValidateStageDataArgs(raw)
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(canonical, &parsed))
	require.Equal(t, "tar.gz", parsed["format"])
	require.Equal(t, float64(collection.StageDefaultMaxTotalBytes), parsed["max_total_bytes"])
	for _, bad := range []string{
		`{}`,
		`{"artifact_ids":[]}`,
		`{"artifact_ids":["a"],"format":"7z"}`,
		`{"artifact_ids":["a","a"]}`,
		`{"artifact_ids":["a"],"max_total_bytes":10}`,
		`{"artifact_ids":["a"],"max_total_bytes":33554433}`,
		`{"artifact_ids":["a"],"extra":1}`,
		`{"artifact_ids":["bad id"]}`,
	} {
		_, err := collectiontools.ValidateStageDataArgs(json.RawMessage(bad))
		require.Error(t, err, bad)
	}
	meta, err := collectiontools.StageDataPolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, "stage_data", meta.Name)
	require.Equal(t, policy.PackCollection, meta.Pack)
	require.Equal(t, policy.ClassCollection, meta.Class)
	require.Equal(t, "low", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, policy.ApprovalClassCollection, meta.ApprovalClass)
	require.False(t, meta.RequiresApproval)
	require.Empty(t, meta.LabProfile)
	require.False(t, meta.LabOnly)
	require.Equal(t, map[string]string{"_default": policy.ApprovalClassCollection}, meta.ActionClasses)

	// Sanitize requires an active engagement.
	_, err = collectiontools.SanitizeStageDataArgs(canonical, domain.Engagement{ID: "eng-stage", Status: domain.EngagementActive}, nil, nil)
	require.NoError(t, err)
	_, err = collectiontools.SanitizeStageDataArgs(canonical, domain.Engagement{ID: "eng-stage", Status: domain.EngagementArchived}, nil, nil)
	require.Error(t, err)

	// Missing service / invalid args fail closed.
	_, err = (&collectiontools.StageDataExecutor{}).Execute(ctx, collectiontools.StageDataRequest{EngagementID: "eng-stage", RunID: "run-stage", Args: raw})
	require.Error(t, err)
	_, err = exec.Execute(ctx, collectiontools.StageDataRequest{EngagementID: "eng-stage", RunID: "run-stage", Args: json.RawMessage(`{"artifact_ids":[]}`)})
	require.Error(t, err)

	// Execution stages redacted artifacts and returns bounded output.
	art, err := arts.Put(ctx, "run-stage", "tool:session_collect:file", domain.ArtifactUntrusted, "text/plain", []byte("hello stage-tool-secret-xyz world"))
	require.NoError(t, err)
	args, _ := json.Marshal(map[string]any{"artifact_ids": []string{art.ID}, "format": "zip", "max_total_bytes": 1048576})
	res, err := exec.Execute(ctx, collectiontools.StageDataRequest{EngagementID: "eng-stage", RunID: "run-stage", Args: args})
	require.NoError(t, err)
	require.Len(t, res.ArtifactIDs, 2)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, "staged", out["status"])
	require.Equal(t, float64(1), out["entries"])
	require.NotEmpty(t, out["artifact_id"])
	require.NotEmpty(t, out["manifest_artifact_id"])
	require.True(t, strings.HasPrefix(out["sha256"].(string), "0") || len(out["sha256"].(string)) == 64)
}
