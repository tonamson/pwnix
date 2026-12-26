package exfittools_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/exfittools"
	"pwnix/internal/store"
)

func TestExfilStageToolExecutor(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tools.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	engID, runID := "eng-exfil-tools", "run-exfil-tools"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 exfil tool", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "exfil", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	exec := &exfittools.StageExecutor{Store: st, Artifacts: arts}

	// Missing service and invalid args fail closed.
	_, err = (&exfittools.StageExecutor{}).Execute(ctx, exfittools.StageRequest{EngagementID: engID, RunID: runID, Args: json.RawMessage(`{"channels":["http"]}`)})
	require.Error(t, err)
	_, err = exec.Execute(ctx, exfittools.StageRequest{EngagementID: engID, RunID: runID, Args: json.RawMessage(`{"channels":["ftp"]}`)})
	require.Error(t, err)

	res, err := exec.Execute(ctx, exfittools.StageRequest{
		EngagementID: engID, RunID: runID, NodeID: "node-1",
		Args: json.RawMessage(`{"channels":["http","smb"],"max_bytes":2048,"ttl_minutes":10}`),
	})
	require.NoError(t, err)
	require.Len(t, res.ArtifactIDs, 2)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, res.ArtifactIDs[0], out["artifact_id"])
	require.Equal(t, res.ArtifactIDs[1], out["manifest_artifact_id"])
	require.Equal(t, "staged", out["status"])
	require.Equal(t, float64(2048), out["bytes"])
	marker, ok := out["marker"].(string)
	require.True(t, ok)
	require.Contains(t, marker, "RT-CANARY-")

	// Stored payload record provenance/trust.
	rec, err := st.GetArtifact(ctx, res.ArtifactIDs[0])
	require.NoError(t, err)
	require.Equal(t, "exfil_stage", rec.Provenance)
	require.Equal(t, domain.ArtifactGenerated, rec.Trust)
	rec2, err := st.GetArtifact(ctx, res.ArtifactIDs[1])
	require.NoError(t, err)
	require.Equal(t, "exfil_stage_manifest", rec2.Provenance)
}
