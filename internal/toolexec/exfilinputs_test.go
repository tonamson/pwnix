package toolexec

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/exfil"
	"pwnix/internal/store"
)

func TestExfilStagingInputs(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "exfil.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "exfil", Client: "lab", AuthorizedBy: "op",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-1", EngagementID: "eng-1", Goal: "exfil", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	exec := &Executor{Store: st, Artifacts: arts, Now: func() time.Time { return now }}

	staged, err := exfil.Stage(ctx, st, arts, exfil.StageRequest{
		EngagementID: "eng-1", RunID: "run-1", Channels: []exfil.Channel{exfil.ChannelHTTP, exfil.ChannelDNS}, MaxBytes: 1024,
	})
	require.NoError(t, err)
	files, err := exec.prepareExfilInputs(ctx, map[string]any{
		"staged_artifact_id": staged.ArtifactID, "destination_id": "oast-http", "action": "http",
	})
	require.NoError(t, err)
	require.Contains(t, files, "/work/input/staged.bin")
	require.NotContains(t, files, "/work/input/dns-labels.txt")

	dnsFiles, err := exec.prepareExfilInputs(ctx, map[string]any{
		"staged_artifact_id": staged.ArtifactID, "destination_id": "oast-dns", "action": "dns",
	})
	require.NoError(t, err)
	require.Contains(t, dnsFiles, "/work/input/dns-labels.txt")
	require.NotEmpty(t, dnsFiles["/work/input/dns-labels.txt"])

	// Non-canary artifact rejected.
	bad, err := arts.Put(ctx, "run-1", "stage_data:tar.gz", domain.ArtifactGenerated, "application/octet-stream", []byte("bad"))
	require.NoError(t, err)
	_, err = exec.prepareExfilInputs(ctx, map[string]any{
		"staged_artifact_id": bad.ID, "destination_id": "oast-http", "action": "http",
	})
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)

	// SMB credential file is staged at the fixed wrapper path with no
	// secrets in argv; invalid incomplete material fails closed.
	credFiles, err := stageExfilSMBCredentialFile(CredentialMaterial{User: "lab", Password: "pa ss"})
	require.NoError(t, err)
	require.Contains(t, credFiles, "/run/rt-cred/cred")
	require.Contains(t, string(credFiles["/run/rt-cred/cred"]), "username = lab")
	_, err = stageExfilSMBCredentialFile(CredentialMaterial{User: "lab"})
	require.Error(t, err)

	_ = json.Valid
}
