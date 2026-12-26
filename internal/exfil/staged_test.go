package exfil_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/exfil"
)

func TestExfilStagedBinding(t *testing.T) {
	env := newExfilEnv(t)
	staged, err := exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		Channels: []exfil.Channel{exfil.ChannelHTTP, exfil.ChannelSMB},
	})
	require.NoError(t, err)
	future := time.Now().UTC().Add(time.Minute)
	got, err := exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, staged.ArtifactID, "oast-http", exfil.ChannelHTTP, future)
	require.NoError(t, err)
	require.Equal(t, staged.Marker, got.Marker)
	require.Equal(t, staged.SHA256, got.SHA256)
	require.Equal(t, staged.Bytes, got.Bytes)
	require.Equal(t, staged.ManifestArtifactID, got.ManifestArtifactID)
	require.Equal(t, exfil.ChannelHTTP, got.Plan.Channel)
	require.Equal(t, "oast-http", got.Plan.DestinationID)

	// Destination/action mismatch and expired canary are rejected.
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, staged.ArtifactID, "target-smb", exfil.ChannelHTTP, future)
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, staged.ArtifactID, "oast-http", exfil.ChannelSMB, future)
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, staged.ArtifactID, "oast-http", exfil.ChannelHTTP, staged.ExpiresAt.Add(time.Second))
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)

	// A non-exfil_stage (collection/stage_data) artifact is rejected.
	badArt, err := env.arts.Put(env.ctx, env.run, "stage_data:tar.gz", domain.ArtifactGenerated, "application/octet-stream", []byte("not-a-canary"))
	require.NoError(t, err)
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, badArt.ID, "oast-http", exfil.ChannelHTTP, future)
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)

	// Tampered payload artifact (record hash mismatch) is rejected.
	tampered, err := env.arts.Put(env.ctx, env.run, "exfil_stage", domain.ArtifactGenerated, "application/octet-stream", []byte(staged.Marker+"\n"+"tampered"))
	require.NoError(t, err)
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, tampered.ID, "oast-http", exfil.ChannelHTTP, future)
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)

	// Missing/unknown artifact rejects.
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, "missing", "oast-http", exfil.ChannelHTTP, future)
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)
}
