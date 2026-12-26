package exfil_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/exfil"
)

func TestM9ExfilE2ERedactionAndBinding(t *testing.T) {
	env := newExfilEnv(t)
	staged, err := exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		Channels: []exfil.Channel{exfil.ChannelHTTP}, MaxBytes: 2048,
	})
	require.NoError(t, err)
	// Collection/staging artifact is not a valid canary for exfil binding.
	collectionArt, err := env.arts.Put(env.ctx, env.run, "stage_data:tar.gz", domain.ArtifactGenerated, "application/gzip", []byte("collection bytes"))
	require.NoError(t, err)
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, collectionArt.ID, "oast-http", exfil.ChannelHTTP, time.Now().UTC().Add(time.Minute))
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)

	// Expired canary rejected; valid canary bound to exact destination/channel.
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, staged.ArtifactID, "oast-http", exfil.ChannelHTTP, staged.ExpiresAt.Add(time.Second))
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)
	got, err := exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, staged.ArtifactID, "oast-http", exfil.ChannelHTTP, time.Now().UTC().Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, staged.Marker, got.Marker)
	// Destination mismatch rejected.
	_, err = exfil.ResolveStagedArtifact(env.ctx, env.st, env.arts, staged.ArtifactID, "target-smb", exfil.ChannelHTTP, time.Now().UTC().Add(time.Minute))
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)
	// No arbitrary URL/host destination lookup.
	_, ok := exfil.LookupDestination("https://third-party.example/upload")
	require.False(t, ok)
}
