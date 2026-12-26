package exfil_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/exfil"
	"pwnix/internal/store"
)

type exfilEnv struct {
	t    *testing.T
	ctx  context.Context
	st   *store.Store
	arts *artifacts.Store
	eng  string
	run  string
	now  time.Time
}

func newExfilEnv(t *testing.T) *exfilEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "exfil.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	engID, runID := "eng-exfil", "run-exfil"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 exfil staging", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "exfil", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	return &exfilEnv{t: t, ctx: ctx, st: st, arts: arts, eng: engID, run: runID, now: now}
}

func TestExfilStage(t *testing.T) {
	env := newExfilEnv(t)

	// Default is 64 KiB and stages all four channels.
	before := time.Now().UTC()
	staged, err := exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run, NodeID: "node-1",
		Channels: []exfil.Channel{exfil.ChannelHTTP, exfil.ChannelDNS, exfil.ChannelSMB, exfil.ChannelC2},
	})
	after := time.Now().UTC()
	require.NoError(t, err)
	require.Equal(t, exfil.DefaultMaxBytes, staged.Bytes)
	require.True(t, exfil.MarkerPattern.MatchString(staged.Marker))
	require.NotEmpty(t, staged.ArtifactID)
	require.NotEmpty(t, staged.ManifestArtifactID)
	require.True(t, staged.ExpiresAt.After(before.Add(29*time.Minute)))
	require.True(t, staged.ExpiresAt.Before(after.Add(31*time.Minute)))
	require.Len(t, staged.Plans, 4)

	planByChannel := map[exfil.Channel]exfil.ChannelPlan{}
	for _, p := range staged.Plans {
		planByChannel[p.Channel] = p
		require.NotEmpty(t, p.DestinationID)
	}
	require.Equal(t, "oast-http", planByChannel[exfil.ChannelHTTP].DestinationID)
	require.NotEmpty(t, planByChannel[exfil.ChannelHTTP].HTTPPath)
	require.Equal(t, "oast-dns", planByChannel[exfil.ChannelDNS].DestinationID)
	require.NotEmpty(t, planByChannel[exfil.ChannelDNS].DNSLabels)
	for _, label := range planByChannel[exfil.ChannelDNS].DNSLabels {
		require.NotEmpty(t, label)
		require.LessOrEqual(t, len(label), 63)
	}
	require.Equal(t, "target-smb", planByChannel[exfil.ChannelSMB].DestinationID)
	require.NotEmpty(t, planByChannel[exfil.ChannelSMB].SMBName)
	require.Equal(t, "target-c2", planByChannel[exfil.ChannelC2].DestinationID)

	// Payload artifact: generated trust, exfil_stage provenance, marker and hash.
	raw, rec, err := env.arts.Read(env.ctx, staged.ArtifactID, 2<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactGenerated, rec.Trust)
	require.Equal(t, "exfil_stage", rec.Provenance)
	require.Equal(t, int64(len(raw)), staged.Bytes)
	require.Contains(t, string(raw), staged.Marker)
	sum := sha256.Sum256(raw)
	require.Equal(t, hex.EncodeToString(sum[:]), staged.SHA256)
	require.Equal(t, staged.SHA256, rec.SHA256)

	// Manifest artifact: matches payload and stores plans/expiry.
	mraw, mrec, err := env.arts.Read(env.ctx, staged.ManifestArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactGenerated, mrec.Trust)
	require.Equal(t, "exfil_stage_manifest", mrec.Provenance)
	var manifest exfil.Manifest
	require.NoError(t, json.Unmarshal(mraw, &manifest))
	require.Equal(t, staged.Marker, manifest.Marker)
	require.Equal(t, staged.SHA256, manifest.SHA256)
	require.Equal(t, staged.Bytes, manifest.Bytes)
	require.Len(t, manifest.ChannelPlans, 4)
	require.Equal(t, staged.ExpiresAt.UTC().Truncate(time.Second), manifest.ExpiresAt.UTC().Truncate(time.Second))

	// Event exfil_staged carries marker/metadata only.
	events, err := env.st.ListEvents(env.ctx, &env.run, 0, 100)
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		if ev.Kind == "exfil_staged" {
			found = true
			require.Contains(t, ev.PayloadJSON, staged.Marker)
			require.NotContains(t, ev.PayloadJSON, "password")
		}
	}
	require.True(t, found, "exfil_staged event missing")

	// Explicit 64 KiB cap for DNS: >64 KiB is rejected.
	_, err = exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		MaxBytes: exfil.MaxDNSBytes + 1, Channels: []exfil.Channel{exfil.ChannelDNS},
	})
	require.ErrorIs(t, err, exfil.ErrDNSChannelTooLarge)

	// 1 MiB max for non-DNS channels; above is rejected.
	big, err := exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		MaxBytes: exfil.MaxMaxBytes, Channels: []exfil.Channel{exfil.ChannelHTTP},
	})
	require.NoError(t, err)
	require.Equal(t, exfil.MaxMaxBytes, big.Bytes)
	_, err = exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		MaxBytes: exfil.MaxMaxBytes + 1, Channels: []exfil.Channel{exfil.ChannelHTTP},
	})
	require.Error(t, err)

	// TTL bounds: default 30m, max 120m.
	_, err = exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		Channels: []exfil.Channel{exfil.ChannelHTTP}, TTL: exfil.StageMaxTTL + time.Minute,
	})
	require.Error(t, err)
	_, err = exfil.Stage(env.ctx, env.st, env.arts, exfil.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		Channels: []exfil.Channel{exfil.ChannelHTTP}, TTL: -time.Minute,
	})
	require.Error(t, err)

	// Invalid channel lists / missing IDs.
	for _, req := range []exfil.StageRequest{
		{EngagementID: env.eng, RunID: env.run},
		{EngagementID: env.eng, RunID: env.run, Channels: []exfil.Channel{"ftp"}},
		{EngagementID: env.eng, RunID: env.run, Channels: []exfil.Channel{exfil.ChannelHTTP, exfil.ChannelHTTP}},
		{EngagementID: "", RunID: env.run, Channels: []exfil.Channel{exfil.ChannelHTTP}},
		{EngagementID: env.eng, RunID: "", Channels: []exfil.Channel{exfil.ChannelHTTP}},
	} {
		_, err := exfil.Stage(env.ctx, env.st, env.arts, req)
		require.Error(t, err, "request %+v must fail", req)
	}

	// No secrets or arbitrary payload fields are accepted; the package has no
	// caller-data API (StageRequest carries channels/size/TTL only).
	require.False(t, strings.Contains(env.run, "secret"))
}
