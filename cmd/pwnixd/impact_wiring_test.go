package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/impactplanner"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func TestBuildAPIDepsWiresImpactPlannerOverExistingServices(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x2d}, 32))
	require.NoError(t, err)

	deps := buildTestAPIDeps(t, cfg, st, sealer, "impact-wiring-token")
	require.NotNil(t, deps.ImpactPlanner)
	require.NotNil(t, deps.Evidence)
	require.NotNil(t, deps.Coverage)

	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-impact-wiring", Name: "Impact Wiring", Client: "owner",
		ContractRef: "C-wire", AuthorizedBy: "owner", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	// The production planner is constructed over the real store/evidence/
	// coverage/approvals/caps services; an engagement without an approved
	// brief has no invented goals.
	_, err = deps.ImpactPlanner.ConfirmedGoals(ctx, "eng-impact-wiring")
	require.ErrorIs(t, err, impactplanner.ErrGoalNotConfirmed)
}
