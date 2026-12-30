package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestEngagementPolicyAutoApproveLowRiskRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

	// Enabled persists and reads back true.
	p := domain.EngagementPolicy{
		EngagementID:       engID,
		ApprovalMode:       domain.ApprovalModeRiskBased,
		AutoApproveLowRisk: true,
		UpdatedAt:          now,
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, p))
	got, err := st.GetEngagementPolicy(ctx, engID)
	require.NoError(t, err)
	require.True(t, got.AutoApproveLowRisk)

	// Toggling back off persists.
	p.AutoApproveLowRisk = false
	p.UpdatedAt = now.Add(time.Minute)
	require.NoError(t, st.UpsertEngagementPolicy(ctx, p))
	got, err = st.GetEngagementPolicy(ctx, engID)
	require.NoError(t, err)
	require.False(t, got.AutoApproveLowRisk)

	// Default for a legacy row (migration default) is off.
	legacyEng := seedV2Engagement(t, st)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO engagement_policies (engagement_id, updated_at) VALUES (?, ?)`, legacyEng, formatTime(now))
	require.NoError(t, err)
	legacyPolicy, err := st.GetEngagementPolicy(ctx, legacyEng)
	require.NoError(t, err)
	require.False(t, legacyPolicy.AutoApproveLowRisk)
}
