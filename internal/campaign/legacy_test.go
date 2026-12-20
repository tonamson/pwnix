package campaign

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func TestLegacyEngagementHasNoCampaignState(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "legacy.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	legacy := domain.Engagement{
		ID: "legacy-eng-1", Name: "legacy programmatic engagement",
		ContractRef: "legacy-contract", AuthorizedBy: "legacy-operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour),
		ValidTo: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, legacy))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "legacy-rule-1", EngagementID: legacy.ID, Type: domain.ScopeDomain,
		Value: "legacy.example.com", CreatedAt: now,
	}))

	svc := NewService(st)
	svc.Now = func() time.Time { return now }

	has, err := svc.HasCampaignState(ctx, legacy.ID)
	require.NoError(t, err)
	require.False(t, has)

	// Missing engagement also has no campaign state.
	has, err = svc.HasCampaignState(ctx, "missing-eng")
	require.NoError(t, err)
	require.False(t, has)

	// No campaign rows were inserted for the legacy engagement, and legacy
	// CRUD data remains untouched.
	_, err = st.GetCampaignState(ctx, legacy.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	briefs, err := st.ListCampaignBriefs(ctx, legacy.ID)
	require.NoError(t, err)
	require.Empty(t, briefs)
	plans, err := st.ListCampaignPlansByEngagement(ctx, legacy.ID)
	require.NoError(t, err)
	require.Empty(t, plans)
	proposals, err := st.ListCampaignScopeProposalsByEngagement(ctx, legacy.ID)
	require.NoError(t, err)
	require.Empty(t, proposals)
	labs, err := st.ListCampaignLabsByEngagement(ctx, legacy.ID)
	require.NoError(t, err)
	require.Empty(t, labs)
	triggers, err := st.ListCampaignTriggersByEngagement(ctx, legacy.ID)
	require.NoError(t, err)
	require.Empty(t, triggers)
	coverage, err := st.ListCampaignCoverageItems(ctx, legacy.ID)
	require.NoError(t, err)
	require.Empty(t, coverage)
	events, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.Empty(t, events)

	got, err := st.GetEngagement(ctx, legacy.ID)
	require.NoError(t, err)
	require.Equal(t, legacy.Status, got.Status)
	require.Equal(t, legacy.ContractRef, got.ContractRef)
	require.Equal(t, legacy.AuthorizedBy, got.AuthorizedBy)
	require.True(t, got.Authorized(now))
	rules, err := st.ListScopeRules(ctx, legacy.ID)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Equal(t, "legacy.example.com", rules[0].Value)

	// A new campaign draft creates campaign state without touching legacy rows.
	eng, thread, err := svc.CreateDraft(ctx, "new campaign", "")
	require.NoError(t, err)
	require.NotEmpty(t, eng.ID)
	require.NotEmpty(t, thread.ID)
	has, err = svc.HasCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, has)
	has, err = svc.HasCampaignState(ctx, legacy.ID)
	require.NoError(t, err)
	require.False(t, has)
	_, err = st.GetCampaignState(ctx, legacy.ID)
	require.ErrorIs(t, err, store.ErrNotFound)

	stillLegacy, err := st.GetEngagement(ctx, legacy.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, stillLegacy.Status)
	require.Equal(t, "legacy-contract", stillLegacy.ContractRef)
	require.True(t, strings.HasPrefix(stillLegacy.ContractRef, "legacy-"))
}
