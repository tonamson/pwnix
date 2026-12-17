package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

func TestInsertAndAggregateUsage(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	rows := []domain.UsageRecord{
		{AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 100, OutputTokens: 20, TotalTokens: 120, CreatedAt: now},
		{AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 10, OutputTokens: 5, TotalTokens: 15, CreatedAt: now.Add(time.Minute)},
		{AgentRole: "supervisor", ProviderProfileID: "p2", Protocol: domain.ProtocolAnthropicMessages, Model: "m2", InputTokens: 7, OutputTokens: 3, TotalTokens: 10, CreatedAt: now},
	}
	for _, r := range rows {
		_, err := st.InsertUsage(ctx, r)
		require.NoError(t, err)
	}
	agg, err := st.AggregateUsage(ctx, UsageFilter{Model: "m1"})
	require.NoError(t, err)
	require.Len(t, agg, 1)
	require.Equal(t, 110, agg[0].InputTokens)
	require.Equal(t, 25, agg[0].OutputTokens)
	require.Equal(t, 135, agg[0].TotalTokens)
	require.Equal(t, 2, agg[0].Requests)

	since := now.Add(30 * time.Second)
	agg, err = st.AggregateUsage(ctx, UsageFilter{Since: &since})
	require.NoError(t, err)
	require.Len(t, agg, 1)
	require.Equal(t, "analyst", agg[0].AgentRole)
}

func TestSumUsageTokensByRun(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	total, err := st.SumUsageTokensByRun(ctx, "run-1")
	require.NoError(t, err)
	require.EqualValues(t, 0, total)

	rows := []domain.UsageRecord{
		{RunID: "run-1", AgentRole: "planner", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 90, OutputTokens: 30, TotalTokens: 120, CreatedAt: now},
		{RunID: "run-1", AgentRole: "recon", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 10, OutputTokens: 5, TotalTokens: 15, CreatedAt: now.Add(time.Minute)},
		{RunID: "run-2", AgentRole: "recon", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 50, OutputTokens: 20, TotalTokens: 70, CreatedAt: now},
		{AgentRole: "supervisor", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 7, OutputTokens: 3, TotalTokens: 10, CreatedAt: now},
	}
	for _, r := range rows {
		_, err := st.InsertUsage(ctx, r)
		require.NoError(t, err)
	}

	total, err = st.SumUsageTokensByRun(ctx, "run-1")
	require.NoError(t, err)
	require.EqualValues(t, 135, total)

	total, err = st.SumUsageTokensByRun(ctx, "run-2")
	require.NoError(t, err)
	require.EqualValues(t, 70, total)

	total, err = st.SumUsageTokensByRun(ctx, "missing")
	require.NoError(t, err)
	require.EqualValues(t, 0, total)
}

func TestAggregateUsageOrdersBySummedTotalTokens(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	// "ranked" has two rows of 50 summing to 100, while "single" has one row
	// of 90. Ordering must use each group's summed total (ranked before
	// single), not an arbitrary single-row value from the group.
	rows := []domain.UsageRecord{
		{AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "ranked", InputTokens: 40, OutputTokens: 10, TotalTokens: 50, CreatedAt: now},
		{AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "ranked", InputTokens: 40, OutputTokens: 10, TotalTokens: 50, CreatedAt: now.Add(time.Minute)},
		{AgentRole: "analyst", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "single", InputTokens: 70, OutputTokens: 20, TotalTokens: 90, CreatedAt: now},
		{AgentRole: "analyst", ProviderProfileID: "p3", Protocol: domain.ProtocolOpenAIChat, Model: "small", InputTokens: 5, OutputTokens: 5, TotalTokens: 10, CreatedAt: now},
	}
	for _, r := range rows {
		_, err := st.InsertUsage(ctx, r)
		require.NoError(t, err)
	}
	agg, err := st.AggregateUsage(ctx, UsageFilter{})
	require.NoError(t, err)
	require.Len(t, agg, 3)
	require.Equal(t, []string{"ranked", "single", "small"}, []string{agg[0].Model, agg[1].Model, agg[2].Model})
	require.Equal(t, 100, agg[0].TotalTokens)
	require.Equal(t, 2, agg[0].Requests)
	require.Equal(t, 90, agg[1].TotalTokens)
	require.Equal(t, 10, agg[2].TotalTokens)
}
