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
