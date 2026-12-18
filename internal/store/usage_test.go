package store

import (
	"context"
	"fmt"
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

func seedUsageStatsFixture(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 17, 23, 59, 59, 0, time.UTC)
	t1 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	ict := time.FixedZone("ICT", 7*3600)
	t1Local := time.Date(2026, 12, 18, 7, 0, 0, 0, ict) // same instant as t1
	tPrev := time.Date(2026, 12, 17, 17, 30, 0, 0, time.UTC)
	rows := []domain.UsageRecord{
		{RunID: "run-1", AgentRole: "supervisor", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 100, OutputTokens: 20, CacheReadTokens: 10, CacheWriteTokens: 5, ReasoningTokens: 3, TotalTokens: 120,
			Estimated: true, LatencyMS: 1000, ProviderRequestID: "req-secret-supervisor", CreatedAt: t0},
		{RunID: "run-1", AgentRole: "planner", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 50, OutputTokens: 10, CacheReadTokens: 1, CacheWriteTokens: 2, ReasoningTokens: 4, TotalTokens: 60,
			Estimated: false, LatencyMS: 400, CreatedAt: t1},
		{RunID: "run-2", AgentRole: "curator", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "model-b",
			InputTokens: 30, OutputTokens: 5, CacheReadTokens: 3, CacheWriteTokens: 1, ReasoningTokens: 7, TotalTokens: 35,
			Estimated: true, LatencyMS: 700, CreatedAt: t1},
		{RunID: "run-2", AgentRole: "recon", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "model-b",
			InputTokens: 10, OutputTokens: 5, TotalTokens: 15, LatencyMS: 100, CreatedAt: t0},
		{RunID: "", AgentRole: "reporter", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 20, OutputTokens: 5, CacheReadTokens: 2, TotalTokens: 25, LatencyMS: 500, CreatedAt: t1},
		{RunID: "run-1", AgentRole: "analyst", ProviderProfileID: "p3", Protocol: domain.ProtocolAnthropicMessages, Model: "model-c",
			InputTokens: 40, OutputTokens: 10, TotalTokens: 50, Estimated: true, LatencyMS: 300, CreatedAt: t1Local},
		{RunID: "run-2", AgentRole: "exploit", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "model-b",
			InputTokens: 5, OutputTokens: 5, TotalTokens: 10, LatencyMS: 50, CreatedAt: t1},
		{RunID: "", AgentRole: "verifier", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 8, OutputTokens: 2, TotalTokens: 10, LatencyMS: 80, CreatedAt: tPrev},
	}
	for _, r := range rows {
		_, err := st.InsertUsage(ctx, r)
		require.NoError(t, err)
	}
}

func requireUsageMetrics(t *testing.T, m UsageMetrics, input, output, cacheRead, cacheWrite, reasoning, total, requests, estimated, latency, avg int64) {
	t.Helper()
	require.Equal(t, input, m.InputTokens, "input tokens")
	require.Equal(t, output, m.OutputTokens, "output tokens")
	require.Equal(t, cacheRead, m.CacheReadTokens, "cache read tokens")
	require.Equal(t, cacheWrite, m.CacheWriteTokens, "cache write tokens")
	require.Equal(t, reasoning, m.ReasoningTokens, "reasoning tokens")
	require.Equal(t, total, m.TotalTokens, "total tokens")
	require.Equal(t, requests, m.Requests, "requests")
	require.Equal(t, estimated, m.EstimatedRequests, "estimated requests")
	require.Equal(t, latency, m.LatencyMS, "latency")
	require.Equal(t, avg, m.AvgLatencyMS, "avg latency")
}

func TestUsageBreakdownGroupByDimensions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedUsageStatsFixture(t, st)

	// group_by=model.
	models, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel})
	require.NoError(t, err)
	require.Len(t, models, 3)
	require.Equal(t, []string{"model-a", "model-b", "model-c"}, []string{models[0].Model, models[1].Model, models[2].Model})
	require.Empty(t, models[0].ProviderProfileID)
	require.Empty(t, models[0].AgentRole)
	require.Empty(t, models[0].RunID)
	require.Empty(t, models[0].Day)
	requireUsageMetrics(t, models[0].UsageMetrics, 178, 37, 13, 7, 7, 215, 4, 1, 1980, 495)
	requireUsageMetrics(t, models[1].UsageMetrics, 45, 15, 3, 1, 7, 60, 3, 1, 850, 283)
	requireUsageMetrics(t, models[2].UsageMetrics, 40, 10, 0, 0, 0, 50, 1, 1, 300, 300)

	// group_by=provider.
	providers, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByProvider})
	require.NoError(t, err)
	require.Len(t, providers, 3)
	require.Equal(t, []string{"p1", "p2", "p3"}, []string{providers[0].ProviderProfileID, providers[1].ProviderProfileID, providers[2].ProviderProfileID})
	requireUsageMetrics(t, providers[0].UsageMetrics, 178, 37, 13, 7, 7, 215, 4, 1, 1980, 495)
	requireUsageMetrics(t, providers[1].UsageMetrics, 45, 15, 3, 1, 7, 60, 3, 1, 850, 283)
	require.Equal(t, "p3", providers[2].ProviderProfileID)
	require.Empty(t, providers[1].Model)

	// group_by=agent_role includes every role, with deterministic tie order.
	roles, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByAgentRole})
	require.NoError(t, err)
	require.Len(t, roles, 8)
	require.Equal(t, []string{"supervisor", "planner", "analyst", "curator", "reporter", "recon", "exploit", "verifier"},
		[]string{roles[0].AgentRole, roles[1].AgentRole, roles[2].AgentRole, roles[3].AgentRole,
			roles[4].AgentRole, roles[5].AgentRole, roles[6].AgentRole, roles[7].AgentRole})
	requireUsageMetrics(t, roles[0].UsageMetrics, 100, 20, 10, 5, 3, 120, 1, 1, 1000, 1000)
	requireUsageMetrics(t, roles[2].UsageMetrics, 40, 10, 0, 0, 0, 50, 1, 1, 300, 300)
	requireUsageMetrics(t, roles[3].UsageMetrics, 30, 5, 3, 1, 7, 35, 1, 1, 700, 700)
	requireUsageMetrics(t, roles[7].UsageMetrics, 8, 2, 0, 0, 0, 10, 1, 0, 80, 80)

	// group_by=run includes a NULL/empty run_id bucket.
	runs, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByRun})
	require.NoError(t, err)
	require.Len(t, runs, 3)
	require.Equal(t, []string{"run-1", "run-2", ""}, []string{runs[0].RunID, runs[1].RunID, runs[2].RunID})
	requireUsageMetrics(t, runs[0].UsageMetrics, 190, 40, 11, 7, 7, 230, 3, 2, 1700, 566)
	requireUsageMetrics(t, runs[1].UsageMetrics, 45, 15, 3, 1, 7, 60, 3, 1, 850, 283)
	requireUsageMetrics(t, runs[2].UsageMetrics, 28, 7, 2, 0, 0, 35, 2, 0, 580, 290)

	// group_by=day uses UTC calendar days (including UTC+7 timestamp folded back).
	days, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByDay})
	require.NoError(t, err)
	require.Len(t, days, 2)
	require.Equal(t, []string{"2026-12-18", "2026-12-17"}, []string{days[0].Day, days[1].Day})
	requireUsageMetrics(t, days[0].UsageMetrics, 145, 35, 6, 3, 11, 180, 5, 2, 1950, 390)
	requireUsageMetrics(t, days[1].UsageMetrics, 118, 27, 10, 5, 3, 145, 3, 1, 1180, 393)
}

func TestUsageTotalAndFilters(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedUsageStatsFixture(t, st)

	totals, err := st.UsageTotal(ctx, UsageFilter{})
	require.NoError(t, err)
	requireUsageMetrics(t, totals.UsageMetrics, 263, 62, 16, 8, 14, 325, 8, 3, 3130, 391)

	// Every breakdown sums to the ungrouped totals.
	for _, groupBy := range []string{UsageGroupByModel, UsageGroupByProvider, UsageGroupByAgentRole, UsageGroupByRun, UsageGroupByDay} {
		buckets, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: groupBy})
		require.NoError(t, err)
		var sum UsageMetrics
		for _, b := range buckets {
			sum.InputTokens += b.InputTokens
			sum.OutputTokens += b.OutputTokens
			sum.CacheReadTokens += b.CacheReadTokens
			sum.CacheWriteTokens += b.CacheWriteTokens
			sum.ReasoningTokens += b.ReasoningTokens
			sum.TotalTokens += b.TotalTokens
			sum.Requests += b.Requests
			sum.EstimatedRequests += b.EstimatedRequests
			sum.LatencyMS += b.LatencyMS
		}
		require.Equal(t, totals.InputTokens, sum.InputTokens, groupBy)
		require.Equal(t, totals.OutputTokens, sum.OutputTokens, groupBy)
		require.Equal(t, totals.CacheReadTokens, sum.CacheReadTokens, groupBy)
		require.Equal(t, totals.CacheWriteTokens, sum.CacheWriteTokens, groupBy)
		require.Equal(t, totals.ReasoningTokens, sum.ReasoningTokens, groupBy)
		require.Equal(t, totals.TotalTokens, sum.TotalTokens, groupBy)
		require.Equal(t, totals.Requests, sum.Requests, groupBy)
		require.Equal(t, totals.EstimatedRequests, sum.EstimatedRequests, groupBy)
		require.Equal(t, totals.LatencyMS, sum.LatencyMS, groupBy)
	}

	// run_id filter and totals.
	runTotals, err := st.UsageTotal(ctx, UsageFilter{RunID: "run-1"})
	require.NoError(t, err)
	requireUsageMetrics(t, runTotals.UsageMetrics, 190, 40, 11, 7, 7, 230, 3, 2, 1700, 566)

	// Since/Until are inclusive and compared in UTC.
	t1 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	atT1, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Filter: UsageFilter{Since: &t1, Until: &t1}})
	require.NoError(t, err)
	require.Len(t, atT1, 3) // B/C/E at t1 + F at t1 UTC after +07:00 normalization
	requireUsageMetrics(t, mustBucket(t, atT1, func(b UsageBucket) string { return b.Model }, "model-a").UsageMetrics,
		70, 15, 3, 2, 4, 85, 2, 0, 900, 450)

	t0 := time.Date(2026, 12, 17, 23, 59, 59, 0, time.UTC)
	atT0, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByAgentRole, Filter: UsageFilter{Since: &t0, Until: &t0}})
	require.NoError(t, err)
	require.Len(t, atT0, 2)
	require.Equal(t, "supervisor", atT0[0].AgentRole)
	require.Equal(t, "recon", atT0[1].AgentRole)

	// Combined filters (model + provider + role + run_id + since/until).
	totals, err = st.UsageTotal(ctx, UsageFilter{
		Model: "model-b", ProviderProfileID: "p2", AgentRole: "curator", RunID: "run-2",
		Since: &t1, Until: &t1,
	})
	require.NoError(t, err)
	requireUsageMetrics(t, totals.UsageMetrics, 30, 5, 3, 1, 7, 35, 1, 1, 700, 700)

	curatorBuckets, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByRun, Filter: UsageFilter{AgentRole: "curator"}})
	require.NoError(t, err)
	require.Len(t, curatorBuckets, 1)
	require.Equal(t, "run-2", curatorBuckets[0].RunID)
	require.Equal(t, int64(35), curatorBuckets[0].TotalTokens)

	providerBuckets, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Filter: UsageFilter{ProviderProfileID: "p1"}})
	require.NoError(t, err)
	require.Len(t, providerBuckets, 1)
	require.Equal(t, "model-a", providerBuckets[0].Model)
	require.Equal(t, int64(215), providerBuckets[0].TotalTokens)

	// UsageFilter.RunID also applies to the legacy AggregateUsage query.
	agg, err := st.AggregateUsage(ctx, UsageFilter{RunID: "run-1"})
	require.NoError(t, err)
	require.Len(t, agg, 3)
	require.Equal(t, []string{"supervisor", "planner", "analyst"}, []string{agg[0].AgentRole, agg[1].AgentRole, agg[2].AgentRole})

	// Missing filters yield empty/non-nil results and zero totals.
	emptyBuckets, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Filter: UsageFilter{RunID: "missing"}})
	require.NoError(t, err)
	require.NotNil(t, emptyBuckets)
	require.Empty(t, emptyBuckets)
	zeroTotals, err := st.UsageTotal(ctx, UsageFilter{RunID: "missing"})
	require.NoError(t, err)
	require.Equal(t, int64(0), zeroTotals.TotalTokens)
	require.Equal(t, int64(0), zeroTotals.Requests)
	require.Equal(t, int64(0), zeroTotals.AvgLatencyMS)

	emptyStore := newTestStore(t)
	emptyBuckets, err = emptyStore.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByDay})
	require.NoError(t, err)
	require.NotNil(t, emptyBuckets)
	require.Empty(t, emptyBuckets)
	emptyTotals, err := emptyStore.UsageTotal(ctx, UsageFilter{})
	require.NoError(t, err)
	require.Equal(t, int64(0), emptyTotals.TotalTokens)
	require.Equal(t, int64(0), emptyTotals.Requests)
}

func mustBucket(t *testing.T, buckets []UsageBucket, keyOf func(UsageBucket) string, key string) UsageBucket {
	t.Helper()
	for _, b := range buckets {
		if keyOf(b) == key {
			return b
		}
	}
	t.Fatalf("bucket %q not found", key)
	return UsageBucket{}
}

func TestUsageBreakdownOrderingPaginationAndValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	// Equal totals must be ordered by the group key ascending.
	for i, model := range []string{"model-z", "model-a", "model-m"} {
		_, err := st.InsertUsage(ctx, domain.UsageRecord{
			AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: model,
			InputTokens: 5, OutputTokens: 5, TotalTokens: 10, CreatedAt: now.Add(time.Duration(i) * time.Second),
		})
		require.NoError(t, err)
	}
	all, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel})
	require.NoError(t, err)
	require.Equal(t, []string{"model-a", "model-m", "model-z"}, []string{all[0].Model, all[1].Model, all[2].Model})

	page, err := st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Limit: 2})
	require.NoError(t, err)
	require.Equal(t, []string{"model-a", "model-m"}, []string{page[0].Model, page[1].Model})

	page, err = st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Limit: 2, Offset: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"model-m", "model-z"}, []string{page[0].Model, page[1].Model})

	page, err = st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Offset: 10})
	require.NoError(t, err)
	require.NotNil(t, page)
	require.Empty(t, page)

	// Invalid queries return ErrInvalidUsageQuery.
	badQueries := []UsageQuery{
		{GroupBy: ""},
		{GroupBy: "bogus"},
		{GroupBy: "provider_profile_id"},
		{GroupBy: UsageGroupByModel, Limit: -1},
		{GroupBy: UsageGroupByModel, Offset: -1},
	}
	for _, q := range badQueries {
		_, err := st.UsageBreakdown(ctx, q)
		require.ErrorIs(t, err, ErrInvalidUsageQuery, fmt.Sprintf("%+v", q))
	}
	earlier := now.Add(-time.Hour)
	later := now.Add(time.Hour)
	_, err = st.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Filter: UsageFilter{Since: &later, Until: &earlier}})
	require.ErrorIs(t, err, ErrInvalidUsageQuery)
	_, err = st.UsageTotal(ctx, UsageFilter{Since: &later, Until: &earlier})
	require.ErrorIs(t, err, ErrInvalidUsageQuery)
	_, err = st.AggregateUsage(ctx, UsageFilter{Since: &later, Until: &earlier})
	require.ErrorIs(t, err, ErrInvalidUsageQuery)

	// Default limit (100) and cap (500).
	stCap := newTestStore(t)
	for i := 0; i < 505; i++ {
		_, err := stCap.InsertUsage(ctx, domain.UsageRecord{
			AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat,
			Model: fmt.Sprintf("m-%03d", i), InputTokens: 1, TotalTokens: 1, CreatedAt: now,
		})
		require.NoError(t, err)
	}
	def, err := stCap.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel})
	require.NoError(t, err)
	require.Len(t, def, 100)
	capped, err := stCap.UsageBreakdown(ctx, UsageQuery{GroupBy: UsageGroupByModel, Limit: 1000})
	require.NoError(t, err)
	require.Len(t, capped, 500)
}

func TestCountRunsByStatusAndUsageRunIDs(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	counts, err := st.CountRunsByStatus(ctx)
	require.NoError(t, err)
	require.NotNil(t, counts)
	require.Empty(t, counts)

	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-stats", Name: "Stats", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now,
	}))
	for i, status := range []domain.RunStatus{
		domain.RunQueued, domain.RunCompleted, domain.RunCompleted, domain.RunFailed, domain.RunRunning,
	} {
		require.NoError(t, st.CreateRun(ctx, domain.Run{
			ID: fmt.Sprintf("run-%d", i), EngagementID: "eng-stats", Goal: "goal", Origin: domain.OriginAPI,
			Status: status, ModelRoutingJSON: "{}", CreatedAt: now,
		}))
	}
	counts, err = st.CountRunsByStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]int64{
		"completed": 2, "failed": 1, "queued": 1, "running": 1,
	}, counts)
}
