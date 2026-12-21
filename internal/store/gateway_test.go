package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestGatewaySegmentPolicyStoreCRUDAndConstraints(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	missing, err := st.GetRTNetSegmentPolicy(ctx, "eng-a", "seg-1")
	require.ErrorIs(t, err, ErrNotFound)
	require.Nil(t, missing)

	rows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Empty(t, rows)

	p1 := domain.RTNetSegmentPolicy{
		EngagementID: "eng-a", SegmentID: "seg-1", PolicyKey: "eng-a:seg-1",
		PolicyJSON: `{"allow":[]}`, Version: 1, UpdatedAt: now,
	}
	require.NoError(t, st.UpsertRTNetSegmentPolicy(ctx, p1))
	got, err := st.GetRTNetSegmentPolicy(ctx, "eng-a", "seg-1")
	require.NoError(t, err)
	require.Equal(t, p1.PolicyKey, got.PolicyKey)
	require.Equal(t, p1.PolicyJSON, got.PolicyJSON)
	require.Equal(t, int64(1), got.Version)
	require.Equal(t, now, got.UpdatedAt)

	// Upsert updates in place (same engagement/segment) and changes version.
	p1.PolicyJSON = `{"allow":[{"cidr":"10.0.0.0/24"}]}`
	p1.Version = 4
	p1.UpdatedAt = now.Add(time.Minute)
	require.NoError(t, st.UpsertRTNetSegmentPolicy(ctx, p1))
	got, err = st.GetRTNetSegmentPolicy(ctx, "eng-a", "seg-1")
	require.NoError(t, err)
	require.Equal(t, int64(4), got.Version)
	require.Equal(t, p1.PolicyJSON, got.PolicyJSON)

	require.NoError(t, st.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{
		EngagementID: "eng-a", SegmentID: "seg-2", PolicyKey: "eng-a:seg-2",
		PolicyJSON: `{"allow":[]}`, Version: 5, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{
		EngagementID: "eng-b", SegmentID: "seg-1", PolicyKey: "eng-b:seg-1",
		PolicyJSON: `{"allow":[]}`, Version: 6, UpdatedAt: now,
	}))

	// Unique policy_key constraint rejects a colliding key.
	require.Error(t, st.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{
		EngagementID: "eng-c", SegmentID: "seg-1", PolicyKey: "eng-a:seg-1",
		PolicyJSON: `{"allow":[]}`, Version: 7, UpdatedAt: now,
	}))

	all, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, all, 3)
	byEng, err := st.ListRTNetSegmentPoliciesByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, byEng, 2)
	require.Equal(t, "seg-1", byEng[0].SegmentID)
	require.Equal(t, "seg-2", byEng[1].SegmentID)
	none, err := st.ListRTNetSegmentPoliciesByEngagement(ctx, "eng-missing")
	require.NoError(t, err)
	require.Empty(t, none)

	// Validation failures.
	require.Error(t, st.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{}))
	require.Error(t, st.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{EngagementID: "e", SegmentID: "s", PolicyKey: "e:s"}))

	require.NoError(t, st.DeleteRTNetSegmentPolicy(ctx, "eng-a", "seg-1"))
	_, err = st.GetRTNetSegmentPolicy(ctx, "eng-a", "seg-1")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteRTNetSegmentPolicy(ctx, "eng-a", "seg-1"), ErrNotFound)
}

func TestMultiSegmentGatewayStoreAndAuditCursor(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedRTNetEngagement(t, st, "eng-multi")
	require.NoError(t, st.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{
		EngagementID: "eng-multi", SegmentID: "seg-1", PolicyKey: "eng-multi:seg-1",
		PolicyJSON: `{"allow":[]}`, Version: 3, UpdatedAt: time.Now().UTC(),
	}))
	require.NoError(t, st.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{
		EngagementID: "eng-multi", SegmentID: "seg-2", PolicyKey: "eng-multi:seg-2",
		PolicyJSON: `{"allow":[]}`, Version: 4, UpdatedAt: time.Now().UTC(),
	}))
	rows, err := st.ListRTNetSegmentPoliciesByEngagement(ctx, "eng-multi")
	require.NoError(t, err)
	require.Len(t, rows, 2)
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-multi")
	require.NoError(t, err)
	require.Zero(t, cursor)
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-multi", []domain.Event{{
		Ts: time.Now().UTC(), Kind: "network_flow", ActorType: domain.EventActorSystem,
		ActorID: "rtnet", PayloadJSON: `{"engagement_id":"eng-multi","action":"allow"}`,
	}}, 5))
	cursor, err = st.GetRTNetAuditCursor(ctx, "eng-multi")
	require.NoError(t, err)
	require.Equal(t, int64(5), cursor)
}

func TestRTNetSnapshotVersionContinuityAcrossZeroRows(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v, err := st.GetRTNetSnapshotVersion(ctx)
	require.NoError(t, err)
	require.Zero(t, v)
	require.Error(t, st.AdvanceRTNetSnapshotVersion(ctx, 0, time.Now()))
	require.Error(t, st.AdvanceRTNetSnapshotVersion(ctx, -1, time.Now()))
	now := time.Date(2026, 12, 22, 1, 0, 0, 0, time.UTC)
	require.NoError(t, st.AdvanceRTNetSnapshotVersion(ctx, 5, now))
	v, err = st.GetRTNetSnapshotVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(5), v)
	// Stale lower versions never regress the persisted high-water mark.
	require.NoError(t, st.AdvanceRTNetSnapshotVersion(ctx, 3, now))
	v, err = st.GetRTNetSnapshotVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(5), v)
	// Zero segment policy rows still retain the version.
	rows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Empty(t, rows)
	require.NoError(t, st.AdvanceRTNetSnapshotVersion(ctx, 6, now))
	v, _ = st.GetRTNetSnapshotVersion(ctx)
	require.Equal(t, int64(6), v)
}
