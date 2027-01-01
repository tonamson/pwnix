package store

import (
	"context"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestNodeIdentityOverrideCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	t0 := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)

	merge := domain.NodeIdentityOverride{ID: "o-merge", EngagementID: "eng-1",
		Kind: domain.NodeIdentityOverrideMerge, NodeA: "a", NodeB: "b", At: t0.Add(time.Minute)}
	got, err := st.CreateNodeIdentityOverride(ctx, merge)
	require.NoError(t, err)
	require.Equal(t, merge, got)
	list, err := st.ListNodeIdentityOverridesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, []domain.NodeIdentityOverride{merge}, list)

	// Created second but earlier At: list orders by at, not insertion.
	split := domain.NodeIdentityOverride{ID: "o-split", EngagementID: "eng-1",
		Kind: domain.NodeIdentityOverrideSplit, NodeA: "c", At: t0}
	_, err = st.CreateNodeIdentityOverride(ctx, split)
	require.NoError(t, err)
	stamped, err := st.CreateNodeIdentityOverride(ctx, domain.NodeIdentityOverride{ID: "o-other",
		EngagementID: "eng-2", Kind: domain.NodeIdentityOverrideSplit, NodeA: "a"})
	require.NoError(t, err)
	require.False(t, stamped.At.IsZero())

	list, err = st.ListNodeIdentityOverridesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, []domain.NodeIdentityOverride{split, merge}, list)

	require.NoError(t, st.DeleteNodeIdentityOverride(ctx, "o-merge"))
	require.ErrorIs(t, st.DeleteNodeIdentityOverride(ctx, "o-merge"), ErrNotFound)
	list, err = st.ListNodeIdentityOverridesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, []domain.NodeIdentityOverride{split}, list)

	_, err = st.CreateNodeIdentityOverride(ctx, split)
	require.ErrorIs(t, err, ErrConflict)

	empty, err := st.ListNodeIdentityOverridesByEngagement(ctx, "eng-missing")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
}

func TestNodeIdentityOverrideRejectsInvalid(t *testing.T) {
	st := newTestStore(t)
	ok := domain.NodeIdentityOverride{ID: "o", EngagementID: "e", Kind: domain.NodeIdentityOverrideMerge, NodeA: "a", NodeB: "b"}
	for name, mutate := range map[string]func(*domain.NodeIdentityOverride){
		"no id":             func(o *domain.NodeIdentityOverride) { o.ID = "" },
		"no engagement":     func(o *domain.NodeIdentityOverride) { o.EngagementID = "" },
		"bad kind":          func(o *domain.NodeIdentityOverride) { o.Kind = "join" },
		"no node_a":         func(o *domain.NodeIdentityOverride) { o.NodeA = "" },
		"merge no node_b":   func(o *domain.NodeIdentityOverride) { o.NodeB = "" },
		"merge with itself": func(o *domain.NodeIdentityOverride) { o.NodeB = "a" },
		"split with node_b": func(o *domain.NodeIdentityOverride) { o.Kind = domain.NodeIdentityOverrideSplit },
	} {
		o := ok
		mutate(&o)
		_, err := st.CreateNodeIdentityOverride(context.Background(), o)
		require.Error(t, err, name)
	}
}

func TestNodeIdentityOverrideMigrationRollback(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	db := st.DB()
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 41))
	require.False(t, tableExists(t, db, "node_identity_overrides"))
	require.False(t, objectExists(t, db, "index", "idx_node_identity_overrides_engagement_at"))
	require.True(t, tableExists(t, db, "recon_coverage"))
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "node_identity_overrides"))
}
