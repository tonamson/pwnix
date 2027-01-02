package cmdrules

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

func openRuleStore(t *testing.T) (*store.Store, context.Context) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "r.db"))
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = st.Close()
		toolcatalog.SetRules(toolcatalog.SeedRules())
	})
	return st, ctx
}

func TestCommandRulesSeedOnce(t *testing.T) {
	st, ctx := openRuleStore(t)
	require.NoError(t, Seed(ctx, st))
	rules, err := List(ctx, st)
	require.NoError(t, err)
	require.Len(t, rules, len(toolcatalog.SeedRules()))
	for _, r := range rules {
		require.NoError(t, Delete(ctx, st, r.ID))
	}
	require.NoError(t, Seed(ctx, st))
	rules, err = List(ctx, st)
	require.NoError(t, err)
	require.Empty(t, rules)
}

func TestCommandRulesCRUDAndReload(t *testing.T) {
	st, ctx := openRuleStore(t)
	r, err := Create(ctx, st, toolcatalog.Rule{Kind: "command", Pattern: "nukectl", Category: "destructive", Scope: "local", Enabled: true})
	require.NoError(t, err)
	require.NotEmpty(t, r.ID)
	require.NoError(t, Reload(ctx, st))
	require.Equal(t, "destructive", toolcatalog.ClassifyCommand("nukectl"))

	r.Enabled = false
	_, err = Update(ctx, st, r)
	require.NoError(t, err)
	require.NoError(t, Reload(ctx, st))
	require.Equal(t, "remote_exec", toolcatalog.ClassifyCommand("nukectl"))

	require.NoError(t, Delete(ctx, st, r.ID))
	require.ErrorIs(t, Delete(ctx, st, r.ID), store.ErrNotFound)
	_, err = Update(ctx, st, r)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestCommandRulesReloadKeepsLastSetOnError(t *testing.T) {
	st, ctx := openRuleStore(t)
	_, err := Create(ctx, st, toolcatalog.Rule{Kind: "command", Pattern: "nukectl", Category: "destructive", Scope: "local", Enabled: true})
	require.NoError(t, err)
	require.NoError(t, Reload(ctx, st))
	require.NoError(t, st.Close())
	require.Error(t, Reload(ctx, st))
	require.Equal(t, "destructive", toolcatalog.ClassifyCommand("nukectl"))
}
