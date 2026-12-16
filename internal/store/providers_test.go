package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestProviderProfileCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	p := domain.ProviderProfile{
		ID: "p1", Name: "claude-main", Protocol: domain.ProtocolAnthropicMessages,
		BaseURL: "https://api.anthropic.com/v1", APIKeyEncrypted: []byte{1, 2, 3},
		AuthStyle: domain.AuthXAPIKey, ExtraHeadersEncrypted: []byte{4, 5},
		DefaultModel: "claude-sonnet-4", Models: []string{"claude-sonnet-4"}, Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateProviderProfile(ctx, p))
	got, err := st.GetProviderProfile(ctx, "p1")
	require.NoError(t, err)
	require.Equal(t, p.Name, got.Name)
	require.Equal(t, p.Protocol, got.Protocol)
	require.Equal(t, p.APIKeyEncrypted, got.APIKeyEncrypted)
	require.Equal(t, p.Models, got.Models)

	p.Name = "renamed"
	p.UpdatedAt = now.Add(time.Hour)
	require.NoError(t, st.UpdateProviderProfile(ctx, p))
	list, err := st.ListProviderProfiles(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "renamed", list[0].Name)

	require.NoError(t, st.DeleteProviderProfile(ctx, "p1"))
	_, err = st.GetProviderProfile(ctx, "p1")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteProviderProfile(ctx, "p1"), ErrNotFound)
}
