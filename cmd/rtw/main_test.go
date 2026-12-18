package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/intel"
	"rtresearch/internal/kb"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func TestBuildCuratorPipelineWiresDependencies(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x51}, 32))
	require.NoError(t, err)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	intelClient := &intel.Client{}
	intelSvc := intel.NewService(st, sealer, intelClient, nil)
	agentSet := agents.NewSet(nil)
	kbSvc := kb.NewService(st, artStore, nil)

	p := buildCuratorPipeline(st, sealer, artStore, intelSvc, intelClient, agentSet, kbSvc)
	require.NotNil(t, p)
	require.Same(t, st, p.Store)
	require.Same(t, sealer, p.Sealer)
	require.Same(t, artStore, p.Artifacts)
	require.Same(t, intelSvc, p.Intel)
	require.Same(t, intelClient, p.HTTP)
	require.Same(t, agentSet, p.Agents)
	require.Same(t, kbSvc, p.KB)
	require.Nil(t, p.ResolveCall, "production uses default store/profile/sealer resolution")
	require.Nil(t, p.Settings, "production loads curator settings from the store")
}

func TestGenerateAdminToken(t *testing.T) {
	token, err := generateAdminToken()
	require.NoError(t, err)
	require.Len(t, token, adminTokenBytes*2)
	for _, r := range token {
		require.Contains(t, "0123456789abcdef", string(r))
	}

	other, err := generateAdminToken()
	require.NoError(t, err)
	require.NotEqual(t, token, other)
}

func TestProxySecretStoreStablePerEngagement(t *testing.T) {
	store := &proxySecretStore{}
	first := store.get("eng-1")
	require.Len(t, first, proxySecretBytes*2)
	for _, r := range first {
		require.Contains(t, "0123456789abcdef", string(r))
	}
	require.Equal(t, first, store.get("eng-1"))
	other := store.get("eng-2")
	require.Len(t, other, proxySecretBytes*2)
	require.NotEqual(t, first, other)
}
