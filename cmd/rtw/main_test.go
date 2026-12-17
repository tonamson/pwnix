package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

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
