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
