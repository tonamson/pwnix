package domain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestM10TargetMode(t *testing.T) {
	require.Equal(t, domain.TargetMode("assigned_sandbox"), domain.TargetModeAssignedSandbox)
	m, err := domain.ParseTargetMode("assigned_sandbox")
	require.NoError(t, err)
	require.True(t, m.Valid())
	require.NoError(t, domain.ValidateTargetMode(m, true))
	require.Error(t, domain.ValidateTargetMode(m, false))
	for _, bad := range []string{"lab", "production", "", "bogus"} {
		_, err := domain.ParseTargetMode(bad)
		require.ErrorIs(t, err, domain.ErrUnsupportedTargetMode, bad)
	}
	require.False(t, domain.TargetMode("lab").Valid())
}
