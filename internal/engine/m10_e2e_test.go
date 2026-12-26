package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestM10E2ENegativesNoLabMode(t *testing.T) {
	for _, mode := range []string{"lab", "production", ""} {
		m, err := domain.ParseTargetMode(mode)
		require.ErrorIs(t, err, domain.ErrUnsupportedTargetMode, mode)
		require.False(t, m.Valid())
	}
	m, err := domain.ParseTargetMode("assigned_sandbox")
	require.NoError(t, err)
	require.True(t, m.Valid())
	// M10 operator-only routes remain declared and not exposed as agent tools.
	for _, s := range OperatorOnlyMatrix() {
		require.NotContains(t, s.Path, "/platform-credentials")
		require.NotContains(t, s.Path, "/k8s/credentials")
	}
}
