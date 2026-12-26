package mobile_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestM10NoLabInfrastructure(t *testing.T) {
	for _, bad := range []string{"lab", "production", "unknown"} {
		_, err := domain.ParseTargetMode(bad)
		require.ErrorIs(t, err, domain.ErrUnsupportedTargetMode, bad)
	}
}

func TestM10AssignedSmoke(t *testing.T) {
	if os.Getenv("PWNIX_ASSIGNED_MOBILE_LIVE") != "1" {
		t.Skip("truthful skip: PWNIX_ASSIGNED_MOBILE_LIVE not set; no operator-assigned mobile device configured")
	}
	t.Fatal("assigned mobile live smoke requires an operator-assigned device; present-but-unverified env must fail closed")
}
