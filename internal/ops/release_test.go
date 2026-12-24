package ops_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/ops"
)

func TestReleaseFailsOnExpiredAllowlist(t *testing.T) {
	rep, err := ops.CheckRelease(context.Background(), ops.ReleaseCheckOptions{
		Version: "v1", Commit: "abc",
		AllowMissingScan: true,
		Allowlist: []ops.AllowlistEntry{{
			ID: "CVE-X", Owner: "o", Reason: "r",
			ExpiresAt: time.Now().Add(-time.Hour),
		}},
	})
	require.NoError(t, err)
	require.False(t, rep.OK, "expired allowlist waiver must fail the release")
}

func TestReleasePassesWithValidWaiverAndScanAccepted(t *testing.T) {
	rep, err := ops.CheckRelease(context.Background(), ops.ReleaseCheckOptions{
		Version: "v1", Commit: "abc",
		AllowMissingScan: true,
		Allowlist: []ops.AllowlistEntry{{
			ID: "CVE-Y", Owner: "sec", Reason: "false positive",
			ExpiresAt: time.Now().Add(72 * time.Hour),
		}},
	})
	require.NoError(t, err)
	require.True(t, rep.OK, "valid non-expired waiver with scan accepted must pass")
}

func TestReleaseFailsOnMissingVersion(t *testing.T) {
	rep, err := ops.CheckRelease(context.Background(), ops.ReleaseCheckOptions{
		Commit: "abc", AllowMissingScan: true,
	})
	require.NoError(t, err)
	require.False(t, rep.OK, "missing version must fail the release")
}
