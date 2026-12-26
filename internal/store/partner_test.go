package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestM11TorSettingsMigrationAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "m11.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	for _, table := range []string{"tor_settings", "tor_profiles", "partner_engagements", "partner_targets", "partner_operations", "anonymity_proofs", "partner_flags", "partner_source_transfers", "partner_source_findings"} {
		require.True(t, tableExists(t, st.DB(), table), table)
	}
	got, err := st.GetTorSettings(ctx)
	require.NoError(t, err)
	require.False(t, got.Enabled)
	require.Equal(t, 9050, got.SocksPort)

	got.Enabled = true
	got.ControlPasswordEncrypted = []byte{1, 2, 3}
	got.UpdatedBy = "operator"
	got.UpdatedAt = time.Now().UTC()
	require.NoError(t, st.UpsertTorSettings(ctx, got))
	round, err := st.GetTorSettings(ctx)
	require.NoError(t, err)
	require.True(t, round.Enabled)
	require.Equal(t, []byte{1, 2, 3}, round.ControlPasswordEncrypted)

	// Domain validation rejects missing sealed control password and invalid salt length.
	bad := got
	bad.ControlPasswordEncrypted = nil
	require.Error(t, bad.Validate())
	_, err = st.DB().ExecContext(ctx, `INSERT INTO partner_engagements (engagement_id, partner_name, target_kind, flag_fingerprint_salt, created_at, updated_at) VALUES ('e','p','honeypot',X'00',?,?)`, formatTime(time.Now().UTC()), formatTime(time.Now().UTC()))
	require.Error(t, err, "salt must be exactly 32 bytes")
	_ = domain.TargetKindHoneypot
}
