package partner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestRetentionPurgeExpiredFlags(t *testing.T) {
	env := newPartnerEnv(t)
	req := validConfigure(env)
	req.RetentionDays = 1
	_, err := env.svc.Configure(env.ctx, req)
	require.NoError(t, err)
	op := domain.PartnerOperation{ID: "op-ret", EngagementID: env.engID, Kind: "collection", Plane: "tor", Status: "running", CreatedAt: env.now, UpdatedAt: env.now}
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))

	dir := t.TempDir()
	vault := &EvidenceVault{Sealer: env.sealer, Dir: dir, Now: func() time.Time { return env.now }}
	ev, err := vault.Put(env.ctx, env.engID, "flag", []byte("flag{OLD}"))
	require.NoError(t, err)
	oldTime := env.now.Add(-72 * time.Hour)
	require.NoError(t, env.st.CreatePartnerFlag(env.ctx, domain.FlagRecord{
		ID: "flag-old", EngagementID: env.engID, OperationID: op.ID, Label: "old", Filename: "old.txt", Format: "ctf_flag",
		SHA256: strings.Repeat("a", 64), RawValue: "flag{OLD}", RawEncoding: "utf8",
		StorageRef: ev.ID, SizeBytes: 9, Captured: true, CreatedAt: oldTime,
	}))
	freshTime := env.now
	ev2, err := vault.Put(env.ctx, env.engID, "flag", []byte("flag{NEW}"))
	require.NoError(t, err)
	require.NoError(t, env.st.CreatePartnerFlag(env.ctx, domain.FlagRecord{
		ID: "flag-new", EngagementID: env.engID, OperationID: op.ID, Label: "new", Filename: "new.txt", Format: "ctf_flag",
		SHA256: strings.Repeat("b", 64), RawValue: "flag{NEW}", RawEncoding: "utf8",
		StorageRef: ev2.ID, SizeBytes: 9, Captured: true, CreatedAt: freshTime,
	}))

	ret := &RetentionService{Store: env.st, Evidence: vault, Now: func() time.Time { return env.now }}
	res, err := ret.PurgeExpired(env.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, res.FlagsPurged)
	require.Equal(t, 1, res.EvidenceDeleted)
	require.Equal(t, int64(9), res.BytesDeleted)
	_, statErr := os.Stat(filepath.Join(dir, ev.ID+".sealed"))
	require.True(t, os.IsNotExist(statErr))
	// Fresh flag and evidence remain.
	_, statErr = os.Stat(filepath.Join(dir, ev2.ID+".sealed"))
	require.NoError(t, statErr)
	rows, err := env.st.ListPartnerFlagsByOperation(env.ctx, op.ID)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "flag-new", rows[0].ID)
	exemptions, err := env.st.ListPartnerFlagExemptions(env.ctx)
	require.NoError(t, err)
	require.Len(t, exemptions, 1)
	require.Equal(t, "flag-new", exemptions[0].FlagID)
	_ = context.Background
}
