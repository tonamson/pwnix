package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func TestBuildAPIDepsWiresReadinessConfig(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)

	deps := buildTestAPIDeps(t, cfg, st, sealer, "readiness-wiring-token")
	require.NotNil(t, deps.Readiness)
	require.Equal(t, dir, deps.Readiness.DataDir)
	require.Equal(t, filepath.Join(dir, "rt.db"), deps.Readiness.DBPath)
	require.Equal(t, filepath.Join(dir, "master.key"), deps.Readiness.MasterKeyPath)
}
