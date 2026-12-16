package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenMigratesAndEnablesWAL(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })

	var mode string
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode))
	require.Equal(t, "wal", mode)

	for _, table := range []string{"provider_profiles", "usage_records", "jobs"} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		require.NoError(t, err, "table %s", table)
	}
}

func TestOpenIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st1, err := Open(ctx, path)
	require.NoError(t, err)
	require.NoError(t, st1.Close())
	st2, err := Open(ctx, path)
	require.NoError(t, err)
	require.NoError(t, st2.Close())
}

func TestFTS5Available(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })

	_, err = st.DB().ExecContext(ctx, `CREATE VIRTUAL TABLE docs_fts USING fts5(content)`)
	require.NoError(t, err, "sqlite build should include FTS5")
	_, err = st.DB().ExecContext(ctx, `INSERT INTO docs_fts(content) VALUES (?)`, "hello sqlite fts5")
	require.NoError(t, err)

	var content string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT content FROM docs_fts WHERE docs_fts MATCH ?`, "sqlite").Scan(&content))
	require.Equal(t, "hello sqlite fts5", content)
}
