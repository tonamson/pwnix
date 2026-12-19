package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

// startHeldWriter opens a second connection to path, takes BEGIN IMMEDIATE and
// inserts a dummy artifact row so its commit advances the WAL. The returned
// function commits the transaction; cleanup rolls it back if the test fails
// first.
func startHeldWriter(t *testing.T, path, marker string) func() {
	t.Helper()
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	require.NoError(t, err)
	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, `BEGIN IMMEDIATE`)
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, `INSERT INTO artifacts
		(id, run_id, path, media_type, size, sha256, provenance, trust, created_at)
		VALUES (?, '', ?, '', 0, '', 'test-holder', 'untrusted', '')`, marker, "/tmp/"+marker)
	require.NoError(t, err)
	committed := false
	t.Cleanup(func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
		_ = conn.Close()
		_ = db.Close()
	})
	return func() {
		_, err := conn.ExecContext(ctx, `COMMIT`)
		require.NoError(t, err)
		committed = true
	}
}

// requireBlocked asserts fn has not returned while another connection holds
// the write lock, then commits the holder and checks the eventual result.
func requireBlockedThenResult[T any](t *testing.T, done <-chan T, commit func(), check func(T)) {
	t.Helper()
	select {
	case res := <-done:
		t.Fatalf("operation returned while another connection held the write lock: %+v", res)
	case <-time.After(150 * time.Millisecond):
	}
	commit()
	select {
	case res := <-done:
		check(res)
	case <-time.After(10 * time.Second):
		t.Fatal("operation did not finish after the competing writer committed")
	}
}

func TestDeleteArtifactIfUnreferencedWaitsForHeldWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st, err := Open(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	seedKBArtifact(t, st, "art-busy")

	type result struct {
		deleted bool
		err     error
	}
	commit := startHeldWriter(t, path, "holder-artifact")
	done := make(chan result, 1)
	go func() {
		deleted, err := st.DeleteArtifactIfUnreferenced(ctx, "art-busy")
		done <- result{deleted: deleted, err: err}
	}()

	requireBlockedThenResult(t, done, commit, func(res result) {
		require.NoError(t, res.err)
		require.True(t, res.deleted)
	})
	_, err = st.GetArtifact(ctx, "art-busy")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestDeleteKBEntryWaitsForHeldWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st, err := Open(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID:     "CVE-2026-9901",
		Title:     "busy entry",
		Status:    domain.KBStatusReady,
		UpdatedAt: now,
	})
	require.NoError(t, err)

	commit := startHeldWriter(t, path, "holder-kb-entry")
	done := make(chan error, 1)
	go func() { done <- st.DeleteKBEntry(ctx, "CVE-2026-9901") }()

	requireBlockedThenResult(t, done, commit, func(err error) {
		require.NoError(t, err)
	})
	_, err = st.GetKBCVE(ctx, "CVE-2026-9901")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestDeleteKBSourceWaitsForHeldWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st, err := Open(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID:     "CVE-2026-9902",
		Title:     "busy source",
		Status:    domain.KBStatusReady,
		UpdatedAt: now,
	})
	require.NoError(t, err)
	src, err := st.UpsertKBSource(ctx, domain.KBSource{
		CVEID:     "CVE-2026-9902",
		Kind:      "writeup",
		URL:       "https://example.invalid/busy",
		Title:     "busy",
		FetchedAt: now,
	})
	require.NoError(t, err)

	commit := startHeldWriter(t, path, "holder-kb-source")
	done := make(chan error, 1)
	go func() { done <- st.DeleteKBSource(ctx, src.ID) }()

	requireBlockedThenResult(t, done, commit, func(err error) {
		require.NoError(t, err)
	})
	require.ErrorIs(t, st.DeleteKBSource(ctx, src.ID), ErrNotFound)
}
