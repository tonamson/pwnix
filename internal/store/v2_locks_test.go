package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func lockRow(t *testing.T, st *Store, key string) (runID, nodeID, expires, updated string) {
	t.Helper()
	err := st.DB().QueryRowContext(context.Background(),
		`SELECT run_id, node_id, lease_expires_at, updated_at FROM node_resource_locks WHERE resource_key=?`, key).
		Scan(&runID, &nodeID, &expires, &updated)
	require.NoError(t, err)
	return runID, nodeID, expires, updated
}

func lockExists(t *testing.T, st *Store, key string) bool {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM node_resource_locks WHERE resource_key=?`, key).Scan(&n))
	return n > 0
}

func TestResourceLocks(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	t0 := time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC)

	t.Run("validation and empty keys", func(t *testing.T) {
		ok, conflicts, err := st.AcquireResourceLocks(ctx, []string{"asset:1"}, "run-1", "node-1", 0, t0)
		require.Error(t, err)
		require.False(t, ok)
		require.Nil(t, conflicts)
		_, _, err = st.AcquireResourceLocks(ctx, []string{"asset:1"}, "run-1", "node-1", -time.Second, t0)
		require.Error(t, err)
		_, _, err = st.AcquireResourceLocks(ctx, []string{"asset:1"}, "run-1", "node-1", time.Minute, time.Time{})
		require.Error(t, err)
		_, _, err = st.AcquireResourceLocks(ctx, []string{"asset:1"}, "", "node-1", time.Minute, t0)
		require.Error(t, err)
		_, _, err = st.AcquireResourceLocks(ctx, []string{"asset:1"}, "run-1", "", time.Minute, t0)
		require.Error(t, err)
		_, _, err = st.AcquireResourceLocks(ctx, []string{""}, "run-1", "node-1", time.Minute, t0)
		require.Error(t, err)
		_, _, err = st.AcquireResourceLocks(ctx, []string{"   "}, "run-1", "node-1", time.Minute, t0)
		require.Error(t, err)
		_, _, err = st.AcquireResourceLocks(ctx, []string{"bad\x00key"}, "run-1", "node-1", time.Minute, t0)
		require.Error(t, err)
		_, _, err = st.AcquireResourceLocks(ctx, []string{string(make([]byte, 513))}, "run-1", "node-1", time.Minute, t0)
		require.Error(t, err)

		require.Error(t, st.RenewResourceLocks(ctx, []string{"asset:1"}, "node-1", 0, t0))
		require.Error(t, st.RenewResourceLocks(ctx, []string{"asset:1"}, "node-1", time.Minute, time.Time{}))
		require.Error(t, st.RenewResourceLocks(ctx, []string{"asset:1"}, "", time.Minute, t0))
		require.Error(t, st.RenewResourceLocks(ctx, []string{""}, "node-1", time.Minute, t0))
		require.Error(t, st.ReleaseResourceLocks(ctx, []string{"asset:1"}, ""))
		require.Error(t, st.ReleaseResourceLocks(ctx, []string{""}, "node-1"))

		ok, conflicts, err = st.AcquireResourceLocks(ctx, nil, "run-1", "node-1", time.Minute, t0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Empty(t, conflicts)
		require.NoError(t, st.RenewResourceLocks(ctx, nil, "node-1", time.Minute, t0))
		require.NoError(t, st.ReleaseResourceLocks(ctx, nil, "node-1"))
	})

	t.Run("acquire conflict atomic rollback and expired cleanup", func(t *testing.T) {
		_, err := st.DB().ExecContext(ctx, `DELETE FROM node_resource_locks`)
		require.NoError(t, err)
		// Seed an already-expired lock to verify conflict rollback also rolls
		// back expired-key cleanup.
		expiredKey := "asset:expired"
		_, err = st.DB().ExecContext(ctx, `INSERT INTO node_resource_locks (resource_key, run_id, node_id, lease_expires_at, updated_at) VALUES (?,?,?,?,?)`,
			expiredKey, "old-run", "old-node", formatTime(t0.Add(-time.Second)), formatTime(t0.Add(-time.Hour)))
		require.NoError(t, err)

		ok, conflicts, err := st.AcquireResourceLocks(ctx, []string{"asset:2", "asset:1", "asset:2"}, "run-1", "node-a", 10*time.Second, t0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Empty(t, conflicts)
		require.False(t, lockExists(t, st, expiredKey), "expired cleanup should remove old key")
		runID, nodeID, expires, updated := lockRow(t, st, "asset:1")
		require.Equal(t, "run-1", runID)
		require.Equal(t, "node-a", nodeID)
		require.Equal(t, formatTime(t0.Add(10*time.Second)), expires)
		require.Equal(t, formatTime(t0), updated)

		// Another owner conflicts with sorted conflict keys and changes nothing.
		ok, conflicts, err = st.AcquireResourceLocks(ctx, []string{"asset:2", "asset:1"}, "run-2", "node-b", time.Minute, t0.Add(time.Second))
		require.NoError(t, err)
		require.False(t, ok)
		require.Equal(t, []string{"asset:1", "asset:2"}, conflicts)
		runID, nodeID, expires, updated = lockRow(t, st, "asset:1")
		require.Equal(t, []string{"run-1", "node-a", formatTime(t0.Add(10 * time.Second)), formatTime(t0)},
			[]string{runID, nodeID, expires, updated})

		// Partial conflict leaves free keys unacquired and expired cleanup rolled back.
		_, err = st.DB().ExecContext(ctx, `INSERT INTO node_resource_locks (resource_key, run_id, node_id, lease_expires_at, updated_at) VALUES (?,?,?,?,?)`,
			expiredKey, "old-run", "old-node", formatTime(t0.Add(-time.Second)), formatTime(t0))
		require.NoError(t, err)
		ok, conflicts, err = st.AcquireResourceLocks(ctx, []string{"asset:1", "asset:new", expiredKey}, "run-2", "node-b", time.Minute, t0.Add(time.Second))
		require.NoError(t, err)
		require.False(t, ok)
		require.Equal(t, []string{"asset:1"}, conflicts)
		require.False(t, lockExists(t, st, "asset:new"), "partial conflict must not acquire any key")
		require.True(t, lockExists(t, st, expiredKey), "partial conflict rolls back expired cleanup")
		require.True(t, lockExists(t, st, "asset:1"))
		require.True(t, lockExists(t, st, "asset:2"), "existing live keys stay untouched")

		// At the exact expiry boundary the lock is expired and can be reacquired.
		_, err = st.DB().ExecContext(ctx, `DELETE FROM node_resource_locks WHERE resource_key=?`, expiredKey)
		require.NoError(t, err)
		ok, conflicts, err = st.AcquireResourceLocks(ctx, []string{"asset:1", "asset:2"}, "run-3", "node-c", 5*time.Second, t0.Add(10*time.Second))
		require.NoError(t, err)
		require.True(t, ok)
		require.Empty(t, conflicts)
		runID, nodeID, expires, _ = lockRow(t, st, "asset:1")
		require.Equal(t, "run-3", runID)
		require.Equal(t, "node-c", nodeID)
		require.Equal(t, formatTime(t0.Add(15*time.Second)), expires)

		// Still live just before expiry conflicts.
		ok, conflicts, err = st.AcquireResourceLocks(ctx, []string{"asset:1"}, "run-4", "node-d", time.Second, t0.Add(15*time.Second).Add(-time.Nanosecond))
		require.NoError(t, err)
		require.False(t, ok)
		require.Equal(t, []string{"asset:1"}, conflicts)
	})

	t.Run("renew ownership expiry and atomicity", func(t *testing.T) {
		_, err := st.DB().ExecContext(ctx, `DELETE FROM node_resource_locks`)
		require.NoError(t, err)
		ok, _, err := st.AcquireResourceLocks(ctx, []string{"k1", "k2"}, "run-r", "node-owner", 10*time.Second, t0)
		require.NoError(t, err)
		require.True(t, ok)
		_, _, exp1, upd1 := lockRow(t, st, "k1")
		_, _, exp2, upd2 := lockRow(t, st, "k2")
		require.Equal(t, formatTime(t0.Add(10*time.Second)), exp1)
		require.Equal(t, exp1, exp2)
		require.Equal(t, formatTime(t0), upd1)
		require.Equal(t, upd1, upd2)

		// Wrong owner fails and changes nothing.
		err = st.RenewResourceLocks(ctx, []string{"k1", "k2"}, "node-other", 30*time.Second, t0.Add(2*time.Second))
		require.ErrorIs(t, err, ErrResourceLockLost)
		_, _, exp1, upd1 = lockRow(t, st, "k1")
		require.Equal(t, formatTime(t0.Add(10*time.Second)), exp1)
		require.Equal(t, formatTime(t0), upd1)

		// Missing key causes whole renewal to roll back (no partial update).
		err = st.RenewResourceLocks(ctx, []string{"k1", "missing"}, "node-owner", 30*time.Second, t0.Add(2*time.Second))
		require.ErrorIs(t, err, ErrResourceLockLost)
		_, _, exp1, upd1 = lockRow(t, st, "k1")
		require.Equal(t, formatTime(t0.Add(10*time.Second)), exp1)
		require.Equal(t, formatTime(t0), upd1)

		// Correct owner renews all keys.
		err = st.RenewResourceLocks(ctx, []string{"k1", "k2"}, "node-owner", 20*time.Second, t0.Add(5*time.Second))
		require.NoError(t, err)
		_, _, exp1, upd1 = lockRow(t, st, "k1")
		_, _, exp2, upd2 = lockRow(t, st, "k2")
		require.Equal(t, formatTime(t0.Add(25*time.Second)), exp1)
		require.Equal(t, exp1, exp2)
		require.Equal(t, formatTime(t0.Add(5*time.Second)), upd1)
		require.Equal(t, upd1, upd2)

		// Renewal at the exact expiry instant fails (lock already expired).
		err = st.RenewResourceLocks(ctx, []string{"k1", "k2"}, "node-owner", 20*time.Second, t0.Add(25*time.Second))
		require.ErrorIs(t, err, ErrResourceLockLost)
		_, _, exp1, _ = lockRow(t, st, "k1")
		require.Equal(t, formatTime(t0.Add(25*time.Second)), exp1)

		// Renew missing key with no live lock fails.
		err = st.RenewResourceLocks(ctx, []string{"never-acquired"}, "node-owner", time.Second, t0)
		require.ErrorIs(t, err, ErrResourceLockLost)
	})

	t.Run("release owner scoped and idempotent", func(t *testing.T) {
		_, err := st.DB().ExecContext(ctx, `DELETE FROM node_resource_locks`)
		require.NoError(t, err)
		ok, _, err := st.AcquireResourceLocks(ctx, []string{"r1", "r2"}, "run-rel", "node-owner", time.Minute, t0)
		require.NoError(t, err)
		require.True(t, ok)

		// Wrong owner leaves all keys untouched and returns nil.
		require.NoError(t, st.ReleaseResourceLocks(ctx, []string{"r1", "r2"}, "node-intruder"))
		require.True(t, lockExists(t, st, "r1"))
		require.True(t, lockExists(t, st, "r2"))

		// Missing keys are ignored; owned keys deleted.
		require.NoError(t, st.ReleaseResourceLocks(ctx, []string{"r1", "missing"}, "node-owner"))
		require.False(t, lockExists(t, st, "r1"))
		require.True(t, lockExists(t, st, "r2"), "unmentioned key remains held")

		// Idempotent second release and full cleanup.
		require.NoError(t, st.ReleaseResourceLocks(ctx, []string{"r1"}, "node-owner"))
		require.NoError(t, st.ReleaseResourceLocks(ctx, []string{"r2"}, "node-owner"))
		require.False(t, lockExists(t, st, "r2"))
		require.NoError(t, st.ReleaseResourceLocks(ctx, []string{"r2"}, "node-owner"))
	})

	t.Run("parameterized keys do not inject SQL", func(t *testing.T) {
		_, err := st.DB().ExecContext(ctx, `DELETE FROM node_resource_locks`)
		require.NoError(t, err)
		key := `asset:1'); DROP TABLE node_resource_locks;--`
		ok, conflicts, err := st.AcquireResourceLocks(ctx, []string{key}, "run-inj", "node-inj", time.Minute, t0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Empty(t, conflicts)
		require.True(t, lockExists(t, st, key))
		require.NoError(t, st.RenewResourceLocks(ctx, []string{key}, "node-inj", time.Minute, t0.Add(time.Second)))
		require.NoError(t, st.ReleaseResourceLocks(ctx, []string{key}, "node-inj"))
		require.False(t, lockExists(t, st, key))
		require.True(t, tableExists(t, st.DB(), "node_resource_locks"))
	})

	t.Run("concurrent acquire grants exactly one", func(t *testing.T) {
		_, err := st.DB().ExecContext(ctx, `DELETE FROM node_resource_locks`)
		require.NoError(t, err)
		const workers = 4
		start := make(chan struct{})
		results := make(chan struct {
			worker    int
			ok        bool
			conflicts []string
			err       error
		}, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				ok, conflicts, err := st.AcquireResourceLocks(ctx, []string{"shared:asset"}, fmt.Sprintf("run-%d", i), fmt.Sprintf("node-%d", i), time.Minute, t0)
				results <- struct {
					worker    int
					ok        bool
					conflicts []string
					err       error
				}{i, ok, conflicts, err}
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)
		winners := 0
		winner := -1
		for r := range results {
			require.NoError(t, r.err)
			if r.ok {
				winners++
				winner = r.worker
				require.Empty(t, r.conflicts)
			} else {
				require.Equal(t, []string{"shared:asset"}, r.conflicts)
			}
		}
		require.Equal(t, 1, winners, "exactly one concurrent acquirer must win")
		runID, nodeID, _, _ := lockRow(t, st, "shared:asset")
		require.Equal(t, fmt.Sprintf("run-%d", winner), runID)
		require.Equal(t, fmt.Sprintf("node-%d", winner), nodeID)
		require.NoError(t, st.ReleaseResourceLocks(ctx, []string{"shared:asset"}, nodeID))
		ok, conflicts, err := st.AcquireResourceLocks(ctx, []string{"shared:asset"}, "run-after", "node-after", time.Minute, t0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Empty(t, conflicts)
	})
}

func TestResourceLocksMigrationUpgradeDownReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 15))
	require.False(t, tableExists(t, db, "node_resource_locks"))

	ts := formatTime(time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-locks', 'Locks', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Upgrade applies only the new resource locks migration.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "node_resource_locks"))
	cols := tableColumns(t, db, "node_resource_locks")
	require.Equal(t, map[string]bool{
		"resource_key": true, "run_id": true, "node_id": true,
		"lease_expires_at": true, "updated_at": true,
	}, cols)

	// Existing engagement data survives and lock table is usable.
	var name string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-locks'`).Scan(&name))
	require.Equal(t, "Locks", name)
	_, err = db.ExecContext(ctx, `INSERT INTO node_resource_locks (resource_key, run_id, node_id, lease_expires_at, updated_at) VALUES ('k', 'run-1', 'node-1', ?, ?)`, ts, ts)
	require.NoError(t, err)
	// Primary key duplicate and NOT NULL constraints.
	_, err = db.ExecContext(ctx, `INSERT INTO node_resource_locks (resource_key, run_id, node_id, lease_expires_at, updated_at) VALUES ('k', 'run-2', 'node-2', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO node_resource_locks (resource_key, run_id, node_id, lease_expires_at, updated_at) VALUES ('k2', NULL, 'node-2', ?, ?)`, ts, ts)
	require.Error(t, err)

	// Down reverts only this migration and drops the table; pre-existing data stays.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 15))
	require.False(t, tableExists(t, db, "node_resource_locks"))
	require.True(t, tableExists(t, db, "attack_steps"))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-locks'`).Scan(&name))
	require.Equal(t, "Locks", name)

	// Re-up restores empty table and works.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "node_resource_locks"))
	var count int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_resource_locks`).Scan(&count))
	require.Equal(t, 0, count)
	_, err = db.ExecContext(ctx, `INSERT INTO node_resource_locks (resource_key, run_id, node_id, lease_expires_at, updated_at) VALUES ('k3', 'run-3', 'node-3', ?, ?)`, ts, ts)
	require.NoError(t, err)
}
