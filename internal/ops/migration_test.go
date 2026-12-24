package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
)

func TestMigrationPlanNoUnknownWhenSchemaMatches(t *testing.T) {
	st := newStoreAtLatest(t)
	plan, err := PlanMigrations(context.Background(), st.DB())
	if err != nil {
		t.Fatal(err)
	}
	if plan.Unknown || len(plan.Pending) != 0 {
		t.Fatalf("plan=%+v", plan)
	}
	require.Equal(t, latestVersion(), plan.Current)
	require.Equal(t, latestVersion(), plan.Target)
	raw, err := json.Marshal(plan)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"pending":[]`)
}

func TestPlanMigrationsOlderSchemaReadOnly(t *testing.T) {
	st := newStoreAtLatest(t)
	_, err := st.DB().Exec(`DELETE FROM goose_db_version WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`)
	require.NoError(t, err)
	plan, err := PlanMigrations(context.Background(), st.DB())
	require.NoError(t, err)
	require.False(t, plan.Unknown)
	require.Equal(t, latestVersion()-1, plan.Current)
	require.Equal(t, latestVersion(), plan.Target)
	require.Equal(t, []int64{latestVersion()}, plan.Pending)
	// PlanMigrations must be read-only and never apply the pending migration.
	var got int64
	require.NoError(t, st.DB().QueryRow(`SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&got))
	require.Equal(t, latestVersion()-1, got)
}

func TestPlanMigrationsNewerSchemaUnknown(t *testing.T) {
	st := newStoreAtLatest(t)
	setGooseVersion(t, st, latestVersion()+1)
	plan, err := PlanMigrations(context.Background(), st.DB())
	require.NoError(t, err)
	require.True(t, plan.Unknown)
	require.Equal(t, latestVersion()+1, plan.Current)
	require.Equal(t, latestVersion(), plan.Target)
	require.Empty(t, plan.Pending)
	// Still read-only after classifying a newer schema.
	var got int64
	require.NoError(t, st.DB().QueryRow(`SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&got))
	require.Equal(t, latestVersion()+1, got)
}

func TestPlanMigrationsMissingOrCorruptGooseTableUnknown(t *testing.T) {
	t.Run("missing_table", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "raw.db")
		db, err := sql.Open("sqlite", "file:"+path)
		require.NoError(t, err)
		defer db.Close()
		_, err = db.Exec(`CREATE TABLE unrelated (id INTEGER)`)
		require.NoError(t, err)
		plan, err := PlanMigrations(context.Background(), db)
		require.NoError(t, err)
		require.True(t, plan.Unknown)
		require.Equal(t, latestVersion(), plan.Target)
		require.Empty(t, plan.Pending)
	})

	t.Run("nil_db", func(t *testing.T) {
		plan, err := PlanMigrations(context.Background(), nil)
		require.Error(t, err)
		require.True(t, plan.Unknown)
		require.NotContains(t, err.Error(), "SELECT")
	})

	t.Run("canceled", func(t *testing.T) {
		st := newStoreAtLatest(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		plan, err := PlanMigrations(ctx, st.DB())
		require.Error(t, err)
		require.True(t, plan.Unknown)
	})
}

func TestPlanMigrationsGapBelowCurrentUnknown(t *testing.T) {
	st := newStoreAtLatest(t)
	// Remove a lower applied version while the max remains latest: fail closed.
	_, err := st.DB().Exec(`DELETE FROM goose_db_version WHERE version_id=18`)
	require.NoError(t, err)
	plan, err := PlanMigrations(context.Background(), st.DB())
	require.NoError(t, err)
	require.True(t, plan.Unknown)
}

func TestOpenReadOnlyDBDoesNotMigrate(t *testing.T) {
	st := newStoreAtLatest(t)
	fx := fixtureForStore(t, st)
	_, err := st.DB().Exec(`DELETE FROM goose_db_version WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`)
	require.NoError(t, err)
	require.NoError(t, st.Close())

	db, err := OpenReadOnlyDB(context.Background(), fx.dbPath)
	require.NoError(t, err)
	defer db.Close()
	plan, err := PlanMigrations(context.Background(), db)
	require.NoError(t, err)
	require.False(t, plan.Unknown)
	require.Equal(t, latestVersion()-1, plan.Current)
	require.Equal(t, []int64{latestVersion()}, plan.Pending)

	// Re-open read-only and confirm the schema version was not mutated.
	info, err := os.Lstat(fx.dbPath)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	db2, err := OpenReadOnlyDB(context.Background(), fx.dbPath)
	require.NoError(t, err)
	defer db2.Close()
	var version int64
	require.NoError(t, db2.QueryRow(`SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&version))
	require.Equal(t, latestVersion()-1, version)

	// Symlinked DB paths are rejected fail-closed without echoing the path.
	link := filepath.Join(fx.dataDir, "link.db")
	require.NoError(t, os.Symlink(fx.dbPath, link))
	_, err = OpenReadOnlyDB(context.Background(), link)
	require.Error(t, err)
	require.NotContains(t, err.Error(), link)
	_ = store.ExpectedSchemaVersion()
}
