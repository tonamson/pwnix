package store

import (
	"context"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestMigrationSequenceRejectsGap(t *testing.T) {
	files := fstest.MapFS{}
	for i := 1; i <= 17; i++ {
		files[fmt.Sprintf("migrations/%05d_migration.sql", i)] = &fstest.MapFile{}
	}
	files["migrations/00019_global_assistant.sql"] = &fstest.MapFile{}
	err := validateMigrationSequence(files, "migrations")
	require.Error(t, err)
	require.Contains(t, err.Error(), "gap")
}

func TestMigrationSequenceAcceptsContiguousMigrations(t *testing.T) {
	files := fstest.MapFS{}
	for i := 1; i <= 19; i++ {
		files[fmt.Sprintf("migrations/%05d_migration.sql", i)] = &fstest.MapFile{}
	}
	require.NoError(t, validateMigrationSequence(files, "migrations"))
	require.NoError(t, validateMigrationSequence(migrationsFS, "migrations"))

	duplicate := fstest.MapFS{
		"migrations/00001_a.sql": &fstest.MapFile{},
		"migrations/00001_b.sql": &fstest.MapFile{},
	}
	require.Error(t, validateMigrationSequence(duplicate, "migrations"))
}

func TestOpenRejects19Without18(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	_, err := db.ExecContext(ctx, `CREATE TABLE goose_db_version (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		version_id INTEGER NOT NULL,
		is_applied INTEGER NOT NULL,
		tstamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`)
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES (19, 1)`)
	require.NoError(t, err)
	err = verifyRequiredMigrationPredecessor(ctx, db, 19, 18)
	require.Error(t, err)
	require.Contains(t, err.Error(), "without required predecessor")

	_, err = db.ExecContext(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES (18, 1)`)
	require.NoError(t, err)
	require.NoError(t, verifyRequiredMigrationPredecessor(ctx, db, 19, 18))

	_, err = db.ExecContext(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES (17, 1)`)
	require.NoError(t, err)
	require.NoError(t, verifyRequiredMigrationPredecessor(ctx, db, 18, 17))
}
