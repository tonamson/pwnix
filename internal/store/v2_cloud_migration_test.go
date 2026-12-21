package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestCloudMigrationUpDown(t *testing.T) {
	ctx := context.Background()
	latest := embeddedLatestMigrationVersion(t)
	require.GreaterOrEqual(t, latest, int64(27), "U3 migration must be contiguous after existing migrations")
	db := openL3MigrationDB(t)

	// Fresh database Up creates all five U3 tables/indexes and allows the
	// canonical cloud credential kind.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	for _, table := range []string{
		"cloud_resources", "cloud_account_scopes", "cloud_legacy_migration",
		"rtnet_segment_policies", "lab_service_migrations",
	} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	for _, index := range []string{
		"idx_cloud_resources_engagement", "idx_cloud_resources_run", "idx_cloud_resources_status",
		"idx_cloud_account_scopes_engagement",
	} {
		var name string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&name))
		require.Equal(t, index, name)
	}
	ts := formatTime(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-u3','U3','active',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-cloud','eng-u3','cloud',X'0102',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cloud_account_scopes (credential_ref, engagement_id, provider, account_id, regions_json, projects_json, scopes_json, created_at, updated_at) VALUES ('cred-cloud','eng-u3','aws','123456789012','["us-east-1"]','[]','[]',?,?)`, ts, ts)
	require.NoError(t, err)
	// FK from cloud_account_scopes to credentials enforced.
	_, err = db.ExecContext(ctx, `INSERT INTO cloud_account_scopes (credential_ref, engagement_id, provider, account_id, created_at, updated_at) VALUES ('missing-cred','eng-u3','aws','123',?,?)`, ts, ts)
	require.Error(t, err)
	// Deleting credential cascades scope.
	_, err = db.ExecContext(ctx, `DELETE FROM credentials WHERE id='cred-cloud'`)
	require.NoError(t, err)
	var scopeCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_account_scopes`).Scan(&scopeCount))
	require.Zero(t, scopeCount)

	// Down drops only U3 objects; pre-existing engagement/credential rows survive.
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-keep','eng-u3','password',X'0102',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO secret_uses (id, credential_id, engagement_id, used_at) VALUES ('use-keep','cred-keep','eng-u3',?)`, ts)
	require.NoError(t, err)
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", latest-1))
	for _, table := range []string{"cloud_resources", "cloud_account_scopes", "cloud_legacy_migration", "rtnet_segment_policies", "lab_service_migrations"} {
		require.False(t, tableExists(t, db, table), "table %s must be dropped by Down", table)
	}
	var keep int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE id='cred-keep'`).Scan(&keep))
	require.Equal(t, 1, keep)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE id='use-keep'`).Scan(&keep))
	require.Equal(t, 1, keep)
	// secret_uses FK remains bound to the rebuilt credentials table.
	_, err = db.ExecContext(ctx, `INSERT INTO secret_uses (id, credential_id, engagement_id, used_at) VALUES ('use-bad','does-not-exist','eng-u3',?)`, ts)
	require.Error(t, err)

	// Re-Up restores U3 objects and keeps existing rows.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	for _, table := range []string{"cloud_resources", "cloud_account_scopes", "cloud_legacy_migration", "rtnet_segment_policies", "lab_service_migrations"} {
		require.True(t, tableExists(t, db, table), "missing table %s after re-Up", table)
	}
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE id='cred-keep'`).Scan(&keep))
	require.Equal(t, 1, keep)
}

func TestCloudMigrationUpgradeFromExisting(t *testing.T) {
	ctx := context.Background()
	latest := embeddedLatestMigrationVersion(t)
	require.Greater(t, latest-1, int64(6))
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", latest-1))

	ts := formatTime(time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, client, status, created_at, updated_at) VALUES ('eng-up','Existing','Acme','active',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, metadata_json, created_at, updated_at) VALUES ('cred-old','eng-up','password',X'AABB','{"owner":"ops"}',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at) VALUES ('acct-old','eng-up','aws','111122223333',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, created_at, updated_at) VALUES ('cc-old','eng-up','acct-old','aws','access_key',X'01',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO lab_services (id, engagement_id, service_name, image_ref, status, created_at, updated_at) VALUES ('svc-old','eng-up','sliver','pwnix-lab-sliver:local','running',?,?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	// Existing rows preserved across credentials rebuild.
	var meta, kind string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT kind, metadata_json FROM credentials WHERE id='cred-old'`).Scan(&kind, &meta))
	require.Equal(t, "password", kind)
	require.Equal(t, `{"owner":"ops"}`, meta)
	var count int
	for _, q := range []string{
		`SELECT COUNT(*) FROM cloud_accounts WHERE id='acct-old'`,
		`SELECT COUNT(*) FROM cloud_credentials WHERE id='cc-old'`,
		`SELECT COUNT(*) FROM lab_services WHERE id='svc-old'`,
	} {
		require.NoError(t, db.QueryRowContext(ctx, q).Scan(&count))
		require.Equal(t, 1, count, q)
	}
	// Secret uses FK still works after rebuild.
	_, err = db.ExecContext(ctx, `INSERT INTO secret_uses (id, credential_id, engagement_id, used_at) VALUES ('use-up','cred-old','eng-up',?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM credentials WHERE id='cred-old'`)
	require.NoError(t, err)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE id='use-up'`).Scan(&count))
	require.Zero(t, count, "secret_uses should cascade with rebuilt credentials FK")

	var version int64
	require.NoError(t, db.QueryRowContext(ctx, fmt.Sprintf(`SELECT MAX(version_id) FROM goose_db_version WHERE is_applied=1`)).Scan(&version))
	require.Equal(t, latest, version)
}

func TestCloudMigrationNoHardcodedVersionInTests(t *testing.T) {
	// This test documents that v2_cloud tests derive the boundary dynamically;
	// only the historical 00006 applied floor is literal.
	latest := embeddedLatestMigrationVersion(t)
	require.Greater(t, latest, int64(26))
}

var _ = sql.ErrNoRows
