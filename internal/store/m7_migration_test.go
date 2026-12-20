package store

import (
	"context"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestM7MigrationFreshUpSchemaDefaultsAndConstraints(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{
		"cloud_settings", "cloud_accounts", "cloud_credentials", "cloud_credential_uses",
		"lab_settings", "lab_services", "lab_service_actions", "lab_availability",
	} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	policyCols := tableColumns(t, db, "engagement_policies")
	for _, col := range []string{"cloud_enabled", "phase3_enabled", "lab_profiles_json"} {
		require.True(t, policyCols[col], "engagement_policies missing %s", col)
	}

	// Settings seed rows with documented fail-closed defaults.
	var ttl, labEnabled, insecure int
	var allowlist, rate, labProfiles, services, updatedAt string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT endpoint_allowlist_json, lab_cloud_enabled, allow_insecure_lab_endpoints,
		       credential_ttl_seconds, cloud_rate_limit_json, updated_at
		FROM cloud_settings WHERE id=1`).
		Scan(&allowlist, &labEnabled, &insecure, &ttl, &rate, &updatedAt))
	require.Equal(t, "{}", allowlist)
	require.Equal(t, 0, labEnabled)
	require.Equal(t, 0, insecure)
	require.Equal(t, 300, ttl)
	require.Equal(t, `{"requests_per_minute":60,"burst":10,"max_concurrent":2}`, rate)
	require.Equal(t, "1970-01-01T00:00:00.000000000Z", updatedAt)

	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT allowed_lab_profiles_json, enabled_services_json, updated_at FROM lab_settings WHERE id=1`).
		Scan(&labProfiles, &services, &updatedAt))
	require.Equal(t, "[]", labProfiles)
	require.Equal(t, "[]", services)
	require.Equal(t, "1970-01-01T00:00:00.000000000Z", updatedAt)

	// Singleton and CHECK constraints.
	_, err := db.ExecContext(ctx, `INSERT INTO cloud_settings (id, updated_at) VALUES (2, 'x')`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `UPDATE cloud_settings SET credential_ttl_seconds=29 WHERE id=1`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `UPDATE cloud_settings SET credential_ttl_seconds=3601 WHERE id=1`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `UPDATE cloud_settings SET lab_cloud_enabled=2 WHERE id=1`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO lab_settings (id, updated_at) VALUES (2, 'x')`)
	require.Error(t, err)

	ts := formatTime(time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC))
	_, err = db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-m7', 'M7', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Provider enum and unique account per engagement/provider/account_id.
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at)
		VALUES ('acct-bad', 'eng-m7', 'oracle', '123', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at)
		VALUES ('acct-1', 'eng-m7', 'aws', '123456789012', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at)
		VALUES ('acct-2', 'eng-m7', 'aws', '123456789012', ?, ?)`, ts, ts)
	require.Error(t, err)

	// Trigger rejects mismatched provider/account on insert.
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, created_at, updated_at)
		VALUES ('cred-bad', 'eng-m7', 'acct-1', 'gcp', 'service_account', X'0102', ?, ?)`, ts, ts)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cloud credential provider/account mismatch")

	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, created_at, updated_at)
		VALUES ('cred-1', 'eng-m7', 'acct-1', 'aws', 'access_key', X'0102', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Trigger rejects mismatched provider/account on update.
	_, err = db.ExecContext(ctx, `UPDATE cloud_credentials SET provider='azure' WHERE id='cred-1'`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cloud credential provider/account mismatch")
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at)
		VALUES ('acct-gcp', 'eng-m7', 'gcp', 'proj-1', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `UPDATE cloud_credentials SET cloud_account_id='acct-gcp' WHERE id='cred-1'`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cloud credential provider/account mismatch")

	// Status/health/cleanup/action enum CHECK constraints.
	_, err = db.ExecContext(ctx, `UPDATE cloud_credentials SET status='expired' WHERE id='cred-1'`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `UPDATE lab_availability SET kind='bogus' WHERE id='missing'`)
	require.NoError(t, err) // zero rows is fine; test invalid insert below.
	_, err = db.ExecContext(ctx, `
		INSERT INTO lab_availability (id, kind, name, available, reason, updated_at)
		VALUES ('avail-bad', 'bogus', 'runner-1', 0, '', ?)`, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO lab_availability (id, kind, name, available, reason, updated_at)
		VALUES ('avail-1', 'runner', 'dind', 1, 'ok', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO lab_availability (id, kind, name, available, reason, updated_at)
		VALUES ('avail-2', 'runner', 'dind', 0, 'dup', ?)`, ts)
	require.Error(t, err)

	// FK cascades from engagements -> accounts/credentials/uses/lab services/actions.
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_credential_uses (id, credential_id, engagement_id, cloud_account_id, run_id, tool_invocation_id, purpose, used_at)
		VALUES ('use-1', 'cred-1', 'eng-m7', 'acct-1', 'run-1', 'inv-1', 'scan', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO lab_services (id, engagement_id, service_name, image_ref, status, created_at, updated_at)
		VALUES ('svc-1', 'eng-m7', 'sliver', 'pwnix-lab-sliver:local', 'running', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO lab_service_actions (id, service_id, engagement_id, action, status, created_at)
		VALUES ('act-1', 'svc-1', 'eng-m7', 'status', 'pending', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO lab_services (id, engagement_id, service_name, image_ref, status, created_at, updated_at)
		VALUES ('svc-bad', 'eng-m7', 'sliver', 'pwnix-lab-sliver:local', 'bogus', ?, ?)`, ts, ts)
	require.Error(t, err)

	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-m7'`)
	require.NoError(t, err)
	for _, table := range []string{
		"cloud_accounts", "cloud_credentials", "cloud_credential_uses",
		"lab_services", "lab_service_actions",
	} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on engagement delete", table)
	}

	// Deleting an account cascades credentials and their uses.
	_, err = db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-m7b', 'M7b', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at)
		VALUES ('acct-b', 'eng-m7b', 'aws', '999', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, created_at, updated_at)
		VALUES ('cred-b', 'eng-m7b', 'acct-b', 'aws', 'access_key', X'01', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_credential_uses (id, credential_id, engagement_id, cloud_account_id, used_at)
		VALUES ('use-b', 'cred-b', 'eng-m7b', 'acct-b', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM cloud_accounts WHERE id='acct-b'`)
	require.NoError(t, err)
	for _, table := range []string{"cloud_credentials", "cloud_credential_uses"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on account delete", table)
	}
}

func TestM7MigrationUpgradeFromExisting(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 7))

	ts := formatTime(time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `
		INSERT INTO engagements (id, name, client, status, created_at, updated_at)
		VALUES ('eng-existing', 'Existing', 'Acme', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO engagement_policies (engagement_id, approval_mode, passive_sources_enabled,
		  allowed_packs_tools, max_rate_per_min, auto_web_research, cve_watch_enabled,
		  default_budget_tokens, updated_at, l3_gateway_enabled)
		VALUES ('eng-existing', 'strict', '["crt.sh"]', '["http_fetch"]', 21, 1, 0, 777, ?, 1)`, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	// Existing rows and values preserved.
	var name, mode, passive, allowed string
	var maxRate, auto, cve, budget, l3Gateway int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name, client FROM engagements WHERE id='eng-existing'`).Scan(&name, new(string)))
	require.Equal(t, "Existing", name)
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT approval_mode, passive_sources_enabled, allowed_packs_tools, max_rate_per_min,
		       auto_web_research, cve_watch_enabled, default_budget_tokens, l3_gateway_enabled
		FROM engagement_policies WHERE engagement_id='eng-existing'`).
		Scan(&mode, &passive, &allowed, &maxRate, &auto, &cve, &budget, &l3Gateway))
	require.Equal(t, "strict", mode)
	require.Equal(t, `["crt.sh"]`, passive)
	require.Equal(t, `["http_fetch"]`, allowed)
	require.Equal(t, []int{21, 1, 0, 777, 1}, []int{maxRate, auto, cve, budget, l3Gateway})

	// New policy columns default to off/empty.
	var cloudEnabled, phase3Enabled int
	var labProfiles string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT cloud_enabled, phase3_enabled, lab_profiles_json
		FROM engagement_policies WHERE engagement_id='eng-existing'`).
		Scan(&cloudEnabled, &phase3Enabled, &labProfiles))
	require.Equal(t, []int{0, 0}, []int{cloudEnabled, phase3Enabled})
	require.Equal(t, "[]", labProfiles)

	// New settings rows seeded.
	var ttl int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT credential_ttl_seconds FROM cloud_settings WHERE id=1`).Scan(&ttl))
	require.Equal(t, 300, ttl)
	var labServices string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT enabled_services_json FROM lab_settings WHERE id=1`).Scan(&labServices))
	require.Equal(t, "[]", labServices)

	// New tables usable post-upgrade.
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at)
		VALUES ('acct-up', 'eng-existing', 'azure', 'sub-1', ?, ?)`, ts, ts)
	require.NoError(t, err)
}

func TestM7MigrationDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	ts := formatTime(time.Date(2026, 12, 18, 7, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-down', 'Down', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO engagement_policies (engagement_id, approval_mode, passive_sources_enabled,
		  allowed_packs_tools, max_rate_per_min, auto_web_research, cve_watch_enabled,
		  default_budget_tokens, updated_at, cloud_enabled, phase3_enabled, lab_profiles_json)
		VALUES ('eng-down', 'strict', '[]', '[]', 11, 0, 0, 300, ?, 1, 1, '["lab-cloud"]')`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at)
		VALUES ('acct-down', 'eng-down', 'aws', '123', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, created_at, updated_at)
		VALUES ('cred-down', 'eng-down', 'acct-down', 'aws', 'access_key', X'01', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO lab_availability (id, kind, name, available, updated_at)
		VALUES ('avail-down', 'image', 'pwnix-lab-tools:local', 1, ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `UPDATE cloud_settings SET credential_ttl_seconds=600 WHERE id=1`)
	require.NoError(t, err)

	// Down migrates the M7 migration (reverting any later migrations first).
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 7))
	for _, table := range []string{
		"cloud_settings", "cloud_accounts", "cloud_credentials", "cloud_credential_uses",
		"lab_settings", "lab_services", "lab_service_actions", "lab_availability",
	} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	policyCols := tableColumns(t, db, "engagement_policies")
	require.False(t, policyCols["cloud_enabled"])
	require.False(t, policyCols["phase3_enabled"])
	require.False(t, policyCols["lab_profiles_json"])
	// Legacy columns and rows remain.
	require.True(t, policyCols["l3_gateway_enabled"])
	require.True(t, tableExists(t, db, "rtnet_audit_cursors"))
	var maxRate int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT max_rate_per_min FROM engagement_policies WHERE engagement_id='eng-down'`).Scan(&maxRate))
	require.Equal(t, 11, maxRate)

	// Re-up restores schema and defaults; existing engagement/policy rows stay.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "cloud_settings"))
	require.True(t, tableExists(t, db, "lab_availability"))
	policyCols = tableColumns(t, db, "engagement_policies")
	require.True(t, policyCols["cloud_enabled"])
	require.True(t, policyCols["phase3_enabled"])
	require.True(t, policyCols["lab_profiles_json"])
	var cloudEnabled, phase3Enabled int
	var labProfiles string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT cloud_enabled, phase3_enabled, lab_profiles_json
		FROM engagement_policies WHERE engagement_id='eng-down'`).
		Scan(&cloudEnabled, &phase3Enabled, &labProfiles))
	require.Equal(t, []int{0, 0}, []int{cloudEnabled, phase3Enabled})
	require.Equal(t, "[]", labProfiles)
	var ttl int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT credential_ttl_seconds FROM cloud_settings WHERE id=1`).Scan(&ttl))
	require.Equal(t, 300, ttl)
	var availabilityCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM lab_availability`).Scan(&availabilityCount))
	require.Equal(t, 0, availabilityCount)
}
