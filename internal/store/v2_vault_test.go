package store

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/secrets"
)

func TestVaultCredentialStoreRoundTripAndValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)

	cred := domain.Credential{
		ID: "cred-1", EngagementID: engID, Kind: domain.CredentialPassword,
		Principal: "Administrator", Domain: "CORP", Target: "dc01",
		SecretEncrypted: []byte("opaque-ciphertext"), MetadataJSON: `{"source":"lab"}`,
		ProvenanceInvocationID: "inv-1", ProvenanceArtifactID: "art-1", SourceHost: "10.0.0.5",
		Confidence: 0.8, ValidUntil: now.Add(time.Hour), Status: domain.CredentialStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCredential(ctx, cred))

	got, err := st.GetCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, cred.ID, got.ID)
	require.Equal(t, cred.EngagementID, got.EngagementID)
	require.Equal(t, cred.Kind, got.Kind)
	require.Equal(t, cred.Principal, got.Principal)
	require.Equal(t, cred.Domain, got.Domain)
	require.Equal(t, cred.Target, got.Target)
	require.Equal(t, cred.SecretEncrypted, got.SecretEncrypted)
	require.Equal(t, cred.MetadataJSON, got.MetadataJSON)
	require.Equal(t, cred.ProvenanceInvocationID, got.ProvenanceInvocationID)
	require.Equal(t, cred.ProvenanceArtifactID, got.ProvenanceArtifactID)
	require.Equal(t, cred.SourceHost, got.SourceHost)
	require.Equal(t, cred.Confidence, got.Confidence)
	require.True(t, cred.ValidUntil.Equal(got.ValidUntil))
	require.Equal(t, cred.Status, got.Status)
	require.True(t, cred.CreatedAt.Equal(got.CreatedAt))

	list, err := st.ListCredentialsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Deterministic ordering: created_at then id.
	second := cred
	second.ID = "cred-0"
	second.CreatedAt = now
	second.UpdatedAt = now
	require.NoError(t, st.CreateCredential(ctx, second))
	list, err = st.ListCredentialsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, []string{"cred-0", "cred-1"}, []string{list[0].ID, list[1].ID})

	// Cross-engagement isolation at the list level.
	other, err := st.ListCredentialsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.NotNil(t, other)
	require.Empty(t, other)

	require.NoError(t, st.UpdateCredentialStatus(ctx, cred.ID, domain.CredentialStatusRevoked, now.Add(time.Minute)))
	got, err = st.GetCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, got.Status)
	require.True(t, got.UpdatedAt.Equal(now.Add(time.Minute)))

	require.ErrorIs(t, st.UpdateCredentialStatus(ctx, "missing", domain.CredentialStatusRevoked, now), ErrNotFound)
	_, err = st.GetCredential(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Defaults are normalized on write.
	plain := cred
	plain.ID = "cred-defaults"
	plain.MetadataJSON = ""
	plain.Status = ""
	plain.SecretEncrypted = []byte("x")
	require.NoError(t, st.CreateCredential(ctx, plain))
	got, err = st.GetCredential(ctx, plain.ID)
	require.NoError(t, err)
	require.Equal(t, "{}", got.MetadataJSON)
	require.Equal(t, domain.CredentialStatusActive, got.Status)

	// Validation failures.
	for _, mutate := range []func(*domain.Credential){
		func(c *domain.Credential) { c.Kind = "token" },
		func(c *domain.Credential) { c.Status = "bogus" },
		func(c *domain.Credential) { c.SecretEncrypted = nil },
		func(c *domain.Credential) { c.MetadataJSON = `[]` },
		func(c *domain.Credential) { c.Confidence = 1.5 },
		func(c *domain.Credential) { c.EngagementID = "" },
	} {
		bad := cred
		bad.ID = "cred-bad"
		mutate(&bad)
		require.Error(t, st.CreateCredential(ctx, bad))
	}

	// Duplicate primary key maps to ErrConflict.
	require.ErrorIs(t, st.CreateCredential(ctx, cred), ErrConflict)
}

func TestVaultLootStoreRoundTripAndUpdate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)

	item := domain.LootItem{
		ID: "loot-1", EngagementID: engID, Kind: "file", Title: "SAM hive",
		AssetID: "asset-1", ArtifactID: "art-1", ProvenanceInvocationID: "inv-1",
		MetadataJSON: `{"path":"/tmp/SAM"}`, SecretKind: "ntlm_hash",
		SecretEncrypted: []byte("opaque-ciphertext"), CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateLootItem(ctx, item))
	got, err := st.GetLootItem(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, item.Title, got.Title)
	require.Equal(t, item.MetadataJSON, got.MetadataJSON)
	require.Equal(t, item.SecretKind, got.SecretKind)
	require.Equal(t, item.SecretEncrypted, got.SecretEncrypted)
	require.True(t, got.HasSecret)
	require.True(t, item.CreatedAt.Equal(got.CreatedAt))

	// Loot without a secret round-trips with an empty blob.
	bare := domain.LootItem{ID: "loot-bare", EngagementID: engID, Kind: "note", Title: "Observed host", CreatedAt: now, UpdatedAt: now}
	require.NoError(t, st.CreateLootItem(ctx, bare))
	got, err = st.GetLootItem(ctx, bare.ID)
	require.NoError(t, err)
	require.False(t, got.HasSecret)
	require.Empty(t, got.SecretEncrypted)
	require.Equal(t, "{}", got.MetadataJSON)

	list, err := st.ListLootItemsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	// Deterministic ordering: created_at then id.
	require.Equal(t, []string{"loot-1", "loot-bare"}, []string{list[0].ID, list[1].ID})
	other, err := st.ListLootItemsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.NotNil(t, other)
	require.Empty(t, other)

	item.Title = "SAM hive (redacted)"
	item.MetadataJSON = `{"path":"/tmp/SAM","note":"updated"}`
	item.SecretEncrypted = []byte("new-ciphertext")
	item.UpdatedAt = now.Add(time.Minute)
	require.NoError(t, st.UpdateLootItem(ctx, item))
	got, err = st.GetLootItem(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, item.Title, got.Title)
	require.Equal(t, item.MetadataJSON, got.MetadataJSON)
	require.Equal(t, item.SecretEncrypted, got.SecretEncrypted)

	missing := item
	missing.ID = "loot-missing"
	require.ErrorIs(t, st.UpdateLootItem(ctx, missing), ErrNotFound)
	_, err = st.GetLootItem(ctx, "loot-missing")
	require.ErrorIs(t, err, ErrNotFound)

	bad := item
	bad.ID = "loot-bad"
	bad.MetadataJSON = `[]`
	require.Error(t, st.CreateLootItem(ctx, bad))
	bad = item
	bad.ID = "loot-bad"
	bad.Title = ""
	require.Error(t, st.CreateLootItem(ctx, bad))
	require.ErrorIs(t, st.CreateLootItem(ctx, item), ErrConflict)
}

func TestVaultSecretUseStoreAndCascade(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)

	cred := domain.Credential{
		ID: "cred-use", EngagementID: engID, Kind: domain.CredentialNTLMHash,
		SecretEncrypted: []byte("ciphertext"), Status: domain.CredentialStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCredential(ctx, cred))

	use := domain.SecretUse{
		ID: "use-1", CredentialID: cred.ID, EngagementID: engID,
		RunID: "run-1", NodeID: "node-1", SessionID: "sess-1", InvocationID: "inv-1",
		Purpose: "lateral movement", UsedAt: now,
	}
	require.NoError(t, st.RecordSecretUse(ctx, use))
	uses, err := st.ListSecretUses(ctx, cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, use.ID, uses[0].ID)
	require.Equal(t, use.Purpose, uses[0].Purpose)
	require.True(t, use.UsedAt.Equal(uses[0].UsedAt))

	// Wrong engagement for an existing credential is rejected.
	mismatch := use
	mismatch.ID = "use-bad"
	mismatch.EngagementID = otherEng
	require.ErrorIs(t, st.RecordSecretUse(ctx, mismatch), ErrConflict)

	// Missing credential maps to ErrNotFound.
	orphan := use
	orphan.ID = "use-orphan"
	orphan.CredentialID = "missing"
	require.ErrorIs(t, st.RecordSecretUse(ctx, orphan), ErrNotFound)

	// Duplicate use ID maps to ErrConflict.
	require.ErrorIs(t, st.RecordSecretUse(ctx, use), ErrConflict)

	// Deleting the credential cascades its uses.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM credentials WHERE id=?`, cred.ID)
	require.NoError(t, err)
	uses, err = st.ListSecretUses(ctx, cred.ID)
	require.NoError(t, err)
	require.Empty(t, uses)

	// Deleting the engagement cascades credentials, loot and uses.
	cred2 := cred
	cred2.ID = "cred-use-2"
	require.NoError(t, st.CreateCredential(ctx, cred2))
	require.NoError(t, st.CreateLootItem(ctx, domain.LootItem{ID: "loot-cascade", EngagementID: engID, Kind: "note", Title: "t", CreatedAt: now, UpdatedAt: now}))
	use2 := use
	use2.ID = "use-2"
	use2.CredentialID = cred2.ID
	require.NoError(t, st.RecordSecretUse(ctx, use2))
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	for _, table := range []string{"credentials", "loot_items", "secret_uses"} {
		var count int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on engagement delete", table)
	}
}

// --- Migration tests ---

func TestVaultMigrationFreshUpAndCascade(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{"credentials", "loot_items", "secret_uses"} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	credCols := tableColumns(t, db, "credentials")
	for _, col := range []string{
		"id", "engagement_id", "kind", "principal", "domain", "target",
		"secret_encrypted", "metadata_json", "provenance_invocation_id",
		"provenance_artifact_id", "source_host", "confidence", "valid_until",
		"status", "created_at", "updated_at",
	} {
		require.True(t, credCols[col], "credentials missing %s", col)
	}
	lootCols := tableColumns(t, db, "loot_items")
	for _, col := range []string{"id", "engagement_id", "kind", "title", "asset_id", "artifact_id", "provenance_invocation_id", "metadata_json", "secret_kind", "secret_encrypted", "created_at", "updated_at"} {
		require.True(t, lootCols[col], "loot_items missing %s", col)
	}
	useCols := tableColumns(t, db, "secret_uses")
	for _, col := range []string{"id", "credential_id", "engagement_id", "run_id", "node_id", "session_id", "invocation_id", "purpose", "used_at"} {
		require.True(t, useCols[col], "secret_uses missing %s", col)
	}

	ts := formatTime(time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-vault', 'Vault', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Enum, range and NOT NULL constraints.
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-bad', 'eng-vault', 'token', X'01', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, status, created_at, updated_at) VALUES ('cred-bad', 'eng-vault', 'password', X'01', 'bogus', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, confidence, created_at, updated_at) VALUES ('cred-bad', 'eng-vault', 'password', X'01', 2, ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, created_at, updated_at) VALUES ('cred-bad', 'eng-vault', 'password', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO loot_items (id, engagement_id, kind, title, created_at, updated_at) VALUES ('loot-bad', 'eng-vault', 'note', '', ?, ?)`, ts, ts)
	require.Error(t, err)

	// Defaults and valid rows.
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-1', 'eng-vault', 'password', X'0102', ?, ?)`, ts, ts)
	require.NoError(t, err)
	var status, metadata, validUntil, principal string
	var confidence float64
	require.NoError(t, db.QueryRowContext(ctx, `SELECT status, metadata_json, valid_until, principal, confidence FROM credentials WHERE id='cred-1'`).
		Scan(&status, &metadata, &validUntil, &principal, &confidence))
	require.Equal(t, []any{"active", "{}", "", "", float64(0)}, []any{status, metadata, validUntil, principal, confidence})

	_, err = db.ExecContext(ctx, `INSERT INTO loot_items (id, engagement_id, kind, title, created_at, updated_at) VALUES ('loot-1', 'eng-vault', 'note', 'title', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO secret_uses (id, credential_id, engagement_id, used_at) VALUES ('use-1', 'cred-1', 'eng-vault', ?)`, ts)
	require.NoError(t, err)

	// Engagement delete cascades everything.
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-vault'`)
	require.NoError(t, err)
	for _, table := range []string{"credentials", "loot_items", "secret_uses"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade", table)
	}

	// Credential delete cascades uses but keeps loot.
	_, err = db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-vault2', 'Vault2', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-2', 'eng-vault2', 'ssh_key', X'0102', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO secret_uses (id, credential_id, engagement_id, used_at) VALUES ('use-2', 'cred-2', 'eng-vault2', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO loot_items (id, engagement_id, kind, title, created_at, updated_at) VALUES ('loot-2', 'eng-vault2', 'note', 'title', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM credentials WHERE id='cred-2'`)
	require.NoError(t, err)
	var uses, loot int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses`).Scan(&uses))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM loot_items`).Scan(&loot))
	require.Equal(t, []int{0, 1}, []int{uses, loot})
}

func TestVaultCredentialStatusTransitions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)

	newCred := func(id string) {
		t.Helper()
		require.NoError(t, st.CreateCredential(ctx, domain.Credential{
			ID: id, EngagementID: engID, Kind: domain.CredentialPassword,
			SecretEncrypted: []byte("ciphertext"),
			Status:          domain.CredentialStatusActive,
			CreatedAt:       now, UpdatedAt: now,
		}))
	}
	status := func(id string) domain.CredentialStatus {
		t.Helper()
		c, err := st.GetCredential(ctx, id)
		require.NoError(t, err)
		return c.Status
	}

	// active -> expired -> revoked is allowed.
	newCred("cred-expire")
	require.NoError(t, st.UpdateCredentialStatus(ctx, "cred-expire", domain.CredentialStatusExpired, now))
	require.Equal(t, domain.CredentialStatusExpired, status("cred-expire"))
	require.NoError(t, st.UpdateCredentialStatus(ctx, "cred-expire", domain.CredentialStatusRevoked, now))
	require.Equal(t, domain.CredentialStatusRevoked, status("cred-expire"))
	// Revocation is terminal: no path back to active or expired.
	require.ErrorIs(t, st.UpdateCredentialStatus(ctx, "cred-expire", domain.CredentialStatusActive, now), ErrConflict)
	require.ErrorIs(t, st.UpdateCredentialStatus(ctx, "cred-expire", domain.CredentialStatusExpired, now), ErrConflict)
	require.Equal(t, domain.CredentialStatusRevoked, status("cred-expire"))

	// active -> revoked is allowed, and re-revoking is idempotent.
	newCred("cred-revoke")
	require.NoError(t, st.UpdateCredentialStatus(ctx, "cred-revoke", domain.CredentialStatusRevoked, now))
	require.NoError(t, st.UpdateCredentialStatus(ctx, "cred-revoke", domain.CredentialStatusRevoked, now))
	require.ErrorIs(t, st.UpdateCredentialStatus(ctx, "cred-revoke", domain.CredentialStatusActive, now), ErrConflict)

	// expired -> active is allowed (renewal after revalidation).
	newCred("cred-renew")
	require.NoError(t, st.UpdateCredentialStatus(ctx, "cred-renew", domain.CredentialStatusExpired, now))
	require.NoError(t, st.UpdateCredentialStatus(ctx, "cred-renew", domain.CredentialStatusActive, now))
	require.Equal(t, domain.CredentialStatusActive, status("cred-renew"))

	// Unknown statuses and missing rows keep their existing errors.
	require.Error(t, st.UpdateCredentialStatus(ctx, "cred-renew", "bogus", now))
	require.ErrorIs(t, st.UpdateCredentialStatus(ctx, "missing", domain.CredentialStatusRevoked, now), ErrNotFound)
}

func TestVaultMigrationUpgradeFrom9(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 9))

	ts := formatTime(time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, client, status, created_at, updated_at) VALUES ('eng-existing', 'Existing', 'Acme', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	// Existing data survives the upgrade.
	var name, client string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name, client FROM engagements WHERE id='eng-existing'`).Scan(&name, &client))
	require.Equal(t, "Existing", name)
	require.Equal(t, "Acme", client)

	// New tables are usable after the upgrade.
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-up', 'eng-existing', 'kerberos_tgt', X'0102', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO loot_items (id, engagement_id, kind, title, created_at, updated_at) VALUES ('loot-up', 'eng-existing', 'file', 't', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO secret_uses (id, credential_id, engagement_id, used_at) VALUES ('use-up', 'cred-up', 'eng-existing', ?)`, ts)
	require.NoError(t, err)
}

func TestGetCredentialMetadataDoesNotDecrypt(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	sealed, err := sealer.Seal([]byte("Sup3rSecret!"))
	require.NoError(t, err)

	cred := domain.Credential{
		ID: "cred-meta", EngagementID: engID, Kind: domain.CredentialPassword,
		Principal: "Administrator", Domain: "CORP", SecretEncrypted: sealed,
		Status: domain.CredentialStatusActive, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCredential(ctx, cred))

	got, err := st.GetCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, sealed, got.SecretEncrypted, "metadata getter must return the sealed bytes unchanged")
	require.NotContains(t, string(got.SecretEncrypted), "Sup3rSecret!")
	plaintext, err := sealer.Open(got.SecretEncrypted)
	require.NoError(t, err)
	require.Equal(t, "Sup3rSecret!", string(plaintext))
}

func TestVaultMigrationDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	ts := formatTime(time.Date(2026, 12, 18, 19, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-down', 'Down', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-down', 'eng-down', 'password', X'0102', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO loot_items (id, engagement_id, kind, title, created_at, updated_at) VALUES ('loot-down', 'eng-down', 'note', 't', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO secret_uses (id, credential_id, engagement_id, used_at) VALUES ('use-down', 'cred-down', 'eng-down', ?)`, ts)
	require.NoError(t, err)

	// Roll back past the vault migration specifically: later migrations sit
	// above it, so a single DownContext would only revert the newest one.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 9))
	for _, table := range []string{"credentials", "loot_items", "secret_uses"} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	// The engagement itself survives the vault rollback.
	var name string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-down'`).Scan(&name))
	require.Equal(t, "Down", name)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	for _, table := range []string{"credentials", "loot_items", "secret_uses"} {
		require.True(t, tableExists(t, db, table))
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO credentials (id, engagement_id, kind, secret_encrypted, created_at, updated_at) VALUES ('cred-reup', 'eng-down', 'password', X'0102', ?, ?)`, ts, ts)
	require.NoError(t, err)
}
