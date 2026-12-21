package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func cryptoIndexExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var found int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&found))
	return found > 0
}

func TestCryptoMigrationUpDown(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, embeddedLatestMigrationVersion(t), assistantMigrationVersion(t, db))

	v5Tables := []string{
		"evidence_exemptions", "evidence_custody_entries", "crypto_proof_configs",
		"crypto_rpc_endpoints", "crypto_destinations", "crypto_proof_runs",
		"crypto_wallet_findings", "crypto_sweep_plans", "crypto_sweep_plan_items",
		"crypto_asset_transfers", "crypto_tx_evidence", "crypto_capabilities",
	}
	v5Indexes := []string{
		"idx_target_evidence_engagement_v5_kind", "idx_target_evidence_v5_artifact",
		"idx_target_evidence_v5_fingerprint", "idx_target_evidence_v5_captured_at",
		"idx_evidence_access_log_capture", "idx_evidence_exemptions_active",
		"idx_evidence_exemptions_capture", "idx_evidence_custody_capture_created",
		"idx_crypto_destinations_active", "idx_crypto_destinations_engagement",
		"idx_crypto_proof_runs_engagement_status",
		"idx_crypto_proof_runs_engagement_chain_network",
		"idx_crypto_proof_runs_key_finding", "idx_crypto_wallet_findings_engagement_format",
		"idx_crypto_sweep_plans_proof_run", "idx_crypto_sweep_plans_engagement_status",
		"idx_crypto_asset_transfers_plan", "idx_crypto_asset_transfers_tx",
		"idx_crypto_asset_transfers_nonce", "idx_crypto_tx_evidence_transfer",
		"idx_crypto_capabilities_engagement_chain",
	}
	targetEvidenceV5Cols := []string{
		"lab_id", "operation_id", "origin_class", "v5_kind", "format", "chain",
		"address", "source", "source_ref", "media_type", "masked_preview",
		"key_fingerprint", "vault_ref", "raw_readable", "provenance_json",
		"captured_by", "captured_at", "purged_at",
	}
	evidenceAccessV5Cols := []string{
		"capture_id", "purpose", "allowed", "reason", "v5_action", "detail_json",
	}
	checkSchema := func() {
		t.Helper()
		for _, table := range v5Tables {
			require.True(t, tableExists(t, db, table), "missing V5 table %s", table)
		}
		for _, index := range v5Indexes {
			require.True(t, cryptoIndexExists(t, db, index), "missing V5 index %s", index)
		}
		for _, table := range []string{"target_evidence", "evidence_access_log", "impact_proofs"} {
			require.True(t, tableExists(t, db, table), "missing canonical V4 table %s", table)
		}
		targetCols := tableColumns(t, db, "target_evidence")
		for _, col := range targetEvidenceV5Cols {
			require.True(t, targetCols[col], "target_evidence missing V5 column %s", col)
		}
		accessCols := tableColumns(t, db, "evidence_access_log")
		for _, col := range evidenceAccessV5Cols {
			require.True(t, accessCols[col], "evidence_access_log missing V5 column %s", col)
		}
	}
	checkSchema()

	// CHECK constraints: salt length, mainnet flag, v5_kind, origin_class,
	// access purpose/allowed and evidence class.
	now := formatTime(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx,
		`INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-mig','mig','draft',?,?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx,
		`INSERT INTO crypto_proof_configs (engagement_id, fingerprint_salt, updated_at) VALUES ('eng-mig', ?, ?)`,
		make([]byte, 32), now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx,
		`UPDATE crypto_proof_configs SET fingerprint_salt=? WHERE engagement_id='eng-mig'`, make([]byte, 31))
	require.Error(t, err, "32-byte fingerprint_salt CHECK must reject 31 bytes")
	_, err = db.ExecContext(ctx,
		`UPDATE crypto_proof_configs SET mainnet_enabled=2 WHERE engagement_id='eng-mig'`)
	require.Error(t, err)

	hashA := "sha256:" + strings.Repeat("a", 64)
	hashB := "sha256:" + strings.Repeat("b", 64)
	_, err = db.ExecContext(ctx,
		`INSERT INTO target_evidence (id, engagement_id, secret_class, kind, plaintext_sha256, ciphertext_sha256, created_at, updated_at)
		 VALUES ('ev-mig','eng-mig','target_evidence','private_key',?,?,?,?)`, hashA, hashB, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx,
		`UPDATE target_evidence SET v5_kind='bogus' WHERE id='ev-mig'`)
	require.Error(t, err, "v5_kind CHECK must reject unknown kinds")
	_, err = db.ExecContext(ctx,
		`UPDATE target_evidence SET origin_class='operator' WHERE id='ev-mig'`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx,
		`INSERT INTO target_evidence (id, engagement_id, secret_class, kind, plaintext_sha256, ciphertext_sha256, created_at, updated_at)
		 VALUES ('ev-operator','eng-mig','operator','private_key',?,?,?,?)`, hashA, hashB, now, now)
	require.Error(t, err, "V4 operator secret class CHECK must remain in force")

	_, err = db.ExecContext(ctx,
		`INSERT INTO evidence_access_log (id, evidence_id, actor, action, created_at) VALUES ('ea-mig','ev-mig','op-1','read',?)`, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx,
		`UPDATE evidence_access_log SET purpose='bogus' WHERE id='ea-mig'`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx,
		`UPDATE evidence_access_log SET allowed=2 WHERE id='ea-mig'`)
	require.Error(t, err)

	// Down to 00025 drops V5 tables/indexes and the additive columns, leaving
	// the V4 canonical tables intact and re-Uppable.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 25))
	require.Equal(t, int64(25), assistantMigrationVersion(t, db))
	for _, table := range v5Tables {
		require.False(t, tableExists(t, db, table), "V5 table %s should be dropped", table)
	}
	for _, index := range v5Indexes {
		require.False(t, cryptoIndexExists(t, db, index), "V5 index %s should be dropped", index)
	}
	for _, table := range []string{"target_evidence", "evidence_access_log", "impact_proofs", "engagements"} {
		require.True(t, tableExists(t, db, table), "V4 canonical table %s must survive V5 down", table)
	}
	targetCols := tableColumns(t, db, "target_evidence")
	for _, col := range targetEvidenceV5Cols {
		require.False(t, targetCols[col], "target_evidence column %s should be dropped on down", col)
	}
	for _, col := range []string{"id", "secret_class", "kind", "plaintext_sha256", "ciphertext_sha256", "custody_status"} {
		require.True(t, targetCols[col], "V4 target_evidence column %s must survive", col)
	}
	accessCols := tableColumns(t, db, "evidence_access_log")
	for _, col := range evidenceAccessV5Cols {
		require.False(t, accessCols[col], "evidence_access_log column %s should be dropped on down", col)
	}
	for _, col := range []string{"id", "evidence_id", "actor", "action", "request_hash", "created_at"} {
		require.True(t, accessCols[col], "V4 evidence_access_log column %s must survive", col)
	}

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, embeddedLatestMigrationVersion(t), assistantMigrationVersion(t, db))
	checkSchema()
}

func TestEvidenceStoreUniquenessCustodyExemptionAccess(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	eng := seedEngagement(t, st)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	hashA := "sha256:" + strings.Repeat("a", 64)
	hashB := "sha256:" + strings.Repeat("b", 64)
	hashC := "sha256:" + strings.Repeat("c", 64)

	cap := domain.EvidenceCapture{
		ID: "cap-1", EngagementID: eng.ID,
		Class: domain.SecretClassTargetEvidence, OriginClass: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "config", ArtifactID: "art-1", VaultRef: "vault://cred/cap-1",
		PlaintextSHA256: hashA, CiphertextSHA256: hashB,
		SizeBytes: 1, MaskedPreview: "0x…", RawReadable: true, CapturedAt: now,
	}
	require.NoError(t, st.CreateEvidenceCapture(ctx, cap))
	err := st.CreateEvidenceCapture(ctx, cap)
	require.ErrorIs(t, err, ErrConflict)

	got, err := st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.Equal(t, eng.ID, got.EngagementID)
	require.Equal(t, domain.SecretClassTargetEvidence, got.Class)
	require.Equal(t, domain.SecretClassTargetEvidence, got.OriginClass)
	require.Equal(t, domain.EvidenceKindPrivateKey, got.Kind)
	require.Equal(t, "config", got.Source)
	require.Equal(t, "art-1", got.ArtifactID)
	require.Equal(t, hashA, got.PlaintextSHA256)
	require.Equal(t, hashB, got.CiphertextSHA256)
	require.Equal(t, "vault://cred/cap-1", got.VaultRef)
	require.True(t, got.RawReadable)
	require.Equal(t, domain.CustodyCaptured, got.Custody)
	require.False(t, got.Exempt, "exempt flag tracks active exemptions, none created yet")
	require.Equal(t, "evidence_raw:read", got.AccessPolicy)
	require.True(t, now.Equal(got.CapturedAt))

	list, err := st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// V5 captures remain valid rows for the existing V4 target evidence store.
	v4Row, err := st.GetTargetEvidence(ctx, cap.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, v4Row.SecretClass)
	require.Equal(t, domain.EvidenceKindPrivateKey, v4Row.Kind)
	require.NoError(t, v4Row.Validate())

	// Lab seed capture: mapped kind, masked, not raw readable.
	seed := domain.EvidenceCapture{
		ID: "cap-seed", EngagementID: eng.ID,
		Class: domain.SecretClassLabSeed, OriginClass: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		Source:          "lab-seed",
		PlaintextSHA256: hashA, CiphertextSHA256: hashB,
		SizeBytes: 8, RawReadable: false, CapturedAt: now,
	}
	require.NoError(t, st.CreateEvidenceCapture(ctx, seed))
	seedGot, err := st.GetEvidenceCapture(ctx, seed.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EvidenceKindCredential, seedGot.Kind)
	require.Equal(t, "masked", seedGot.AccessPolicy)
	require.False(t, seedGot.Exempt)
	require.False(t, seedGot.RawReadable)
	v4Seed, err := st.GetTargetEvidence(ctx, seed.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EvidenceKindAuthToken, v4Seed.Kind, "V5 credential maps to V4 auth_token")
	require.NoError(t, v4Seed.Validate())

	// Promoted lab seed preserves origin_class and stores as target_evidence.
	promoted := domain.EvidenceCapture{
		ID: "cap-promoted", EngagementID: eng.ID,
		Class: domain.SecretClassTargetEvidence, OriginClass: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		Source: "lab-target", LabID: "lab-1", ArtifactID: "art-1",
		PlaintextSHA256: hashA, CiphertextSHA256: hashB,
		SizeBytes: 8, RawReadable: true,
		ProvenanceJSON: `{"promoted_from_lab_seed":true,"lab_id":"lab-1"}`,
		CapturedAt:     now,
	}
	require.NoError(t, st.CreateEvidenceCapture(ctx, promoted))
	promotedGot, err := st.GetEvidenceCapture(ctx, promoted.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, promotedGot.Class)
	require.Equal(t, domain.SecretClassLabSeed, promotedGot.OriginClass)
	require.True(t, promotedGot.IsPromotedLabSeed())

	// Exemption lifecycle: duplicate active conflicts, expiry/revocation fail
	// closed, revocation frees the active unique slot.
	ex := domain.EvidenceExemption{
		ID: "ex-1", CaptureID: cap.ID, ArtifactID: "art-1", ContentSHA256: hashA,
		Scope: domain.EvidenceScopeUI, Reason: "operator reveal", ApprovedBy: "op-1",
		ApprovedAt: now, ExpiresAt: now.Add(30 * time.Minute), CreatedAt: now,
	}
	require.NoError(t, st.CreateEvidenceExemption(ctx, ex))
	err = st.CreateEvidenceExemption(ctx, ex)
	require.ErrorIs(t, err, ErrConflict)
	active, err := st.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeUI, hashA, now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, ex.ID, active.ID)
	_, err = st.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeUI, hashA, now.Add(time.Hour))
	require.ErrorIs(t, err, ErrNotFound, "expired exemption fails closed")
	_, err = st.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeReport, hashA, now.Add(time.Minute))
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeUI, hashC, now.Add(time.Minute))
	require.ErrorIs(t, err, ErrNotFound)
	require.NoError(t, st.RevokeEvidenceExemption(ctx, ex.ID, now.Add(2*time.Minute)))
	require.ErrorIs(t, st.RevokeEvidenceExemption(ctx, ex.ID, now.Add(3*time.Minute)), ErrConflict)
	require.ErrorIs(t, st.RevokeEvidenceExemption(ctx, "missing", now), ErrNotFound)
	_, err = st.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeUI, hashA, now.Add(3*time.Minute))
	require.ErrorIs(t, err, ErrNotFound, "revoked exemption fails closed")

	ex2 := ex
	ex2.ID = ""
	ex2.ExpiresAt = time.Time{}
	require.NoError(t, st.CreateEvidenceExemption(ctx, ex2))
	all, err := st.ListEvidenceExemptions(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, all, 2)
	active2, err := st.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeUI, hashA, now.Add(3*time.Minute))
	require.NoError(t, err)
	require.NotEqual(t, ex.ID, active2.ID)

	// Custody hash chain: empty fails closed, append/list/verify, backward
	// timestamps are rejected, and tamper fails closed.
	require.Error(t, st.VerifyEvidenceCustodyChain(ctx, cap.ID), "empty custody chain must fail closed")
	require.ErrorIs(t, st.VerifyEvidenceCustodyChain(ctx, "missing"), ErrNotFound)
	require.NoError(t, st.AppendEvidenceCustodyEntry(ctx, domain.EvidenceCustodyEntry{
		EngagementID: eng.ID, CaptureID: cap.ID, Action: domain.EvidenceCustodyCaptured,
		Actor: "op-1", ArtifactID: "art-1", ArtifactSHA256: hashB, CreatedAt: now,
	}))
	require.NoError(t, st.AppendEvidenceCustodyEntry(ctx, domain.EvidenceCustodyEntry{
		EngagementID: eng.ID, CaptureID: cap.ID, Action: domain.EvidenceCustodySealed,
		Actor: "op-1", ArtifactID: "art-1", ArtifactSHA256: hashB,
		MetadataJSON: `{"sealed":true}`, CreatedAt: now.Add(time.Second),
	}))
	entries, err := st.ListEvidenceCustodyEntries(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	require.Equal(t, domain.GenesisCustodyHash, entries[0].HashPrev)
	require.Equal(t, entries[0].Hash, entries[1].HashPrev)
	require.Equal(t, domain.EvidenceCustodyHash(entries[1].HashPrev, domain.EvidenceCustodySealed, cap.ID, hashB, now.Add(time.Second)), entries[1].Hash)
	require.NoError(t, st.VerifyEvidenceCustodyChain(ctx, cap.ID))
	require.ErrorIs(t, st.AppendEvidenceCustodyEntry(ctx, domain.EvidenceCustodyEntry{
		EngagementID: eng.ID, CaptureID: cap.ID, Action: domain.EvidenceCustodyAccessed,
		Actor: "op-1", ArtifactID: "art-1", ArtifactSHA256: hashB,
		CreatedAt: now.Add(-time.Minute),
	}), ErrConflict, "non-monotonic custody timestamp must be rejected")
	entriesAfterReject, err := st.ListEvidenceCustodyEntries(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, entriesAfterReject, 2)
	require.NoError(t, st.VerifyEvidenceCustodyChain(ctx, cap.ID))
	require.ErrorIs(t, st.AppendEvidenceCustodyEntry(ctx, domain.EvidenceCustodyEntry{
		EngagementID: eng.ID, CaptureID: "missing", Action: domain.EvidenceCustodyCaptured,
		Actor: "op-1", CreatedAt: now,
	}), ErrNotFound)
	_, err = st.DB().ExecContext(ctx, `UPDATE evidence_custody_entries SET hash=? WHERE id=?`,
		strings.Repeat("f", 64), entries[0].ID)
	require.NoError(t, err)
	require.Error(t, st.VerifyEvidenceCustodyChain(ctx, cap.ID))

	// V5 access audit rows are stored in the canonical V4 evidence_access_log
	// and remain readable through both V4 and V5 list methods.
	require.NoError(t, st.AppendEvidenceAccessLog(ctx, domain.EvidenceAccessLog{
		EvidenceID: cap.ID, CaptureID: cap.ID, Actor: "op-1",
		Action: domain.EvidenceAccessRawRead, Purpose: domain.EvidencePurposeUIReveal,
		Allowed: true, Reason: "operator reveal", RequestHash: strings.Repeat("9", 64),
		CreatedAt: now,
	}))
	logs, err := st.ListEvidenceAccessLogs(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.True(t, logs[0].Allowed)
	require.Equal(t, domain.EvidenceAccessRawRead, logs[0].Action)
	require.Equal(t, domain.EvidencePurposeUIReveal, logs[0].Purpose)
	require.Equal(t, "operator reveal", logs[0].Reason)
	require.Equal(t, cap.ID, logs[0].CaptureID)

	require.NoError(t, st.AppendEvidenceAccessLog(ctx, domain.EvidenceAccessLog{
		CaptureID: cap.ID, Actor: "op-1", Action: "read_raw", V5Action: "read_raw",
		Allowed: false, Reason: "denied", CreatedAt: now.Add(time.Second),
	}))
	logs, err = st.ListEvidenceAccessLogs(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, logs, 2)
	require.Equal(t, domain.EvidenceAccessRawRead, logs[1].Action)
	require.False(t, logs[1].Allowed)
	require.Equal(t, "read_raw", logs[1].V5Action)
	require.Error(t, st.AppendEvidenceAccessLog(ctx, domain.EvidenceAccessLog{
		CaptureID: cap.ID, Actor: "op-1", Action: "bogus_action", CreatedAt: now,
	}))

	// V4 RecordEvidenceAccess accepts a capture_id-only caller by populating
	// evidence_id cleanly (no FK failure), and legacy V4 rows list Allowed=true
	// through both V4 and V5 list methods while V5 denied rows stay false.
	require.NoError(t, st.RecordEvidenceAccess(ctx, domain.EvidenceAccessLog{
		CaptureID: cap.ID, Actor: "v4-op", Action: domain.EvidenceAccessRead,
		CreatedAt: now.Add(2 * time.Second),
	}))
	v4Logs, err := st.ListEvidenceAccessLog(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, v4Logs, 3)
	require.Equal(t, "op-1", v4Logs[0].Actor)
	require.True(t, v4Logs[0].Allowed)
	require.False(t, v4Logs[1].Allowed)
	require.Equal(t, "v4-op", v4Logs[2].Actor)
	require.True(t, v4Logs[2].Allowed)
	require.Equal(t, cap.ID, v4Logs[2].EvidenceID)
	require.Equal(t, cap.ID, v4Logs[2].CaptureID)
	logs, err = st.ListEvidenceAccessLogs(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, logs, 3)
	require.True(t, logs[2].Allowed)
	require.Equal(t, cap.ID, logs[2].CaptureID)

	// Defense in depth: an exemption lookup fails closed when the capture row is
	// already purged even if the exemption itself was not revoked by the purge
	// call. Simulate a pre-existing purged capture directly in SQL.
	exPromo := domain.EvidenceExemption{
		ID: "ex-promo", CaptureID: promoted.ID, ArtifactID: "art-1", ContentSHA256: hashA,
		Scope: domain.EvidenceScopeReport, Reason: "report", ApprovedBy: "op-1",
		ApprovedAt: now, CreatedAt: now,
	}
	require.NoError(t, st.CreateEvidenceExemption(ctx, exPromo))
	_, err = st.GetActiveEvidenceExemption(ctx, promoted.ID, domain.EvidenceScopeReport, hashA, now.Add(time.Minute))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx,
		`UPDATE target_evidence SET purged_at=?, custody_status='purged' WHERE id=?`,
		formatTime(now.Add(5*time.Minute)), promoted.ID)
	require.NoError(t, err)
	_, err = st.GetActiveEvidenceExemption(ctx, promoted.ID, domain.EvidenceScopeReport, hashA, now.Add(time.Minute))
	require.ErrorIs(t, err, ErrNotFound, "purged capture must fail exemption lookup closed")

	// Purge clears raw readability, V4 storage refs and vault_ref, revokes
	// active exemptions transactionally, and retains metadata/hashes/audit.
	purgeAt := now.Add(4 * time.Minute)
	require.NoError(t, st.UpdateEvidenceCapturePurge(ctx, cap.ID, purgeAt))
	purged, err := st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.False(t, purged.RawReadable)
	require.Equal(t, domain.CustodyPurged, purged.Custody)
	require.True(t, purgeAt.Equal(purged.PurgedAt))
	require.Empty(t, purged.VaultRef, "purge must clear vault_ref")
	require.Equal(t, hashA, purged.PlaintextSHA256)
	require.Equal(t, hashB, purged.CiphertextSHA256)
	_, err = st.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeUI, hashA, purgeAt)
	require.ErrorIs(t, err, ErrNotFound, "purge revokes active exemptions")
	exemptionsAfterPurge, err := st.ListEvidenceExemptions(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, exemptionsAfterPurge, 2)
	for _, row := range exemptionsAfterPurge {
		require.False(t, row.RevokedAt.IsZero(), "all exemptions for purged capture must be revoked")
	}
	for _, row := range exemptionsAfterPurge {
		if row.ID == active2.ID {
			require.True(t, purgeAt.Equal(row.RevokedAt), "active exemption revoked at purge time")
		}
	}
	require.ErrorIs(t, st.UpdateEvidenceCapturePurge(ctx, "missing", now), ErrNotFound)
}

func TestEvidenceCapturePromotionStore(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	eng := seedEngagement(t, st)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	hashA := "sha256:" + strings.Repeat("a", 64)
	hashB := "sha256:" + strings.Repeat("b", 64)
	seed := domain.EvidenceCapture{
		ID: "cap-seed-store", EngagementID: eng.ID,
		Class: domain.SecretClassLabSeed, OriginClass: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		Source: "lab-seed", ArtifactID: "art-1",
		PlaintextSHA256: hashA, CiphertextSHA256: hashB,
		SizeBytes: 8, RawReadable: false, CapturedAt: now,
	}
	require.NoError(t, st.CreateEvidenceCapture(ctx, seed))
	prov := `{"promoted_from_lab_seed":true,"promoted_by":"op-1"}`
	require.NoError(t, st.UpdateEvidenceCapturePromotion(ctx, seed.ID, prov, now.Add(time.Minute)))
	got, err := st.GetEvidenceCapture(ctx, seed.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, got.Class)
	require.Equal(t, domain.SecretClassLabSeed, got.OriginClass)
	require.True(t, got.RawReadable)
	require.False(t, got.Exempt, "promotion alone must not set exempt=1 without an exemption row")
	require.Equal(t, "evidence_raw:read", got.AccessPolicy)
	require.JSONEq(t, prov, got.ProvenanceJSON)
	require.Equal(t, hashA, got.PlaintextSHA256)
	require.Equal(t, hashB, got.CiphertextSHA256)
	require.True(t, now.Add(time.Minute).Equal(got.UpdatedAt))
	require.NoError(t, got.Validate())

	// Non-lab-seed captures cannot be promoted, missing ids return ErrNotFound.
	target := domain.EvidenceCapture{
		ID: "cap-target-store", EngagementID: eng.ID,
		Class: domain.SecretClassTargetEvidence, OriginClass: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindOther, Format: "generic_secret",
		Source: "target", PlaintextSHA256: hashA, CiphertextSHA256: hashB,
		SizeBytes: 1, RawReadable: true, CapturedAt: now,
	}
	require.NoError(t, st.CreateEvidenceCapture(ctx, target))
	err = st.UpdateEvidenceCapturePromotion(ctx, target.ID, prov, now)
	require.ErrorIs(t, err, ErrConflict)
	require.ErrorIs(t, st.UpdateEvidenceCapturePromotion(ctx, "missing", prov, now), ErrNotFound)
}
