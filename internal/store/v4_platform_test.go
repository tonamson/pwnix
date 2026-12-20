package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

const v4TestNPMIntegrity = "sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg=="

func v4StoreTime() time.Time {
	return time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
}

func v4StoreHash(ch byte) string {
	return "sha256:" + strings.Repeat(string(ch), 64)
}

func v4SeedEngagement(t *testing.T, st *Store, id string) {
	t.Helper()
	now := v4StoreTime()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "engagement " + id, Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func v4SeedArtifact(t *testing.T, st *Store, id string) {
	t.Helper()
	now := v4StoreTime()
	require.NoError(t, st.CreateArtifact(context.Background(), domain.Artifact{
		ID: id, Path: "/tmp/" + id, MediaType: "application/octet-stream", Size: 16,
		SHA256: strings.Repeat("a", 64), Provenance: "v4:test", Trust: "untrusted", CreatedAt: now,
	}))
}

func v4AppArtifactHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func v4CreateAppArtifact(t *testing.T, st *Store, engagementID, artifactID, appID string, status domain.AppArtifactStatus) domain.AppArtifact {
	t.Helper()
	ctx := context.Background()
	now := v4StoreTime()
	app := domain.AppArtifact{
		ID: appID, EngagementID: engagementID, ArtifactID: artifactID, Kind: "apk",
		TargetKind: domain.AppTargetMobileAndroid, Filename: appID + ".apk",
		SHA256: v4AppArtifactHash(appID), SizeBytes: 16, PackageID: "com.example." + appID,
		Version: "1.0.0", Trust: "untrusted", Status: domain.AppArtifactUploaded,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateAppArtifact(ctx, app))
	if status != "" && status != domain.AppArtifactUploaded {
		require.NoError(t, st.UpdateAppArtifactStatus(ctx, app.ID, status))
		app.Status = status
	}
	return app
}

func v4MigrationTables() []string {
	return []string{
		"rea_providers", "rea_analyses", "app_artifacts", "platform_targets",
		"mobile_devices", "mobile_app_authorizations", "capability_registry",
		"tool_profiles", "mitm_sessions", "iap_fixtures", "iap_skus",
		"iap_orders", "iap_receipts", "iap_ledger_entries", "target_evidence",
		"evidence_access_log", "impact_proofs",
	}
}

func v4ForeignKeyTarget(t *testing.T, db *sql.DB, table, column string) (string, string, bool) {
	t.Helper()
	rows, err := db.Query(`PRAGMA foreign_key_list(` + table + `)`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var id, seq int
		var refTable, from, to, onUpdate, onDelete, match string
		require.NoError(t, rows.Scan(&id, &seq, &refTable, &from, &to, &onUpdate, &onDelete, &match))
		if from == column {
			return refTable, onDelete, true
		}
	}
	require.NoError(t, rows.Err())
	return "", "", false
}

func TestV4MigrationUpDown(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 24))
	for _, table := range v4MigrationTables() {
		require.False(t, tableExists(t, db, table), "V4 table %s must not exist before 00025", table)
	}

	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 25))
	require.Equal(t, int64(25), assistantMigrationVersion(t, db))
	for _, table := range v4MigrationTables() {
		require.True(t, tableExists(t, db, table), "missing V4 table %s", table)
	}
	for _, index := range []string{
		"idx_rea_analyses_engagement_created", "idx_app_artifacts_engagement",
		"idx_platform_targets_engagement_kind", "idx_mobile_devices_engagement",
		"idx_mobile_app_authorizations_engagement", "idx_capability_registry_status",
		"idx_tool_profiles_kind_status", "idx_mitm_sessions_engagement_status",
		"idx_iap_orders_fixture_account", "idx_iap_ledger_fixture_account",
		"idx_target_evidence_engagement_custody", "idx_evidence_access_log_evidence",
		"idx_impact_proofs_engagement_goal",
	} {
		require.True(t, objectExists(t, db, "index", index), "missing V4 index %s", index)
	}

	requiredColumns := map[string][]string{
		"rea_providers": {
			"id", "name", "kind", "version", "node_version", "image_ref", "image_digest",
			"npm_integrity", "status", "capabilities_json", "license_json", "verified_at",
			"created_at", "updated_at",
		},
		"rea_analyses": {
			"id", "engagement_id", "artifact_id", "provider_id", "target_kind", "status",
			"request_json", "evidence_artifact_id", "coverage_json", "error_code",
			"error_detail", "started_at", "completed_at", "created_at", "updated_at",
		},
		"app_artifacts": {
			"id", "engagement_id", "artifact_id", "kind", "target_kind", "filename",
			"sha256", "size_bytes", "package_id", "bundle_id", "version", "trust",
			"status", "metadata_json", "created_at", "updated_at",
		},
		"platform_targets": {
			"id", "engagement_id", "target_kind", "name", "platform", "endpoint",
			"package_id", "artifact_id", "device_id", "authorization_note",
			"authorized_by", "status", "metadata_json", "created_at", "updated_at",
		},
		"mobile_devices": {
			"id", "engagement_id", "platform", "profile", "endpoint", "adb_serial",
			"device_udid", "status", "authorized_by", "authorization_note",
			"metadata_json", "created_at", "updated_at",
		},
		"mobile_app_authorizations": {
			"id", "engagement_id", "artifact_id", "platform", "package_id", "bundle_id",
			"sha256", "status", "authorized_by", "authorization_note", "created_at", "updated_at",
		},
		"capability_registry": {
			"name", "status", "reason", "detail_json", "probe_hash", "verified_at", "updated_at",
		},
		"tool_profiles": {
			"name", "target_kind", "kind", "image_ref", "image_digest", "status",
			"requirements_json", "capabilities_json", "verified_at", "created_at", "updated_at",
		},
		"mitm_sessions": {
			"id", "engagement_id", "target_id", "app_artifact_id", "status", "profile",
			"ca_ref", "capture_artifact_id", "error_code", "created_at", "updated_at",
		},
		"iap_fixtures": {
			"id", "engagement_id", "name", "status", "seed_json", "created_at", "updated_at",
		},
		"iap_skus": {
			"id", "fixture_id", "sku", "kind", "price_cents", "currency", "metadata_json",
		},
		"iap_orders": {
			"id", "fixture_id", "account_id", "sku", "quantity", "total_cents", "status",
			"created_at", "updated_at",
		},
		"iap_receipts": {
			"id", "fixture_id", "account_id", "sku", "receipt_hash", "status",
			"issued_at", "consumed_at",
		},
		"iap_ledger_entries": {
			"id", "fixture_id", "account_id", "currency", "delta", "balance_after",
			"reason", "created_at",
		},
		"target_evidence": {
			"id", "engagement_id", "run_id", "node_id", "finding_id", "artifact_id",
			"secret_class", "kind", "encoding", "plaintext_sha256", "ciphertext_sha256",
			"size_bytes", "storage_ref", "key_version", "capture_source", "custody_status",
			"access_policy", "exempt", "retention_until", "created_at", "updated_at",
		},
		"evidence_access_log": {
			"id", "evidence_id", "actor", "action", "request_hash", "created_at",
		},
		"impact_proofs": {
			"id", "engagement_id", "goal", "kind", "target_ref", "before_json",
			"after_json", "proof_sha256", "evidence_ids_json", "verified_by", "status",
			"created_at", "updated_at",
		},
	}
	for table, cols := range requiredColumns {
		got := tableColumns(t, db, table)
		for _, col := range cols {
			require.True(t, got[col], "table %s missing column %s", table, col)
		}
	}

	fkExpectations := []struct {
		table, column, refTable, onDelete string
	}{
		{"rea_analyses", "engagement_id", "engagements", "CASCADE"},
		{"rea_analyses", "artifact_id", "app_artifacts", "CASCADE"},
		{"rea_analyses", "provider_id", "rea_providers", "SET NULL"},
		{"app_artifacts", "engagement_id", "engagements", "CASCADE"},
		{"app_artifacts", "artifact_id", "artifacts", "CASCADE"},
		{"platform_targets", "engagement_id", "engagements", "CASCADE"},
		{"platform_targets", "artifact_id", "app_artifacts", "SET NULL"},
		{"platform_targets", "device_id", "mobile_devices", "SET NULL"},
		{"mobile_devices", "engagement_id", "engagements", "CASCADE"},
		{"mobile_app_authorizations", "engagement_id", "engagements", "CASCADE"},
		{"mobile_app_authorizations", "artifact_id", "app_artifacts", "CASCADE"},
		{"mitm_sessions", "engagement_id", "engagements", "CASCADE"},
		{"mitm_sessions", "target_id", "platform_targets", "SET NULL"},
		{"mitm_sessions", "app_artifact_id", "app_artifacts", "SET NULL"},
		{"mitm_sessions", "capture_artifact_id", "artifacts", "SET NULL"},
		{"iap_fixtures", "engagement_id", "engagements", "CASCADE"},
		{"iap_skus", "fixture_id", "iap_fixtures", "CASCADE"},
		{"iap_orders", "fixture_id", "iap_fixtures", "CASCADE"},
		{"iap_receipts", "fixture_id", "iap_fixtures", "CASCADE"},
		{"iap_ledger_entries", "fixture_id", "iap_fixtures", "CASCADE"},
		{"target_evidence", "engagement_id", "engagements", "CASCADE"},
		{"target_evidence", "finding_id", "findings", "SET NULL"},
		{"evidence_access_log", "evidence_id", "target_evidence", "CASCADE"},
		{"impact_proofs", "engagement_id", "engagements", "CASCADE"},
	}
	for _, fk := range fkExpectations {
		ref, onDelete, ok := v4ForeignKeyTarget(t, db, fk.table, fk.column)
		require.True(t, ok, "%s.%s missing foreign key", fk.table, fk.column)
		require.Equal(t, fk.refTable, ref, "%s.%s reference", fk.table, fk.column)
		require.Equal(t, fk.onDelete, onDelete, "%s.%s on delete", fk.table, fk.column)
	}

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 24))
	require.Equal(t, int64(24), assistantMigrationVersion(t, db))
	for _, table := range v4MigrationTables() {
		require.False(t, tableExists(t, db, table), "V4 table %s must be dropped by down migration", table)
	}
	require.True(t, tableExists(t, db, "engagements"), "legacy table must survive V4 down")

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, embeddedLatestMigrationVersion(t), assistantMigrationVersion(t, db))
	for _, table := range v4MigrationTables() {
		require.True(t, tableExists(t, db, table), "V4 table %s must exist after re-up", table)
	}
}

func TestV4StateTransitions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	v4SeedArtifact(t, st, "art-1")
	v4CreateAppArtifact(t, st, "eng-1", "art-1", "app-art-1", domain.AppArtifactValidated)
	now := v4StoreTime()

	analysis := domain.REAAnalysis{
		ID: "an-1", EngagementID: "eng-1", ArtifactID: "app-art-1",
		TargetKind: domain.AppTargetMobileAndroid, Status: domain.REAAnalysisQueued,
		RequestJSON: "{}", CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateREAAnalysis(ctx, analysis))
	require.Error(t, st.UpdateREAAnalysisStatus(ctx, "an-1", domain.REAAnalysisCompleted, "", ""), "queued cannot jump to completed")
	require.NoError(t, st.UpdateREAAnalysisStatus(ctx, "an-1", domain.REAAnalysisRunning, "", ""))
	gotAnalysis, err := st.GetREAAnalysis(ctx, "an-1")
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisRunning, gotAnalysis.Status)
	require.False(t, gotAnalysis.StartedAt.IsZero())
	require.NoError(t, st.UpdateREAAnalysisStatus(ctx, "an-1", domain.REAAnalysisCompleted, "", ""))
	gotAnalysis, err = st.GetREAAnalysis(ctx, "an-1")
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, gotAnalysis.Status)
	require.False(t, gotAnalysis.CompletedAt.IsZero())
	require.Error(t, st.UpdateREAAnalysisStatus(ctx, "an-1", domain.REAAnalysisRunning, "", ""), "terminal state is immutable")
	require.ErrorIs(t, st.UpdateREAAnalysisStatus(ctx, "missing", domain.REAAnalysisRunning, "", ""), ErrNotFound)

	// Terminal REA analyses reject output-field rewrites via UpdateREAAnalysis.
	rewrite := *gotAnalysis
	rewrite.EvidenceIDs = []string{"ev-rewritten"}
	rewrite.CoverageJSON = `{"rewritten":true}`
	err = st.UpdateREAAnalysis(ctx, rewrite)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrConflict)
	afterRewrite, err := st.GetREAAnalysis(ctx, "an-1")
	require.NoError(t, err)
	require.Empty(t, afterRewrite.EvidenceIDs)
	require.Equal(t, `{}`, afterRewrite.CoverageJSON)

	// Valid queued -> running -> completed output update still works.
	analysis2 := analysis
	analysis2.ID = "an-2"
	require.NoError(t, st.CreateREAAnalysis(ctx, analysis2))
	analysis2.Status = domain.REAAnalysisRunning
	require.NoError(t, st.UpdateREAAnalysis(ctx, analysis2))
	analysis2.Status = domain.REAAnalysisCompleted
	analysis2.EvidenceIDs = []string{"ev-output"}
	analysis2.CoverageJSON = `{"hypotheses":1}`
	require.NoError(t, st.UpdateREAAnalysis(ctx, analysis2))
	gotAnalysis2, err := st.GetREAAnalysis(ctx, "an-2")
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, gotAnalysis2.Status)
	require.Equal(t, []string{"ev-output"}, gotAnalysis2.EvidenceIDs)
	require.False(t, gotAnalysis2.StartedAt.IsZero())
	require.False(t, gotAnalysis2.CompletedAt.IsZero())

	// Creation only allows initial lifecycle states.
	require.ErrorIs(t, st.CreateREAAnalysis(ctx, domain.REAAnalysis{
		ID: "an-running", EngagementID: "eng-1", ArtifactID: "app-art-1",
		TargetKind: domain.AppTargetMobileAndroid, Status: domain.REAAnalysisRunning,
		RequestJSON: "{}", CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}), ErrConflict)
	require.ErrorIs(t, st.CreateREAAnalysis(ctx, domain.REAAnalysis{
		ID: "an-completed", EngagementID: "eng-1", ArtifactID: "app-art-1",
		TargetKind: domain.AppTargetMobileAndroid, Status: domain.REAAnalysisCompleted,
		RequestJSON: "{}", CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}), ErrConflict)

	// App artifact lifecycle.
	appArtifact := domain.AppArtifact{
		ID: "app-1", EngagementID: "eng-1", ArtifactID: "art-1", Kind: "apk",
		TargetKind: domain.AppTargetMobileAndroid, Filename: "fixture.apk",
		SHA256: strings.Repeat("b", 64), SizeBytes: 16, PackageID: "com.example.app",
		Version: "1.0.0", Trust: "untrusted", Status: domain.AppArtifactUploaded,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateAppArtifact(ctx, appArtifact))
	require.ErrorIs(t, st.CreateAppArtifact(ctx, domain.AppArtifact{
		ID: "app-direct-validated", EngagementID: "eng-1", ArtifactID: "art-1", Kind: "apk",
		TargetKind: domain.AppTargetMobileAndroid, Filename: "direct.apk",
		SHA256: strings.Repeat("e", 64), SizeBytes: 16, PackageID: "com.example.direct",
		Version: "1.0.0", Trust: "untrusted", Status: domain.AppArtifactValidated,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}), ErrConflict, "app artifact creation must start uploaded")
	require.Error(t, st.UpdateAppArtifactStatus(ctx, "app-1", domain.AppArtifactUploaded))
	require.NoError(t, st.UpdateAppArtifactStatus(ctx, "app-1", domain.AppArtifactValidated))
	require.Error(t, st.UpdateAppArtifactStatus(ctx, "app-1", domain.AppArtifactUploaded), "validated is not reversible")
	require.ErrorIs(t, st.UpdateAppArtifactStatus(ctx, "missing", domain.AppArtifactValidated), ErrNotFound)

	// Tool profile lifecycle.
	profile := domain.ToolProfile{
		Name: "adb_action", TargetKind: domain.AppTargetMobileAndroid, Kind: "dynamic",
		ImageRef: "pwnix-android-tools:local",
		Status:   domain.ToolProfileDeclared, RequirementsJSON: "{}", CapabilitiesJSON: "[]",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.UpsertToolProfile(ctx, profile))
	require.ErrorIs(t, st.UpsertToolProfile(ctx, domain.ToolProfile{
		Name: "adb_direct_verified", TargetKind: domain.AppTargetMobileAndroid, Kind: "dynamic",
		ImageRef: "pwnix-android-tools:local", ImageDigest: "sha256:" + strings.Repeat("c", 64),
		Status: domain.ToolProfileVerified, RequirementsJSON: "{}", CapabilitiesJSON: "[]",
		VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}), ErrConflict, "tool profile creation must start declared")
	require.Error(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfileAvailable, "sha256:"+strings.Repeat("c", 64), now), "declared cannot become available")
	require.NoError(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfilePulling, "", time.Time{}))
	require.Error(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfileVerified, "", time.Time{}), "verified requires digest and verification time")
	require.NoError(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfileVerified, "sha256:"+strings.Repeat("c", 64), now))
	require.NoError(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfileAvailable, "", time.Time{}))
	gotProfile, err := st.GetToolProfile(ctx, "adb_action")
	require.NoError(t, err)
	require.Equal(t, domain.ToolProfileAvailable, gotProfile.Status)
	require.ErrorIs(t, st.UpdateToolProfileStatus(ctx, "missing", domain.ToolProfilePulling, "", time.Time{}), ErrNotFound)

	// Impact proof lifecycle with verifier independence.
	proof := domain.ImpactProof{
		ID: "proof-1", EngagementID: "eng-1", Goal: domain.GoalCurrencyOrItemMinting,
		Kind: "server_ledger", TargetRef: "target-1", BeforeJSON: `{"balance":0}`,
		AfterJSON: `{"balance":10}`, ProofSHA256: v4StoreHash('d'),
		EvidenceIDs: []string{"ev-1"}, ExploitActor: "exploit-1",
		Status: domain.ImpactProofDraft, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateImpactProof(ctx, proof))
	directVerified := proof
	directVerified.ID = "proof-direct-verified"
	directVerified.Status = domain.ImpactProofVerified
	directVerified.VerifiedBy = "verifier-1"
	require.ErrorIs(t, st.CreateImpactProof(ctx, directVerified), ErrConflict, "impact proof creation must start draft")
	directRejected := proof
	directRejected.ID = "proof-direct-rejected"
	directRejected.Status = domain.ImpactProofRejected
	require.ErrorIs(t, st.CreateImpactProof(ctx, directRejected), ErrConflict, "impact proof creation must start draft")
	require.Error(t, st.UpdateImpactProofStatus(ctx, "proof-1", domain.ImpactProofVerified, "exploit-1"))
	require.NoError(t, st.UpdateImpactProofStatus(ctx, "proof-1", domain.ImpactProofVerified, "verifier-1"))
	gotProof, err := st.GetImpactProof(ctx, "proof-1")
	require.NoError(t, err)
	require.Equal(t, domain.ImpactProofVerified, gotProof.Status)
	require.Equal(t, "verifier-1", gotProof.VerifiedBy)
	require.Error(t, st.UpdateImpactProofStatus(ctx, "proof-1", domain.ImpactProofDraft, ""), "verified is immutable")
	require.ErrorIs(t, st.UpdateImpactProofStatus(ctx, "missing", domain.ImpactProofRejected, "verifier-1"), ErrNotFound)

	proof2 := proof
	proof2.ID = "proof-2"
	require.NoError(t, st.CreateImpactProof(ctx, proof2))
	require.NoError(t, st.UpdateImpactProofStatus(ctx, "proof-2", domain.ImpactProofRejected, "verifier-1"))
	require.Error(t, st.UpdateImpactProofStatus(ctx, "proof-2", domain.ImpactProofVerified, "verifier-2"))
}

func TestV4ErrorCodesUnique(t *testing.T) {
	expected := []string{
		"rea_provider_unavailable", "rea_version_unverified", "rea_node_unsupported",
		"rea_evidence_too_large", "rea_integrity_mismatch", "app_artifact_invalid",
		"app_artifact_too_large", "app_artifact_unsupported", "capability_skip",
		"capability_probe_failed", "android_device_unavailable", "android_emulator_unavailable",
		"device_not_authorized", "frida_unavailable", "frida_script_denied",
		"mitm_proxy_unavailable", "mitm_capture_untrusted", "ui_automation_unavailable",
		"desktop_lab_unavailable", "qemu_unavailable", "wine_unavailable",
		"ios_device_unavailable", "iap_fixture_unavailable", "lab_replay_unavailable",
		"provider_license_unverified", "unsupported_target_kind", "target_evidence_scope_denied",
		"target_evidence_too_large", "target_evidence_missing", "target_evidence_unauthorized",
		"target_evidence_redaction_failed", "target_evidence_purge_refused",
		"operator_secret_detected", "evidence_proof_required", "prompt_injection_blocked",
		"live_promotion_denied", "scope_denied", "approval_required", "rate_cap_exceeded",
	}
	codes := platform.ErrorCodes()
	require.Len(t, codes, 39)
	require.Equal(t, expected, codes)
	seen := map[string]bool{}
	for _, code := range codes {
		require.NotEmpty(t, code)
		require.False(t, seen[code], "duplicate error code %s", code)
		seen[code] = true
		require.True(t, platform.ValidErrorCode(code), code)
	}
	require.True(t, platform.IsCode(platform.Errorf(platform.CodeOperatorSecretDetected, "rejected"), platform.CodeOperatorSecretDetected))
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(platform.Errorf(platform.CodeOperatorSecretDetected, "rejected")))
}

func TestV4PlatformStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	v4SeedEngagement(t, st, "eng-2")
	v4SeedArtifact(t, st, "art-1")
	v4SeedArtifact(t, st, "art-2")
	now := v4StoreTime()

	provider := domain.REAProvider{
		ID: "rea-1", Name: "rea", Kind: "cli", Version: "7.1.0", NodeVersion: "24.22.1",
		ImageRef: "pwnix-tools-rea:local", ImageDigest: "sha256:" + strings.Repeat("1", 64),
		NPMIntegrity: v4TestNPMIntegrity, Status: domain.REAProviderVerified,
		CapabilitiesJSON: "[]", LicenseJSON: `{"spdx":"MIT"}`,
		VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateREAProvider(ctx, provider))
	gotProvider, err := st.GetREAProvider(ctx, "rea-1")
	require.NoError(t, err)
	require.Equal(t, "7.1.0", gotProvider.Version)
	require.ErrorIs(t, st.CreateREAProvider(ctx, provider), ErrConflict)
	providers, err := st.ListREAProviders(ctx)
	require.NoError(t, err)
	require.Len(t, providers, 1)

	app1 := domain.AppArtifact{
		ID: "app-1", EngagementID: "eng-1", ArtifactID: "art-1", Kind: "apk",
		TargetKind: domain.AppTargetMobileAndroid, Filename: "fixture.apk",
		SHA256: strings.Repeat("2", 64), SizeBytes: 16, PackageID: "com.example.app",
		Status: domain.AppArtifactUploaded, Trust: "untrusted", MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateAppArtifact(ctx, app1))
	require.NoError(t, st.UpdateAppArtifactStatus(ctx, "app-1", domain.AppArtifactValidated))
	dup := app1
	dup.ID = "app-dup"
	require.ErrorIs(t, st.CreateAppArtifact(ctx, dup), ErrConflict, "sha256 is unique per engagement")
	app2 := app1
	app2.ID = "app-2"
	app2.EngagementID = "eng-2"
	app2.ArtifactID = "art-2"
	require.NoError(t, st.CreateAppArtifact(ctx, app2), "same sha allowed in another engagement")
	apps, err := st.ListAppArtifacts(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, apps, 1)

	analysis := domain.REAAnalysis{
		ID: "an-1", EngagementID: "eng-1", ArtifactID: "app-1", ProviderID: "rea-1",
		TargetKind: domain.AppTargetMobileAndroid, Status: domain.REAAnalysisQueued,
		RequestJSON: `{"cmd":"inspect"}`, CoverageJSON: "{}", EvidenceIDs: []string{"ev-1"},
		Limitations: []string{"bounded"}, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateREAAnalysis(ctx, analysis))
	gotAnalysis, err := st.GetREAAnalysis(ctx, "an-1")
	require.NoError(t, err)
	require.Equal(t, []string{"ev-1"}, gotAnalysis.EvidenceIDs)
	require.Equal(t, []string{"bounded"}, gotAnalysis.Limitations)
	analyses, err := st.ListREAAnalyses(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, analyses, 1)

	device := domain.MobileDevice{
		ID: "dev-1", EngagementID: "eng-1", Platform: "android", Profile: "emulator",
		Endpoint: "tcp://127.0.0.1:5555", ADBSerial: "emulator-5554",
		Status: domain.MobileDeviceAuthorized, AuthorizedBy: "operator-1",
		AuthorizationNote: "owner emulator", MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateMobileDevice(ctx, device))
	gotDevice, err := st.GetMobileDevice(ctx, "dev-1")
	require.NoError(t, err)
	require.Equal(t, "emulator-5554", gotDevice.ADBSerial)
	devices, err := st.ListMobileDevices(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, devices, 1)

	authz := domain.MobileAppAuthorization{
		ID: "authz-1", EngagementID: "eng-1", ArtifactID: "app-1", Platform: "android",
		PackageID: "com.example.app", SHA256: strings.Repeat("2", 64),
		Status: domain.MobileAppAuthorizationActive, AuthorizedBy: "operator-1",
		AuthorizationNote: "owner authorized", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateMobileAppAuthorization(ctx, authz))
	authzs, err := st.ListMobileAppAuthorizations(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, authzs, 1)

	target := domain.PlatformTarget{
		ID: "tgt-1", EngagementID: "eng-1", TargetKind: domain.AppTargetMobileAndroid,
		Name: "android-app", Platform: "android", PackageID: "com.example.app",
		ArtifactID: "app-1", DeviceID: "dev-1", AuthorizationNote: "owner authorized",
		AuthorizedBy: "operator-1", Status: domain.PlatformTargetAuthorized,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreatePlatformTarget(ctx, target))
	dupTarget := target
	dupTarget.ID = "tgt-dup"
	require.ErrorIs(t, st.CreatePlatformTarget(ctx, dupTarget), ErrConflict)
	gotTarget, err := st.GetPlatformTarget(ctx, "tgt-1")
	require.NoError(t, err)
	require.Equal(t, "app-1", gotTarget.ArtifactID)
	require.Equal(t, "dev-1", gotTarget.DeviceID)
	targets, err := st.ListPlatformTargets(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, targets, 1)
	unauthorized := target
	unauthorized.ID = "tgt-2"
	unauthorized.Name = "missing-auth"
	unauthorized.AuthorizationNote = ""
	err = st.CreatePlatformTarget(ctx, unauthorized)
	require.Error(t, err)
	require.Equal(t, "device_not_authorized", platform.Code(err))

	capRow := domain.Capability{
		Name: "android_device", Status: domain.CapabilityUnavailable, Reason: "no adb device",
		DetailJSON: "{}", ProbeHash: strings.Repeat("3", 64), UpdatedAt: now,
	}
	require.NoError(t, st.UpsertCapability(ctx, capRow))
	capRow.Status = domain.CapabilityAvailable
	capRow.Reason = "device ready"
	capRow.VerifiedAt = now
	require.NoError(t, st.UpsertCapability(ctx, capRow))
	gotCap, err := st.GetCapability(ctx, "android_device")
	require.NoError(t, err)
	require.Equal(t, domain.CapabilityAvailable, gotCap.Status)
	caps, err := st.ListCapabilities(ctx)
	require.NoError(t, err)
	require.Len(t, caps, 1)

	profile := domain.ToolProfile{
		Name: "adb_action", TargetKind: domain.AppTargetMobileAndroid, Kind: "dynamic",
		ImageRef: "pwnix-android-tools:local",
		Status:   domain.ToolProfileDeclared, RequirementsJSON: "{}", CapabilitiesJSON: "[]",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.UpsertToolProfile(ctx, profile))
	require.NoError(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfilePulling, "", time.Time{}))
	require.NoError(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfileVerified, "sha256:"+strings.Repeat("4", 64), now))
	require.NoError(t, st.UpdateToolProfileStatus(ctx, "adb_action", domain.ToolProfileAvailable, "", time.Time{}))
	gotProfile, err := st.GetToolProfile(ctx, "adb_action")
	require.NoError(t, err)
	require.Equal(t, "pwnix-android-tools:local", gotProfile.ImageRef)
	require.Equal(t, domain.ToolProfileAvailable, gotProfile.Status)
	profiles, err := st.ListToolProfiles(ctx)
	require.NoError(t, err)
	require.Len(t, profiles, 1)

	mitm := domain.MITMSession{
		ID: "mitm-1", EngagementID: "eng-1", TargetID: "tgt-1", AppArtifactID: "app-1",
		Status: domain.MITMSessionStarting, Profile: "lab-mitm", CARef: "ca-1",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateMITMSession(ctx, mitm))
	require.NoError(t, st.UpdateMITMSessionStatus(ctx, "mitm-1", domain.MITMSessionRunning))
	require.NoError(t, st.UpdateMITMSessionStatus(ctx, "mitm-1", domain.MITMSessionStopped))
	require.Error(t, st.UpdateMITMSessionStatus(ctx, "mitm-1", domain.MITMSessionRunning))
	sessions, err := st.ListMITMSessions(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, sessions, 1)

	fixture := domain.IAPFixture{
		ID: "fix-1", EngagementID: "eng-1", Name: "game-iap", Status: domain.IAPFixtureReady,
		SeedJSON: `{"accounts":["acct-1"]}`, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateIAPFixture(ctx, fixture))
	gotFixture, err := st.GetIAPFixture(ctx, "fix-1")
	require.NoError(t, err)
	require.Equal(t, "game-iap", gotFixture.Name)
	fixtures, err := st.ListIAPFixtures(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, fixtures, 1)

	sku := domain.IAPSKU{
		ID: "sku-1", FixtureID: "fix-1", SKU: "coins-100", Kind: domain.IAPSKUConsumable,
		PriceCents: 99, Currency: "USD", MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateIAPSKU(ctx, sku))
	dupSKU := sku
	dupSKU.ID = "sku-dup"
	require.ErrorIs(t, st.CreateIAPSKU(ctx, dupSKU), ErrConflict)
	skus, err := st.ListIAPSKUs(ctx, "fix-1")
	require.NoError(t, err)
	require.Len(t, skus, 1)

	order := domain.IAPOrder{
		ID: "ord-1", FixtureID: "fix-1", AccountID: "acct-1", SKU: "coins-100",
		Quantity: 1, TotalCents: 99, Status: domain.IAPOrderCompleted,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateIAPOrder(ctx, order))
	orders, err := st.ListIAPOrders(ctx, "fix-1", "acct-1")
	require.NoError(t, err)
	require.Len(t, orders, 1)

	receipt := domain.IAPReceipt{
		ID: "rcpt-1", FixtureID: "fix-1", AccountID: "acct-1", SKU: "coins-100",
		ReceiptHash: "receipt-hash-1", Status: domain.IAPReceiptIssued,
		IssuedAt: now,
	}
	require.NoError(t, st.CreateIAPReceipt(ctx, receipt))
	dupReceipt := receipt
	dupReceipt.ID = "rcpt-dup"
	require.ErrorIs(t, st.CreateIAPReceipt(ctx, dupReceipt), ErrConflict)
	gotReceipt, err := st.GetIAPReceiptByHash(ctx, "fix-1", "receipt-hash-1")
	require.NoError(t, err)
	require.Equal(t, "rcpt-1", gotReceipt.ID)
	consumedAt := now.Add(time.Minute)
	require.NoError(t, st.UpdateIAPReceiptStatus(ctx, "rcpt-1", domain.IAPReceiptConsumed, consumedAt))
	gotReceipt, err = st.GetIAPReceipt(ctx, "rcpt-1")
	require.NoError(t, err)
	require.Equal(t, domain.IAPReceiptConsumed, gotReceipt.Status)
	require.True(t, consumedAt.Equal(gotReceipt.ConsumedAt))

	entry := domain.IAPLedgerEntry{
		ID: "led-1", FixtureID: "fix-1", AccountID: "acct-1", Currency: "USD",
		Delta: 100, BalanceAfter: 100, Reason: "purchase", CreatedAt: now,
	}
	require.NoError(t, st.CreateIAPLedgerEntry(ctx, entry))
	entries, err := st.ListIAPLedgerEntries(ctx, "fix-1", "acct-1")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, int64(100), entries[0].BalanceAfter)

	proof := domain.ImpactProof{
		ID: "proof-1", EngagementID: "eng-1", Goal: domain.GoalPaymentOrEntitlementAbuse,
		Kind: "server_state", TargetRef: "tgt-1", BeforeJSON: `{"entitled":false}`,
		AfterJSON: `{"entitled":true}`, ProofSHA256: v4StoreHash('5'),
		EvidenceIDs: []string{"ev-1"}, ExploitActor: "exploit-1",
		Status: domain.ImpactProofDraft, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateImpactProof(ctx, proof))
	proofs, err := st.ListImpactProofs(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, proofs, 1)

	// Deleting the engagement cascades V4 engagement-scoped rows.
	require.NoError(t, st.DeleteEngagement(ctx, "eng-1"))
	for table, want := range map[string]int{
		"rea_analyses": 0, "app_artifacts": 1, "platform_targets": 0,
		"mobile_devices": 0, "mobile_app_authorizations": 0, "mitm_sessions": 0,
		"iap_fixtures": 0, "iap_skus": 0, "iap_orders": 0, "iap_receipts": 0,
		"iap_ledger_entries": 0, "impact_proofs": 0,
	} {
		var count int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, want, count, "table %s cascade count", table)
	}
}

func TestV4CapabilityContract(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := v4StoreTime()

	// Missing capability fails closed with the capability-specific code.
	_, err := platform.RequireCapability(ctx, st, platform.CapAndroidDevice)
	require.Error(t, err)
	require.Equal(t, "android_device_unavailable", platform.Code(err))

	// Unavailable with reason maps to the capability-specific code.
	require.NoError(t, st.UpsertCapability(ctx, domain.Capability{
		Name: "android_device", Status: domain.CapabilityUnavailable, Reason: "no adb device",
		DetailJSON: "{}", ProbeHash: strings.Repeat("a", 64), UpdatedAt: now,
	}))
	_, err = platform.RequireCapability(ctx, st, platform.CapAndroidDevice)
	require.Error(t, err)
	require.Equal(t, "android_device_unavailable", platform.Code(err))

	// License-gated fails with provider_license_unverified.
	require.NoError(t, st.UpsertCapability(ctx, domain.Capability{
		Name: "frida_instrument", Status: domain.CapabilityLicenseGated, Reason: "license acknowledgment required",
		DetailJSON: "{}", UpdatedAt: now,
	}))
	_, err = platform.RequireCapability(ctx, st, platform.CapFridaInstrument)
	require.Error(t, err)
	require.Equal(t, "provider_license_unverified", platform.Code(err))

	// Verified available capability passes.
	require.NoError(t, st.UpsertCapability(ctx, domain.Capability{
		Name: "android_device", Status: domain.CapabilityAvailable, Reason: "emulator reachable",
		DetailJSON: `{"endpoint":"tcp://127.0.0.1:5555"}`, ProbeHash: strings.Repeat("b", 64),
		VerifiedAt: now, UpdatedAt: now,
	}))
	got, err := platform.RequireCapability(ctx, st, platform.CapAndroidDevice)
	require.NoError(t, err)
	require.Equal(t, platform.CapabilityAvailable, got.Status)
}

func TestV4ValidatedArtifactBindingRequired(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	v4SeedEngagement(t, st, "eng-2")
	v4SeedArtifact(t, st, "art-1")
	now := v4StoreTime()

	v4CreateAppArtifact(t, st, "eng-1", "art-1", "app-uploaded", domain.AppArtifactUploaded)
	v4CreateAppArtifact(t, st, "eng-1", "art-1", "app-rejected", domain.AppArtifactRejected)
	v4CreateAppArtifact(t, st, "eng-1", "art-1", "app-quarantined", domain.AppArtifactQuarantined)
	validated := v4CreateAppArtifact(t, st, "eng-1", "art-1", "app-validated", domain.AppArtifactValidated)
	v4CreateAppArtifact(t, st, "eng-2", "art-1", "app-other-eng", domain.AppArtifactValidated)

	nonBindable := []string{"app-uploaded", "app-rejected", "app-quarantined", "app-missing", "app-other-eng"}
	for _, artifactID := range nonBindable {
		target := domain.PlatformTarget{
			ID: "tgt-" + artifactID, EngagementID: "eng-1", TargetKind: domain.AppTargetMobileAndroid,
			Name: "target-" + artifactID, Platform: "android", ArtifactID: artifactID,
			AuthorizationNote: "owner authorized", AuthorizedBy: "operator-1",
			Status: domain.PlatformTargetAuthorized, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		err := st.CreatePlatformTarget(ctx, target)
		require.Error(t, err, "target %s", artifactID)
		require.Equal(t, "app_artifact_invalid", platform.Code(err), "target %s", artifactID)

		authz := domain.MobileAppAuthorization{
			ID: "authz-" + artifactID, EngagementID: "eng-1", ArtifactID: artifactID,
			Platform: "android", PackageID: "com.example.app", SHA256: v4AppArtifactHash(artifactID),
			Status: domain.MobileAppAuthorizationActive, AuthorizedBy: "operator-1",
			AuthorizationNote: "owner authorized", CreatedAt: now, UpdatedAt: now,
		}
		err = st.CreateMobileAppAuthorization(ctx, authz)
		require.Error(t, err, "authorization %s", artifactID)
		require.Equal(t, "app_artifact_invalid", platform.Code(err), "authorization %s", artifactID)

		analysis := domain.REAAnalysis{
			ID: "an-" + artifactID, EngagementID: "eng-1", ArtifactID: artifactID,
			TargetKind: domain.AppTargetMobileAndroid, Status: domain.REAAnalysisQueued,
			RequestJSON: "{}", CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		err = st.CreateREAAnalysis(ctx, analysis)
		require.Error(t, err, "analysis %s", artifactID)
		require.Equal(t, "app_artifact_invalid", platform.Code(err), "analysis %s", artifactID)
	}

	for table, query := range map[string]string{
		"platform_targets":          `SELECT COUNT(*) FROM platform_targets`,
		"mobile_app_authorizations": `SELECT COUNT(*) FROM mobile_app_authorizations`,
		"rea_analyses":              `SELECT COUNT(*) FROM rea_analyses`,
	} {
		var count int
		require.NoError(t, st.DB().QueryRowContext(ctx, query).Scan(&count))
		require.Zero(t, count, "table %s must not contain rejected bindings", table)
	}

	// A validated artifact in the same engagement can bind to all three.
	require.NoError(t, st.CreatePlatformTarget(ctx, domain.PlatformTarget{
		ID: "tgt-ok", EngagementID: "eng-1", TargetKind: domain.AppTargetMobileAndroid,
		Name: "target-ok", Platform: "android", ArtifactID: validated.ID,
		AuthorizationNote: "owner authorized", AuthorizedBy: "operator-1",
		Status: domain.PlatformTargetAuthorized, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateMobileAppAuthorization(ctx, domain.MobileAppAuthorization{
		ID: "authz-ok", EngagementID: "eng-1", ArtifactID: validated.ID,
		Platform: "android", PackageID: validated.PackageID, SHA256: validated.SHA256,
		Status: domain.MobileAppAuthorizationActive, AuthorizedBy: "operator-1",
		AuthorizationNote: "owner authorized", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateREAAnalysis(ctx, domain.REAAnalysis{
		ID: "an-ok", EngagementID: "eng-1", ArtifactID: validated.ID,
		TargetKind: domain.AppTargetMobileAndroid, Status: domain.REAAnalysisQueued,
		RequestJSON: "{}", CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
}

func TestV4REAProviderPinsFailClosedInStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := v4StoreTime()
	valid := domain.REAProvider{
		ID: "rea-1", Name: "rea", Kind: "cli", Version: "7.1.0", NodeVersion: "24.22.1",
		ImageRef: "pwnix-tools-rea:local", ImageDigest: "sha256:" + strings.Repeat("7", 64),
		NPMIntegrity: v4TestNPMIntegrity, Status: domain.REAProviderVerified,
		CapabilitiesJSON: "[]", LicenseJSON: "{}", VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	for name, mutate := range map[string]func(*domain.REAProvider){
		"missing npm integrity": func(p *domain.REAProvider) { p.NPMIntegrity = "" },
		"malformed digest":      func(p *domain.REAProvider) { p.ImageDigest = "sha256:bad" },
		"latest image":          func(p *domain.REAProvider) { p.ImageRef = "pwnix-tools-rea:latest" },
		"no verified_at":        func(p *domain.REAProvider) { p.VerifiedAt = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			p := valid
			mutate(&p)
			require.Error(t, st.CreateREAProvider(ctx, p))
			require.Error(t, st.UpsertREAProvider(ctx, p))
		})
	}
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM rea_providers`).Scan(&count))
	require.Zero(t, count, "invalid providers must not persist")
	unverified := domain.REAProvider{
		ID: "rea-unverified", Name: "rea", Kind: "cli", Status: domain.REAProviderUnverified,
		CapabilitiesJSON: "[]", LicenseJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateREAProvider(ctx, unverified))
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM rea_providers`).Scan(&count))
	require.Equal(t, 1, count)
}

func TestV4PlatformStoreValidationErrors(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	v4SeedArtifact(t, st, "art-1")
	now := v4StoreTime()

	// Invalid target kind is rejected with canonical code.
	analysis := domain.REAAnalysis{
		ID: "an-bad", EngagementID: "eng-1", ArtifactID: "app-1", TargetKind: "bogus",
		Status: domain.REAAnalysisQueued, RequestJSON: "{}", CoverageJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	err := st.CreateREAAnalysis(ctx, analysis)
	require.Error(t, err)
	require.Equal(t, "unsupported_target_kind", platform.Code(err))

	// Missing engagement is rejected by FK and not silently stored.
	app := domain.AppArtifact{
		ID: "app-orphan", EngagementID: "missing", ArtifactID: "art-1", Kind: "apk",
		TargetKind: domain.AppTargetMobileAndroid, Filename: "x.apk",
		SHA256: strings.Repeat("6", 64), Trust: "untrusted",
		Status: domain.AppArtifactUploaded, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.Error(t, st.CreateAppArtifact(ctx, app))
}

func TestV4MobileAppAuthorizationConsistencyRejected(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	v4SeedArtifact(t, st, "art-1")
	validated := v4CreateAppArtifact(t, st, "eng-1", "art-1", "app-consistency", domain.AppArtifactValidated)
	now := v4StoreTime()
	base := domain.MobileAppAuthorization{
		ID: "authz-consistent", EngagementID: "eng-1", ArtifactID: validated.ID,
		Platform: "android", PackageID: validated.PackageID, SHA256: validated.SHA256,
		Status: domain.MobileAppAuthorizationActive, AuthorizedBy: "operator-1",
		AuthorizationNote: "owner authorized", CreatedAt: now, UpdatedAt: now,
	}
	for name, mutate := range map[string]func(*domain.MobileAppAuthorization){
		"package mismatch": func(a *domain.MobileAppAuthorization) { a.PackageID = "com.other.app" },
		"sha mismatch":     func(a *domain.MobileAppAuthorization) { a.SHA256 = strings.Repeat("9", 64) },
		"platform mismatch": func(a *domain.MobileAppAuthorization) {
			a.Platform = "ios"
			a.BundleID = "com.example.ios"
		},
	} {
		bad := base
		mutate(&bad)
		err := st.CreateMobileAppAuthorization(ctx, bad)
		require.Error(t, err, name)
		require.Equal(t, "app_artifact_invalid", platform.Code(err), "%s: %v", name, err)
	}
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM mobile_app_authorizations`).Scan(&count))
	require.Zero(t, count, "inconsistent authorization rows must not persist")
	require.NoError(t, st.CreateMobileAppAuthorization(ctx, base))
}
