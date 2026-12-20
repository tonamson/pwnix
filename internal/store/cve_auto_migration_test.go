package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func autoVerifyMigrationTables() []string {
	return []string{
		"cve_auto_verify_settings",
		"cve_auto_evidence",
		"cve_research_runs",
		"cve_verifications",
		"cve_auto_states",
	}
}

func autoVerifyMigrationIndexes() []string {
	return []string{
		"idx_cve_auto_evidence_cve_source",
		"idx_cve_auto_evidence_expires",
		"idx_cve_auto_evidence_raw_sha",
		"idx_cve_research_runs_cve_created",
		"idx_cve_research_runs_batch",
		"idx_cve_research_runs_status",
		"idx_cve_verifications_cve_created",
		"idx_cve_verifications_doc",
		"idx_cve_verifications_gate",
		"idx_cve_auto_states_stage_retry",
		"idx_cve_auto_states_updated",
		"idx_cve_auto_states_fair",
		"idx_cve_distill_docs_verified_by",
		"idx_cve_attack_ideas_verified_by",
	}
}

func TestAutoVerifyMigrationUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 20))

	now := formatTime(time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC))
	hash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, cveID := range []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"} {
		_, err := db.ExecContext(ctx, `INSERT INTO kb_cves (id, cve_id, title, status, updated_at, created_at)
			VALUES (?,?,?,?,?,?)`, "kb_"+cveID, cveID, "legacy "+cveID, "ready", now, now)
		require.NoError(t, err)
	}
	// Legacy verified doc/idea rows plus a derived row.
	_, err := db.ExecContext(ctx, `INSERT INTO cve_distill_docs
		(id, cve_id, status, version, trust, content_hash, updated_at, created_at)
		VALUES ('kdoc_legacy_verified','CVE-2026-1001','ready',2,'verified',?,?,?)`, hash, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_distill_docs
		(id, cve_id, status, version, trust, updated_at, created_at)
		VALUES ('kdoc_legacy_derived','CVE-2026-1002','ready',1,'derived',?,?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_attack_ideas
		(id, doc_id, cve_id, title, pattern_type, trust, updated_at, created_at)
		VALUES ('idea_legacy_verified','kdoc_legacy_verified','CVE-2026-1001','Legacy verified idea','path_traversal','verified',?,?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_attack_ideas
		(id, doc_id, cve_id, title, pattern_type, trust, updated_at, created_at)
		VALUES ('idea_legacy_derived','kdoc_legacy_verified','CVE-2026-1001','Legacy derived idea','path_traversal','derived',?,?)`, now, now)
	require.NoError(t, err)

	lakeProvenance := `{"distill":"legacy","verification_id":"keep-me"}`
	_, err = db.ExecContext(ctx, `INSERT INTO knowledge_items
		(id, kind, title, trust, provenance_json, created_at, updated_at, visibility)
		VALUES ('ki_legacy_lake','kb_cve','legacy lake','verified',?,?,?,'published')`, lakeProvenance, now, now)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, embeddedLatestMigrationVersion(t), assistantMigrationVersion(t, db))

	for _, table := range autoVerifyMigrationTables() {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	for _, index := range autoVerifyMigrationIndexes() {
		require.True(t, objectExists(t, db, "index", index), "missing index %s", index)
	}

	expectedColumns := map[string][]string{
		"cve_auto_verify_settings": {
			"id", "enabled", "auto_promote", "research_provider_profile_id", "research_model",
			"verifier_provider_profile_id", "verifier_model", "research_prompt_version",
			"verify_prompt_version", "max_output_tokens", "token_budget_per_run", "max_backlog",
			"batch_size", "max_attempts", "min_verifier_confidence", "min_verifier_score",
			"max_unsupported_claims", "max_contradictions", "verifier_independence_required",
			"evidence_ttl_hours", "paused", "last_run_at", "updated_at", "updated_by",
		},
		"cve_auto_evidence": {
			"id", "cve_id", "source_key", "url", "url_hash", "title", "media_type", "artifact_id",
			"raw_sha256", "text_sha256", "text_bytes", "truncated", "stale", "http_status",
			"license_note", "warnings_json", "provenance_json", "fetched_at", "expires_at",
			"created_at", "updated_at",
		},
		"cve_research_runs": {
			"id", "batch_id", "cve_id", "trigger", "status", "requested_by",
			"research_provider_profile_id", "research_model", "research_prompt_version",
			"research_schema_version", "prompt_sha256", "skill_hashes_json",
			"evidence_manifest_hash", "evidence_ids_json", "doc_id", "doc_version",
			"doc_content_hash", "claims_json", "warnings_json", "usage_record_ids_json",
			"tokens_input", "tokens_output", "attempts", "error", "started_at", "completed_at",
			"created_at", "updated_at",
		},
		"cve_verifications": {
			"id", "cve_id", "research_run_id", "doc_id", "doc_version", "doc_content_hash",
			"evidence_manifest_hash", "verifier_provider_profile_id", "verifier_model",
			"verifier_prompt_version", "verifier_schema_version", "prompt_sha256",
			"skill_hashes_json", "independence", "verdict", "gate_passed", "gate_policy_version",
			"gate_config_hash", "gate_reasons_json", "verifier_confidence", "verifier_score",
			"claims_total", "claims_supported", "claims_unsupported", "claims_contradicted",
			"claims_unclear", "verdict_json", "promoted", "promotion_error", "promoted_at",
			"usage_record_ids_json", "tokens_input", "tokens_output", "attempts", "warnings_json",
			"error", "created_at", "updated_at", "completed_at",
		},
		"cve_auto_states": {
			"cve_id", "stage", "attempts", "next_retry_at", "last_error",
			"last_research_run_id", "last_verification_id", "doc_id", "doc_version",
			"doc_content_hash", "evidence_manifest_hash", "warning_codes_json", "warning_count",
			"last_attempted_at", "created_at", "updated_at",
		},
	}
	for table, cols := range expectedColumns {
		got := tableColumns(t, db, table)
		require.Len(t, got, len(cols), "table %s column count", table)
		for _, col := range cols {
			require.True(t, got[col], "table %s missing %s", table, col)
		}
	}
	docCols := tableColumns(t, db, "cve_distill_docs")
	require.True(t, docCols["verified_by"])
	require.True(t, docCols["verified_at"])
	ideaCols := tableColumns(t, db, "cve_attack_ideas")
	require.True(t, ideaCols["verified_by"])
	require.True(t, ideaCols["verified_at"])

	// Settings defaults.
	var enabled, autoPromote, maxOutput, budget, backlog, batch, attempts int
	var minConf, minScore float64
	var maxUnsupported, maxContr, ttl, paused int
	var researchPrompt, verifyPrompt, independence, lastRun, updated, updatedBy string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT enabled, auto_promote,
		research_prompt_version, verify_prompt_version, max_output_tokens, token_budget_per_run,
		max_backlog, batch_size, max_attempts, min_verifier_confidence, min_verifier_score,
		max_unsupported_claims, max_contradictions, verifier_independence_required,
		evidence_ttl_hours, paused, last_run_at, updated_at, updated_by
		FROM cve_auto_verify_settings WHERE id=1`).Scan(
		&enabled, &autoPromote, &researchPrompt, &verifyPrompt, &maxOutput, &budget,
		&backlog, &batch, &attempts, &minConf, &minScore, &maxUnsupported, &maxContr,
		&independence, &ttl, &paused, &lastRun, &updated, &updatedBy))
	require.Equal(t, 0, enabled)
	require.Equal(t, 1, autoPromote)
	require.Equal(t, "cve_research_v1", researchPrompt)
	require.Equal(t, "cve_verify_v1", verifyPrompt)
	require.Equal(t, 16384, maxOutput)
	require.Equal(t, 0, budget)
	require.Equal(t, 50, backlog)
	require.Equal(t, 10, batch)
	require.Equal(t, 3, attempts)
	require.Equal(t, 0.85, minConf)
	require.Equal(t, 0.85, minScore)
	require.Equal(t, 0, maxUnsupported)
	require.Equal(t, 0, maxContr)
	require.Equal(t, "any", independence)
	require.Equal(t, 168, ttl)
	require.Equal(t, 0, paused)
	require.Equal(t, "", lastRun)
	require.Equal(t, "", updated)
	require.Equal(t, "operator", updatedBy)

	// Legacy D1 verified rows are backfilled to operator; derived rows stay empty.
	var verifiedBy, verifiedAt string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT verified_by, verified_at FROM cve_distill_docs WHERE id='kdoc_legacy_verified'`).Scan(&verifiedBy, &verifiedAt))
	require.Equal(t, "operator", verifiedBy)
	require.Equal(t, now, verifiedAt)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT verified_by, verified_at FROM cve_distill_docs WHERE id='kdoc_legacy_derived'`).Scan(&verifiedBy, &verifiedAt))
	require.Equal(t, "", verifiedBy)
	require.Equal(t, "", verifiedAt)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT verified_by, verified_at FROM cve_attack_ideas WHERE id='idea_legacy_verified'`).Scan(&verifiedBy, &verifiedAt))
	require.Equal(t, "operator", verifiedBy)
	require.Equal(t, now, verifiedAt)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT verified_by, verified_at FROM cve_attack_ideas WHERE id='idea_legacy_derived'`).Scan(&verifiedBy, &verifiedAt))
	require.Equal(t, "", verifiedBy)
	require.Equal(t, "", verifiedAt)

	// Lake legacy rows retain their provenance untouched.
	var gotProvenance string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT provenance_json FROM knowledge_items WHERE id='ki_legacy_lake'`).Scan(&gotProvenance))
	require.Equal(t, lakeProvenance, gotProvenance)

	// State defaults and CHECK constraints.
	_, err = db.ExecContext(ctx, `INSERT INTO cve_auto_states (cve_id, created_at, updated_at) VALUES ('CVE-2026-1003',?,?)`, now, now)
	require.NoError(t, err)
	var stage, codes, lastAttempted string
	var warningCount, stateAttempts int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT stage, warning_codes_json, warning_count, last_attempted_at, attempts
		FROM cve_auto_states WHERE cve_id='CVE-2026-1003'`).Scan(&stage, &codes, &warningCount, &lastAttempted, &stateAttempts))
	require.Equal(t, "idle", stage)
	require.Equal(t, "[]", codes)
	require.Equal(t, 0, warningCount)
	require.Equal(t, "", lastAttempted)
	require.Equal(t, 0, stateAttempts)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_auto_states (cve_id, warning_count, created_at, updated_at) VALUES ('CVE-2026-1002',-1,?,?)`, now, now)
	require.Error(t, err, "warning_count CHECK rejects negatives")
	_, err = db.ExecContext(ctx, `INSERT INTO cve_auto_states (cve_id, stage, created_at, updated_at) VALUES ('CVE-2026-1002','bogus',?,?)`, now, now)
	require.Error(t, err, "stage CHECK rejects unknown stages")

	// Settings CHECK constraints.
	_, err = db.ExecContext(ctx, `UPDATE cve_auto_verify_settings SET auto_promote=2 WHERE id=1`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `UPDATE cve_auto_verify_settings SET verifier_independence_required='bogus' WHERE id=1`)
	require.Error(t, err)

	// Evidence artifact FK and unique (cve_id, url_hash).
	_, err = db.ExecContext(ctx, `INSERT INTO cve_auto_evidence
		(id, cve_id, source_key, url, url_hash, artifact_id, raw_sha256, text_sha256, fetched_at, expires_at, created_at, updated_at)
		VALUES ('ev_missing_art','CVE-2026-1003','nvd','https://nvd.nist.gov/x',?, 'art_missing',?,?,?,?,?,?)`,
		hash, hash, hash, now, now, now, now)
	require.Error(t, err, "artifact_id FK must reject missing artifact")
	_, err = db.ExecContext(ctx, `INSERT INTO artifacts (id, path, media_type, size, sha256, provenance, trust, created_at)
		VALUES ('art_mig_1','/tmp/a','text/plain',1,?, 'cve_auto:CVE-2026-1003:nvd:'||?, 'untrusted', ?)`, hash, hash, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_auto_evidence
		(id, cve_id, source_key, url, url_hash, artifact_id, raw_sha256, text_sha256, fetched_at, expires_at, created_at, updated_at)
		VALUES ('ev_mig_1','CVE-2026-1003','nvd','https://nvd.nist.gov/x',?, 'art_mig_1',?,?,?,?,?,?)`,
		hash, hash, hash, now, now, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_auto_evidence
		(id, cve_id, source_key, url, url_hash, artifact_id, raw_sha256, text_sha256, fetched_at, expires_at, created_at, updated_at)
		VALUES ('ev_mig_dup','CVE-2026-1003','nvd','https://nvd.nist.gov/x',?, 'art_mig_1',?,?,?,?,?,?)`,
		hash, hash, hash, now, now, now, now)
	require.Error(t, err, "unique cve_id+url_hash")

	// Runs/verifications enum CHECK constraints.
	_, err = db.ExecContext(ctx, `INSERT INTO cve_research_runs
		(id, cve_id, trigger, status, created_at, updated_at)
		VALUES ('cres_mig','CVE-2026-1003','timer','queued',?,?)`, now, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_research_runs
		(id, cve_id, trigger, status, created_at, updated_at)
		VALUES ('cres_mig','CVE-2026-1003','manual','queued',?,?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_verifications
		(id, cve_id, doc_id, doc_version, doc_content_hash, evidence_manifest_hash, verdict, created_at, updated_at)
		VALUES ('ver_mig','CVE-2026-1003','kdoc_legacy_verified',1,?,?,'maybe',?,?)`, hash, hash, now, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cve_verifications
		(id, cve_id, doc_id, doc_version, doc_content_hash, evidence_manifest_hash, independence, verdict, created_at, updated_at)
		VALUES ('ver_mig','CVE-2026-1003','kdoc_legacy_verified',1,?,?,'bogus','inconclusive',?,?)`, hash, hash, now, now)
	require.Error(t, err)

	// CVE-scoped rows cascade with the KB CVE.
	_, err = db.ExecContext(ctx, `DELETE FROM kb_cves WHERE cve_id='CVE-2026-1003'`)
	require.NoError(t, err)
	for _, table := range []string{"cve_auto_evidence", "cve_research_runs", "cve_verifications", "cve_auto_states"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE cve_id='CVE-2026-1003'`).Scan(&count))
		require.Zero(t, count, "table %s should cascade on kb_cves delete", table)
	}

	// Down removes only migration 00021 objects/columns and leaves 00018/00019/00020 intact.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 20))
	require.Equal(t, int64(20), assistantMigrationVersion(t, db))
	for _, table := range autoVerifyMigrationTables() {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	for _, index := range autoVerifyMigrationIndexes() {
		require.False(t, objectExists(t, db, "index", index), "index %s should be dropped", index)
	}
	require.False(t, tableColumns(t, db, "cve_distill_docs")["verified_by"])
	require.False(t, tableColumns(t, db, "cve_distill_docs")["verified_at"])
	require.False(t, tableColumns(t, db, "cve_attack_ideas")["verified_by"])
	require.False(t, tableColumns(t, db, "cve_attack_ideas")["verified_at"])
	for _, table := range []string{
		"cve_distill_docs", "cve_attack_ideas", "cve_distill_docs_fts", "cve_attack_ideas_fts",
		"assistant_threads", "assistant_messages", "assistant_actions",
		"campaign_states", "campaign_briefs", "campaign_plans", "campaign_coverage_items",
		"campaign_labs", "campaign_triggers", "campaign_scope_proposals",
	} {
		require.True(t, tableExists(t, db, table), "predecessor table %s must survive", table)
	}
	for _, object := range []struct{ kind, name string }{
		{"trigger", "cve_distill_docs_ai"},
		{"trigger", "cve_attack_ideas_ai"},
		{"index", "idx_cve_distill_docs_trust"},
		{"index", "idx_assistant_actions_pending_unique"},
		{"index", "idx_campaign_states_engagement_state"},
	} {
		require.True(t, objectExists(t, db, object.kind, object.name), "predecessor %s %s must survive", object.kind, object.name)
	}
	require.True(t, tableColumns(t, db, "knowledge_items")["visibility"])
	var docCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_distill_docs`).Scan(&docCount))
	require.Equal(t, 2, docCount)

	// Up again restores tables/columns and re-runs the verified backfill.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, embeddedLatestMigrationVersion(t), assistantMigrationVersion(t, db))
	for _, table := range autoVerifyMigrationTables() {
		require.True(t, tableExists(t, db, table), "table %s should be recreated", table)
	}
	require.True(t, tableColumns(t, db, "cve_distill_docs")["verified_by"])
	require.True(t, tableColumns(t, db, "cve_attack_ideas")["verified_at"])
	require.NoError(t, db.QueryRowContext(ctx, `SELECT verified_by, verified_at FROM cve_distill_docs WHERE id='kdoc_legacy_verified'`).Scan(&verifiedBy, &verifiedAt))
	require.Equal(t, "operator", verifiedBy)
	require.Equal(t, now, verifiedAt)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT verified_by, verified_at FROM cve_attack_ideas WHERE id='idea_legacy_verified'`).Scan(&verifiedBy, &verifiedAt))
	require.Equal(t, "operator", verifiedBy)
	require.Equal(t, now, verifiedAt)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT provenance_json FROM knowledge_items WHERE id='ki_legacy_lake'`).Scan(&gotProvenance))
	require.Equal(t, lakeProvenance, gotProvenance)
}

func TestAutoVerifyMigrationStoreOpenContiguous(t *testing.T) {
	ctx := context.Background()
	require.NoError(t, validateMigrationSequence(migrationsFS, "migrations"))
	latest := embeddedLatestMigrationVersion(t)
	require.GreaterOrEqual(t, latest, int64(21))

	st, err := Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.Equal(t, latest, assistantMigrationVersion(t, st.DB()))
	require.NoError(t, verifyRequiredMigrationPredecessor(ctx, st.DB(), 19, 18))
	for _, table := range autoVerifyMigrationTables() {
		require.True(t, tableExists(t, st.DB(), table), "missing table %s", table)
	}
	settings, err := st.GetAutoVerifySettings(ctx)
	require.NoError(t, err)
	require.True(t, settings.AutoPromote)
	require.Equal(t, "any", string(settings.VerifierIndependenceRequired))
}
