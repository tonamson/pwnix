package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func openRetentionTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestRetentionArtifactReferenceRegistrySchemaAudit(t *testing.T) {
	ctx := context.Background()
	st := openRetentionTestStore(t)
	registry := ArtifactReferenceRegistry()
	require.NotEmpty(t, registry)
	covered := map[string]map[string]bool{}
	seen := map[string]bool{}
	for _, ref := range registry {
		require.NotEmpty(t, ref.Table)
		require.NotEmpty(t, ref.Column)
		key := ref.Table + "." + ref.Column
		require.False(t, seen[key], "duplicate registry entry %s", key)
		seen[key] = true
		if covered[ref.Table] == nil {
			covered[ref.Table] = map[string]bool{}
		}
		covered[ref.Table][ref.Column] = true
	}

	rows, err := st.DB().QueryContext(ctx, `SELECT name, COALESCE(sql,'') FROM sqlite_master WHERE type='table' ORDER BY name`)
	require.NoError(t, err)
	defer rows.Close()
	type tbl struct{ name, sql string }
	tables := []tbl{}
	for rows.Next() {
		var name, sqlText string
		require.NoError(t, rows.Scan(&name, &sqlText))
		tables = append(tables, tbl{name: name, sql: sqlText})
	}
	require.NoError(t, rows.Err())
	require.NotEmpty(t, tables)

	actualColumns := map[string]map[string]bool{}
	for _, table := range tables {
		if strings.HasPrefix(table.name, "sqlite_") || table.name == "artifacts" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(table.sql)), "CREATE VIRTUAL TABLE") {
			continue
		}
		// FTS shadow tables carry no user artifact references.
		if strings.Contains(table.name, "_fts_") {
			continue
		}
		cols, cerr := st.DB().QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(table.name, `"`, `""`)+`")`)
		require.NoError(t, cerr)
		names := map[string]bool{}
		for cols.Next() {
			var cid int
			var name, ctype string
			var notNull, pk int
			var dflt any
			require.NoError(t, cols.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk))
			names[name] = true
		}
		require.NoError(t, cols.Err())
		require.NoError(t, cols.Close())
		actualColumns[table.name] = names
		for name := range names {
			lower := strings.ToLower(name)
			discovered := strings.Contains(lower, "artifact") ||
				strings.HasSuffix(lower, "_ref_json") || strings.HasSuffix(lower, "_refs_json")
			if !discovered {
				continue
			}
			require.Truef(t, covered[table.name][name],
				"schema audit: artifact-referencing column %s.%s is not covered by ArtifactReferenceRegistry", table.name, name)
		}
	}
	// Every registry entry must refer to a real table/column in the schema.
	for _, ref := range registry {
		cols, ok := actualColumns[ref.Table]
		require.Truef(t, ok, "registry references unknown table %s", ref.Table)
		require.Truef(t, cols[ref.Column], "registry references unknown column %s.%s", ref.Table, ref.Column)
	}
	// Explicitly verify the cross-phase tables called out by the retention plan.
	for _, required := range []string{
		"tool_invocations.stdout_artifact_id", "case_items.artifact_refs_json", "graph_snapshots.artifact_id",
		"kb_sources.artifact_id", "kb_pocs.artifact_id", "credentials.provenance_artifact_id",
		"loot_items.artifact_id", "sessions.logs_artifact_id", "session_actions.output_artifact_id",
		"cleanup_actions.result_artifact_id", "attack_steps.evidence_ref_json", "persistence_items.artifact_id",
		"app_artifacts.artifact_id", "mitm_sessions.capture_artifact_id", "target_evidence.artifact_id",
		"crypto_asset_transfers.raw_signed_artifact_id", "report_runs.artifact_id", "report_exports.artifact_id",
		"poc_packages.package_artifact_id", "source_assets.artifact_id", "source_files.artifact_id",
		"fuzz_campaigns.harness_artifact_id", "fuzz_crashes.minimized_input_artifact_id",
		"kb_patches.diff_artifact_id", "oast_sessions.artifact_id", "oast_interactions.raw_artifact_id",
		"llm_calls.request_artifact_id", "llm_calls.response_artifact_id", "llm_calls.reasoning_artifact_id",
		"trajectory_steps.content_artifact_id", "knowledge_items.content_artifact_id",
		"dataset_exports.manifest_artifact_id", "lab_service_actions.output_artifact_id",
		"finding_chains.verification_artifact_id", "finding_chain_steps.evidence_ref_json",
	} {
		require.Truef(t, seen[required], "required cross-phase registry entry %s missing", required)
	}
}

// TestArtifactReferenceRegistryCoversEveryEntryWithInsertedRow builds a
// minimal copy of every registry table/column and inserts a real reference
// into each one, proving each entry's SQL condition matches both plain IDs and
// JSON value lists and fails closed when no reference remains.
func TestArtifactReferenceRegistryCoversEveryEntryWithInsertedRow(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	defer db.Close()
	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	defer conn.Close()

	tableCols := map[string][]string{}
	order := []string{}
	for _, ref := range ArtifactReferenceRegistry() {
		if _, ok := tableCols[ref.Table]; !ok {
			order = append(order, ref.Table)
		}
		tableCols[ref.Table] = append(tableCols[ref.Table], ref.Column)
	}
	sort.Strings(order)
	for _, table := range order {
		cols := tableCols[table]
		defs := make([]string, 0, len(cols))
		for _, col := range cols {
			defs = append(defs, `"`+col+`" TEXT`)
		}
		_, err := conn.ExecContext(ctx, `CREATE TABLE "`+table+`" (`+strings.Join(defs, ",")+`)`)
		require.NoError(t, err)
	}
	const refID = "artifact-ref-test-0123456789abcdef"
	for _, spec := range ArtifactReferenceRegistry() {
		_, err := conn.ExecContext(ctx, `DELETE FROM "`+spec.Table+`"`)
		require.NoError(t, err)
		value := refID
		if spec.JSON {
			value = `{"nested":["` + refID + `"]}`
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO "`+spec.Table+`" ("`+spec.Column+`") VALUES (?)`, value)
		require.NoError(t, err, "%s.%s", spec.Table, spec.Column)
		found, err := artifactReferencedWith(ctx, conn, refID)
		require.NoError(t, err, "%s.%s", spec.Table, spec.Column)
		require.True(t, found, "registry entry %s.%s (json=%v) did not match inserted reference", spec.Table, spec.Column, spec.JSON)
		_, err = conn.ExecContext(ctx, `DELETE FROM "`+spec.Table+`"`)
		require.NoError(t, err)
		found, err = artifactReferencedWith(ctx, conn, refID)
		require.NoError(t, err)
		require.False(t, found, "registry entry %s.%s matched after row deletion", spec.Table, spec.Column)
	}
}

func TestRetentionSettingsStoreDefaultsAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openRetentionTestStore(t)
	rec, err := st.GetRetentionPolicy(ctx)
	require.NoError(t, err)
	require.Equal(t, domain.DefaultRetentionPolicy(), rec.Policy)
	require.Equal(t, "default", rec.UpdatedBy)
	require.Empty(t, rec.UpdatedAt)

	now := time.Date(2026, 12, 24, 10, 30, 0, 0, time.UTC)
	p := domain.DefaultRetentionPolicy()
	p.BackupKeepCount = 5
	p.ReportDays = 14
	p.ScheduleEnabled = false
	require.NoError(t, st.PutRetentionPolicy(ctx, p, now, "operator"))

	raw, err := st.GetSetting(ctx, RetentionPolicySettingKey)
	require.NoError(t, err)
	var wire map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &wire))
	require.EqualValues(t, 5, wire["backup_keep_count"])
	require.EqualValues(t, 14, wire["report_days"])
	require.Equal(t, false, wire["schedule_enabled"])
	require.Equal(t, "operator", wire["updated_by"])
	require.NotEmpty(t, wire["updated_at"])

	got, err := st.GetRetentionPolicy(ctx)
	require.NoError(t, err)
	require.Equal(t, p, got.Policy)
	require.Equal(t, "operator", got.UpdatedBy)
	require.Equal(t, formatTime(now), got.UpdatedAt)

	bad := p
	bad.BackupKeepCount = 101
	require.Error(t, st.PutRetentionPolicy(ctx, bad, now, "operator"))
	require.NoError(t, st.PutSetting(ctx, RetentionPolicySettingKey, `{"bogus":true}`, now))
	_, err = st.GetRetentionPolicy(ctx)
	require.Error(t, err)

	_, err = st.GetRetentionLastRun(ctx)
	require.ErrorIs(t, err, ErrNotFound)
	require.Error(t, st.PutRetentionLastRun(ctx, "not-json", now))
	require.NoError(t, st.PutRetentionLastRun(ctx, `{"dry_run":true,"artifacts_rows_deleted":2}`, now))
	last, err := st.GetRetentionLastRun(ctx)
	require.NoError(t, err)
	require.JSONEq(t, `{"dry_run":true,"artifacts_rows_deleted":2}`, last)
}

func TestDeleteArtifactIfUnreferencedConsultsFullRegistry(t *testing.T) {
	ctx := context.Background()
	st := openRetentionTestStore(t)
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ts := formatTime(now)
	artifact := domain.Artifact{
		ID: "art-registry", RunID: "run-1", Path: "/tmp/nonexistent", MediaType: "text/plain",
		Size: 1, SHA256: strings.Repeat("a", 64), Provenance: "test",
		Trust: domain.ArtifactUntrusted, CreatedAt: now,
	}
	require.NoError(t, st.CreateArtifact(ctx, artifact))
	// A U7 trajectory step reference outside the legacy KB/tool/graph set must
	// still preserve the artifact metadata row.
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-reg", Name: "registry", AuthorizedBy: "tester",
		Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now,
	}))
	_, err := st.DB().ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, source)
		VALUES ('traj-reg','eng-reg','run-1','','web','production','','','','recorded','ok','{}',?,?,'run')`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, content_artifact_id, created_at)
		VALUES ('step-reg','traj-reg',0,'user',?,?)`, artifact.ID, ts)
	require.NoError(t, err)

	deleted, err := st.DeleteArtifactIfUnreferenced(ctx, artifact.ID)
	require.NoError(t, err)
	require.False(t, deleted)
	_, err = st.GetArtifact(ctx, artifact.ID)
	require.NoError(t, err)

	_, err = st.DB().ExecContext(ctx, `DELETE FROM trajectory_steps WHERE id='step-reg'`)
	require.NoError(t, err)
	deleted, err = st.DeleteArtifactIfUnreferenced(ctx, artifact.ID)
	require.NoError(t, err)
	require.True(t, deleted)
	_, err = st.GetArtifact(ctx, artifact.ID)
	require.ErrorIs(t, err, ErrNotFound)
}
