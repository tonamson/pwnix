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
	registryJSON := map[string]bool{}
	for _, ref := range registry {
		require.NotEmpty(t, ref.Table)
		require.NotEmpty(t, ref.Column)
		key := ref.Table + "." + ref.Column
		require.False(t, seen[key], "duplicate registry entry %s", key)
		seen[key] = true
		if ref.JSON {
			registryJSON[key] = true
		}
		if covered[ref.Table] == nil {
			covered[ref.Table] = map[string]bool{}
		}
		covered[ref.Table][ref.Column] = true
	}
	knownNonArtifact := KnownNonArtifactJSON()
	require.NotEmpty(t, knownNonArtifact)
	for key, reason := range knownNonArtifact {
		require.NotEmpty(t, strings.TrimSpace(reason), "non-artifact classification %s needs a reason", key)
		require.False(t, seen[key], "column %s cannot be both artifact registry and non-artifact classification", key)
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
			key := table.name + "." + name
			discovered := strings.Contains(lower, "artifact") ||
				strings.HasSuffix(lower, "_ref_json") || strings.HasSuffix(lower, "_refs_json")
			if discovered {
				require.Truef(t, covered[table.name][name],
					"schema audit: artifact-referencing column %s is not covered by ArtifactReferenceRegistry", key)
			}
			if strings.HasSuffix(lower, "_json") {
				if registryJSON[key] {
					continue
				}
				reason, ok := knownNonArtifact[key]
				require.Truef(t, ok && strings.TrimSpace(reason) != "",
					"schema audit: *_json column %s is neither in ArtifactReferenceRegistry nor explicitly classified in KnownNonArtifactJSON", key)
			}
		}
	}
	// Every registry entry must refer to a real table/column in the schema.
	for _, ref := range registry {
		cols, ok := actualColumns[ref.Table]
		require.Truef(t, ok, "registry references unknown table %s", ref.Table)
		require.Truef(t, cols[ref.Column], "registry references unknown column %s.%s", ref.Table, ref.Column)
	}
	// Every explicit non-artifact JSON classification must refer to a real
	// *_json column that is not also in the artifact registry.
	for key := range knownNonArtifact {
		idx := strings.LastIndex(key, ".")
		require.Greater(t, idx, 0, key)
		table, column := key[:idx], key[idx+1:]
		cols, ok := actualColumns[table]
		require.Truef(t, ok, "non-artifact classification references unknown table %s", table)
		require.Truef(t, cols[column], "non-artifact classification references unknown column %s", key)
		require.Truef(t, strings.HasSuffix(column, "_json"), "non-artifact classification %s is not a JSON column", key)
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
		"cve_distill_docs.sources_json", "cve_distill_docs.references_json", "cve_distill_docs.doc_json",
		"cve_distill_docs.provenance_json", "cve_attack_ideas.citations_json", "cve_attack_ideas.provenance_json",
		"cve_research_runs.claims_json", "cve_research_runs.evidence_ids_json", "campaign_labs.spec_json",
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
	// Trailing garbage after a valid policy object must fail closed too.
	validPolicy := `{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"updated_at":"2026-12-24T10:30:00.000000000Z","updated_by":"operator"}`
	for _, trailing := range []string{validPolicy + "garbage", validPolicy + "{}", validPolicy + " 1"} {
		require.NoError(t, st.PutSetting(ctx, RetentionPolicySettingKey, trailing, now))
		_, err = st.GetRetentionPolicy(ctx)
		require.Error(t, err, "trailing policy data must fail closed: %q", trailing)
	}
	require.NoError(t, st.PutSetting(ctx, RetentionPolicySettingKey, validPolicy+" \n\t", now))
	_, err = st.GetRetentionPolicy(ctx)
	require.NoError(t, err)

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

func TestRetentionDistillAndResearchJSONRefsRealSchema(t *testing.T) {
	ctx := context.Background()
	st := openRetentionTestStore(t)
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ts := formatTime(now)
	_, err := st.DB().ExecContext(ctx, `INSERT INTO kb_cves (id, cve_id, title, status, created_at, updated_at)
		VALUES ('kb-ref-json','CVE-2026-8001','json refs','ready',?,?)`, ts, ts)
	require.NoError(t, err)

	seedArtifact := func(id string) {
		t.Helper()
		require.NoError(t, st.CreateArtifact(ctx, domain.Artifact{
			ID: id, RunID: "run-1", Path: "/tmp/" + id, MediaType: "text/plain", Size: 1,
			SHA256: strings.Repeat("b", 64), Provenance: "test", Trust: domain.ArtifactUntrusted, CreatedAt: now,
		}))
	}
	requireRef := func(t *testing.T, artifactID string) {
		t.Helper()
		ref, err := st.ArtifactReferenced(ctx, artifactID)
		require.NoError(t, err)
		require.Truef(t, ref, "expected artifact %s to be referenced", artifactID)
		deleted, err := st.DeleteArtifactIfUnreferenced(ctx, artifactID)
		require.NoError(t, err)
		require.False(t, deleted, "referenced artifact %s must not be deleted", artifactID)
	}
	requireGone := func(t *testing.T, artifactID string) {
		t.Helper()
		ref, err := st.ArtifactReferenced(ctx, artifactID)
		require.NoError(t, err)
		require.Falsef(t, ref, "artifact %s reference should be gone", artifactID)
		deleted, err := st.DeleteArtifactIfUnreferenced(ctx, artifactID)
		require.NoError(t, err)
		require.Truef(t, deleted, "artifact %s should be deletable", artifactID)
		_, err = st.GetArtifact(ctx, artifactID)
		require.ErrorIs(t, err, ErrNotFound)
	}

	docFields := []struct {
		column string
		value  func(id string) string
	}{
		{"sources_json", func(id string) string {
			return `[{"url":"https://example.test/advisory","artifact_id":"` + id + `","sha256":"` + strings.Repeat("c", 64) + `"}]`
		}},
		{"references_json", func(id string) string { return `[{"url":"https://example.test/advisory","artifact_id":"` + id + `"}]` }},
		{"doc_json", func(id string) string {
			return `{"schema_version":"1","references":[{"artifact_id":"` + id + `"}],"attack_ideas":[{"citations":[{"artifact_id":"` + id + `"}]}]}`
		}},
		{"provenance_json", func(id string) string { return `{"source":{"artifact_id":"` + id + `"}}` }},
	}
	for _, tc := range docFields {
		t.Run("cve_distill_docs."+tc.column, func(t *testing.T) {
			artID := "art-" + tc.column
			seedArtifact(artID)
			_, err := st.DB().ExecContext(ctx, `INSERT INTO cve_distill_docs (id, cve_id, `+tc.column+`) VALUES ('kdoc_json_refs','CVE-2026-8001',?)`, tc.value(artID))
			require.NoError(t, err)
			requireRef(t, artID)
			_, err = st.DB().ExecContext(ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_json_refs'`)
			require.NoError(t, err)
			requireGone(t, artID)
		})
	}

	ideaFields := []struct {
		column string
		value  func(id string) string
	}{
		{"citations_json", func(id string) string {
			return `[{"title":"t","url":"https://example.test/a","artifact_id":"` + id + `","sha256":"` + strings.Repeat("d", 64) + `"}]`
		}},
		{"provenance_json", func(id string) string { return `{"idea_id":"idea_json_refs","artifact_id":"` + id + `"}` }},
	}
	for _, tc := range ideaFields {
		t.Run("cve_attack_ideas."+tc.column, func(t *testing.T) {
			artID := "art-idea-" + tc.column
			seedArtifact(artID)
			_, err := st.DB().ExecContext(ctx, `INSERT INTO cve_distill_docs (id, cve_id) VALUES ('kdoc_idea_host','CVE-2026-8001')`)
			require.NoError(t, err)
			_, err = st.DB().ExecContext(ctx, `INSERT INTO cve_attack_ideas (id, doc_id, cve_id, title, pattern_type, `+tc.column+`)
				VALUES ('idea_json_refs','kdoc_idea_host','CVE-2026-8001','idea','root_cause',?)`, tc.value(artID))
			require.NoError(t, err)
			requireRef(t, artID)
			_, err = st.DB().ExecContext(ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_idea_host'`)
			require.NoError(t, err)
			requireGone(t, artID)
		})
	}

	runFields := []struct {
		column string
		value  func(id string) string
	}{
		{"claims_json", func(id string) string {
			return `[{"claim_id":"clm_1","evidence_ids":["ev_1"],"citations":[{"title":"t","url":"https://example.test/a","artifact_id":"` + id + `","sha256":"` + strings.Repeat("e", 64) + `"}]}]`
		}},
		{"evidence_ids_json", func(id string) string { return `["` + id + `"]` }},
	}
	for _, tc := range runFields {
		t.Run("cve_research_runs."+tc.column, func(t *testing.T) {
			artID := "art-run-" + tc.column
			seedArtifact(artID)
			_, err := st.DB().ExecContext(ctx, `INSERT INTO cve_research_runs (id, cve_id, trigger, `+tc.column+`, created_at, updated_at)
				VALUES ('cres_json_refs','CVE-2026-8001','manual',?,?,?)`, tc.value(artID), ts, ts)
			require.NoError(t, err)
			requireRef(t, artID)
			_, err = st.DB().ExecContext(ctx, `DELETE FROM cve_research_runs WHERE id='cres_json_refs'`)
			require.NoError(t, err)
			requireGone(t, artID)
		})
	}

	fkRows, err := st.DB().QueryContext(ctx, `PRAGMA foreign_key_check`)
	require.NoError(t, err)
	defer fkRows.Close()
	require.False(t, fkRows.Next(), "real-schema registry fixtures must satisfy foreign keys")
}
