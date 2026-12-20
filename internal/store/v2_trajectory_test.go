package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestTrajectoryCaptureRoundTripAndFTS(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)

	// Engagement capture mode defaults to full (always-on) and persists an explicit value.
	eng, err := st.GetEngagement(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureFull, eng.TraceCaptureMode)

	tr := domain.Trajectory{
		ID: "tr-1", EngagementID: engID, RunID: "run-1", ThreadID: "thread-1",
		TeacherModel: "deepseek-v4.1-flash", PromptVersion: "u7-v1", HarnessVersion: "h1",
		Status: "active", RewardJSON: `{"total":0.5}`, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateTrajectory(ctx, tr))
	gotTr, err := st.GetTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementProfileWeb, gotTr.Profile)
	require.Equal(t, domain.EnvironmentProduction, gotTr.Environment)
	require.Equal(t, "run-1", gotTr.RunID)
	require.Equal(t, `{"total":0.5}`, gotTr.RewardJSON)

	// Steps keep their seq order regardless of insertion order.
	require.NoError(t, st.CreateTrajectoryStep(ctx, domain.TrajectoryStep{
		ID: "step-2", TrajectoryID: tr.ID, Seq: 1, Kind: domain.TrajectoryStepAssistant,
		Role: "assistant", ContentArtifactID: "content-art-2", ReasoningArtifactID: "reasoning-art-2", CreatedAt: now,
	}))
	require.NoError(t, st.CreateTrajectoryStep(ctx, domain.TrajectoryStep{
		ID: "step-1", TrajectoryID: tr.ID, Seq: 0, Kind: domain.TrajectoryStepSystem,
		Role: "system", ContentArtifactID: "content-art-1", CreatedAt: now,
	}))
	steps, err := st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, steps, 2)
	require.Equal(t, []string{"step-1", "step-2"}, []string{steps[0].ID, steps[1].ID})
	require.Equal(t, "content-art-2", steps[1].ContentArtifactID)
	require.Equal(t, "reasoning-art-2", steps[1].ReasoningArtifactID)

	require.NoError(t, st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
		ID: "reward-1", TrajectoryID: tr.ID, Source: domain.RewardSourceVerifier,
		Metric: "verified_finding", Value: 1.5, Weight: 0.5,
		DetailsJSON: `{"severity":"high"}`, CreatedAt: now,
	}))
	rewards, err := st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, rewards, 1)
	require.Equal(t, domain.RewardSourceVerifier, rewards[0].Source)
	require.Equal(t, 1.5, rewards[0].Value)

	// LLM call artifact-reference columns round-trip.
	call := domain.LLMCall{
		ID: "call-1", TrajectoryID: tr.ID, RunID: "run-1", NodeID: "node-1", ThreadID: "thread-1",
		EngagementID: engID, AgentRole: "research", ProviderProfileID: "profile-1",
		Protocol: "openai_chat", Model: "deepseek-v4.1-flash", PromptVersion: "u7-v1",
		HarnessVersion: "h1", Attempt: 0, RequestHash: "reqhash", ToolsHash: "toolshash",
		RequestArtifactID: "request-art", ResponseArtifactID: "response-art",
		ReasoningArtifactID: "reasoning-art", SamplingParamsJSON: `{"temperature":0.2}`,
		UsageJSON: `{"input_tokens":10,"output_tokens":5}`, StopReason: "stop",
		LatencyMS: 42, ReasoningAvailable: true, Kind: domain.LLMCallKindChat, CreatedAt: now,
	}
	require.NoError(t, st.CreateLLMCall(ctx, call))
	calls, err := st.ListLLMCallsByTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, calls, 1)
	gotCall := calls[0]
	require.Equal(t, "request-art", gotCall.RequestArtifactID)
	require.Equal(t, "response-art", gotCall.ResponseArtifactID)
	require.Equal(t, "reasoning-art", gotCall.ReasoningArtifactID)
	require.True(t, gotCall.ReasoningAvailable)
	require.Equal(t, domain.LLMCallKindChat, gotCall.Kind)
	require.Equal(t, `{"temperature":0.2}`, gotCall.SamplingParamsJSON)

	// UpdateTrajectoryOutcome writes status/outcome and rejects unknown rows.
	require.NoError(t, st.UpdateTrajectoryOutcome(ctx, tr.ID, "complete", "success"))
	gotTr, err = st.GetTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Equal(t, "complete", gotTr.Status)
	require.Equal(t, "success", gotTr.Outcome)
	require.ErrorIs(t, st.UpdateTrajectoryOutcome(ctx, "missing", "complete", "success"), ErrNotFound)

	// Knowledge item: metadata + artifact ref; sanitized content is FTS-only.
	item := domain.KnowledgeItem{
		ID: "kb-1", Kind: domain.KnowledgeKindKBTTP, Title: "Kerberoasting",
		ContentArtifactID: "b1", SHA256: strings.Repeat("a", 64),
		ProvenanceJSON: `{"source":"hacktricks","url":"https://example.test/kerberos"}`,
		LicenseNote:    "CC-BY-SA-4.0", Trust: domain.KnowledgeTrustDerived,
		SourceRef: "hacktricks/kerberos", Version: 1, CreatedAt: now, UpdatedAt: now,
		Content: "Request SPN service tickets and crack them offline",
	}
	require.NoError(t, st.CreateKnowledgeItem(ctx, item))
	gotItem, err := st.GetKnowledgeItem(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeKindKBTTP, gotItem.Kind)
	require.Equal(t, "b1", gotItem.ContentArtifactID)
	require.Equal(t, domain.KnowledgeTrustDerived, gotItem.Trust)
	require.Equal(t, 1, gotItem.Version)
	require.Empty(t, gotItem.Content, "index text is not persisted in knowledge_items")

	hits, err := st.SearchKnowledgeItemsFTS(ctx, "Kerberoast", 5)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, item.ID, hits[0].ID)
	// Content is indexed too.
	hits, err = st.SearchKnowledgeItemsFTS(ctx, "crack offline", 5)
	require.NoError(t, err)
	require.Len(t, hits, 1)

	// Dataset export stores and lists the manifest artifact reference.
	export := domain.DatasetExport{
		ID: "export-1", Name: "sft-lab", Kind: domain.DatasetKindSFT,
		FilterJSON: `{"engagement_id":"` + engID + `"}`, SchemaVersion: "u7-v1",
		ManifestArtifactID: "manifest-art", RowCount: 42,
		Hash: strings.Repeat("b", 64), CreatedAt: now,
	}
	require.NoError(t, st.CreateDatasetExport(ctx, export))
	exports, err := st.ListDatasetExports(ctx)
	require.NoError(t, err)
	require.Len(t, exports, 1)
	require.Equal(t, "manifest-art", exports[0].ManifestArtifactID)
	require.Equal(t, 42, exports[0].RowCount)
	require.Equal(t, domain.DatasetKindSFT, exports[0].Kind)

	// Full capture mode persists on the engagement.
	eng.TraceCaptureMode = domain.TraceCaptureFull
	require.NoError(t, st.UpdateEngagement(ctx, *eng))
	eng, err = st.GetEngagement(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureFull, eng.TraceCaptureMode)
}

func TestTrajectoryStoreValidationAndOrdering(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	// Invalid enums/JSON are rejected before reaching SQLite.
	require.Error(t, st.CreateTrajectory(ctx, domain.Trajectory{ID: "tr-bad", EngagementID: engID, Profile: "bogus"}))
	require.Error(t, st.CreateTrajectory(ctx, domain.Trajectory{ID: "tr-bad", EngagementID: engID, RewardJSON: `[1]`}))
	require.Error(t, st.CreateLLMCall(ctx, domain.LLMCall{ID: "call-bad", Kind: "bogus"}))
	require.Error(t, st.CreateLLMCall(ctx, domain.LLMCall{ID: "call-bad", Kind: domain.LLMCallKindChat}))
	require.Error(t, st.CreateLLMCall(ctx, domain.LLMCall{ID: "call-bad", Kind: domain.LLMCallKindChat, TrajectoryID: "tr-x", SamplingParamsJSON: `not-json`}))
	require.Error(t, st.CreateTrajectoryStep(ctx, domain.TrajectoryStep{ID: "step-bad", TrajectoryID: "tr-x", Kind: "bogus"}))
	require.Error(t, st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{ID: "reward-bad", TrajectoryID: "tr-x", Source: "bogus", Metric: "m"}))
	require.Error(t, st.CreateDatasetExport(ctx, domain.DatasetExport{ID: "export-bad", Name: "n", Kind: "bogus"}))
	require.Error(t, st.CreateKnowledgeItem(ctx, domain.KnowledgeItem{ID: "kb-bad", Kind: "bogus", Title: "t"}))
	require.Error(t, st.CreateKnowledgeItem(ctx, domain.KnowledgeItem{ID: "kb-bad", Kind: domain.KnowledgeKindWriteup, Title: "t", Trust: "bogus"}))
	require.Error(t, st.CreateKnowledgeItem(ctx, domain.KnowledgeItem{ID: "kb-bad", Kind: domain.KnowledgeKindWriteup, Title: "t", Version: -1}))

	_, err := st.GetTrajectory(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetKnowledgeItem(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Zero-value defaults: trust untrusted, version 1, JSON objects, timestamps.
	require.NoError(t, st.CreateKnowledgeItem(ctx, domain.KnowledgeItem{
		ID: "kb-defaults", Kind: domain.KnowledgeKindOperatorNote, Title: "Note",
	}))
	item, err := st.GetKnowledgeItem(ctx, "kb-defaults")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustUntrusted, item.Trust)
	require.Equal(t, 1, item.Version)
	require.Equal(t, "{}", item.ProvenanceJSON)
	require.False(t, item.CreatedAt.IsZero())

	// Deterministic ordering by created_at then id.
	for _, tr := range []domain.Trajectory{
		{ID: "tr-b", EngagementID: engID, RunID: "run-order", CreatedAt: t0.Add(time.Minute)},
		{ID: "tr-a", EngagementID: engID, RunID: "run-order", CreatedAt: t0},
	} {
		require.NoError(t, st.CreateTrajectory(ctx, tr))
	}
	list, err := st.ListTrajectoriesByRun(ctx, "run-order")
	require.NoError(t, err)
	require.Equal(t, []string{"tr-a", "tr-b"}, []string{list[0].ID, list[1].ID})

	// An engagement with an invalid trace mode is rejected on create/update.
	bad := domain.Engagement{ID: "eng-bad", Name: "Bad", Status: domain.EngagementDraft, TraceCaptureMode: "bogus", CreatedAt: t0, UpdatedAt: t0}
	require.Error(t, st.CreateEngagement(ctx, bad))
	eng, err := st.GetEngagement(ctx, engID)
	require.NoError(t, err)
	eng.TraceCaptureMode = "bogus"
	require.Error(t, st.UpdateEngagement(ctx, *eng))
}

func TestKnowledgeFTSSanitizationAndRebuild(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateKnowledgeItem(ctx, domain.KnowledgeItem{
		ID: "kb-1", Kind: domain.KnowledgeKindTechniqueNote, Title: "Kerberoasting",
		ContentArtifactID: "b1", ProvenanceJSON: `{"tool":"impacket"}`,
		Trust: domain.KnowledgeTrustVerified, Version: 2, CreatedAt: now, UpdatedAt: now,
		Content: "offline TGS cracking with hashcat",
	}))

	// Quotes/operators/column filters are stripped instead of breaking MATCH.
	for _, q := range []string{`"unterminated`, `AND OR NEAR(`, `title:Kerberoasting`, `kerberoast" OR "1"="1`} {
		hits, err := st.SearchKnowledgeItemsFTS(ctx, q, 5)
		require.NoError(t, err, "query %q must not break MATCH", q)
		_ = hits
	}

	// No usable token -> empty result, no error.
	for _, q := range []string{"", "   ", "***", `"'"`} {
		hits, err := st.SearchKnowledgeItemsFTS(ctx, q, 5)
		require.NoError(t, err)
		require.Empty(t, hits)
	}

	// Prefix matching and limit normalization.
	hits, err := st.SearchKnowledgeItemsFTS(ctx, "Kerberoast", 0)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	hits, err = st.SearchKnowledgeItemsFTS(ctx, "cracking", 1000)
	require.NoError(t, err)
	require.Len(t, hits, 1)

	// Rebuild restores title/provenance matching from the base table; indexed
	// content text is not recoverable because only the artifact ref is stored.
	require.NoError(t, st.RebuildKnowledgeFTS(ctx))
	hits, err = st.SearchKnowledgeItemsFTS(ctx, "Kerberoast", 5)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	hits, err = st.SearchKnowledgeItemsFTS(ctx, "cracking", 5)
	require.NoError(t, err)
	require.Empty(t, hits)
}

func TestV2TrajectoryMigrationFreshUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{
		"llm_calls", "trajectories", "trajectory_steps", "trajectory_rewards",
		"knowledge_items", "knowledge_items_fts", "dataset_exports",
	} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	for table, cols := range map[string][]string{
		"llm_calls":        {"kind", "request_artifact_id", "response_artifact_id", "reasoning_artifact_id"},
		"trajectory_steps": {"content_artifact_id", "reasoning_artifact_id"},
		"knowledge_items":  {"content_artifact_id"},
		"dataset_exports":  {"manifest_artifact_id"},
		"engagements":      {"trace_capture_mode"},
	} {
		got := tableColumns(t, db, table)
		for _, col := range cols {
			require.True(t, got[col], "%s missing column %s", table, col)
		}
	}

	ts := formatTime(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-u7', 'U7', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	var mode string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT trace_capture_mode FROM engagements WHERE id='eng-u7'`).Scan(&mode))
	require.Equal(t, "off", mode)
	_, err = db.ExecContext(ctx, `UPDATE engagements SET trace_capture_mode='bogus' WHERE id='eng-u7'`)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `UPDATE engagements SET trace_capture_mode='full' WHERE id='eng-u7'`)
	require.NoError(t, err)

	// Enum CHECK constraints reject invalid rows written outside the store.
	_, err = db.ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, created_at, updated_at) VALUES ('tr-raw', 'eng-u7', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO llm_calls (id, kind, created_at) VALUES ('call-bad', 'bogus', ?)`, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, created_at) VALUES ('step-bad', 'tr-raw', 0, 'bogus', ?)`, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_rewards (id, trajectory_id, source, metric, created_at) VALUES ('reward-bad', 'tr-raw', 'bogus', 'm', ?)`, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO dataset_exports (id, name, kind, created_at) VALUES ('export-bad', 'n', 'bogus', ?)`, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO knowledge_items (id, kind, title, created_at, updated_at) VALUES ('kb-bad', 'bogus', 't', ?, ?)`, ts, ts)
	require.Error(t, err)

	// Steps/rewards cascade with their trajectory, which cascades with the engagement.
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, created_at) VALUES ('step-raw', 'tr-raw', 0, 'assistant', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectory_rewards (id, trajectory_id, source, metric, created_at) VALUES ('reward-raw', 'tr-raw', 'verifier', 'm', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-u7'`)
	require.NoError(t, err)
	for _, table := range []string{"trajectories", "trajectory_steps", "trajectory_rewards"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on engagement delete", table)
	}

	// FTS index is queryable.
	_, err = db.ExecContext(ctx, `INSERT INTO knowledge_items (id, kind, title, created_at, updated_at) VALUES ('kb-raw', 'kb_ttp', 'Kerberoasting', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO knowledge_items_fts (rowid, title, provenance_json, content)
		SELECT rowid, title, provenance_json, 'offline cracking' FROM knowledge_items WHERE id='kb-raw'`)
	require.NoError(t, err)
	var ftsCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM knowledge_items_fts WHERE knowledge_items_fts MATCH '"kerberoast"*'`).Scan(&ftsCount))
	require.Equal(t, 1, ftsCount)
}

func TestV2TrajectoryMigrationUpgradeFrom00009(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 9))
	require.False(t, tableColumns(t, db, "engagements")["trace_capture_mode"])
	require.False(t, tableExists(t, db, "trajectories"))

	ts := formatTime(time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, client, status, created_at, updated_at) VALUES ('eng-existing', 'Existing', 'Acme', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	// Existing engagement data is preserved and the new column defaults to off.
	var name, client, mode string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name, client, trace_capture_mode FROM engagements WHERE id='eng-existing'`).Scan(&name, &client, &mode))
	require.Equal(t, "Existing", name)
	require.Equal(t, "Acme", client)
	require.Equal(t, "off", mode)

	// New tables are usable after the upgrade.
	_, err = db.ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, created_at, updated_at) VALUES ('tr-up', 'eng-existing', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO dataset_exports (id, name, kind, manifest_artifact_id, created_at) VALUES ('export-up', 'n', 'sft', 'manifest', ?)`, ts)
	require.NoError(t, err)
}

func TestV2TrajectoryMigrationDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	ts := formatTime(time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC))

	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-down', 'Down', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, created_at, updated_at) VALUES ('tr-down', 'eng-down', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO knowledge_items (id, kind, title, created_at, updated_at) VALUES ('kb-down', 'kb_ttp', 'Kerberoasting', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO knowledge_items_fts (rowid, title, provenance_json, content)
		SELECT rowid, title, provenance_json, 'offline cracking' FROM knowledge_items WHERE id='kb-down'`)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO dataset_exports (id, name, kind, created_at) VALUES ('export-down', 'n', 'raw', ?)`, ts)
	require.NoError(t, err)

	// Roll back past the trajectory migration specifically: later migrations
	// (sessions, ...) sit above it, so a single DownContext would only revert
	// the newest one.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 10))
	for _, table := range []string{
		"llm_calls", "trajectories", "trajectory_steps", "trajectory_rewards",
		"knowledge_items", "knowledge_items_fts", "dataset_exports",
	} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	require.False(t, tableColumns(t, db, "engagements")["trace_capture_mode"])
	// The engagement row itself survives the column drop.
	var name string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-down'`).Scan(&name))
	require.Equal(t, "Down", name)

	// Re-up restores schema and defaults.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "knowledge_items_fts"))
	require.True(t, tableColumns(t, db, "engagements")["trace_capture_mode"])
	var mode string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT trace_capture_mode FROM engagements WHERE id='eng-down'`).Scan(&mode))
	require.Equal(t, "off", mode)
	var count int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM knowledge_items`).Scan(&count))
	require.Equal(t, 0, count)
}
