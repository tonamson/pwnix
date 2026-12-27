package store

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestM12MigrationUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 33))
	require.Equal(t, int64(33), assistantMigrationVersion(t, db))

	tables := map[string][]string{
		"apt_implants":            {"id", "engagement_id", "target_id", "platform", "architecture", "binary_sha256", "status", "created_at", "updated_at"},
		"apt_implant_sessions":    {"id", "implant_id", "engagement_id", "session_key_hash", "status", "sequence_high"},
		"apt_persistence_records": {"id", "engagement_id", "target_id", "technique", "status"},
		"apt_exfil_jobs":          {"id", "engagement_id", "target_id", "destination_id", "status", "total_bytes", "chunk_count"},
		"apt_exfil_chunks":        {"id", "job_id", "chunk_index", "size_bytes", "sha256", "status"},
		"apt_stealth_actions":     {"id", "engagement_id", "class", "action", "status"},
		"apt_campaigns":           {"id", "engagement_id", "goal", "profile_json", "status", "budget_json"},
		"apt_campaign_steps":      {"id", "campaign_id", "step_index", "kind", "status"},
		"apt_vuln_runs":           {"id", "engagement_id", "target_id", "status", "findings_artifact_id"},
		"apt_exploit_candidates":  {"id", "engagement_id", "vuln_run_id", "status", "confidence"},
		"apt_exploit_attempts":    {"id", "candidate_id", "engagement_id", "status"},
		"apt_telemetry_sources":   {"id", "engagement_id", "kind", "enabled", "config_json"},
	}
	for table, cols := range tables {
		require.True(t, tableExists(t, db, table), table)
		got := tableColumns(t, db, table)
		for _, col := range cols {
			require.True(t, got[col], "%s missing column %s", table, col)
		}
	}

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 32))
	require.Equal(t, int64(32), assistantMigrationVersion(t, db))
	for table := range tables {
		require.False(t, tableExists(t, db, table), table)
	}
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 33))
	require.Equal(t, int64(33), assistantMigrationVersion(t, db))
}

func TestM12MigrationTableNamesAreUniqueAndNoLabProfileSQL(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("migrations", "00033_m12_apt_l4l5.sql"))
	require.NoError(t, err)
	text := string(raw)
	re := regexp.MustCompile(`(?m)^CREATE TABLE ([a-z0-9_]+)`)
	matches := re.FindAllStringSubmatch(text, -1)
	require.Len(t, matches, 12)
	seen := map[string]bool{}
	for _, m := range matches {
		require.False(t, seen[m[1]], "duplicate table %s", m[1])
		seen[m[1]] = true
	}
	require.NotContains(t, strings.ToLower(text), "autonomous_apt_lab")
}

func TestM12StoreCRUDAndConstraints(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "m12.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-m12", Name: "M12", Client: "Assigned", ContractRef: "C-M12", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentProduction,
		CreatedAt: now, UpdatedAt: now,
	}))

	// Implant + session.
	implant := domain.APTImplant{
		ID: "imp-1", EngagementID: "eng-m12", TargetID: "target-1", Platform: "linux", Architecture: "amd64",
		BuilderImage: "pwnix-implant-builder:local", BinarySHA256: strings.Repeat("a", 64),
		ConfigArtifact: "art-1", Status: "pending",
	}
	require.NoError(t, st.CreateAPTImplant(ctx, implant))
	gotImp, err := st.GetAPTImplant(ctx, "imp-1")
	require.NoError(t, err)
	require.Equal(t, "pending", gotImp.Status)
	require.Equal(t, implant.BinarySHA256, gotImp.BinarySHA256)
	require.NoError(t, st.UpdateAPTImplantStatus(ctx, "imp-1", "active", now.Add(time.Minute)))
	gotImp, err = st.GetAPTImplant(ctx, "imp-1")
	require.NoError(t, err)
	require.Equal(t, "active", gotImp.Status)
	require.False(t, gotImp.LastSeenAt.IsZero())
	require.Error(t, st.UpdateAPTImplantStatus(ctx, "imp-1", "bogus", now))
	require.ErrorIs(t, st.UpdateAPTImplantStatus(ctx, "missing", "active", now), ErrNotFound)

	require.NoError(t, st.CreateAPTImplantSession(ctx, domain.APTImplantSession{
		ID: "sess-1", ImplantID: "imp-1", EngagementID: "eng-m12",
		SessionKeyHash: strings.Repeat("b", 64), Status: "open", SequenceHigh: 1, LastSeenAt: now,
	}))
	gotSess, err := st.GetAPTImplantSession(ctx, "sess-1")
	require.NoError(t, err)
	require.Equal(t, int64(1), gotSess.SequenceHigh)
	require.Error(t, st.CreateAPTImplantSession(ctx, domain.APTImplantSession{
		ID: "sess-2", ImplantID: "missing-implant", EngagementID: "eng-m12", Status: "open",
	}))

	// Persistence.
	require.NoError(t, st.CreateAPTPersistenceRecord(ctx, domain.APTPersistenceRecord{
		ID: "pers-1", EngagementID: "eng-m12", ImplantID: "imp-1", TargetID: "target-1",
		Technique: "T1053.003", Status: "installed", InstalledAt: now,
	}))
	require.Error(t, st.CreateAPTPersistenceRecord(ctx, domain.APTPersistenceRecord{
		ID: "pers-2", EngagementID: "eng-m12", TargetID: "target-1", Technique: "T1053.003", Status: "bogus",
	}))

	// Exfil job + chunk.
	require.NoError(t, st.CreateAPTExfilJob(ctx, domain.APTExfilJob{
		ID: "job-1", EngagementID: "eng-m12", RunID: "run-1", TargetID: "target-1", ImplantID: "imp-1",
		DestinationID: "dest-1", Status: "planned", TotalBytes: 10, ChunkCount: 1,
		ManifestSHA256: strings.Repeat("c", 64), EncryptionKeyRef: "vault:key-1",
	}))
	require.NoError(t, st.CreateAPTExfilChunk(ctx, domain.APTExfilChunk{
		ID: "chunk-1", JobID: "job-1", ChunkIndex: 0, SizeBytes: 10,
		SHA256: strings.Repeat("d", 64), CiphertextSHA256: strings.Repeat("e", 64), Status: "pending",
	}))
	chunks, err := st.ListAPTExfilChunks(ctx, "job-1")
	require.NoError(t, err)
	require.Len(t, chunks, 1)
	require.Equal(t, "chunk-1", chunks[0].ID)
	// Duplicate chunk index and invalid values fail closed.
	require.ErrorIs(t, st.CreateAPTExfilChunk(ctx, domain.APTExfilChunk{
		ID: "chunk-dup", JobID: "job-1", ChunkIndex: 0, SizeBytes: 10, SHA256: strings.Repeat("d", 64),
	}), ErrConflict)
	require.Error(t, st.CreateAPTExfilChunk(ctx, domain.APTExfilChunk{
		ID: "chunk-zero", JobID: "job-1", ChunkIndex: 1, SizeBytes: 0, SHA256: strings.Repeat("d", 64),
	}))

	// Stealth action.
	require.NoError(t, st.CreateAPTStealthAction(ctx, domain.APTStealthAction{
		ID: "stealth-1", EngagementID: "eng-m12", ImplantID: "imp-1",
		Class: domain.APTActionClassStealthEvasion, Action: "clear_logs", Status: "planned",
	}))
	require.Error(t, st.CreateAPTStealthAction(ctx, domain.APTStealthAction{
		ID: "stealth-bad", EngagementID: "eng-m12", Class: "not_a_class", Action: "x", Status: "planned",
	}))

	// Campaign + step.
	require.NoError(t, st.CreateAPTCampaign(ctx, domain.APTCampaign{
		ID: "camp-1", EngagementID: "eng-m12", Goal: "objective", ProfileJSON: `{"goal":"objective"}`,
		Status: "planned", BudgetJSON: `{"max_actions":10}`,
	}))
	require.NoError(t, st.UpdateAPTCampaignStatus(ctx, "camp-1", "running", now.Add(2*time.Minute)))
	gotCamp, err := st.GetAPTCampaign(ctx, "camp-1")
	require.NoError(t, err)
	require.Equal(t, "running", gotCamp.Status)
	require.False(t, gotCamp.StartedAt.IsZero())
	require.NoError(t, st.CreateAPTCampaignStep(ctx, domain.APTCampaignStep{
		ID: "step-1", CampaignID: "camp-1", StepIndex: 0, Kind: "recon", Status: "pending",
	}))
	steps, err := st.ListAPTCampaignSteps(ctx, "camp-1")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.ErrorIs(t, st.CreateAPTCampaignStep(ctx, domain.APTCampaignStep{
		ID: "step-dup", CampaignID: "camp-1", StepIndex: 0, Kind: "recon", Status: "pending",
	}), ErrConflict)
	require.Error(t, st.CreateAPTCampaignStep(ctx, domain.APTCampaignStep{
		ID: "step-neg", CampaignID: "camp-1", StepIndex: -1, Kind: "recon",
	}))

	// Vuln run, candidate, attempt.
	require.NoError(t, st.CreateAPTVulnRun(ctx, domain.APTVulnRun{
		ID: "vuln-1", EngagementID: "eng-m12", CampaignID: "camp-1", TargetID: "target-1", Status: "planned",
	}))
	require.NoError(t, st.CreateAPTExploitCandidate(ctx, domain.APTExploitCandidate{
		ID: "cand-1", EngagementID: "eng-m12", VulnRunID: "vuln-1", FindingID: "finding-1",
		Status: "candidate", Confidence: 0.7,
	}))
	require.Error(t, st.CreateAPTExploitCandidate(ctx, domain.APTExploitCandidate{
		ID: "cand-bad-conf", EngagementID: "eng-m12", VulnRunID: "vuln-1", Status: "candidate", Confidence: 1.5,
	}))
	require.Error(t, st.CreateAPTExploitCandidate(ctx, domain.APTExploitCandidate{
		ID: "cand-bad-fk", EngagementID: "eng-m12", VulnRunID: "missing-vuln", Status: "candidate",
	}))
	require.NoError(t, st.CreateAPTExploitAttempt(ctx, domain.APTExploitAttempt{
		ID: "attempt-1", CandidateID: "cand-1", EngagementID: "eng-m12", Status: "planned",
	}))

	// Telemetry source.
	require.NoError(t, st.CreateAPTTelemetrySource(ctx, domain.APTTelemetrySource{
		ID: "tel-1", EngagementID: "eng-m12", Kind: "file", Endpoint: "/var/log/auth.log",
		Enabled: true, ConfigJSON: `{"format":"syslog"}`,
	}))

	// Raw SQL CHECK and FK enforcement (bypassing store enum validation).
	_, err = st.DB().ExecContext(ctx, `INSERT INTO apt_implants
		(id, engagement_id, target_id, platform, architecture, status, created_at, updated_at)
		VALUES ('bad-platform','eng-m12','target-1','solaris','amd64','pending',?,?)`, formatTime(now), formatTime(now))
	require.Error(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO apt_implants
		(id, engagement_id, target_id, platform, architecture, status, created_at, updated_at)
		VALUES ('bad-fk','missing-eng','target-1','linux','amd64','pending',?,?)`, formatTime(now), formatTime(now))
	require.Error(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO apt_campaign_steps
		(id, campaign_id, step_index, kind, status, created_at, updated_at)
		VALUES ('bad-step','missing-camp',0,'recon','pending',?,?)`, formatTime(now), formatTime(now))
	require.Error(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO apt_exploit_candidates
		(id, engagement_id, vuln_run_id, status, confidence, created_at, updated_at)
		VALUES ('bad-role','eng-m12','vuln-1','bogus',0.5,?,?)`, formatTime(now), formatTime(now))
	require.Error(t, err)
}
