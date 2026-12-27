package report_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func TestM12ReportSectionPersistenceExfilStealthVulnerability(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "reportm12.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-r12", Name: "Report M12", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTCampaign(ctx, domain.APTCampaign{
		ID: "camp-r12", EngagementID: "eng-r12", Goal: "goal token=SECRET-R12",
		ProfileJSON: `{}`, Status: "completed", BudgetJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTCampaignStep(ctx, domain.APTCampaignStep{
		ID: "step-r12", CampaignID: "camp-r12", StepIndex: 0, Kind: "act",
		Status: "completed", OutputHash: "hash-1", ApprovalID: "auto_profile", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTExfilJob(ctx, domain.APTExfilJob{
		ID: "job-r12", EngagementID: "eng-r12", RunID: "run-r12", TargetID: "target-1",
		DestinationID: "dest-1", Status: "completed", TotalBytes: 128, ChunkCount: 2,
		ManifestSHA256: strings.Repeat("a", 64), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTExfilChunk(ctx, domain.APTExfilChunk{
		ID: "chunk-r12", JobID: "job-r12", ChunkIndex: 0, SizeBytes: 64,
		SHA256: strings.Repeat("b", 64), CiphertextSHA256: strings.Repeat("c", 64),
		ArtifactID: "art-raw-secret", Status: "sent", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTPersistenceRecord(ctx, domain.APTPersistenceRecord{
		ID: "pers-r12", EngagementID: "eng-r12", ImplantID: "imp-1", TargetID: "target-1",
		Technique: "T1543", ArtifactID: "art-p", Status: "installed", InstalledAt: now, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTStealthAction(ctx, domain.APTStealthAction{
		ID: "st-r12", EngagementID: "eng-r12", ImplantID: "imp-1", Class: "stealth_evasion",
		Action: "amsi_patch", Status: "reverted", ApprovalID: "auto_profile", ArtifactID: "art-s",
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTVulnRun(ctx, domain.APTVulnRun{
		ID: "vr-r12", EngagementID: "eng-r12", TargetID: "target-1", Status: "completed",
		ArtifactID: "art-findings", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAPTExploitCandidate(ctx, domain.APTExploitCandidate{
		ID: "cand-r12", EngagementID: "eng-r12", VulnRunID: "vr-r12", FindingID: "crash-1",
		Status: "verified", Confidence: 0.9, ArtifactID: "art-cand", CreatedAt: now, UpdatedAt: now,
	}))
	red := vault.NewRedactor()
	red.AddSecret("SECRET-R12")
	src := &report.StoreM12SectionSource{Store: st, Redactor: red, Now: func() time.Time { return now }}
	sec, err := src.M12Section(ctx, "eng-r12", "")
	require.NoError(t, err)
	require.Len(t, sec.Campaigns, 1)
	require.NotContains(t, sec.Campaigns[0].Goal, "SECRET-R12")
	require.Len(t, sec.Campaigns[0].Steps, 1)
	require.Equal(t, "auto_profile", sec.Campaigns[0].Steps[0].ApprovalID)
	require.Len(t, sec.ExfilJobs, 1)
	require.True(t, sec.ExfilJobs[0].RawDataLinkGated)
	require.Len(t, sec.ExfilJobs[0].Chunks, 1)
	require.Equal(t, "sent", sec.ExfilJobs[0].Chunks[0].Status)
	require.NotContains(t, sec.ExfilJobs[0].Chunks[0].ChunkID, "art-raw-secret")
	require.Len(t, sec.Persistence, 1)
	require.Len(t, sec.StealthActions, 1)
	require.Equal(t, []string{"T1562.001"}, sec.StealthActions[0].TechniqueIDs)
	require.Len(t, sec.VulnRuns, 1)
	require.Len(t, sec.VulnRuns[0].Candidates, 1)
	require.Contains(t, sec.AttackTechniques, "T1543")
	require.Contains(t, sec.AttackTechniques, "T1562.001")
	require.True(t, sec.RawDataLinkGated)
	raw, err := json.Marshal(sec)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "SECRET-R12")

	nav, err := report.M12NavigatorLayer(sec)
	require.NoError(t, err)
	require.Contains(t, string(nav), "T1562.001")
	require.Contains(t, string(nav), "attack")

}
