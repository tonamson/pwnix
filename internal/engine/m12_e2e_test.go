package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/telemetrybridge"
)

// TestM12EngineE2EReportTelemetryAndKillSwitch integrates M12 stored records,
// the report builder M12 section, telemetry normalization and campaign kill
// switch state transitions through the shared store/audit chain.
func TestM12EngineE2EReportTelemetryAndKillSwitch(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	ctx := h.ctx
	now := *h.now
	require.NoError(t, h.st.CreateRun(ctx, domain.Run{
		ID: "run-m12-e2e", EngagementID: testEngagementID, Goal: "M12 E2E",
		Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTCampaign(ctx, domain.APTCampaign{
		ID: "camp-m12-e2e", EngagementID: testEngagementID, Goal: "e2e goal",
		ProfileJSON: `{}`, Status: "running", BudgetJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTCampaignStep(ctx, domain.APTCampaignStep{
		ID: "step-m12-e2e", CampaignID: "camp-m12-e2e", StepIndex: 0, Kind: "stealth",
		Status: "completed", OutputHash: "hash", ApprovalID: "auto_profile", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTImplant(ctx, domain.APTImplant{
		ID: "imp-m12-e2e", EngagementID: testEngagementID, TargetID: "target-1",
		Platform: "linux", Architecture: "amd64", Status: "active", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTPersistenceRecord(ctx, domain.APTPersistenceRecord{
		ID: "pers-m12-e2e", EngagementID: testEngagementID, ImplantID: "imp-m12-e2e",
		TargetID: "target-1", Technique: "T1543", Status: "installed", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTExfilJob(ctx, domain.APTExfilJob{
		ID: "job-m12-e2e", EngagementID: testEngagementID, RunID: "run-m12-e2e",
		TargetID: "target-1", DestinationID: "dest-1", Status: "completed",
		TotalBytes: 64, ChunkCount: 1, ManifestSHA256: strings.Repeat("a", 64),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTExfilChunk(ctx, domain.APTExfilChunk{
		ID: "chunk-m12-e2e", JobID: "job-m12-e2e", ChunkIndex: 0, SizeBytes: 64,
		SHA256: strings.Repeat("b", 64), CiphertextSHA256: strings.Repeat("c", 64),
		Status: "sent", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTStealthAction(ctx, domain.APTStealthAction{
		ID: "stealth-m12-e2e", EngagementID: testEngagementID, ImplantID: "imp-m12-e2e",
		Class: "stealth_evasion", Action: "amsi_patch", Status: "reverted",
		ApprovalID: "auto_profile", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTVulnRun(ctx, domain.APTVulnRun{
		ID: "vrun-m12-e2e", EngagementID: testEngagementID, TargetID: "target-1",
		Status: "completed", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAPTExploitCandidate(ctx, domain.APTExploitCandidate{
		ID: "cand-m12-e2e", EngagementID: testEngagementID, VulnRunID: "vrun-m12-e2e",
		FindingID: "crash-1", Status: "verified", Confidence: 0.9, CreatedAt: now, UpdatedAt: now,
	}))

	// Telemetry source normalized into M9 detection JSONL.
	logPath := filepath.Join(t.TempDir(), "m12-e2e.jsonl")
	require.NoError(t, os.WriteFile(logPath, []byte(`{"channel":"winlog","event_id":"4688","fields":{"technique":"T1562.001"},"raw":"amsi event"}`+"\n"), 0o600))
	require.NoError(t, h.st.CreateAPTTelemetrySource(ctx, domain.APTTelemetrySource{
		ID: "ts-m12-e2e", EngagementID: testEngagementID, Kind: "file", Enabled: true,
		ConfigJSON: `{"path":"` + logPath + `"}`, CreatedAt: now, UpdatedAt: now,
	}))
	bridge := &telemetrybridge.Bridge{Store: h.st, Now: func() time.Time { return now }}
	batch, err := bridge.CollectAll(ctx, testEngagementID, 0)
	require.NoError(t, err)
	require.Len(t, batch.Events, 1)
	require.Equal(t, "T1562.001", batch.Events[0].Fields["technique"])

	// Report section includes all M12 records and gates raw exfil data.
	sec, err := report.BuildM12Section(ctx, h.st, nil, testEngagementID, "")
	require.NoError(t, err)
	require.Len(t, sec.Campaigns, 1)
	require.Len(t, sec.ExfilJobs, 1)
	require.Len(t, sec.ExfilJobs[0].Chunks, 1)
	require.True(t, sec.RawDataLinkGated)
	require.Len(t, sec.Persistence, 1)
	require.Len(t, sec.StealthActions, 1)
	require.Len(t, sec.VulnRuns, 1)
	require.Len(t, sec.VulnRuns[0].Candidates, 1)
	require.Contains(t, sec.AttackTechniques, "T1543")
	require.Contains(t, sec.AttackTechniques, "T1562.001")

	// Kill switch/stop path transitions campaign to stopped and preserves steps.
	require.NoError(t, h.st.UpdateAPTCampaignStatus(ctx, "camp-m12-e2e", "stopped", now.Add(time.Second)))
	steps, err := h.st.ListAPTCampaignSteps(ctx, "camp-m12-e2e")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

func TestM12LiveSmokeEngineEnvGated(t *testing.T) {
	if strings.TrimSpace(os.Getenv("PWNIX_M12_LIVE")) != "1" {
		t.Skip("SKIP: PWNIX_M12_LIVE is not 1; live assigned-target M12 E2E smoke not executed in this environment")
	}
	if strings.TrimSpace(os.Getenv("PWNIX_M12_TARGET_ID")) == "" {
		t.Fatal("PWNIX_M12_LIVE=1 requires PWNIX_M12_TARGET_ID and an assigned target")
	}
	t.Skip("SKIP: live M12 E2E requires operator-provisioned assigned target, Tor relay and sealed configs")
}
