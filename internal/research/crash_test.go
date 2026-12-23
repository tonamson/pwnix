package research

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/vault"
)

// Compile-time assertion that CrashService satisfies the Task 7 ingestor
// contract used by FuzzService.ExecuteCampaign.
var _ CrashIngestor = (*CrashService)(nil)

const crashTestStackA = `==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7f0012345678 at pc 0x00005555 bp 0x7ffd0001 sp 0x7ffd0002
READ of size 4 at 0x7f0012345678 thread T0
    #0 0x000055551111 in parse_chunk /src/target/parser.c:42:7
    #1 0x000055552222 in process /src/target/main.c:17:3
    #2 0x000055553333 in main /src/target/main.c:9:5
Registers:
rax: 0x1111 rbx: 0x2222
timestamp=2026-12-22T10:00:00Z
password=STACKSECRET456
`

const crashTestStackB = `==999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7f00abcdef01 at pc 0x00009999 bp 0x7ffe9999 sp 0x7ffe8888
READ of size 4 at 0x7f00abcdef01 thread T0
    #0 0x000099991111 in parse_chunk /tmp/other/parser.c:42:7
    #1 0x000099992222 in process /build/main.c:17:3
    #2 0x000099993333 in main /build/main.c:9:5
Registers:
rax: 0xaaaa rbx: 0xbbbb
timestamp=2026-12-22T11:11:11Z
token=DIFFERENTSTACKSECRET789
`

const crashTestStackDeepA = `==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7f0012345678
    #0 0x000055551111 in parse_chunk /src/target/parser.c:42:7
    #1 0x000055552222 in process /src/target/main.c:17:3
    #2 0x000055553333 in main /src/target/main.c:9:5
    #3 0x000055554444 in helper /src/target/helper.c:3:1
    #4 0x000055555555 in helper2 /src/target/helper.c:4:1
    #5 0x000055556666 in helper3 /src/target/helper.c:5:1
    #6 0x000055557777 in helper4 /src/target/helper.c:6:1
    #7 0x000055558888 in helper5 /src/target/helper.c:7:1
    #8 0x000055559999 in beyond_top_eight /src/target/other.c:99:1
`

const crashTestStackDeepB = `==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7f0012345678
    #0 0x000055551111 in parse_chunk /src/target/parser.c:42:7
    #1 0x000055552222 in process /src/target/main.c:17:3
    #2 0x000055553333 in main /src/target/main.c:9:5
    #3 0x000055554444 in helper /src/target/helper.c:3:1
    #4 0x000055555555 in helper2 /src/target/helper.c:4:1
    #5 0x000055556666 in helper3 /src/target/helper.c:5:1
    #6 0x000055557777 in helper4 /src/target/helper.c:6:1
    #7 0x000055558888 in helper5 /src/target/helper.c:7:1
    #8 0x000055559999 in different_ninth /src/target/different.c:123:1
`

const crashTestStackDifferentFrame = `==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7f0012345678
    #0 0x000055551111 in parse_chunk /src/target/parser.c:43:7
    #1 0x000055552222 in process /src/target/main.c:17:3
`

func newCrashTestEnv(t *testing.T, capsJSON string) (*ingestEnv, *CrashService, *domain.FuzzCampaign) {
	t.Helper()
	env := newIngestEnv(t)
	if capsJSON == "" {
		capsJSON = `{"max_actions":100}`
	}
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON:     capsJSON,
		UpdatedAt:    env.now,
	}))
	clock := func() time.Time { return env.now }
	caps := &Caps{
		Tracker: &policy.CapTracker{Store: env.st, Now: clock},
		Store:   env.st,
		Now:     clock,
	}
	svc := &CrashService{
		Store: env.st, Artifacts: env.arts, Redactor: vault.NewRedactor(),
		Caps: caps, Now: clock,
	}
	campaign := &domain.FuzzCampaign{
		ID:                "campaign-" + uuid.NewString(),
		EngagementID:      env.engID,
		NodeID:            "node-crash",
		TargetSourceID:    "src-target",
		HarnessArtifactID: "harness-artifact",
		Engine:            domain.FuzzEngineGoFuzz,
		Status:            domain.FuzzCampaignStatusCompleted,
		BudgetJSON:        `{"fuzz_time_seconds":10,"cpus":1,"memory_bytes":67108864,"max_crashes":10,"max_input_bytes":1048576}`,
		CoverageJSON:      "{}",
		CreatedAt:         env.now,
		UpdatedAt:         env.now,
	}
	require.NoError(t, env.st.CreateFuzzCampaign(env.ctx, *campaign))
	runID := "run-crash-test"
	require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
		ID: runID, EngagementID: env.engID, Goal: "crash test run",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}",
		CreatedAt: env.now,
	}))
	eventPayload, _ := json.Marshal(map[string]any{
		"campaign_id": campaign.ID, "engagement_id": env.engID, "run_id": runID,
	})
	_, err := env.st.AppendEvent(env.ctx, domain.Event{
		RunID: &runID, Ts: env.now, Kind: "fuzz_started",
		ActorType: domain.EventActorSystem, ActorID: env.engID,
		NodeID: campaign.NodeID, PayloadJSON: string(eventPayload),
	})
	require.NoError(t, err)
	return env, svc, campaign
}

func seedFuzzRunForCampaign(t *testing.T, st interface {
	CreateRun(context.Context, domain.Run) error
	AppendEvent(context.Context, domain.Event) (domain.Event, error)
}, ctx context.Context, engID string, now time.Time, campaignID, runID, nodeID string) {
	t.Helper()
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "fuzz run",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}",
		CreatedAt: now,
	}))
	payload, err := json.Marshal(map[string]any{
		"campaign_id": campaignID, "engagement_id": engID, "run_id": runID,
	})
	require.NoError(t, err)
	run := runID
	_, err = st.AppendEvent(ctx, domain.Event{
		RunID: &run, Ts: now, Kind: "fuzz_started",
		ActorType: domain.EventActorSystem, ActorID: engID,
		NodeID: nodeID, PayloadJSON: string(payload),
	})
	require.NoError(t, err)
}

func findCrashRow(t *testing.T, env *ingestEnv, campaignID, crashID string) *domain.FuzzCrash {
	t.Helper()
	crashes, err := env.st.ListFuzzCrashesByCampaign(env.ctx, campaignID)
	require.NoError(t, err)
	for i := range crashes {
		if crashes[i].ID == crashID {
			return &crashes[i]
		}
	}
	t.Fatalf("crash %s not found in campaign %s", crashID, campaignID)
	return nil
}

func decodeCrashEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func requireCrashEventKeys(t *testing.T, ev domain.Event, allowed map[string]bool) map[string]any {
	t.Helper()
	payload := decodeCrashEventPayload(t, ev)
	for key := range payload {
		require.True(t, allowed[key], "unexpected event payload key %q in %s", key, ev.PayloadJSON)
	}
	return payload
}

func TestCrashStackHashDedupeTriageAndConversion(t *testing.T) {
	// Normalization: same frames with different addresses, registers, paths,
	// PIDs and timestamps must hash identically; the top 8 frames matter.
	hashA := StackHashForFault(crashTestStackA, "heap-buffer-overflow")
	hashB := StackHashForFault(crashTestStackB, "heap-buffer-overflow")
	require.Len(t, hashA, 64)
	require.Equal(t, hashA, hashB, "addresses/registers/paths/timestamps must not affect stack hash")
	require.Equal(t, StackHashForFault(crashTestStackDeepA, "heap-buffer-overflow"),
		StackHashForFault(crashTestStackDeepB, "heap-buffer-overflow"),
		"frames beyond the top 8 must not affect stack hash")
	require.NotEqual(t, hashA, StackHashForFault(crashTestStackDifferentFrame, "heap-buffer-overflow"),
		"a different frame line must change the stack hash")

	// Empty-stack deterministic fallback: faultType+"\nunknown"; both absent
	// uses the documented literal fallback.
	absentHash := fmt.Sprintf("%x", sha256.Sum256([]byte("faultType\nunknown")))
	require.Equal(t, absentHash, StackHash(""))
	require.Equal(t, absentHash, StackHashForFault("", ""))
	timeoutHash := fmt.Sprintf("%x", sha256.Sum256([]byte("timeout\nunknown")))
	require.Equal(t, timeoutHash, StackHashForFault("", "timeout"))
	require.NotEqual(t, timeoutHash, StackHashForFault("", "oom"))
	require.Equal(t, timeoutHash, StackHashForFault("", "timeout"))

	env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)

	// Oversized input and engagement mismatch fail before any artifact/row.
	oversized := make([]byte, MaxCrashInputBytes+1)
	_, created, err := svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: env.engID,
		Input: oversized, RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
	})
	require.Error(t, err)
	require.False(t, created)
	_, created, err = svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: "other-engagement",
		Input: []byte("x"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
	})
	require.Error(t, err)
	require.False(t, created)
	require.Empty(t, env.eventsByKind("fuzz_crash", env.engID))
	require.Empty(t, env.artifactRecords())

	// First ingest creates a new crash with untrusted redacted input artifact,
	// sanitized triage JSON and IDs/hash-only event.
	inputOne := []byte("CRASH-INPUT-MAGIC token=INPUTSECRET123")
	crash1, created, err := svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: env.engID,
		Input: inputOne, RawStack: crashTestStackA, FaultType: "crash",
		RunnerOutput: []byte("runner output token=RUNNERSECRET789"),
	})
	require.NoError(t, err)
	require.True(t, created)
	require.NotNil(t, crash1)
	require.Equal(t, domain.FuzzCrashStatusNew, crash1.Status)
	require.Equal(t, hashA, crash1.StackHash, "ASAN sanitizer signature must classify as heap-buffer-overflow")
	require.NotEmpty(t, crash1.CrashInputArtifactID)
	require.NotContains(t, crash1.TriageJSON, "STACKSECRET456")
	require.NotContains(t, crash1.TriageJSON, "INPUTSECRET123")
	require.NotContains(t, crash1.TriageJSON, "RUNNERSECRET789")

	var triage map[string]any
	require.NoError(t, json.Unmarshal([]byte(crash1.TriageJSON), &triage))
	require.Equal(t, "heap-buffer-overflow", triage["fault_type"])
	require.Equal(t, "runner", triage["source"])
	require.Contains(t, triage["summary"], "AddressSanitizer")
	frames, ok := triage["frames"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, frames)
	require.Contains(t, fmt.Sprint(frames), "parse_chunk parser.c:42")

	artifactData, artifactRec, err := env.arts.Read(env.ctx, crash1.CrashInputArtifactID, MaxCrashInputBytes)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, artifactRec.Trust)
	require.Equal(t, "fuzz:"+campaign.ID+":input", artifactRec.Provenance)
	require.Contains(t, string(artifactData), "CRASH-INPUT-MAGIC")
	require.NotContains(t, string(artifactData), "INPUTSECRET123")

	events := env.eventsByKind("fuzz_crash", env.engID)
	require.Len(t, events, 1)
	eventPayload := requireCrashEventKeys(t, events[0], map[string]bool{
		"crash_id": true, "campaign_id": true, "engagement_id": true,
		"stack_hash": true, "status": true,
	})
	require.Equal(t, crash1.ID, eventPayload["crash_id"])
	require.Equal(t, campaign.ID, eventPayload["campaign_id"])
	require.Equal(t, env.engID, eventPayload["engagement_id"])
	require.Equal(t, hashA, eventPayload["stack_hash"])
	require.NotContains(t, events[0].PayloadJSON, "STACKSECRET456")
	require.NotContains(t, events[0].PayloadJSON, "INPUTSECRET123")

	// Duplicate stack with different addresses/registers/payload returns the
	// existing row (one row total) and does not create another artifact.
	artifactCountBefore := len(env.artifactRecords())
	crashDup, created, err := svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: env.engID,
		Input: []byte("SECOND-INPUT token=SECONDSECRET"), RawStack: crashTestStackB,
		FaultType: "heap-buffer-overflow",
	})
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, crash1.ID, crashDup.ID)
	crashes, err := env.st.ListFuzzCrashesByCampaign(env.ctx, campaign.ID)
	require.NoError(t, err)
	require.Len(t, crashes, 1)
	require.Len(t, env.artifactRecords(), artifactCountBefore)
	events = env.eventsByKind("fuzz_crash", env.engID)
	require.Len(t, events, 2)
	require.NotContains(t, events[1].PayloadJSON, "SECONDSECRET")

	// Strict advisory JSON rejects unknown fields and leaves the crash new.
	invalidAdv := TriageAdvisory{RawJSON: `{"root_cause":"x","fault_class":"heap-buffer-overflow","confidence":0.5,"reasoning":"r","extra":true}`}
	require.Error(t, svc.Triage(env.ctx, crash1.ID, TriageOptions{Advisory: invalidAdv}))
	reloaded := findCrashRow(t, env, campaign.ID, crash1.ID)
	require.Equal(t, domain.FuzzCrashStatusNew, reloaded.Status)
	require.Empty(t, env.eventsByKind("research_crash_triaged", env.engID))

	// Valid advisory is sanitized, redacted and truthfully labeled agent_advisory.
	advisory := TriageAdvisory{
		RootCause:  "heap overflow in parse_chunk token=ADVISORYSECRET999",
		FaultClass: "heap-buffer-overflow",
		Confidence: 0.82,
		Reasoning:  "out-of-bounds read reasoning password=REASONINGSECRET888",
	}
	require.NoError(t, svc.Triage(env.ctx, crash1.ID, TriageOptions{Advisory: advisory}))
	reloaded = findCrashRow(t, env, campaign.ID, crash1.ID)
	require.Equal(t, domain.FuzzCrashStatusTriaged, reloaded.Status)
	require.NotContains(t, reloaded.TriageJSON, "ADVISORYSECRET999")
	require.NotContains(t, reloaded.TriageJSON, "REASONINGSECRET888")
	require.NotContains(t, reloaded.TriageJSON, "STACKSECRET456")
	triage = map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(reloaded.TriageJSON), &triage))
	require.Equal(t, "heap-buffer-overflow", triage["fault_class"])
	require.Equal(t, "agent_advisory", triage["source"])
	advStored, ok := triage["advisory"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "agent_advisory", advStored["source"])
	require.Equal(t, "heap-buffer-overflow", advStored["fault_class"])
	require.Contains(t, advStored["root_cause"], "heap overflow")
	require.NotContains(t, fmt.Sprint(advStored["root_cause"]), "ADVISORYSECRET999")

	triageEvents := env.eventsByKind("research_crash_triaged", env.engID)
	require.Len(t, triageEvents, 1)
	triagePayload := requireCrashEventKeys(t, triageEvents[0], map[string]bool{
		"crash_id": true, "campaign_id": true, "engagement_id": true,
		"stack_hash": true, "status": true,
	})
	require.Equal(t, crash1.ID, triagePayload["crash_id"])
	require.Equal(t, "triaged", triagePayload["status"])
	require.NotContains(t, triageEvents[0].PayloadJSON, "ADVISORYSECRET999")
	require.NotContains(t, triageEvents[0].PayloadJSON, "root_cause")

	// A second crash can be marked duplicate via Triage; statuses are validated.
	crash2, created, err := svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: env.engID,
		Input: []byte("SECOND-CRASH"), RawStack: crashTestStackDifferentFrame,
		FaultType: "heap-buffer-overflow",
	})
	require.NoError(t, err)
	require.True(t, created)
	require.NotEqual(t, crash1.ID, crash2.ID)
	require.Error(t, svc.Triage(env.ctx, crash2.ID, TriageOptions{Status: "bogus"}))
	require.NoError(t, svc.Triage(env.ctx, crash2.ID, TriageOptions{
		Status: "duplicate", Reason: "same root cause token=DUPESECRET777",
	}))
	reloaded2 := findCrashRow(t, env, campaign.ID, crash2.ID)
	require.Equal(t, domain.FuzzCrashStatusDuplicate, reloaded2.Status)
	require.NotContains(t, reloaded2.TriageJSON, "DUPESECRET777")

	// ConvertToFinding creates a canonical candidate research_repro finding
	// with crash evidence and no verification.
	draft := FindingDraft{
		Title:           "Heap buffer overflow in parse_chunk",
		Severity:        domain.SeverityHigh,
		VulnClass:       "heap-buffer-overflow",
		Summary:         "parse_chunk reads out of bounds token=DRAFTSECRET111",
		Impact:          "Memory corruption in parser",
		Remediation:     "Bounds check before read",
		Confidence:      0.8,
		CWEIDs:          []string{"CWE-122"},
		ProvenanceAgent: "vuln_researcher",
	}

	// Invalid metadata/confidence/affected assets fail closed with no side effects.
	oversizedMeta := draft
	oversizedMeta.MetadataJSON = strings.Repeat("x", (64<<10)+1)
	_, err = svc.ConvertToFinding(env.ctx, crash1.ID, ConvertRequest{FindingDraft: oversizedMeta})
	require.Error(t, err)
	nanDraft := draft
	nanDraft.Confidence = math.NaN()
	_, err = svc.ConvertToFinding(env.ctx, crash1.ID, ConvertRequest{FindingDraft: nanDraft})
	require.Error(t, err)
	infDraft := draft
	infDraft.Confidence = math.Inf(1)
	_, err = svc.ConvertToFinding(env.ctx, crash1.ID, ConvertRequest{FindingDraft: infDraft})
	require.Error(t, err)
	require.NoError(t, env.st.CreateAsset(env.ctx, domain.Asset{
		ID: "asset-owned-crash", EngagementID: env.engID, Kind: domain.AssetHost, Name: "owned-host",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	env.createEngagement("eng-other-crash", domain.EngagementActive, env.now.Add(-time.Hour), env.now.Add(time.Hour))
	require.NoError(t, env.st.CreateAsset(env.ctx, domain.Asset{
		ID: "asset-foreign-crash", EngagementID: "eng-other-crash", Kind: domain.AssetHost, Name: "foreign-host",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	missingAssetDraft := draft
	missingAssetDraft.AffectedAssetIDs = []string{"missing-asset-id"}
	_, err = svc.ConvertToFinding(env.ctx, crash1.ID, ConvertRequest{FindingDraft: missingAssetDraft})
	require.ErrorIs(t, err, ErrScopeDenied)
	foreignAssetDraft := draft
	foreignAssetDraft.AffectedAssetIDs = []string{"asset-foreign-crash"}
	_, err = svc.ConvertToFinding(env.ctx, crash1.ID, ConvertRequest{FindingDraft: foreignAssetDraft})
	require.ErrorIs(t, err, ErrScopeDenied)
	reloaded = findCrashRow(t, env, campaign.ID, crash1.ID)
	require.Equal(t, domain.FuzzCrashStatusTriaged, reloaded.Status)
	var findingCount int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM findings`).Scan(&findingCount))
	require.Zero(t, findingCount)
	require.Empty(t, env.eventsByKind("finding_candidate", env.engID))
	draft.AffectedAssetIDs = []string{"asset-owned-crash"}

	finding, err := svc.ConvertToFinding(env.ctx, crash1.ID, ConvertRequest{FindingDraft: draft})
	require.NoError(t, err)
	require.NotNil(t, finding)
	require.Equal(t, domain.FindingStatusCandidate, finding.Status)
	require.Equal(t, domain.VerificationPolicyResearchRepro, finding.VerificationPolicy)
	require.Equal(t, env.engID, finding.EngagementID)
	require.Equal(t, "{}", finding.VerificationRecordJSON)
	require.NotContains(t, finding.Summary, "DRAFTSECRET111")
	require.Contains(t, finding.Summary, "parse_chunk")
	require.Contains(t, finding.MetadataJSON, crash1.ID)
	require.Contains(t, finding.MetadataJSON, crash1.StackHash)
	require.NotContains(t, finding.MetadataJSON, "DRAFTSECRET111")
	require.Contains(t, finding.AffectedAssetIDsJSON, "asset-owned-crash")
	require.Equal(t, "candidate", string(finding.Status))

	evidence, err := env.st.ListEvidenceByFinding(env.ctx, finding.ID)
	require.NoError(t, err)
	require.Len(t, evidence, 1)
	require.Equal(t, domain.EvidenceKindCrash, evidence[0].Kind)
	require.Equal(t, crash1.CrashInputArtifactID, evidence[0].ArtifactID)
	require.Equal(t, domain.EvidenceTrustUntrusted, evidence[0].Trust)
	require.Equal(t, artifactRec.SHA256, evidence[0].SHA256)
	var evProv map[string]any
	require.NoError(t, json.Unmarshal([]byte(evidence[0].ProvenanceJSON), &evProv))
	require.Equal(t, crash1.ID, evProv["crash_id"])
	require.Equal(t, campaign.ID, evProv["campaign_id"])
	require.Equal(t, crash1.StackHash, evProv["stack_hash"])
	require.Equal(t, "crash_input", evProv["artifact_role"])
	require.NotContains(t, evidence[0].ProvenanceJSON, "DRAFTSECRET111")

	reloaded = findCrashRow(t, env, campaign.ID, crash1.ID)
	require.Equal(t, domain.FuzzCrashStatusConvertedFinding, reloaded.Status)
	require.Equal(t, finding.ID, reloaded.FindingID)

	candidateEvents := env.eventsByKind("finding_candidate", env.engID)
	require.Len(t, candidateEvents, 1)
	candidatePayload := requireCrashEventKeys(t, candidateEvents[0], map[string]bool{
		"finding_id": true, "crash_id": true, "campaign_id": true, "engagement_id": true,
	})
	require.Equal(t, finding.ID, candidatePayload["finding_id"])
	require.Equal(t, crash1.ID, candidatePayload["crash_id"])
	require.NotContains(t, candidateEvents[0].PayloadJSON, "DRAFTSECRET111")

	// Never verified, no PoC runs, and re-conversion/terminal crashes conflict.
	require.Empty(t, env.eventsByKind("finding_verified", env.engID))
	require.Empty(t, env.eventsByKind("poc_replayed", env.engID))
	var pocRuns int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM poc_runs`).Scan(&pocRuns))
	require.Zero(t, pocRuns)
	_, err = svc.ConvertToFinding(env.ctx, crash1.ID, ConvertRequest{FindingDraft: draft})
	require.Error(t, err)
	_, err = svc.ConvertToFinding(env.ctx, crash2.ID, ConvertRequest{FindingDraft: draft})
	require.Error(t, err, "duplicate crash must not convert to a finding")

	// Engagement scope: a fresh crash from an engagement that is no longer
	// authorized cannot be converted.
	crash3, created, err := svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: env.engID,
		Input: []byte("THIRD-CRASH"), RawStack: crashTestStackDeepA,
		FaultType: "heap-buffer-overflow",
	})
	require.NoError(t, err)
	require.True(t, created)
	eng, err := env.st.GetEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	eng.Status = domain.EngagementArchived
	eng.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateEngagement(env.ctx, *eng))
	_, err = svc.ConvertToFinding(env.ctx, crash3.ID, ConvertRequest{FindingDraft: draft})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrEngagementNotAuthorized)
}

func TestCrashFaultTypeSecretRedacted(t *testing.T) {
	env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
	absentHash := fmt.Sprintf("%x", sha256.Sum256([]byte("faultType\nunknown")))
	require.Equal(t, absentHash, StackHashForFault("", "token=TOPSECRET123"))
	require.Equal(t, absentHash, StackHash(""))

	crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: env.engID,
		Input:    []byte("SECRET-FAULT-INPUT token=INPUTSECRET999"),
		RawStack: crashTestStackA, FaultType: "token=TOPSECRET123",
	})
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, StackHashForFault(crashTestStackA, "heap-buffer-overflow"), crash.StackHash)
	require.NotContains(t, crash.TriageJSON, "TOPSECRET123")
	require.NotContains(t, crash.TriageJSON, "token=")
	var triage map[string]any
	require.NoError(t, json.Unmarshal([]byte(crash.TriageJSON), &triage))
	require.Equal(t, "heap-buffer-overflow", triage["fault_type"])

	var dbTriage string
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT triage_json FROM fuzz_crashes WHERE id=?`, crash.ID).Scan(&dbTriage))
	require.NotContains(t, dbTriage, "TOPSECRET123")
	artData, _, err := env.arts.Read(env.ctx, crash.CrashInputArtifactID, MaxCrashInputBytes)
	require.NoError(t, err)
	require.NotContains(t, string(artData), "INPUTSECRET999")
	require.NotContains(t, string(artData), "TOPSECRET123")
	for _, ev := range env.eventsByKind("fuzz_crash", env.engID) {
		require.NotContains(t, ev.PayloadJSON, "TOPSECRET123")
		require.NotContains(t, ev.PayloadJSON, "INPUTSECRET999")
	}

	require.NoError(t, svc.Triage(env.ctx, crash.ID, TriageOptions{}))
	reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
	require.Equal(t, domain.FuzzCrashStatusTriaged, reloaded.Status)
	require.NotContains(t, reloaded.TriageJSON, "TOPSECRET123")
	triage = map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(reloaded.TriageJSON), &triage))
	require.Equal(t, "heap-buffer-overflow", triage["fault_type"])
	for _, ev := range env.eventsByKind("research_crash_triaged", env.engID) {
		require.NotContains(t, ev.PayloadJSON, "TOPSECRET123")
	}

	// Empty stack + secret fault type uses the safe literal hash fallback and
	// persists canonical "crash" instead of raw caller text.
	crash2, created, err := svc.IngestCrash(env.ctx, CrashInput{
		CampaignID: campaign.ID, EngagementID: env.engID,
		Input: []byte("EMPTY-STACK-INPUT"), RawStack: "", FaultType: "token=TOPSECRET456",
	})
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, absentHash, crash2.StackHash)
	require.NotContains(t, crash2.TriageJSON, "TOPSECRET456")
	var triage2 map[string]any
	require.NoError(t, json.Unmarshal([]byte(crash2.TriageJSON), &triage2))
	require.Equal(t, "crash", triage2["fault_type"])
	var dbTriage2 string
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT triage_json FROM fuzz_crashes WHERE id=?`, crash2.ID).Scan(&dbTriage2))
	require.NotContains(t, dbTriage2, "TOPSECRET456")

	// Simulate a legacy row containing a secret fault_type; Triage
	// re-normalizes it to a canonical fault class before storage.
	legacy := `{"fault_type":"token=LEGACYSECRET789","summary":"AddressSanitizer: heap-buffer-overflow","frames":[],"source":"runner"}`
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE fuzz_crashes SET triage_json=? WHERE id=?`, legacy, crash2.ID)
	require.NoError(t, err)
	require.NoError(t, svc.Triage(env.ctx, crash2.ID, TriageOptions{}))
	reloaded2 := findCrashRow(t, env, campaign.ID, crash2.ID)
	require.NotContains(t, reloaded2.TriageJSON, "LEGACYSECRET789")
	require.NotContains(t, reloaded2.TriageJSON, "token=")
	triage2 = map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(reloaded2.TriageJSON), &triage2))
	require.Equal(t, "heap-buffer-overflow", triage2["fault_type"])
	require.Equal(t, "heap-buffer-overflow", triage2["fault_class"])
	for _, ev := range env.eventsByKind("research_crash_triaged", env.engID) {
		require.NotContains(t, ev.PayloadJSON, "LEGACYSECRET789")
	}
}

func TestCrashEventFailureCompensation(t *testing.T) {
	t.Run("triage_restores_crash_on_event_failure", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("TRIAGE-EVENT-FAIL"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		before := findCrashRow(t, env, campaign.ID, crash.ID)
		_, err = env.st.DB().ExecContext(env.ctx, `CREATE TRIGGER fail_triage_event BEFORE INSERT ON events WHEN NEW.kind='research_crash_triaged' BEGIN SELECT RAISE(ABORT, 'event fail'); END;`)
		require.NoError(t, err)
		err = svc.Triage(env.ctx, crash.ID, TriageOptions{Advisory: TriageAdvisory{
			RootCause: "heap overflow", FaultClass: "heap-buffer-overflow", Confidence: 0.5, Reasoning: "bounds",
		}})
		require.Error(t, err)
		after := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Equal(t, before.Status, after.Status)
		require.Equal(t, before.TriageJSON, after.TriageJSON)
		require.True(t, before.UpdatedAt.Equal(after.UpdatedAt))
		require.Empty(t, env.eventsByKind("research_crash_triaged", env.engID))
		_, err = env.st.DB().ExecContext(env.ctx, `DROP TRIGGER fail_triage_event`)
		require.NoError(t, err)
		require.NoError(t, svc.Triage(env.ctx, crash.ID, TriageOptions{}))
		require.Len(t, env.eventsByKind("research_crash_triaged", env.engID), 1)
	})

	t.Run("minimize_restores_crash_and_removes_artifact_on_event_failure", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			if bytes.Contains(input, []byte("MAGIC")) {
				return true, crashTestStackA, nil
			}
			return false, "", nil
		}}
		svc.Oracle = oracle
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		before := findCrashRow(t, env, campaign.ID, crash.ID)
		artifactCountBefore := len(env.artifactRecords())
		_, err = env.st.DB().ExecContext(env.ctx, `CREATE TRIGGER fail_min_event BEFORE INSERT ON events WHEN NEW.kind='research_crash_triaged' BEGIN SELECT RAISE(ABORT, 'event fail'); END;`)
		require.NoError(t, err)
		result, err := svc.Minimize(env.ctx, crash.ID)
		require.Error(t, err)
		require.Nil(t, result)
		after := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Equal(t, before.Status, after.Status)
		require.Equal(t, before.TriageJSON, after.TriageJSON)
		require.Empty(t, after.MinimizedInputArtifactID)
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))
		_, err = env.st.DB().ExecContext(env.ctx, `DROP TRIGGER fail_min_event`)
		require.NoError(t, err)
	})

	t.Run("convert_restores_crash_and_removes_finding_on_event_failure", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("CONVERT-EVENT-FAIL"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		before := findCrashRow(t, env, campaign.ID, crash.ID)
		_, err = env.st.DB().ExecContext(env.ctx, `CREATE TRIGGER fail_convert_event BEFORE INSERT ON events WHEN NEW.kind='finding_candidate' BEGIN SELECT RAISE(ABORT, 'event fail'); END;`)
		require.NoError(t, err)
		draft := FindingDraft{Title: "Crash finding", Severity: domain.SeverityHigh, Summary: "summary", Confidence: 0.5}
		finding, err := svc.ConvertToFinding(env.ctx, crash.ID, ConvertRequest{FindingDraft: draft})
		require.Error(t, err)
		require.Nil(t, finding)
		after := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Equal(t, before.Status, after.Status)
		require.Empty(t, after.FindingID)
		require.Equal(t, before.TriageJSON, after.TriageJSON)
		var findingsCount, evidenceCount int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM findings`).Scan(&findingsCount))
		require.Zero(t, findingsCount)
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM evidence`).Scan(&evidenceCount))
		require.Zero(t, evidenceCount)
		require.Empty(t, env.eventsByKind("finding_candidate", env.engID))
		_, err = env.st.DB().ExecContext(env.ctx, `DROP TRIGGER fail_convert_event`)
		require.NoError(t, err)
		createdFinding, err := svc.ConvertToFinding(env.ctx, crash.ID, ConvertRequest{FindingDraft: draft})
		require.NoError(t, err)
		require.NotNil(t, createdFinding)
	})
}
