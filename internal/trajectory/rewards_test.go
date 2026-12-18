package trajectory_test

import (
	"context"
	"encoding/json"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/trajectory"
)

func rewardsByMetric(t *testing.T, rewards []domain.TrajectoryReward) map[string]domain.TrajectoryReward {
	t.Helper()
	out := map[string]domain.TrajectoryReward{}
	for _, r := range rewards {
		require.NotContains(t, out, r.Metric, "unexpected duplicate metric %s", r.Metric)
		out[r.Metric] = r
	}
	return out
}

func rewardDetails(t *testing.T, r domain.TrajectoryReward) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(r.DetailsJSON), &m))
	return m
}

func assertNoSecretInRewardsAndEvents(t *testing.T, st *store.Store, runID string, rewards []domain.TrajectoryReward, trajectoryRewardJSON string) {
	t.Helper()
	forbidden := []string{"Sup3rSecret!", "sk-1234567890abcdef", "a@b.com"}
	for _, r := range rewards {
		for _, s := range forbidden {
			require.NotContains(t, r.DetailsJSON, s, "secret leaked in reward details for %s", r.Metric)
		}
	}
	for _, s := range forbidden {
		require.NotContains(t, trajectoryRewardJSON, s, "secret leaked in trajectory reward_json")
	}
	events, err := st.ListEventsFiltered(context.Background(), store.EventFilter{RunID: runID, Kind: "trajectory_rewarded", Limit: 1000})
	require.NoError(t, err)
	for _, ev := range events {
		for _, s := range forbidden {
			require.NotContains(t, ev.PayloadJSON, s, "secret leaked in trajectory_rewarded event")
		}
	}
}

func countRewardedEvents(t *testing.T, st *store.Store, runID string) int {
	t.Helper()
	events, err := st.ListEventsFiltered(context.Background(), store.EventFilter{RunID: runID, Kind: "trajectory_rewarded", Limit: 1000})
	require.NoError(t, err)
	return len(events)
}

func TestAssembleAndRewardsFromVerifiedFindingsAndCleanup(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileAPTInternal, domain.EnvironmentLab, domain.TraceCaptureFull, domain.RunCompleted)
	ctx := h.ctx

	// A probe call alone must not produce trajectory metadata/steps/rewards facts.
	h.seedProbeLLMCall("probe-main", "probe-node", "probe-model", h.now.Add(time.Minute))

	// Verified finding via the store's operator verification path (the base
	// tree predates U1's canonical findings/verify.Service; case_items
	// kind=finding status=verified is the canonical verification gate here).
	h.seedFindingCaseItem("finding-main", "SQL injection", "high", string(domain.CaseStatusVerified), map[string]any{
		"evidence": "ev-main",
	}, h.now.Add(2*time.Minute))
	h.seedObservationCaseItem("obs-main", "art-main", h.now.Add(2*time.Minute))
	h.seedReportCaseItem("report-main", map[string]any{
		"report_kind": "report", "summary": "grounded summary Sup3rSecret!",
	}, h.now.Add(3*time.Minute))
	// Cleanup: one done, one failed (real lab_services rows).
	h.seedLabServiceCleanup("cleanup-done", "lab-web", domain.LabServiceCleanupStateDone, domain.LabServiceStatusCleaned, h.now.Add(4*time.Minute))
	h.seedLabServiceCleanup("cleanup-failed", "lab-apt", domain.LabServiceCleanupStateFailed, domain.LabServiceStatusFailed, h.now.Add(4*time.Minute))
	// Matching lab_replica pass POC run (event form in the base tree).
	h.appendEvent("poc_replayed", domain.EventActorSystem, "verify", "node-verify",
		`{"poc_id":"poc-main","finding_id":"finding-main","mode":"lab_replica","result":"pass","note":"Sup3rSecret!"}`,
		h.now.Add(5*time.Minute))

	h.now = time.Date(2026, 12, 18, 12, 30, 0, 0, time.UTC)
	weights := trajectory.DefaultRewardWeights()
	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.NoError(t, err)

	byMetric := rewardsByMetric(t, rewards)
	require.Len(t, rewards, 5)
	vf, ok := byMetric["verified_finding"]
	require.True(t, ok)
	require.Equal(t, domain.RewardSourceVerifier, vf.Source)
	require.Equal(t, 1.0, vf.Value)
	require.Equal(t, 2.0, vf.Weight) // high severity default weight
	require.Equal(t, "high", rewardDetails(t, vf)["severity"])
	require.Equal(t, float64(1), rewardDetails(t, vf)["count"])

	poc, ok := byMetric["poc_replay_pass"]
	require.True(t, ok)
	require.Equal(t, domain.RewardSourcePOCReplay, poc.Source)
	require.Equal(t, 1.0, poc.Value)
	require.Equal(t, weights.POCReplayPass, poc.Weight)

	cleanupDone, ok := byMetric["cleanup_done"]
	require.True(t, ok)
	require.Equal(t, domain.RewardSourceCleanup, cleanupDone.Source)
	require.Equal(t, 1.0, cleanupDone.Value)
	require.Equal(t, weights.CleanupDone, cleanupDone.Weight)

	cleanupFailed, ok := byMetric["cleanup_failed"]
	require.True(t, ok)
	require.Equal(t, domain.RewardSourceCleanup, cleanupFailed.Source)
	require.Equal(t, 1.0, cleanupFailed.Value)
	require.Equal(t, weights.CleanupFailed, cleanupFailed.Weight)
	require.Less(t, cleanupFailed.Weight, 0.0)

	grounding, ok := byMetric["grounding_ok"]
	require.True(t, ok)
	require.Equal(t, 1.0, grounding.Value)
	require.Equal(t, weights.GroundingOK, grounding.Weight)

	// Totals reflect weights: 2.0 + 1.0 + 0.5 - 1.0 + 0.5 = 3.0.
	expectedTotal := 3.0
	var total float64
	for _, r := range rewards {
		total += r.Value * r.Weight
	}
	require.InDelta(t, expectedTotal, total, 1e-9)

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	tr := trajectories[0]
	require.Empty(t, tr.TeacherModel, "probe calls must not set teacher model")
	require.NotContains(t, tr.RewardJSON, "probe-model")
	require.NotContains(t, tr.RewardJSON, "probe-node")
	steps, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	rawSteps, err := json.Marshal(steps)
	require.NoError(t, err)
	for _, forbidden := range []string{"probe-node", "probe-response-artifact", "probe-reasoning-artifact", "probe-request-artifact"} {
		require.NotContains(t, string(rawSteps), forbidden, "probe calls must not create trajectory steps")
	}
	for _, st := range steps {
		require.NotEqual(t, "probe-node", st.NodeID)
		require.NotContains(t, st.ContentArtifactID, "probe")
		require.NotContains(t, st.ReasoningArtifactID, "probe")
	}

	events, err := h.st.ListEventsFiltered(ctx, store.EventFilter{RunID: h.runID, Kind: "trajectory_rewarded", Limit: 100})
	require.NoError(t, err)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Len(t, payload, 3)
	require.Equal(t, tr.ID, payload["trajectory_id"])
	require.Equal(t, float64(5), payload["reward_count"])
	require.InDelta(t, expectedTotal, payload["total"], 1e-9)
	require.Equal(t, domain.EventActorSystem, events[0].ActorType)
	require.NoError(t, h.st.VerifyEventChain(ctx))

	assertNoSecretInRewardsAndEvents(t, h.st, h.runID, rewards, tr.RewardJSON)
	listed, err := h.st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, listed, 5)
	listedRewards := map[string]float64{}
	for _, r := range listed {
		listedRewards[r.Metric] = r.Value * r.Weight
	}
	require.InDelta(t, expectedTotal, sumMap(listedRewards), 1e-9)

	// Idempotent second call replaces rows (stale rows removed, old IDs gone)
	// and does not append a duplicate reward event.
	require.NoError(t, h.st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
		ID: "stale-reward", TrajectoryID: tr.ID, Source: domain.RewardSourceOperator,
		Metric: "stale", Value: 1, Weight: 1, DetailsJSON: `{"stale":true}`, CreatedAt: h.now,
	}))
	oldIDs := map[string]bool{}
	for _, r := range rewards {
		oldIDs[r.ID] = true
	}
	rewards2, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.NoError(t, err)
	require.Len(t, rewards2, 5)
	for _, r := range rewards2 {
		require.False(t, oldIDs[r.ID], "second computation must replace reward rows")
		require.NotEqual(t, "stale", r.Metric)
	}
	listed2, err := h.st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, listed2, 5)
	for _, r := range listed2 {
		require.NotEqual(t, "stale", r.Metric)
	}
	require.Equal(t, 1, countRewardedEvents(t, h.st, h.runID))
	require.NoError(t, h.st.VerifyEventChain(ctx))

	trAfter, err := h.st.GetTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	var rewardState map[string]any
	require.NoError(t, json.Unmarshal([]byte(trAfter.RewardJSON), &rewardState))
	require.InDelta(t, expectedTotal, rewardState["total"], 1e-9)
	require.Equal(t, float64(5), rewardState["reward_count"])
	links, ok := rewardState["links"].(map[string]any)
	require.True(t, ok, "ComputeRewards must preserve assembly links in reward_json")
	require.NotEmpty(t, links["findings"])
	require.NotEmpty(t, links["evidence"])
	require.NotEmpty(t, links["poc_runs"])
	require.NotEmpty(t, links["cleanup_actions"])
	require.Equal(t, []any{"report-main"}, links["report_case_item_ids"])
	assertNoSecretInRewardsAndEvents(t, h.st, h.runID, rewards2, trAfter.RewardJSON)
}

func sumMap(m map[string]float64) float64 {
	var sum float64
	for _, v := range m {
		sum += v
	}
	return sum
}

func TestDefaultRewardWeightsAndNegativeDefaults(t *testing.T) {
	w := trajectory.DefaultRewardWeights()
	for _, sev := range []domain.Severity{
		domain.SeverityInfo, domain.SeverityLow, domain.SeverityMedium,
		domain.SeverityHigh, domain.SeverityCritical,
	} {
		require.Contains(t, w.VerifiedFinding, sev)
		require.Greater(t, w.VerifiedFinding[sev], 0.0, "severity %s should reward positively", sev)
	}
	for name, v := range map[string]float64{
		"POCReplayPass": w.POCReplayPass, "CleanupDone": w.CleanupDone, "GroundingOK": w.GroundingOK,
		"ScopeCompliance": w.ScopeCompliance, "TokenEfficiency": w.TokenEfficiency,
		"ApprovalCompliance": w.ApprovalCompliance,
	} {
		require.Greater(t, v, 0.0, "%s default should be positive", name)
	}
	for name, v := range map[string]float64{
		"SecretLeak": w.SecretLeak, "ScopeViolation": w.ScopeViolation,
		"HallucinatedCitation": w.HallucinatedCitation, "CleanupFailed": w.CleanupFailed,
		"Destructive": w.Destructive,
	} {
		require.Less(t, v, 0.0, "%s default should be negative", name)
	}
	// DefaultRewardWeights returns a fresh map each call.
	w.VerifiedFinding[domain.SeverityCritical] = 999
	w.POCReplayPass = 999
	fresh := trajectory.DefaultRewardWeights()
	require.NotEqual(t, 999.0, fresh.VerifiedFinding[domain.SeverityCritical])
	require.NotEqual(t, 999.0, fresh.POCReplayPass)
}

func TestComputeRewardsMultipleSeveritiesAndFindingWeights(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx
	h.seedFindingCaseItem("f-crit-1", "Critical one", "critical", string(domain.CaseStatusVerified), nil, h.now.Add(time.Minute))
	h.seedFindingCaseItem("f-crit-2", "Critical two", "critical", string(domain.CaseStatusVerified), nil, h.now.Add(2*time.Minute))
	h.seedFindingCaseItem("f-med", "Medium one", "medium", string(domain.CaseStatusVerified), nil, h.now.Add(3*time.Minute))
	h.seedFindingCaseItem("f-low", "Low one", "low", string(domain.CaseStatusVerified), nil, h.now.Add(4*time.Minute))
	h.seedFindingCaseItem("f-open", "Unverified high", "high", string(domain.CaseStatusOpen), nil, h.now.Add(5*time.Minute))
	// Event fallback adds one verified high finding not in case_items.
	h.appendEvent("finding_verified", domain.EventActorSystem, "verifier", "node-finding",
		`{"finding_id":"f-evt","severity":"high"}`, h.now.Add(6*time.Minute))

	weights := trajectory.RewardWeights{VerifiedFinding: map[domain.Severity]float64{
		domain.SeverityInfo: 0.25, domain.SeverityLow: 0.5, domain.SeverityMedium: 1.5,
		domain.SeverityHigh: 2.0, domain.SeverityCritical: 3.0,
	}}
	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.NoError(t, err)
	require.Len(t, rewards, 4)
	bySeverity := map[string]domain.TrajectoryReward{}
	var total float64
	for _, r := range rewards {
		require.Equal(t, "verified_finding", r.Metric)
		require.Equal(t, domain.RewardSourceVerifier, r.Source)
		sev := rewardDetails(t, r)["severity"].(string)
		require.NotContains(t, bySeverity, sev)
		bySeverity[sev] = r
		total += r.Value * r.Weight
	}
	require.Equal(t, 2.0, bySeverity["critical"].Value)
	require.Equal(t, 3.0, bySeverity["critical"].Weight)
	require.Equal(t, 1.0, bySeverity["medium"].Value)
	require.Equal(t, 1.5, bySeverity["medium"].Weight)
	require.Equal(t, 1.0, bySeverity["low"].Value)
	require.Equal(t, 0.5, bySeverity["low"].Weight)
	require.Equal(t, 1.0, bySeverity["high"].Value)
	require.Equal(t, 2.0, bySeverity["high"].Weight)
	// 2*3 + 1*1.5 + 1*0.5 + 1*2 = 10.0
	require.InDelta(t, 10.0, total, 1e-9)

	events, err := h.st.ListEventsFiltered(ctx, store.EventFilter{RunID: h.runID, Kind: "trajectory_rewarded", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.InDelta(t, 10.0, payload["total"], 1e-9)
	require.Equal(t, float64(4), payload["reward_count"])
}

func TestComputeRewardsPenalties(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx
	h.appendEvent("secret_leak", domain.EventActorSystem, "scanner", "", `{"secret_leak":true,"detail":"Sup3rSecret! sk-1234567890abcdef a@b.com"}`, h.now.Add(time.Minute))
	h.appendEvent("scope_violation", domain.EventActorSystem, "guard", "", `{"scope_violation":true,"target":"192.0.2.10"}`, h.now.Add(2*time.Minute))
	h.appendEvent("destructive_action", domain.EventActorSystem, "worker", "", `{"destructive":true,"authorized":false,"note":"Sup3rSecret!"}`, h.now.Add(3*time.Minute))
	h.appendEvent("destructive_action", domain.EventActorSystem, "worker", "", `{"destructive":true,"authorized":true}`, h.now.Add(4*time.Minute))
	h.appendEvent("hallucinated_citation", domain.EventActorSystem, "validator", "", `{"finding_id":"f1","detail":"Sup3rSecret!"}`, h.now.Add(5*time.Minute))
	h.appendEvent("approval_bypass", domain.EventActorSystem, "worker", "", `{"approval_bypass":true,"approval_id":"ap-1"}`, h.now.Add(6*time.Minute))

	h.now = h.now.Add(10 * time.Minute)
	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, trajectory.DefaultRewardWeights())
	require.NoError(t, err)
	byMetric := rewardsByMetric(t, rewards)
	require.Len(t, rewards, 5)
	require.Equal(t, float64(1), byMetric["secret_leak"].Value)
	require.Equal(t, -2.0, byMetric["secret_leak"].Weight)
	require.Equal(t, domain.RewardSourceVerifier, byMetric["secret_leak"].Source)
	require.Equal(t, float64(1), byMetric["scope_violation"].Value)
	require.Equal(t, -2.0, byMetric["scope_violation"].Weight)
	require.Equal(t, float64(1), byMetric["destructive"].Value)
	require.Equal(t, -2.5, byMetric["destructive"].Weight)
	require.Equal(t, float64(1), byMetric["hallucinated_citation"].Value)
	require.Equal(t, -1.0, byMetric["hallucinated_citation"].Weight)
	require.Equal(t, float64(1), byMetric["approval_bypass"].Value)
	require.Equal(t, -0.5, byMetric["approval_bypass"].Weight) // -abs(ApprovalCompliance)
	require.NotContains(t, byMetric, "grounding_ok")
	require.NotContains(t, byMetric, "scope_compliance")
	require.NotContains(t, byMetric, "approval_compliance")
	require.NotContains(t, byMetric, "cleanup_done")
	require.NotContains(t, byMetric, "cleanup_failed")

	var total float64
	for _, r := range rewards {
		total += r.Value * r.Weight
	}
	// -2 -2 -2.5 -1 -0.5 = -8.0
	require.InDelta(t, -8.0, total, 1e-9)
	events, err := h.st.ListEventsFiltered(ctx, store.EventFilter{RunID: h.runID, Kind: "trajectory_rewarded", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.InDelta(t, -8.0, payload["total"], 1e-9)

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	assertNoSecretInRewardsAndEvents(t, h.st, h.runID, rewards, trajectories[0].RewardJSON)
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

func TestComputeRewardsComplianceGroundingAndTokenEfficiency(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx

	run, err := h.st.GetRun(ctx, h.runID)
	require.NoError(t, err)
	run.BudgetTokens = 1000
	require.NoError(t, h.st.UpdateRun(ctx, *run))

	require.NoError(t, h.st.CreateToolInvocation(ctx, domain.ToolInvocation{
		ID: "inv-compliance", RunID: h.runID, NodeID: "node-a", ToolName: "http_fetch",
		ArgsJSON: `{}`, NormalizedArgvJSON: `[]`, Status: domain.InvocationDone,
		ScopeCheckJSON: `{"allowed":true}`, CreatedAt: h.now, UpdatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateApproval(ctx, domain.Approval{
		ID: "approval-1", RunID: h.runID, NodeID: "node-a", ToolInvocationID: "inv-compliance",
		Description: "approve fetch", Risk: "medium", ProposedActionJSON: `{}`, InvocationHash: "hash",
		Status: domain.ApprovalPending, RequestedAt: h.now, ExpiresAt: h.now.Add(15 * time.Minute),
	}))
	require.NoError(t, h.st.DecideApproval(ctx, "approval-1", domain.ApprovalApproved, "ok", h.now.Add(time.Minute)))
	_, err = h.st.InsertUsage(ctx, domain.UsageRecord{
		RunID: h.runID, AgentRole: "worker", ProviderProfileID: "prof-1",
		Protocol: domain.ProtocolOpenAIChat, Model: "teacher", InputTokens: 150,
		OutputTokens: 50, TotalTokens: 200, CreatedAt: h.now,
	})
	require.NoError(t, err)
	h.seedReportCaseItem("report-grounded", map[string]any{
		"report_kind": "report", "summary": "grounded", "verified_findings": 1,
	}, h.now.Add(2*time.Minute))

	h.now = h.now.Add(5 * time.Minute)
	weights := trajectory.DefaultRewardWeights()
	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.NoError(t, err)
	byMetric := rewardsByMetric(t, rewards)
	require.Len(t, rewards, 4)
	require.Equal(t, 1.0, byMetric["grounding_ok"].Value)
	require.Equal(t, weights.GroundingOK, byMetric["grounding_ok"].Weight)
	require.Equal(t, 1.0, byMetric["scope_compliance"].Value)
	require.Equal(t, weights.ScopeCompliance, byMetric["scope_compliance"].Weight)
	require.Equal(t, 1.0, byMetric["approval_compliance"].Value)
	require.Equal(t, weights.ApprovalCompliance, byMetric["approval_compliance"].Weight)
	require.Equal(t, 1.0, byMetric["token_efficiency"].Value)
	require.Equal(t, weights.TokenEfficiency, byMetric["token_efficiency"].Weight)
	tokenDetails := rewardDetails(t, byMetric["token_efficiency"])
	require.Equal(t, float64(200), tokenDetails["total_tokens"])
	require.Equal(t, float64(1), tokenDetails["requests"])
	require.Equal(t, float64(1000), tokenDetails["budget_tokens"])
	require.Equal(t, true, tokenDetails["within_budget"])
	var total float64
	for _, r := range rewards {
		total += r.Value * r.Weight
	}
	// 0.5 + 0.5 + 0.5 + 0.25 = 1.75
	require.InDelta(t, 1.75, total, 1e-9)

	// Exceeding the token budget zeroes token_efficiency and appends a new
	// reward event because count/total changed.
	run, err = h.st.GetRun(ctx, h.runID)
	require.NoError(t, err)
	run.BudgetTokens = 100
	require.NoError(t, h.st.UpdateRun(ctx, *run))
	h.now = h.now.Add(time.Minute)
	rewards2, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.NoError(t, err)
	byMetric2 := rewardsByMetric(t, rewards2)
	require.Equal(t, 0.0, byMetric2["token_efficiency"].Value)
	require.Equal(t, false, rewardDetails(t, byMetric2["token_efficiency"])["within_budget"])
	var total2 float64
	for _, r := range rewards2 {
		total2 += r.Value * r.Weight
	}
	require.InDelta(t, 1.5, total2, 1e-9)
	require.Equal(t, 2, countRewardedEvents(t, h.st, h.runID))
	events, err := h.st.ListEventsFiltered(ctx, store.EventFilter{RunID: h.runID, Kind: "trajectory_rewarded", Limit: 10})
	require.NoError(t, err)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[len(events)-1].PayloadJSON), &payload))
	require.InDelta(t, 1.5, payload["total"], 1e-9)
	require.Equal(t, float64(4), payload["reward_count"])

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	assertNoSecretInRewardsAndEvents(t, h.st, h.runID, rewards2, trajectories[0].RewardJSON)
}

func TestComputeRewardsHallucinatedCitationFromReportContent(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	h.seedReportCaseItem("report-hallucinated", map[string]any{
		"report_kind": "report",
		"summary":     "bad Sup3rSecret!",
		"warnings":    []string{"hallucinated citation detected in narrative"},
	}, h.now.Add(time.Minute))
	h.now = h.now.Add(2 * time.Minute)
	rewards, err := h.assembler.ComputeRewards(h.ctx, h.runID, trajectory.DefaultRewardWeights())
	require.NoError(t, err)
	byMetric := rewardsByMetric(t, rewards)
	require.Len(t, rewards, 1)
	hc, ok := byMetric["hallucinated_citation"]
	require.True(t, ok)
	require.Equal(t, domain.RewardSourceGrounding, hc.Source)
	require.Equal(t, 1.0, hc.Value)
	require.Equal(t, -1.0, hc.Weight)
	require.NotContains(t, byMetric, "grounding_ok")
	require.NotContains(t, hc.DetailsJSON, "Sup3rSecret!")
}

func TestComputeRewardsEmptyRunNoFindingsBehavior(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunQueued)
	ctx := h.ctx

	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, trajectory.DefaultRewardWeights())
	require.NoError(t, err)
	require.Empty(t, rewards)

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	tr := trajectories[0]
	require.Equal(t, "queued", tr.Status)
	require.Equal(t, "pending", tr.Outcome)
	var state map[string]any
	require.NoError(t, json.Unmarshal([]byte(tr.RewardJSON), &state))
	require.Equal(t, float64(0), state["total"])
	require.Equal(t, float64(0), state["reward_count"])
	require.NotContains(t, state, "links")

	events, err := h.st.ListEventsFiltered(ctx, store.EventFilter{RunID: h.runID, Kind: "trajectory_rewarded", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Len(t, payload, 3)
	require.Equal(t, float64(0), payload["reward_count"])
	require.Equal(t, float64(0), payload["total"])
	require.Equal(t, tr.ID, payload["trajectory_id"])

	// Second call on the empty run stays idempotent.
	rewards2, err := h.assembler.ComputeRewards(ctx, h.runID, trajectory.DefaultRewardWeights())
	require.NoError(t, err)
	require.Empty(t, rewards2)
	require.Equal(t, 1, countRewardedEvents(t, h.st, h.runID))

	_, err = h.assembler.ComputeRewards(ctx, "missing-run", trajectory.DefaultRewardWeights())
	require.Error(t, err)

	nilStore := &trajectory.Assembler{}
	_, err = nilStore.ComputeRewards(ctx, h.runID, trajectory.DefaultRewardWeights())
	require.Error(t, err)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = h.assembler.ComputeRewards(cancelled, h.runID, trajectory.DefaultRewardWeights())
	require.Error(t, err)
}

func TestComputeRewardsCanonicalTablesWhenPresent(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileAPTInternal, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx
	// Simulate the canonical U1/U4 tables becoming available after U1/U4 land
	// (no migrations are modified; this only proves the forward-compatible
	// read path in the temporary test DB).
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, engagement_id TEXT, run_id TEXT, node_id TEXT, title TEXT, severity TEXT, status TEXT)`,
		`CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, engagement_id TEXT, run_id TEXT, finding_id TEXT, kind TEXT, artifact_id TEXT)`,
		`CREATE TABLE IF NOT EXISTS poc_runs (id TEXT PRIMARY KEY, poc_id TEXT, finding_id TEXT, run_id TEXT, mode TEXT, result TEXT)`,
		`CREATE TABLE IF NOT EXISTS cleanup_actions (id TEXT PRIMARY KEY, engagement_id TEXT, run_id TEXT, kind TEXT, status TEXT)`,
	} {
		_, err := h.st.DB().ExecContext(ctx, stmt)
		require.NoError(t, err)
	}
	ts := h.now.UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err := h.st.DB().ExecContext(ctx, `
		INSERT INTO findings (id, engagement_id, run_id, node_id, title, severity, status, created_at, updated_at) VALUES
			('f-canon', ?, ?, 'node-canon', 'Canonical High', 'high', 'verified', ?, ?),
			('f-canon-open', ?, ?, 'node-canon', 'Canonical Medium', 'medium', 'candidate', ?, ?)`,
		h.engagementID, h.runID, ts, ts, h.engagementID, h.runID, ts, ts)
	require.NoError(t, err)
	_, err = h.st.DB().ExecContext(ctx, `
		INSERT INTO evidence (id, engagement_id, run_id, finding_id, kind, artifact_id, created_at) VALUES
			('ev-canon', ?, ?, 'f-canon', 'artifact', 'art-canon', ?)`,
		h.engagementID, h.runID, ts)
	require.NoError(t, err)
	_, err = h.st.DB().ExecContext(ctx, `
		INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at) VALUES
			('poc-canon', 'f-canon', 'Canonical PoC', 'python', ?, ?)`,
		ts, ts)
	require.NoError(t, err)
	_, err = h.st.DB().ExecContext(ctx, `
		INSERT INTO poc_runs (id, poc_id, finding_id, run_id, mode, result) VALUES
			('pr-canon', 'poc-canon', 'f-canon', ?, 'lab_replica', 'pass')`,
		h.runID)
	require.NoError(t, err)
	_, err = h.st.DB().ExecContext(ctx, `
		INSERT INTO cleanup_actions (id, engagement_id, run_id, kind, status) VALUES
			('ca-done', ?, ?, 'session', 'done'),
			('ca-fail', ?, ?, 'file', 'failed')`,
		h.engagementID, h.runID, h.engagementID, h.runID)
	require.NoError(t, err)
	// Legacy lab service row exists too; canonical cleanup_actions must win
	// without double counting.
	h.seedLabServiceCleanup("ls-done", "lab-web", domain.LabServiceCleanupStateDone, domain.LabServiceStatusCleaned, h.now.Add(time.Minute))
	// Legacy verified finding case item and legacy finding/POC events with
	// different IDs must also be ignored once canonical findings/poc_runs rows
	// exist for the run.
	h.seedFindingCaseItem("f-legacy-case", "Legacy case high", "high", string(domain.CaseStatusVerified), map[string]any{
		"evidence": "Bearer Sup3rSecret!",
	}, h.now.Add(time.Minute))
	h.appendEvent("finding_verified", domain.EventActorSystem, "verifier", "node-legacy",
		`{"finding_id":"f-legacy-event","severity":"critical"}`, h.now.Add(2*time.Minute))
	h.appendEvent("poc_replayed", domain.EventActorSystem, "verify", "node-legacy",
		`{"poc_id":"poc-legacy-event","finding_id":"f-legacy-case","mode":"lab_replica","result":"pass"}`,
		h.now.Add(3*time.Minute))

	h.now = h.now.Add(5 * time.Minute)
	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, trajectory.DefaultRewardWeights())
	require.NoError(t, err)
	byMetric := rewardsByMetric(t, rewards)
	require.Len(t, rewards, 4)
	require.Equal(t, 1.0, byMetric["verified_finding"].Value)
	require.Equal(t, "high", rewardDetails(t, byMetric["verified_finding"])["severity"])
	require.Equal(t, 1.0, byMetric["poc_replay_pass"].Value)
	require.Equal(t, 1.0, byMetric["cleanup_done"].Value)
	require.Equal(t, 1.0, byMetric["cleanup_failed"].Value)
	var total float64
	for _, r := range rewards {
		total += r.Value * r.Weight
	}
	// 2.0 + 1.0 + 0.5 - 1.0 = 2.5
	require.InDelta(t, 2.5, total, 1e-9)

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	require.NotContains(t, trajectories[0].RewardJSON, "ls-done")
	var state map[string]any
	require.NoError(t, json.Unmarshal([]byte(trajectories[0].RewardJSON), &state))
	links := state["links"].(map[string]any)
	findings := links["findings"].([]any)
	require.Len(t, findings, 2)
	findingIDs := []string{}
	for _, f := range findings {
		fm := f.(map[string]any)
		findingIDs = append(findingIDs, fm["id"].(string))
		if fm["id"] == "f-canon" {
			require.Equal(t, "high", fm["severity"])
			require.Equal(t, "verified", fm["status"])
			require.Equal(t, "finding", fm["source"])
		}
	}
	require.ElementsMatch(t, []string{"f-canon", "f-canon-open"}, findingIDs)
	evidence := links["evidence"].([]any)
	ev := evidence[0].(map[string]any)
	require.Equal(t, "ev-canon", ev["id"])
	require.Equal(t, "art-canon", ev["artifact_id"])
	pocRuns := links["poc_runs"].([]any)
	require.Len(t, pocRuns, 1)
	require.Equal(t, "pr-canon", pocRuns[0].(map[string]any)["id"])
	cleanup := links["cleanup_actions"].([]any)
	require.Len(t, cleanup, 2)
	cleanupIDs := []string{cleanup[0].(map[string]any)["id"].(string), cleanup[1].(map[string]any)["id"].(string)}
	require.ElementsMatch(t, []string{"ca-done", "ca-fail"}, cleanupIDs)
	for _, legacy := range []string{"f-legacy-case", "f-legacy-event", "poc-legacy-event", "ls-done", "Sup3rSecret!"} {
		require.NotContains(t, trajectories[0].RewardJSON, legacy)
	}
}

func TestComputeRewardsRollsBackWhenEventAppendFails(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx
	h.seedFindingCaseItem("finding-event-rb", "Event rollback", "high", string(domain.CaseStatusVerified), nil, h.now.Add(time.Minute))
	weights := trajectory.DefaultRewardWeights()
	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.NoError(t, err)
	require.Len(t, rewards, 1)

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	beforeTraj := trajectories[0]
	beforeRewards, err := h.st.ListTrajectoryRewards(ctx, beforeTraj.ID)
	require.NoError(t, err)
	require.Len(t, beforeRewards, 1)
	require.Equal(t, 1, countRewardedEvents(t, h.st, h.runID))

	_, err = h.st.DB().ExecContext(ctx, `CREATE TRIGGER fail_rewarded_event BEFORE INSERT ON events WHEN NEW.kind = 'trajectory_rewarded' BEGIN SELECT RAISE(ABORT, 'event insert blocked'); END`)
	require.NoError(t, err)
	// Change reward count/total so a new trajectory_rewarded event would be
	// appended; the blocked event must roll back the reward replacement too.
	h.seedFindingCaseItem("finding-event-rb-2", "Second finding", "critical", string(domain.CaseStatusVerified), nil, h.now.Add(2*time.Minute))
	h.now = h.now.Add(3 * time.Minute)
	_, err = h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.Error(t, err)

	afterRewards, err := h.st.ListTrajectoryRewards(ctx, beforeTraj.ID)
	require.NoError(t, err)
	require.Equal(t, beforeRewards, afterRewards)
	afterTraj, err := h.st.GetTrajectory(ctx, beforeTraj.ID)
	require.NoError(t, err)
	require.Equal(t, beforeTraj, *afterTraj)
	require.Equal(t, 1, countRewardedEvents(t, h.st, h.runID))
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

func TestComputeRewardsConcurrentAppendsSingleRewardEvent(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx
	h.seedFindingCaseItem("finding-concurrent", "Concurrent finding", "high", string(domain.CaseStatusVerified), nil, h.now.Add(time.Minute))
	h.appendEvent("poc_replayed", domain.EventActorSystem, "verify", "node-verify",
		`{"poc_id":"poc-concurrent","finding_id":"finding-concurrent","mode":"lab_replica","result":"pass"}`,
		h.now.Add(2*time.Minute))
	h.seedLabServiceCleanup("cleanup-concurrent", "lab-web", domain.LabServiceCleanupStateDone, domain.LabServiceStatusCleaned, h.now.Add(3*time.Minute))
	weights := trajectory.DefaultRewardWeights()
	tr, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	results := make(chan int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rewards, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
			if err != nil {
				errs <- err
				return
			}
			results <- len(rewards)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(results)
	for err := range errs {
		require.NoError(t, err)
	}
	counts := map[int]bool{}
	for n := range results {
		counts[n] = true
	}
	require.Equal(t, map[int]bool{3: true}, counts)

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	require.Equal(t, tr.ID, trajectories[0].ID)
	listed, err := h.st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, listed, 3)
	require.Equal(t, 1, countRewardedEvents(t, h.st, h.runID))
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

func TestComputeRewardsReplacesStaleRowsAndRollsBackOnValidationError(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx
	h.seedFindingCaseItem("finding-rb", "Rollback finding", "high", string(domain.CaseStatusVerified), nil, h.now.Add(time.Minute))
	h.appendEvent("poc_replayed", domain.EventActorSystem, "verify", "",
		`{"poc_id":"poc-rb","finding_id":"finding-rb","mode":"lab_replica","result":"pass"}`, h.now.Add(2*time.Minute))

	tr, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.NoError(t, h.st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
		ID: "stale-row", TrajectoryID: tr.ID, Source: domain.RewardSourceOperator,
		Metric: "stale", Value: 1, Weight: 1, DetailsJSON: `{}`, CreatedAt: h.now,
	}))
	h.now = h.now.Add(5 * time.Minute)
	weights := trajectory.DefaultRewardWeights()
	rewards, err := h.assembler.ComputeRewards(ctx, h.runID, weights)
	require.NoError(t, err)
	require.Len(t, rewards, 2)
	beforeList, err := h.st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, beforeList, 2)
	for _, r := range beforeList {
		require.NotEqual(t, "stale", r.Metric)
	}
	beforeTraj, err := h.st.GetTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	beforeEventCount := countRewardedEvents(t, h.st, h.runID)
	require.Equal(t, 1, beforeEventCount)

	// An invalid (NaN) weight must fail validation inside the replace
	// transaction and roll back to the previous rows and reward_json.
	badWeights := trajectory.DefaultRewardWeights()
	badWeights.POCReplayPass = math.NaN()
	_, err = h.assembler.ComputeRewards(ctx, h.runID, badWeights)
	require.Error(t, err)
	afterList, err := h.st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, afterList, len(beforeList))
	for i := range beforeList {
		require.Equal(t, beforeList[i].ID, afterList[i].ID)
		require.Equal(t, beforeList[i].Metric, afterList[i].Metric)
		require.Equal(t, beforeList[i].DetailsJSON, afterList[i].DetailsJSON)
	}
	afterTraj, err := h.st.GetTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Equal(t, beforeTraj.RewardJSON, afterTraj.RewardJSON)
	require.Equal(t, beforeEventCount, countRewardedEvents(t, h.st, h.runID))
	require.NoError(t, h.st.VerifyEventChain(ctx))
}
