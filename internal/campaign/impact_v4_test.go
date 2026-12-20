package campaign

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

func seedV4TargetEvidence(t *testing.T, st interface {
	CreateTargetEvidence(context.Context, domain.TargetEvidence) (domain.TargetEvidence, error)
}, engagementID string, kind domain.EvidenceKind) domain.TargetEvidence {
	t.Helper()
	ev, err := st.CreateTargetEvidence(context.Background(), domain.TargetEvidence{
		EngagementID:     engagementID,
		SecretClass:      domain.SecretClassTargetEvidence,
		Kind:             kind,
		Encoding:         "raw",
		PlaintextSHA256:  "sha256:" + strings.Repeat("a", 64),
		CiphertextSHA256: "sha256:" + strings.Repeat("b", 64),
		SizeBytes:        32,
		StorageRef:       "blobs/ev.bin",
		KeyVersion:       "kv-1",
		CaptureSource:    "iap_replay",
		CreatedAt:        coverageTestNow,
		UpdatedAt:        coverageTestNow,
	})
	require.NoError(t, err)
	return ev
}

func seedV4ImpactProof(t *testing.T, engine interface {
	CreateImpactProof(context.Context, domain.ImpactProof) error
	UpdateImpactProofStatus(context.Context, string, domain.ImpactProofStatus, string) error
}, id, engagementID string, goal domain.ImpactGoalV4, kind string, evidenceIDs []string, status domain.ImpactProofStatus) domain.ImpactProof {
	t.Helper()
	ctx := context.Background()
	proof := domain.ImpactProof{
		ID: id, EngagementID: engagementID, Goal: goal, Kind: kind,
		TargetRef: "/api/ledger", BeforeJSON: `{"balance":0}`,
		AfterJSON:   `{"balance":100}`,
		ProofSHA256: "sha256:" + strings.Repeat("c", 64),
		EvidenceIDs: evidenceIDs, ExploitActor: "exploit-agent",
		Status:    domain.ImpactProofDraft,
		CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, engine.CreateImpactProof(ctx, proof))
	if status != domain.ImpactProofDraft {
		verifiedBy := "verifier-agent"
		if status == domain.ImpactProofRejected {
			verifiedBy = "verifier-agent"
		}
		require.NoError(t, engine.UpdateImpactProofStatus(ctx, proof.ID, status, verifiedBy))
		proof.Status = status
		proof.VerifiedBy = verifiedBy
	}
	return proof
}

func TestV4ImpactPlatformGoalsCoverage(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedCampaignEngagement(t, st)

	goals := []domain.ImpactGoalV4{
		domain.GoalPaymentOrEntitlementAbuse,
		domain.GoalCurrencyOrItemMinting,
		domain.GoalCurrencyOrItemMinting,
	}
	require.NoError(t, cs.AddPlatformGoals(ctx, eng.ID, goals))

	items, err := st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, items, 2)
	for _, item := range items {
		require.Equal(t, domain.CoverageImpactGoal, item.Kind)
		require.Equal(t, domain.CoverageUntested, item.Status)
		require.Equal(t, "engine", item.Source)
		require.True(t, domain.ImpactGoalV4(item.DedupeKey).Valid())
		var meta map[string]any
		require.NoError(t, json.Unmarshal([]byte(item.MetadataJSON), &meta))
		require.Equal(t, true, meta["platform_goal"])
		require.Equal(t, item.DedupeKey, meta["goal"])
		require.Equal(t, domain.ImpactGoalV4(item.DedupeKey).Anchor(), meta["anchor"])
		require.Equal(t, domain.ImpactGoalV4(item.DedupeKey).Dimension(), meta["dimension"])
	}

	// Re-adding is idempotent and preserves an existing verified status.
	item, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageImpactGoal, string(domain.GoalCurrencyOrItemMinting))
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))
	require.NoError(t, cs.AddPlatformGoals(ctx, eng.ID, []domain.ImpactGoalV4{domain.GoalCurrencyOrItemMinting}))
	all, err := st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, all, 2)
	refreshed, err := st.GetCampaignCoverageItem(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CoverageVerified, refreshed.Status)

	// Invalid goals reject the whole batch without partial insertion.
	err = cs.AddPlatformGoals(ctx, eng.ID, []domain.ImpactGoalV4{domain.GoalATOUser, domain.ImpactGoalV4("bogus")})
	require.Error(t, err)
	all, err = st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, all, 2)

	// The V3 ten-tier ladder is unchanged and V3 validation remains canonical.
	require.Len(t, ImpactGoalLadder(), 10)
	require.False(t, ValidImpactGoal("currency_or_item_minting"))
	require.True(t, ValidImpactGoal("account_takeover_admin"))

	events := coverageEventsByKind(t, st, "campaign_coverage_updated")
	require.NotEmpty(t, events)
	var sawPlatformGoal bool
	for _, ev := range events {
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		if payload["dedupe_key"] == string(domain.GoalCurrencyOrItemMinting) {
			sawPlatformGoal = true
			require.Equal(t, string(domain.CoverageImpactGoal), payload["kind"])
		}
	}
	require.True(t, sawPlatformGoal)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestCoverageRequiresTargetEvidence(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedCampaignEngagement(t, st)

	err := cs.RequireProof(ctx, eng.ID, string(domain.GoalCurrencyOrItemMinting))
	require.Error(t, err)
	require.Equal(t, "evidence_proof_required", platform.Code(err))
	require.Equal(t, "evidence_proof_required", platform.Code(cs.RequireProof(ctx, "eng-1", "currency_or_item_minting")))
	require.Equal(t, "evidence_proof_required", platform.Code(cs.RequireProof(ctx, eng.ID, "not_a_goal")))

	// Screenshot evidence (legacy finding evidence) is never impact proof, even
	// if a proof row references it and has a verifier.
	require.NoError(t, st.CreateEvidence(ctx, domain.Evidence{
		ID: "ev-screenshot-1", EngagementID: eng.ID, Kind: domain.EvidenceKindScreenshot,
		Title: "screenshot only", Trust: domain.EvidenceTrustVerified,
		Citation: "client screenshot", CreatedAt: coverageTestNow,
	}))
	seedV4ImpactProof(t, st, "proof-screenshot", eng.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{"ev-screenshot-1"}, domain.ImpactProofVerified)
	err = cs.RequireProof(ctx, eng.ID, string(domain.GoalCurrencyOrItemMinting))
	require.Error(t, err)
	require.Equal(t, "evidence_proof_required", platform.Code(err))

	// A verified proof bound to the wrong target-evidence kind still fails.
	wrongKind := seedV4TargetEvidence(t, st, eng.ID, domain.EvidenceKindPrivateKey)
	seedV4ImpactProof(t, st, "proof-wrong-kind", eng.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{wrongKind.ID}, domain.ImpactProofVerified)
	err = cs.RequireProof(ctx, eng.ID, string(domain.GoalCurrencyOrItemMinting))
	require.Error(t, err)
	require.Equal(t, "evidence_proof_required", platform.Code(err))

	// Correct target evidence with only a draft proof is still unproven.
	ledgerEv := seedV4TargetEvidence(t, st, eng.ID, domain.EvidenceKindLedgerState)
	draft := seedV4ImpactProof(t, st, "proof-ledger", eng.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{ledgerEv.ID}, domain.ImpactProofDraft)
	err = cs.RequireProof(ctx, eng.ID, string(domain.GoalCurrencyOrItemMinting))
	require.Error(t, err)
	require.Equal(t, "evidence_proof_required", platform.Code(err))

	// The independent verifier pass flips the same goal to proven.
	require.NoError(t, st.UpdateImpactProofStatus(ctx, draft.ID, domain.ImpactProofVerified, "verifier-agent"))
	require.NoError(t, cs.RequireProof(ctx, eng.ID, string(domain.GoalCurrencyOrItemMinting)))

	// Evidence matched by a purged row cannot prove new coverage.
	purgedEv := seedV4TargetEvidence(t, st, eng.ID, domain.EvidenceKindReceipt)
	require.NoError(t, st.UpdateEvidenceCustody(ctx, purgedEv.ID, domain.CustodyVerified))
	require.NoError(t, st.UpdateEvidenceCustody(ctx, purgedEv.ID, domain.CustodyReportIncluded))
	require.NoError(t, st.UpdateEvidenceCustody(ctx, purgedEv.ID, domain.CustodyRetained))
	require.NoError(t, st.UpdateEvidenceCustody(ctx, purgedEv.ID, domain.CustodyPurged))
	seedV4ImpactProof(t, st, "proof-purged", eng.ID, domain.GoalPaymentOrEntitlementAbuse,
		"server_order", []string{purgedEv.ID}, domain.ImpactProofVerified)
	err = cs.RequireProof(ctx, eng.ID, string(domain.GoalPaymentOrEntitlementAbuse))
	require.Error(t, err)
	require.Equal(t, "evidence_proof_required", platform.Code(err))
}

func TestConvergenceBlocksUnprovenGoal(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})

	v3Goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
		DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, v3Goal.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	require.NoError(t, cs.AddPlatformGoals(ctx, eng.ID, []domain.ImpactGoalV4{domain.GoalCurrencyOrItemMinting}))
	item, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageImpactGoal, string(domain.GoalCurrencyOrItemMinting))
	require.NoError(t, err)

	// Open platform goal blocks convergence.
	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "impact_goal_open")

	// Marking it verified without target evidence must still block.
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageVerified, "", "claimed mint", "verifier", nil, nil))
	audit, err = cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "impact_goal_unproven")
	var gap *ConvergenceGap
	for i := range audit.Gaps {
		if audit.Gaps[i].Kind == "impact_goal_unproven" {
			gap = &audit.Gaps[i]
			break
		}
	}
	require.NotNil(t, gap)
	require.Equal(t, item.ID, gap.ItemID)
	require.Contains(t, gap.Reason, "evidence_proof_required")
	unprovenHash := audit.AuditHash

	// Legacy screenshot evidence plus a proof referencing it does not unblock.
	require.NoError(t, st.CreateEvidence(ctx, domain.Evidence{
		ID: "ev-conv-shot", EngagementID: eng.ID, Kind: domain.EvidenceKindScreenshot,
		Title: "screenshot", Trust: domain.EvidenceTrustVerified,
		Citation: "screenshot", CreatedAt: coverageTestNow,
	}))
	seedV4ImpactProof(t, st, "proof-conv-shot", eng.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{"ev-conv-shot"}, domain.ImpactProofVerified)
	audit, err = cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "impact_goal_unproven")

	// Correct verified target proof resolves convergence and changes the audit
	// hash deterministically.
	ev := seedV4TargetEvidence(t, st, eng.ID, domain.EvidenceKindLedgerState)
	seedV4ImpactProof(t, st, "proof-conv-ledger", eng.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{ev.ID}, domain.ImpactProofVerified)
	audit2, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit2.Passed)
	require.Empty(t, audit2.Gaps)
	require.NotEqual(t, unprovenHash, audit2.AuditHash)

	audit3, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, audit2.AuditHash, audit3.AuditHash)
	require.Equal(t, string(audit2.Inputs), string(audit3.Inputs))
	require.Contains(t, string(audit2.Inputs), "platform_goals")
	require.NotContains(t, string(audit2.Inputs), "Sup3rSecret")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestCapabilitySkipCoverage(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})

	v3Goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
		DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, v3Goal.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	require.NoError(t, cs.AddPlatformGoals(ctx, eng.ID, []domain.ImpactGoalV4{domain.GoalPlayerDataBreach}))
	item, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageImpactGoal, string(domain.GoalPlayerDataBreach))
	require.NoError(t, err)

	// Skipped requires a fixed skip reason enum; missing or free-form fails.
	err = cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageSkipped, "", "", "engine", nil, nil)
	require.Error(t, err)
	err = cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageSkipped, "no_android_device", "", "engine", nil, nil)
	require.Error(t, err)

	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageSkipped,
		string(domain.SkipCapabilityUnavailable), "android_device_unavailable: no authorized emulator", "engine", nil, nil))
	got, err := st.GetCampaignCoverageItem(ctx, item.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CoverageSkipped, got.Status)
	require.Equal(t, string(domain.SkipCapabilityUnavailable), got.Reason)

	var sawSkipDetail bool
	for _, ev := range coverageEventsByKind(t, st, "campaign_coverage_updated") {
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		if payload["item_id"] == item.ID && payload["status"] == string(domain.CoverageSkipped) {
			require.Equal(t, string(domain.SkipCapabilityUnavailable), payload["skip_reason"])
			if detail, _ := payload["detail"].(string); strings.Contains(detail, "android_device_unavailable") {
				sawSkipDetail = true
			}
		}
	}
	require.True(t, sawSkipDetail, "capability skip must preserve its exact reason detail in the audit event")

	// V3 convergence capability-skip rules still apply: a required platform
	// goal skip needs an owner waiver.
	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "impact_goal_capability_skip_unwaived")

	state, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	state.State = domain.CampaignIterating
	state.UpdatedAt = coverageTestNow
	require.NoError(t, st.UpdateCampaignState(ctx, *state))
	svc := NewService(st)
	require.NoError(t, svc.WaiveReport(ctx, eng.ID, "owner accepts missing device capability for platform goal"))

	audit2, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit2.Passed)
	require.Empty(t, audit2.Gaps)
	require.NoError(t, st.VerifyEventChain(ctx))
}
