package campaign

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
)

const scoreTestSecret = "Sup3rSecretScoreSentinel"

func scoreTestHash(seed string) string {
	s := strings.Repeat(seed, 64)
	if len(s) > 64 {
		s = s[:64]
	}
	return "sha256:" + s
}

func scoreTestEngagement(t *testing.T, st *store.Store, id string, goals []string) domain.Engagement {
	t.Helper()
	return scoreTestEngagementWithBrief(t, st, id, goals, `{"objective":"verified impact scoring"}`)
}

func scoreTestEngagementWithBrief(t *testing.T, st *store.Store, id string, goals []string, briefJSON string) domain.Engagement {
	t.Helper()
	ctx := context.Background()
	eng := seedCampaignEngagementID(t, st, id)
	if goals == nil {
		return eng
	}
	goalsJSON, err := json.Marshal(goals)
	require.NoError(t, err)
	brief := domain.CampaignBrief{
		ID:                 "brief-" + id,
		EngagementID:       id,
		Version:            1,
		Status:             domain.CampaignBriefApproved,
		BriefJSON:          briefJSON,
		ScopeJSON:          `[]`,
		ImpactGoalsJSON:    string(goalsJSON),
		TargetSnapshotHash: scoreTestHash("a"),
		ConfirmationText:   "operator confirmed authorized scope",
		ContentHash:        scoreTestHash("b"),
		CreatedBy:          "operator",
		ApprovedBy:         "operator",
		ApprovedAt:         coverageTestNow,
		CreatedAt:          coverageTestNow,
	}
	require.NoError(t, st.CreateCampaignBrief(ctx, brief))
	state, err := st.GetCampaignState(ctx, id)
	require.NoError(t, err)
	state.CurrentBriefID = brief.ID
	state.State = domain.CampaignPlanned
	state.UpdatedAt = coverageTestNow
	require.NoError(t, st.UpdateCampaignState(ctx, *state))
	return eng
}

func scoreTestFinding(t *testing.T, st *store.Store, engagementID, id string, status domain.FindingStatus, severity domain.Severity, assets []string, title string) domain.Finding {
	t.Helper()
	if title == "" {
		title = "finding " + id
	}
	assetsJSON, err := json.Marshal(assets)
	require.NoError(t, err)
	f := domain.Finding{
		ID: id, EngagementID: engagementID, RunID: "run-score", NodeID: "node-score",
		Title: title, Severity: severity, VulnClass: "rce", Status: status,
		AffectedAssetIDsJSON: string(assetsJSON),
		Summary:              "summary for " + id, Impact: "impact " + id, Remediation: "fix",
		Confidence: 0.9, ProvenanceAgent: "verifier", ProvenanceNode: "node-score",
		VerificationPolicy: domain.VerificationPolicyStandard,
		CreatedAt:          coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateFinding(context.Background(), f))
	return f
}

func scoreTestDomainEvidence(t *testing.T, st *store.Store, engagementID, findingID, id string) domain.Evidence {
	t.Helper()
	ev := domain.Evidence{
		ID: id, EngagementID: engagementID, RunID: "run-score", FindingID: findingID,
		Kind: domain.EvidenceKindPOCRun, Title: "score evidence " + id, ArtifactID: "artifact-" + id,
		SHA256: strings.Repeat("c", 64), ProvenanceJSON: "{}",
		Trust: domain.EvidenceTrustDerived, Citation: "score test", CreatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateEvidence(context.Background(), ev))
	return ev
}

func scoreTestChain(t *testing.T, st *store.Store, engagementID, id, status string, severity domain.Severity, proposed domain.Severity, record string, memberIDs []string) domain.FindingChain {
	t.Helper()
	ctx := context.Background()
	chain := domain.FindingChain{
		ID: id, EngagementID: engagementID, RunID: "run-score", Title: "chain " + id,
		Status: domain.FindingChainStatusCandidate, ChainSeverity: severity, ProposedSeverity: proposed,
		Summary: "chain summary", PrerequisitesJSON: "[]", StepsJSON: "[]", Impact: "chain impact",
		Remediation: "fix chain", VerificationRecordJSON: "{}",
		ProvenanceAgent: "worker", ProvenanceNode: "node-score",
		CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateFindingChain(ctx, chain))
	for i, memberID := range memberIDs {
		require.NoError(t, st.AddFindingChainStep(ctx, domain.FindingChainStep{
			ID: id + "-step-" + memberID, ChainID: id, Seq: i + 1,
			FindingID: memberID, StepRole: "member", Description: "step", EvidenceRefJSON: "[]",
		}))
	}
	if status == domain.FindingChainStatusVerified {
		updated := domain.FindingChain{
			ID: id, EngagementID: engagementID, Status: domain.FindingChainStatusVerified,
			ChainSeverity: severity, VerificationArtifactID: "artifact-" + id,
			ApprovalID: "approval-" + id, VerificationRecordJSON: record,
			UpdatedAt: coverageTestNow,
		}
		require.NoError(t, st.UpdateFindingChainStatus(ctx, updated))
	} else if status == domain.FindingChainStatusRejected {
		updated := domain.FindingChain{
			ID: id, EngagementID: engagementID, Status: domain.FindingChainStatusRejected,
			ChainSeverity: severity, UpdatedAt: coverageTestNow,
		}
		require.NoError(t, st.UpdateFindingChainStatus(ctx, updated))
	}
	got, err := st.GetFindingChain(ctx, id)
	require.NoError(t, err)
	return *got
}

func scoreTestCryptoProofRun(t *testing.T, st *store.Store, engagementID, id string, status domain.CryptoProofStatus, verifierStatus string, evidenceRefs []string) domain.CryptoProofRun {
	t.Helper()
	refsJSON, err := json.Marshal(evidenceRefs)
	require.NoError(t, err)
	run := domain.CryptoProofRun{
		ID: id, EngagementID: engagementID, Kind: domain.ProofLabSweep,
		Status: status, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		SourceKind: domain.SourceConfig, SourceRef: "config/app.env",
		IntentHash: scoreTestHash("d"), PlanHash: scoreTestHash("e"),
		EvidenceRefsJSON: string(refsJSON), VerifierStatus: verifierStatus,
		ResultJSON: `{"verified":true,"status":"verified"}`,
		CreatedBy:  "operator", CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateCryptoProofRun(context.Background(), run))
	got, err := st.GetCryptoProofRun(context.Background(), id)
	require.NoError(t, err)
	return *got
}

func scoreTestConfirmedTransfer(t *testing.T, st *store.Store, engagementID, proofRunID, transferID, txHash, evidenceID string) domain.CryptoAssetTransfer {
	t.Helper()
	ctx := context.Background()
	const fromAddr = "0xscorefrom"
	const toAddr = "0xscoreto"
	plan := domain.CryptoSweepPlan{
		ID: "plan-" + transferID, ProofRunID: proofRunID, EngagementID: engagementID,
		Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		FromAddress: fromAddr, DestinationAddress: toAddr,
		TokenScopeJSON: "{}", DiscoveredTokensJSON: "[]", FeePolicyJSON: "{}", GasPolicyJSON: "{}",
		PlanJSON: "{}", IntentHash: scoreTestHash("d"), PlanHash: scoreTestHash("e"),
		Status: domain.SweepConfirmed, CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateCryptoSweepPlan(ctx, plan))
	require.NoError(t, st.ReserveCryptoTransfer(ctx, domain.CryptoAssetTransfer{
		ID: transferID, PlanID: plan.ID, ProofRunID: proofRunID, EngagementID: engagementID,
		Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		FromAddress: fromAddr, ToAddress: toAddr, AssetKind: domain.AssetNative,
		AssetID: "", AssetIDsJSON: "[]", AmountAtomic: "1000", Decimals: 18,
		FeeAmountAtomic: "0", IdempotencyKey: "idem-" + transferID,
		Status: domain.TransferPlanned, Attempt: 1,
		CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}))
	transfer, err := st.GetCryptoTransfer(ctx, transferID)
	require.NoError(t, err)
	transfer.Status = domain.TransferConfirmed
	transfer.TxHash = txHash
	transfer.BlockNumber = 1
	transfer.Confirmations = 1
	transfer.SignedTxSHA256 = scoreTestHash("f")
	transfer.RawSignedArtifactID = "artifact-" + transferID
	transfer.EvidenceID = evidenceID
	transfer.UpdatedAt = coverageTestNow
	require.NoError(t, st.UpdateCryptoTransfer(ctx, *transfer))
	got, err := st.GetCryptoTransfer(ctx, transferID)
	require.NoError(t, err)
	return *got
}

func scoreTestTxEvidence(t *testing.T, st *store.Store, transferID, proofRunID, txHash, evidenceID string) domain.CryptoTxEvidence {
	t.Helper()
	tx := domain.CryptoTxEvidence{
		ID: "txev-" + transferID, TransferID: transferID, ProofRunID: proofRunID,
		Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		TxHash: txHash, BlockNumber: 1, BlockHash: "0xblock", Confirmations: 1,
		ReceiptJSON: `{"status":"success","fake":true}`, BeforeBalancesJSON: "[]", AfterBalancesJSON: "[]",
		RawResponseSHA256: scoreTestHash("e"), VerificationMode: domain.VerifyIndependentRPC,
		VerifierActor: "fake_verified_actor", VerifiedAt: coverageTestNow, EvidenceID: evidenceID,
		CreatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateCryptoTxEvidence(context.Background(), tx))
	return tx
}

func scoreTestComponent(t *testing.T, score ImpactScore, kind, refID string) ImpactComponent {
	t.Helper()
	for _, comp := range score.Components {
		if comp.Kind == kind && comp.RefID == refID {
			return comp
		}
	}
	t.Fatalf("component kind=%s ref=%s not found in %+v", kind, refID, score.Components)
	return ImpactComponent{}
}

func scoreTestGapByGoal(t *testing.T, gaps []GoalGap, goal string) (GoalGap, bool) {
	t.Helper()
	for _, gap := range gaps {
		if gap.Goal == goal {
			return gap, true
		}
	}
	return GoalGap{}, false
}

func assertImpactScoreInvariants(t *testing.T, score ImpactScore) {
	t.Helper()
	verifiedSum := 0.0
	candidateSum := 0.0
	seen := map[string]bool{}
	for i, comp := range score.Components {
		require.NotEmpty(t, comp.RefID)
		require.NotEmpty(t, comp.Kind)
		require.NotEmpty(t, comp.Source)
		require.False(t, math.IsNaN(comp.Weight), "weight must not be NaN")
		require.False(t, math.IsInf(comp.Weight, 0), "weight must be finite")
		require.GreaterOrEqual(t, comp.Weight, 0.0)
		require.LessOrEqual(t, comp.Weight, 100.0)
		key := comp.Kind + "\x00" + comp.RefID + "\x00" + comp.Source
		require.False(t, seen[key], "duplicate component key %q", key)
		seen[key] = true
		if i > 0 {
			prev := score.Components[i-1]
			require.True(t,
				prev.RefID < comp.RefID ||
					(prev.RefID == comp.RefID && prev.Kind < comp.Kind) ||
					(prev.RefID == comp.RefID && prev.Kind == comp.Kind && prev.Source <= comp.Source),
				"components must be deterministically sorted")
		}
		for j, ref := range comp.EvidenceRefs {
			require.NotEmpty(t, ref)
			if j > 0 {
				require.Less(t, comp.EvidenceRefs[j-1], ref, "evidence refs must be sorted unique")
			}
		}
		if comp.Verified {
			verifiedSum += comp.Weight
		} else {
			candidateSum += comp.Weight
		}
	}
	require.InDelta(t, verifiedSum, score.VerifiedImpact, 1e-9)
	require.InDelta(t, candidateSum, score.CandidateImpact, 1e-9)
	require.GreaterOrEqual(t, score.VerifiedImpact, 0.0)
	require.GreaterOrEqual(t, score.CandidateImpact, 0.0)
	require.False(t, math.IsNaN(score.VerifiedImpact))
	require.False(t, math.IsInf(score.VerifiedImpact, 0))
	require.False(t, math.IsNaN(score.CandidateImpact))
	require.False(t, math.IsInf(score.CandidateImpact, 0))
	for i := 1; i < len(score.Goals); i++ {
		require.Less(t, score.Goals[i-1], score.Goals[i])
	}
	for i := 1; i < len(score.Missing); i++ {
		require.Less(t, score.Missing[i-1].Goal, score.Missing[i].Goal)
	}
}

func TestImpactScoreCountsOnlyVerifiedAndRequiresProof(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-score-proof", []string{
		ImpactAccountTakeoverAdmin, ImpactRCECodeExecution, ImpactDataExfilDBSourceEnv,
	})

	// Verified finding backed by sealed evidence counts. A verified finding
	// without any evidence record fails the evidence requirement.
	vf := scoreTestFinding(t, st, eng.ID, "finding-score-verified", domain.FindingStatusVerified, domain.SeverityHigh, []string{"asset-web"}, "")
	vfEv := scoreTestDomainEvidence(t, st, eng.ID, vf.ID, "ev-score-vf")
	vfNoEv := scoreTestFinding(t, st, eng.ID, "finding-score-verified-no-evidence", domain.FindingStatusVerified, domain.SeverityCritical, []string{"asset-web"}, "")

	// Candidate and rejected findings never count as verified.
	cf := scoreTestFinding(t, st, eng.ID, "finding-score-candidate", domain.FindingStatusCandidate, domain.SeverityCritical, []string{"asset-web"}, "")
	_ = scoreTestFinding(t, st, eng.ID, "finding-score-rejected", domain.FindingStatusRejected, domain.SeverityCritical, []string{"asset-web"}, "")

	// Verified chain requires its stored verification evidence refs.
	chainRecord, err := json.Marshal(map[string]any{
		"member_finding_ids":        []string{vf.ID},
		"evidence_ids":              []string{vfEv.ID},
		"reproduction_artifact_ids": []string{"artifact-chain-score"},
		"demonstrated_impact":       "verified admin takeover chain",
		"demonstrated_severity":     "high",
		"verified_at":               coverageTestNow.Format(time.RFC3339Nano),
	})
	require.NoError(t, err)
	vc := scoreTestChain(t, st, eng.ID, "chain-score-verified", domain.FindingChainStatusVerified, domain.SeverityMedium, domain.SeverityCritical, string(chainRecord), []string{vf.ID})

	// A verified chain whose recorded evidence refs do not resolve to in-scope
	// hashed evidence is not counted as verified impact.
	unknownChainRecord, err := json.Marshal(map[string]any{
		"member_finding_ids":    []string{vf.ID},
		"evidence_ids":          []string{"missing-chain-evidence-id"},
		"demonstrated_impact":   "unknown evidence chain",
		"demonstrated_severity": "high",
		"verified_at":           coverageTestNow.Format(time.RFC3339Nano),
	})
	require.NoError(t, err)
	uc := scoreTestChain(t, st, eng.ID, "chain-score-unknown-evidence", domain.FindingChainStatusVerified, domain.SeverityHigh, domain.SeverityHigh, string(unknownChainRecord), []string{vf.ID})

	// account_takeover_admin is verified with resolvable evidence; verify
	// status alone is not enough for rce_code_execution without evidence.
	atoItem, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactAccountTakeoverAdmin,
		Title: "admin takeover goal", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, atoItem.ID, domain.CoverageVerified, "", "", "verifier", []string{vfEv.ID}, nil))

	rceItem, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactRCECodeExecution,
		Title: "rce goal", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, rceItem.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	// V4 platform goal is in the operator goal set and requires proof even
	// when a coverage row was marked verified.
	require.NoError(t, cs.AddPlatformGoals(ctx, eng.ID, []domain.ImpactGoalV4{domain.GoalCurrencyOrItemMinting}))
	platformItem, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageImpactGoal, string(domain.GoalCurrencyOrItemMinting))
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, platformItem.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	model := ImpactValueModel{
		AssetCriticality: map[string]float64{"asset-web": 2, vf.ID: 1.5},
		DataSensitivity:  map[string]float64{ImpactDataExfilDBSourceEnv: 3},
	}
	score, err := cs.ComputeImpactScore(ctx, eng.ID, model)
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.Equal(t, eng.ID, score.EngagementID)
	require.Equal(t, coverageTestNow, score.ComputedAt)
	require.Equal(t, []string{
		ImpactAccountTakeoverAdmin, string(domain.GoalCurrencyOrItemMinting),
		ImpactDataExfilDBSourceEnv, ImpactRCECodeExecution,
	}, score.Goals)

	vfComp := scoreTestComponent(t, score, "finding", vf.ID)
	require.True(t, vfComp.Verified)
	require.Equal(t, []string{vfEv.ID}, vfComp.EvidenceRefs)
	require.Greater(t, vfComp.Weight, 0.0)

	vfNoEvComp := scoreTestComponent(t, score, "finding", vfNoEv.ID)
	require.False(t, vfNoEvComp.Verified)
	require.Empty(t, vfNoEvComp.EvidenceRefs)

	cfComp := scoreTestComponent(t, score, "finding", cf.ID)
	require.False(t, cfComp.Verified)

	vcComp := scoreTestComponent(t, score, "chain", vc.ID)
	require.True(t, vcComp.Verified)
	require.Equal(t, []string{vfEv.ID}, vcComp.EvidenceRefs)
	ucComp := scoreTestComponent(t, score, "chain", uc.ID)
	require.False(t, ucComp.Verified)
	require.Empty(t, ucComp.EvidenceRefs)

	atoComp := scoreTestComponent(t, score, "impact_goal", atoItem.ID)
	require.True(t, atoComp.Verified)
	require.Equal(t, []string{vfEv.ID}, atoComp.EvidenceRefs)

	rceComp := scoreTestComponent(t, score, "impact_goal", rceItem.ID)
	require.False(t, rceComp.Verified, "verified coverage without evidence must not count")
	require.Empty(t, rceComp.EvidenceRefs)

	platformComp := scoreTestComponent(t, score, "impact_goal", platformItem.ID)
	require.False(t, platformComp.Verified, "V4 platform goal requires verified proof")

	// Missing goals: open/missing goals are reported, resolved goals are not.
	missingByGoal := map[string]GoalGap{}
	for _, gap := range score.Missing {
		missingByGoal[gap.Goal] = gap
	}
	_, hasATO := missingByGoal[ImpactAccountTakeoverAdmin]
	require.False(t, hasATO)
	rceGap := missingByGoal[ImpactRCECodeExecution]
	require.Equal(t, "impact_goal_unproven", rceGap.Reason)
	require.Contains(t, rceGap.BackingRefs, rceItem.ID)
	dataGap := missingByGoal[ImpactDataExfilDBSourceEnv]
	require.Equal(t, "impact_goal_missing", dataGap.Reason)
	require.Empty(t, dataGap.BackingRefs)
	platformGap := missingByGoal[string(domain.GoalCurrencyOrItemMinting)]
	require.Equal(t, "impact_goal_unproven", platformGap.Reason)
	require.Contains(t, platformGap.BackingRefs, platformItem.ID)

	// CandidateImpact includes unverified items only; VerifiedImpact never
	// includes candidate or unproven records.
	unverifiedWeight := 0.0
	for _, comp := range score.Components {
		if !comp.Verified {
			unverifiedWeight += comp.Weight
		}
	}
	require.InDelta(t, unverifiedWeight, score.CandidateImpact, 1e-9)
	require.NotContains(t, missingForGoalSet(score.Missing), "finding-verified")
	_ = cf

	// Seed the proof-gated target evidence and verified V4 impact proof.
	targetEv := seedV4TargetEvidence(t, st, eng.ID, domain.EvidenceKindLedgerState)
	proof := seedV4ImpactProof(t, st, "proof-score-verified", eng.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{targetEv.ID}, domain.ImpactProofVerified)

	score2, err := cs.ComputeImpactScore(ctx, eng.ID, model)
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score2)
	require.Greater(t, score2.VerifiedImpact, score.VerifiedImpact)
	platformComp2 := scoreTestComponent(t, score2, "impact_goal", platformItem.ID)
	require.True(t, platformComp2.Verified)
	proofComp := scoreTestComponent(t, score2, "impact_proof", proof.ID)
	require.True(t, proofComp.Verified)
	require.Equal(t, []string{targetEv.ID}, proofComp.EvidenceRefs)
	_, stillPlatformGap := scoreTestGapByGoal(t, score2.Missing, string(domain.GoalCurrencyOrItemMinting))
	require.False(t, stillPlatformGap)
	// rce remains unproven and data goal remains missing.
	_, hasRCE := scoreTestGapByGoal(t, score2.Missing, ImpactRCECodeExecution)
	require.True(t, hasRCE)
	_, hasData := scoreTestGapByGoal(t, score2.Missing, ImpactDataExfilDBSourceEnv)
	require.True(t, hasData)

	// Repeated calls are deterministic (no volatile ordering).
	score2Again, err := cs.ComputeImpactScore(ctx, eng.ID, model)
	require.NoError(t, err)
	require.Equal(t, score2, score2Again)

	gaps, err := cs.GoalGaps(ctx, eng.ID, model)
	require.NoError(t, err)
	require.Equal(t, score2.Missing, gaps)
}

func missingForGoalSet(gaps []GoalGap) []string {
	out := make([]string, 0, len(gaps))
	for _, gap := range gaps {
		out = append(out, gap.Goal)
	}
	return out
}

func TestImpactScoreV5VerifiedProofNotReverified(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-score-v5", []string{ImpactCryptoWalletCompromiseSweep})

	// Sealed target evidence captures are referenced by ID only.
	capture := captureCampaignBalanceEvidence(t, st, eng.ID)
	proof := scoreTestCryptoProofRun(t, st, eng.ID, "proof-score-v5-verified",
		domain.ProofVerified, impactproof.VerificationModeIndependentRPC, []string{capture.ID})
	// Deliberately fake tx hash/receipt: no RPC/chain verifier is configured.
	// The score read-model must consume the stored verified records as source
	// of truth and never re-verify or recompute them.
	fakeTxHash := "0xnot-a-real-broadcast-transaction"
	transfer := scoreTestConfirmedTransfer(t, st, eng.ID, proof.ID, "transfer-score-v5", fakeTxHash, capture.ID)
	txEv := scoreTestTxEvidence(t, st, transfer.ID, proof.ID, fakeTxHash, capture.ID)

	// A proof row that claims verified with an untrusted verifier mode must
	// not count as verified; it is listed only as a candidate component.
	untrusted := scoreTestCryptoProofRun(t, st, eng.ID, "proof-score-v5-untrusted",
		domain.ProofVerified, impactproof.VerificationModeDecodeOnly, []string{capture.ID})

	// Campaign.CryptoSink marks the goal verified from the trusted proof; no
	// re-verification happens in the scoring read-model.
	sink := NewCryptoSink(st, cs, func() time.Time { return coverageTestNow })
	require.NoError(t, sink.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
		EngagementID: eng.ID, ProofRunID: proof.ID, Goal: ImpactCryptoWalletCompromiseSweep,
		Chain: "evm", Network: "lab_local", AssetKind: "native", Status: "verified",
		EvidenceRefs: []string{capture.ID}, TransferIDs: []string{transfer.ID},
		TxHashes: []string{fakeTxHash}, Reason: "verified",
	}))

	model := ImpactValueModel{
		FinancialValue: map[string]float64{
			proof.ID: 2, transfer.ID: 4, string(domain.ChainEVM): 2,
		},
	}
	score, err := cs.ComputeImpactScore(ctx, eng.ID, model)
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.Equal(t, []string{ImpactCryptoWalletCompromiseSweep}, score.Goals)
	require.Empty(t, score.Missing)
	require.Greater(t, score.VerifiedImpact, 0.0)

	proofComp := scoreTestComponent(t, score, "crypto_proof_run", proof.ID)
	require.True(t, proofComp.Verified)
	require.Equal(t, []string{capture.ID}, proofComp.EvidenceRefs)
	require.Greater(t, proofComp.Weight, 0.0)

	transferComp := scoreTestComponent(t, score, "crypto_transfer", transfer.ID)
	require.True(t, transferComp.Verified)
	require.Contains(t, transferComp.EvidenceRefs, capture.ID)
	require.Greater(t, transferComp.Weight, 0.0)

	txComp := scoreTestComponent(t, score, "crypto_tx_evidence", txEv.ID)
	require.True(t, txComp.Verified)
	require.Equal(t, []string{capture.ID}, txComp.EvidenceRefs)

	untrustedComp := scoreTestComponent(t, score, "crypto_proof_run", untrusted.ID)
	require.False(t, untrustedComp.Verified)
	require.Greater(t, score.CandidateImpact, 0.0)

	coverageItem, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageImpactGoal, ImpactCryptoWalletCompromiseSweep)
	require.NoError(t, err)
	goalComp := scoreTestComponent(t, score, "impact_goal", coverageItem.ID)
	require.True(t, goalComp.Verified)
	require.Contains(t, goalComp.EvidenceRefs, capture.ID)

	// Verify the read-model did not mutate proof/transfer records or append
	// verifier events.
	proofAfter, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, proof, *proofAfter)
	transferAfter, err := st.GetCryptoTransfer(ctx, transfer.ID)
	require.NoError(t, err)
	require.Equal(t, transfer, *transferAfter)
	require.Empty(t, coverageEventsByKind(t, st, "crypto_sweep_verified"))
}

func TestGoalGapsMatchOperatorBriefOnly(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-score-brief", []string{ImpactAccountTakeoverAdmin, ImpactRCECodeExecution})

	// A proposed (not operator-approved) brief and a candidate coverage item
	// cannot add goals.
	svc := NewService(st)
	svc.Now = func() time.Time { return coverageTestNow }
	_, err := svc.ProposeBrief(ctx, eng.ID, coverageBriefInput([]string{ImpactPersistenceControl}))
	require.NoError(t, err)
	_, err = cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactPersistenceControl,
		Title: "LLM proposed goal", Source: "supervisor",
	})
	require.NoError(t, err)

	gaps, err := cs.GoalGaps(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.Equal(t, []string{ImpactAccountTakeoverAdmin, ImpactRCECodeExecution}, missingForGoalSet(gaps))
	for _, gap := range gaps {
		require.Equal(t, "impact_goal_missing", gap.Reason)
		require.NotNil(t, gap.BackingRefs)
		require.Empty(t, gap.BackingRefs)
	}

	// Cover only the first brief goal with proof-backed evidence.
	item, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactAccountTakeoverAdmin,
		Title: "admin takeover", Source: "supervisor",
	})
	require.NoError(t, err)
	ev := scoreTestDomainEvidence(t, st, eng.ID, "", "ev-score-brief-ato")
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageVerified, "", "", "verifier", []string{ev.ID}, nil))

	score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.Equal(t, []string{ImpactAccountTakeoverAdmin, ImpactRCECodeExecution}, score.Goals)
	require.Equal(t, []string{ImpactRCECodeExecution}, missingForGoalSet(score.Missing))
	gap := score.Missing[0]
	require.Equal(t, "impact_goal_missing", gap.Reason)
	require.Empty(t, gap.BackingRefs)

	gaps2, err := cs.GoalGaps(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.Equal(t, score.Missing, gaps2)
	require.Len(t, gaps2, 1)
}

func TestImpactScoreCrossEngagementAndCandidateExcluded(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	engA := scoreTestEngagement(t, st, "eng-score-a", []string{ImpactAccountTakeoverAdmin})
	engB := scoreTestEngagement(t, st, "eng-score-b", []string{ImpactRCECodeExecution})

	// Engagement B has verified impact records that must never leak into A.
	bFinding := scoreTestFinding(t, st, engB.ID, "finding-b-verified", domain.FindingStatusVerified, domain.SeverityCritical, []string{"asset-b"}, "")
	bEvidence := scoreTestDomainEvidence(t, st, engB.ID, bFinding.ID, "ev-score-b-finding")
	bTarget := seedV4TargetEvidence(t, st, engB.ID, domain.EvidenceKindLedgerState)
	_ = seedV4ImpactProof(t, st, "proof-b-verified", engB.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{bTarget.ID}, domain.ImpactProofVerified)
	bGoal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: engB.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactRCECodeExecution,
		Title: "B goal", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, engB.ID, bGoal.ID, domain.CoverageVerified, "", "", "verifier", []string{bEvidence.ID}, nil))
	bChainRecord, err := json.Marshal(map[string]any{
		"evidence_ids": []string{bEvidence.ID}, "demonstrated_severity": "critical",
	})
	require.NoError(t, err)
	bChain := scoreTestChain(t, st, engB.ID, "chain-b-verified", domain.FindingChainStatusVerified, domain.SeverityCritical, domain.SeverityCritical, string(bChainRecord), []string{bFinding.ID})

	// Engagement A has only candidates/proposals plus a secret sentinel in
	// titles/summaries that must never appear in the score.
	candFinding := scoreTestFinding(t, st, engA.ID, "finding-a-candidate", domain.FindingStatusCandidate, domain.SeverityCritical, []string{"asset-a"}, "candidate "+scoreTestSecret)
	candChain := scoreTestChain(t, st, engA.ID, "chain-a-candidate", domain.FindingChainStatusCandidate, domain.SeverityLow, domain.SeverityCritical, "{}", []string{candFinding.ID})
	aTarget := seedV4TargetEvidence(t, st, engA.ID, domain.EvidenceKindLedgerState)
	draftProof := seedV4ImpactProof(t, st, "proof-a-draft", engA.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{aTarget.ID}, domain.ImpactProofDraft)
	candGoal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: engA.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactAccountTakeoverAdmin,
		Title: "candidate goal " + scoreTestSecret, Source: "supervisor",
	})
	require.NoError(t, err)

	score, err := cs.ComputeImpactScore(ctx, engA.ID, ImpactValueModel{AssetCriticality: map[string]float64{"asset-a": 2}})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.Equal(t, 0.0, score.VerifiedImpact)
	require.Greater(t, score.CandidateImpact, 0.0)
	require.Equal(t, []string{ImpactAccountTakeoverAdmin}, score.Goals)
	require.Equal(t, []string{ImpactAccountTakeoverAdmin}, missingForGoalSet(score.Missing))

	for _, comp := range score.Components {
		require.False(t, comp.Verified, "candidate/draft/proposed components never count verified")
		for _, forbidden := range []string{
			engB.ID, bFinding.ID, bEvidence.ID, bTarget.ID, "proof-b-verified", bChain.ID, bGoal.ID,
		} {
			require.NotEqual(t, forbidden, comp.RefID)
			require.NotContains(t, comp.EvidenceRefs, forbidden)
		}
	}
	require.False(t, scoreTestComponent(t, score, "finding", candFinding.ID).Verified)
	require.False(t, scoreTestComponent(t, score, "chain", candChain.ID).Verified)
	require.False(t, scoreTestComponent(t, score, "impact_proof", draftProof.ID).Verified)
	require.False(t, scoreTestComponent(t, score, "impact_goal", candGoal.ID).Verified)

	rawScore, err := json.Marshal(score)
	require.NoError(t, err)
	require.NotContains(t, string(rawScore), scoreTestSecret)
	for _, forbidden := range []string{engB.ID, bFinding.ID, bEvidence.ID, bTarget.ID, "proof-b-verified", bChain.ID, bGoal.ID} {
		require.NotContains(t, string(rawScore), forbidden)
	}

	// Cross-engagement evidence ID in A's verified coverage row fails closed
	// with a generic error that never echoes IDs or secrets.
	require.NoError(t, cs.UpdateStatus(ctx, engA.ID, candGoal.ID, domain.CoverageVerified, "", "", "verifier", []string{bEvidence.ID}, nil))
	_, err = cs.ComputeImpactScore(ctx, engA.ID, ImpactValueModel{})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrImpactScoreCrossEngagement)
	require.NotContains(t, err.Error(), bEvidence.ID)
	require.NotContains(t, err.Error(), engB.ID)
	require.NotContains(t, err.Error(), bFinding.ID)
	require.NotContains(t, err.Error(), scoreTestSecret)
	_, err = cs.GoalGaps(ctx, engA.ID, ImpactValueModel{})
	require.ErrorIs(t, err, ErrImpactScoreCrossEngagement)
	require.NotContains(t, err.Error(), bEvidence.ID)
	require.NotContains(t, err.Error(), engB.ID)
}

func TestImpactScoreDeterministicEmptyAndModelValidation(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	empty := seedCampaignEngagementID(t, st, "eng-score-empty")

	score, err := cs.ComputeImpactScore(ctx, empty.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.Equal(t, empty.ID, score.EngagementID)
	require.Empty(t, score.Goals)
	require.NotNil(t, score.Goals)
	require.Empty(t, score.Components)
	require.NotNil(t, score.Components)
	require.Empty(t, score.Missing)
	require.NotNil(t, score.Missing)
	require.Zero(t, score.VerifiedImpact)
	require.Zero(t, score.CandidateImpact)
	require.Equal(t, coverageTestNow, score.ComputedAt)
	scoreAgain, err := cs.ComputeImpactScore(ctx, empty.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.Equal(t, score, scoreAgain)
	gaps, err := cs.GoalGaps(ctx, empty.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.NotNil(t, gaps)
	require.Empty(t, gaps)

	// Unknown engagement fails closed.
	_, err = cs.ComputeImpactScore(ctx, "eng-score-does-not-exist", ImpactValueModel{})
	require.Error(t, err)
	_, err = cs.GoalGaps(ctx, "eng-score-does-not-exist", ImpactValueModel{})
	require.Error(t, err)

	// Weight validation: negative/NaN/Inf reject fail-closed; nil and zero
	// model values sanitize to the same bounded baseline.
	eng := scoreTestEngagement(t, st, "eng-score-model", []string{ImpactAccountTakeoverAdmin})
	cand := scoreTestFinding(t, st, eng.ID, "finding-score-model", domain.FindingStatusCandidate, domain.SeverityHigh, []string{"asset-model"}, "")
	for name, model := range map[string]ImpactValueModel{
		"negative": {AssetCriticality: map[string]float64{"asset-model": -1}},
		"nan":      {DataSensitivity: map[string]float64{"asset-model": math.NaN()}},
		"inf":      {FinancialValue: map[string]float64{"asset-model": math.Inf(1)}},
		"bad key":  {AssetCriticality: map[string]float64{"": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := cs.ComputeImpactScore(ctx, eng.ID, model)
			require.Error(t, err)
		})
	}
	nilScore, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, nilScore)
	zeroScore, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{
		AssetCriticality: map[string]float64{"asset-model": 0, cand.ID: 0},
		DataSensitivity:  map[string]float64{},
		FinancialValue:   nil,
	})
	require.NoError(t, err)
	require.Equal(t, nilScore, zeroScore)
	require.Greater(t, nilScore.CandidateImpact, 0.0)
	require.Zero(t, nilScore.VerifiedImpact)

	hugeScore, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{
		AssetCriticality: map[string]float64{"asset-model": 1e12},
		DataSensitivity:  map[string]float64{ImpactAccountTakeoverAdmin: 1e12},
		FinancialValue:   map[string]float64{cand.ID: 1e12},
	})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, hugeScore)
	require.LessOrEqual(t, scoreTestComponent(t, hugeScore, "finding", cand.ID).Weight, 100.0)
}

func TestImpactScoreV5RequiresEvidenceRefsAndRejectsInvalidHash(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-score-v5-ev", []string{ImpactCryptoWalletCompromiseSweep})

	// Verified status without evidence refs must not count as verified impact.
	emptyRun := scoreTestCryptoProofRun(t, st, eng.ID, "proof-score-v5-empty-refs",
		domain.ProofVerified, impactproof.VerificationModeIndependentRPC, []string{})
	score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	emptyComp := scoreTestComponent(t, score, "crypto_proof_run", emptyRun.ID)
	require.False(t, emptyComp.Verified)
	require.Empty(t, emptyComp.EvidenceRefs)
	require.Zero(t, score.VerifiedImpact)

	// An evidence row with an invalid hash does not satisfy the hash gate.
	badHashCapture := captureCampaignBalanceEvidence(t, st, eng.ID)
	_, err = st.DB().ExecContext(ctx,
		`UPDATE target_evidence SET plaintext_sha256=?, ciphertext_sha256=? WHERE id=?`,
		"not-a-valid-hash", "not-a-valid-hash", badHashCapture.ID)
	require.NoError(t, err)
	badHashRun := scoreTestCryptoProofRun(t, st, eng.ID, "proof-score-v5-bad-evidence-hash",
		domain.ProofVerified, impactproof.VerificationModeIndependentRPC, []string{badHashCapture.ID})
	score, err = cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	badHashComp := scoreTestComponent(t, score, "crypto_proof_run", badHashRun.ID)
	require.False(t, badHashComp.Verified)
	require.Zero(t, score.VerifiedImpact)

	// Malformed stored record hashes fail closed with a generic error.
	validCapture := captureCampaignBalanceEvidence(t, st, eng.ID)
	malformedRun := scoreTestCryptoProofRun(t, st, eng.ID, "proof-score-v5-malformed-hash",
		domain.ProofVerified, impactproof.VerificationModeIndependentRPC, []string{validCapture.ID})
	_, err = st.DB().ExecContext(ctx,
		`UPDATE crypto_proof_runs SET intent_hash=? WHERE id=?`, "sha256:bad", malformedRun.ID)
	require.NoError(t, err)
	_, err = cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.ErrorIs(t, err, ErrImpactScoreMalformed)
	require.NotContains(t, err.Error(), malformedRun.ID)
}

func TestImpactScoreProofRunMetadataBindingRestricted(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-score-meta-bind", []string{
		ImpactRCECodeExecution, ImpactCryptoWalletCompromiseSweep, ImpactSecretPrivateKeyFlagExfil,
	})
	capture := captureCampaignBalanceEvidence(t, st, eng.ID)
	run := scoreTestCryptoProofRun(t, st, eng.ID, "proof-score-meta-lab-sweep",
		domain.ProofVerified, impactproof.VerificationModeIndependentRPC, []string{capture.ID})

	// Candidate-writable proof_run_id metadata cannot bind a lab_sweep proof
	// to a non-crypto RCE goal or bypass actual evidence hashes.
	rceItem, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactRCECodeExecution,
		Title: "rce with injected proof binding", Source: "supervisor",
		Metadata: map[string]any{"proof_run_id": run.ID},
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, rceItem.ID, domain.CoverageVerified, "", "", "verifier", []string{"not-a-real-evidence-row"}, nil))
	score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	rceComp := scoreTestComponent(t, score, "impact_goal", rceItem.ID)
	require.False(t, rceComp.Verified)
	rceGap, ok := scoreTestGapByGoal(t, score.Missing, ImpactRCECodeExecution)
	require.True(t, ok)
	require.Equal(t, "impact_goal_unproven", rceGap.Reason)

	// Even for the matching crypto goal, arbitrary evidence refs are rejected.
	cryptoItem, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactCryptoWalletCompromiseSweep,
		Title: "crypto with arbitrary evidence", Source: "supervisor",
		Metadata: map[string]any{"proof_run_id": run.ID},
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, cryptoItem.ID, domain.CoverageVerified, "", "", "verifier", []string{"not-a-real-evidence-row"}, nil))
	score, err = cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	cryptoComp := scoreTestComponent(t, score, "impact_goal", cryptoItem.ID)
	require.False(t, cryptoComp.Verified)
	require.Empty(t, cryptoComp.EvidenceRefs)
	cryptoGap, ok := scoreTestGapByGoal(t, score.Missing, ImpactCryptoWalletCompromiseSweep)
	require.True(t, ok)
	require.Equal(t, "impact_goal_unproven", cryptoGap.Reason)

	// Matching crypto goal + matching proof kind + real hashed local evidence
	// passes.
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, cryptoItem.ID, domain.CoverageVerified, "", "", "verifier", []string{capture.ID}, nil))
	score, err = cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	cryptoComp = scoreTestComponent(t, score, "impact_goal", cryptoItem.ID)
	require.True(t, cryptoComp.Verified)
	require.Equal(t, []string{capture.ID}, cryptoComp.EvidenceRefs)
	_, stillGap := scoreTestGapByGoal(t, score.Missing, ImpactCryptoWalletCompromiseSweep)
	require.False(t, stillGap)

	// A proof kind that does not map to the goal cannot fulfill the goal even
	// with real evidence and matching metadata.
	keyItem, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactSecretPrivateKeyFlagExfil,
		Title: "key goal bound to lab sweep", Source: "supervisor",
		Metadata: map[string]any{"proof_run_id": run.ID},
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, keyItem.ID, domain.CoverageVerified, "", "", "verifier", []string{capture.ID}, nil))
	score, err = cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	keyComp := scoreTestComponent(t, score, "impact_goal", keyItem.ID)
	require.False(t, keyComp.Verified)
	keyGap, ok := scoreTestGapByGoal(t, score.Missing, ImpactSecretPrivateKeyFlagExfil)
	require.True(t, ok)
	require.Equal(t, "impact_goal_unproven", keyGap.Reason)
}

func TestImpactScoreCrossEngagementNonEvidenceIDsRejected(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	engB := scoreTestEngagement(t, st, "eng-score-cross-b", []string{ImpactRCECodeExecution})
	bFinding := scoreTestFinding(t, st, engB.ID, "finding-cross-b", domain.FindingStatusCandidate, domain.SeverityHigh, []string{"asset-b"}, "")
	bChain := scoreTestChain(t, st, engB.ID, "chain-cross-b", domain.FindingChainStatusCandidate, domain.SeverityHigh, domain.SeverityHigh, "{}", []string{bFinding.ID})
	bTarget := seedV4TargetEvidence(t, st, engB.ID, domain.EvidenceKindLedgerState)
	bProof := seedV4ImpactProof(t, st, "proof-cross-b", engB.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{bTarget.ID}, domain.ImpactProofDraft)
	bCapture := captureCampaignBalanceEvidence(t, st, engB.ID)
	bRun := scoreTestCryptoProofRun(t, st, engB.ID, "run-cross-b",
		domain.ProofRequested, "", []string{bCapture.ID})
	bTransfer := scoreTestConfirmedTransfer(t, st, engB.ID, bRun.ID, "transfer-cross-b", "0xfake-cross-b", bCapture.ID)

	foreign := map[string]string{
		"finding":         bFinding.ID,
		"chain":           bChain.ID,
		"impact_proof":    bProof.ID,
		"crypto_run":      bRun.ID,
		"crypto_transfer": bTransfer.ID,
		"capture":         bCapture.ID,
	}
	for name, foreignID := range foreign {
		t.Run(name, func(t *testing.T) {
			engA := scoreTestEngagement(t, st, "eng-score-cross-a-"+name, []string{ImpactAccountTakeoverAdmin})
			item, err := cs.AddCandidate(ctx, CoverageCandidate{
				EngagementID: engA.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactAccountTakeoverAdmin,
				Title: "cross foreign " + name, Source: "supervisor",
			})
			require.NoError(t, err)
			require.NoError(t, cs.UpdateStatus(ctx, engA.ID, item.ID, domain.CoverageVerified, "", "", "verifier", []string{foreignID}, nil))
			_, err = cs.ComputeImpactScore(ctx, engA.ID, ImpactValueModel{})
			require.ErrorIs(t, err, ErrImpactScoreCrossEngagement)
			require.NotContains(t, err.Error(), foreignID)
			require.NotContains(t, err.Error(), engB.ID)
			require.NotContains(t, err.Error(), scoreTestSecret)
			_, err = cs.GoalGaps(ctx, engA.ID, ImpactValueModel{})
			require.ErrorIs(t, err, ErrImpactScoreCrossEngagement)
			require.NotContains(t, err.Error(), foreignID)
			require.NotContains(t, err.Error(), engB.ID)
		})
	}
}

func TestImpactScorePlatformGoalRefreshPreservesGoal(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-score-platform-refresh", []string{ImpactAccountTakeoverAdmin})

	// Candidate first, then operator platform goal, then untrusted candidate
	// refresh rewrites Source to supervisor while preserving server-managed
	// marker/identity.
	_, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: string(domain.GoalCurrencyOrItemMinting),
		Title: "candidate currency", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.AddPlatformGoals(ctx, eng.ID, []domain.ImpactGoalV4{domain.GoalCurrencyOrItemMinting}))
	item, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageImpactGoal, string(domain.GoalCurrencyOrItemMinting))
	require.NoError(t, err)
	require.True(t, coverageMetadataFlag(item.MetadataJSON, "platform_goal"))
	_, err = cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: string(domain.GoalCurrencyOrItemMinting),
		Title: "refreshed candidate currency", Source: "supervisor",
	})
	require.NoError(t, err)

	score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.Equal(t, []string{ImpactAccountTakeoverAdmin, string(domain.GoalCurrencyOrItemMinting)}, score.Goals)
	platformGap, ok := scoreTestGapByGoal(t, score.Missing, string(domain.GoalCurrencyOrItemMinting))
	require.True(t, ok)
	require.Equal(t, "impact_goal_open", platformGap.Reason)
	require.Contains(t, platformGap.BackingRefs, item.ID)
	gaps, err := cs.GoalGaps(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.Equal(t, score.Missing, gaps)

	// Verified proof state must survive another candidate refresh too.
	targetEv := seedV4TargetEvidence(t, st, eng.ID, domain.EvidenceKindLedgerState)
	_ = seedV4ImpactProof(t, st, "proof-score-refresh", eng.ID, domain.GoalCurrencyOrItemMinting,
		"server_ledger", []string{targetEv.ID}, domain.ImpactProofVerified)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageVerified, "", "", "verifier", []string{targetEv.ID}, nil))
	_, err = cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: string(domain.GoalCurrencyOrItemMinting),
		Title: "second candidate refresh", Source: "supervisor",
	})
	require.NoError(t, err)
	score, err = cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.Equal(t, []string{ImpactAccountTakeoverAdmin, string(domain.GoalCurrencyOrItemMinting)}, score.Goals)
	_, stillGap := scoreTestGapByGoal(t, score.Missing, string(domain.GoalCurrencyOrItemMinting))
	require.False(t, stillGap)
	comp := scoreTestComponent(t, score, "impact_goal", item.ID)
	require.True(t, comp.Verified)
}

func TestImpactScoreBriefSkipWaiverWithdrawalAndInvalidGoal(t *testing.T) {
	t.Run("invalid approved brief goal fails closed", func(t *testing.T) {
		cs, st := newCoverageService(t)
		ctx := context.Background()
		eng := scoreTestEngagement(t, st, "eng-score-invalid-brief-goal", []string{"not_a_real_goal"})
		_, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
		require.ErrorIs(t, err, ErrImpactScoreMalformed)
		require.NotContains(t, err.Error(), "not_a_real_goal")
		_, err = cs.GoalGaps(ctx, eng.ID, ImpactValueModel{})
		require.ErrorIs(t, err, ErrImpactScoreMalformed)
	})

	t.Run("skip waiver and withdrawal reasons", func(t *testing.T) {
		cs, st := newCoverageService(t)
		ctx := context.Background()
		eng := scoreTestEngagement(t, st, "eng-score-skip", []string{
			ImpactAccountTakeoverAdmin, ImpactRCECodeExecution, ImpactDataExfilDBSourceEnv,
		})
		addAndSkip := func(goal, skipReason, source string) {
			item, err := cs.AddCandidate(ctx, CoverageCandidate{
				EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: goal,
				Title: "skip " + goal, Source: "supervisor",
			})
			require.NoError(t, err)
			require.NoError(t, cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageSkipped, skipReason, "", source, nil, nil))
		}
		addAndSkip(ImpactAccountTakeoverAdmin, string(domain.SkipOutOfScope), "engine")
		addAndSkip(ImpactRCECodeExecution, string(domain.SkipOwnerWaived), "owner")
		addAndSkip(ImpactDataExfilDBSourceEnv, string(domain.SkipCapabilityUnavailable), "engine")

		score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
		require.NoError(t, err)
		assertImpactScoreInvariants(t, score)
		require.Len(t, score.Missing, 3)
		for _, goal := range []string{ImpactAccountTakeoverAdmin, ImpactRCECodeExecution} {
			gap, ok := scoreTestGapByGoal(t, score.Missing, goal)
			require.True(t, ok)
			require.Equal(t, "impact_goal_skipped", gap.Reason)
		}
		gap, ok := scoreTestGapByGoal(t, score.Missing, ImpactDataExfilDBSourceEnv)
		require.True(t, ok)
		require.Equal(t, "impact_goal_capability_skip_unwaived", gap.Reason)

		state, err := st.GetCampaignState(ctx, eng.ID)
		require.NoError(t, err)
		state.WaiverJSON = `{"reason":"operator accepted incomplete coverage override","waived_at":"2026-12-20T12:00:00Z","waived_by":"operator","incomplete":true,"state":"iterating"}`
		require.NoError(t, st.UpdateCampaignState(ctx, *state))
		score, err = cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
		require.NoError(t, err)
		gap, ok = scoreTestGapByGoal(t, score.Missing, ImpactDataExfilDBSourceEnv)
		require.True(t, ok)
		require.Equal(t, "impact_goal_skipped", gap.Reason)
	})

	t.Run("withdrawn coverage does not satisfy brief or platform goals", func(t *testing.T) {
		cs, st := newCoverageService(t)
		ctx := context.Background()
		eng := scoreTestEngagementWithBrief(t, st, "eng-score-withdraw", []string{ImpactAccountTakeoverAdmin},
			`{"withdrawn_dedupe_keys":["account_takeover_admin","currency_or_item_minting"]}`)
		item, err := cs.AddCandidate(ctx, CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: ImpactAccountTakeoverAdmin,
			Title: "withdrawn goal", Source: "supervisor",
		})
		require.NoError(t, err)
		ev := scoreTestDomainEvidence(t, st, eng.ID, "", "ev-score-withdraw")
		require.NoError(t, cs.UpdateStatus(ctx, eng.ID, item.ID, domain.CoverageVerified, "", "", "verifier", []string{ev.ID}, nil))
		require.NoError(t, cs.AddPlatformGoals(ctx, eng.ID, []domain.ImpactGoalV4{domain.GoalCurrencyOrItemMinting}))

		score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
		require.NoError(t, err)
		assertImpactScoreInvariants(t, score)
		require.Equal(t, []string{ImpactAccountTakeoverAdmin}, score.Goals)
		require.Equal(t, []string{ImpactAccountTakeoverAdmin}, missingForGoalSet(score.Missing))
		require.Equal(t, "impact_goal_missing", score.Missing[0].Reason)
		require.Empty(t, score.Missing[0].BackingRefs)
		gaps, err := cs.GoalGaps(ctx, eng.ID, ImpactValueModel{})
		require.NoError(t, err)
		require.Equal(t, score.Missing, gaps)
	})
}
