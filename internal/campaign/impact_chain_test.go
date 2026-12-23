package campaign

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

// A6 chain/severity/impact integration tests: A2 scoring consumes stored
// verified chain/V5 proof records produced only by the existing U8
// verify.ChainService and V5 proof services, never candidate proposals.

func a6CampaignChainServices(t *testing.T, st *store.Store) (*verify.Service, *approval.Service, *verify.ChainService) {
	t.Helper()
	clock := func() time.Time { return coverageTestNow }
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	chains := &verify.ChainService{Store: st, Now: clock, Approvals: appr, Findings: verifier}
	return verifier, appr, chains
}

func a6CampaignFinding(t *testing.T, st *store.Store, engagementID, id, title string, severity domain.Severity, status domain.FindingStatus, policy domain.VerificationPolicy) (domain.Finding, domain.Evidence) {
	t.Helper()
	ctx := context.Background()
	assetsJSON, err := json.Marshal([]string{"asset-a6-campaign"})
	require.NoError(t, err)
	cweJSON, err := json.Marshal([]string{"CWE-79"})
	require.NoError(t, err)
	f := domain.Finding{
		ID: id, EngagementID: engagementID, RunID: "run-score", NodeID: "node-score",
		Title: title, Severity: severity, VulnClass: "auth_bypass", Status: status,
		CWEIDsJSON: string(cweJSON), CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: string(assetsJSON),
		Summary:              "a6 campaign summary", Impact: "a6 campaign impact",
		Remediation: "a6 campaign fix", Confidence: 0.9,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-score",
		VerificationPolicy:     policy,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateFinding(ctx, f))
	ev := domain.Evidence{
		ID: "ev-" + id, EngagementID: engagementID, RunID: "run-score", FindingID: id,
		Kind: domain.EvidenceKindPOCRun, Title: "a6 campaign evidence " + id,
		ArtifactID: "artifact-" + id, SHA256: strings.Repeat("c", 64),
		ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived,
		Citation: "a6 chain test", CreatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateEvidence(ctx, ev))
	return f, ev
}

func a6CampaignProposal(members []domain.Finding, title, proposed string) agents.ChainProposal {
	ids := make([]string, 0, len(members))
	titles := make([]string, 0, len(members))
	steps := make([]agents.ChainStep, 0, len(members))
	for i, member := range members {
		ids = append(ids, member.ID)
		titles = append(titles, member.Title)
		steps = append(steps, agents.ChainStep{
			Order: i + 1, FindingID: member.ID, FindingTitle: member.Title,
			Action: "a6 campaign step action", Evidence: "a6 campaign step evidence",
		})
	}
	return agents.ChainProposal{
		Title:               title,
		MemberFindingIDs:    ids,
		MemberFindingTitles: titles,
		Steps:               steps,
		Prerequisites:       []string{"a6 campaign prerequisite"},
		ProposedSeverity:    proposed,
		Impact:              "a6 campaign candidate impact",
		Summary:             "a6 campaign candidate summary",
		Remediation:         "a6 campaign remediation",
	}
}

func a6CampaignApproval(t *testing.T, st *store.Store, appr *approval.Service, chains *verify.ChainService, chain domain.FindingChain, memberIDs []string, kind domain.ApprovalKind, input verify.ChainVerificationInput) (domain.Approval, string) {
	t.Helper()
	input.ApprovalID = ""
	input.ApprovalHash = ""
	binding := verify.NewChainApprovalBinding(&chain, memberIDs, kind, input, chains.Redactor)
	raw, err := binding.CanonicalJSON()
	require.NoError(t, err)
	hash, err := binding.Hash()
	require.NoError(t, err)
	apr, err := appr.Request(context.Background(), approval.RequestInput{
		EngagementID: chain.EngagementID, RunID: chain.RunID, ApprovalKind: kind,
		Description: "A6 campaign chain verification approval", Risk: "high",
		ProposedActionJSON: raw, InvocationHash: hash,
	})
	require.NoError(t, err)
	approved, err := appr.Decide(context.Background(), apr.ID, domain.ApprovalApproved, "operator approved A6 campaign chain verification")
	require.NoError(t, err)
	return *approved, hash
}

func a6CampaignInput(members []domain.Finding, evidenceIDs []string, demonstrated string) verify.ChainVerificationInput {
	passes := make([]verify.ChainReplayPass, 0, len(members))
	memberIDs := make([]string, 0, len(members))
	for _, member := range members {
		memberIDs = append(memberIDs, member.ID)
		passes = append(passes, verify.ChainReplayPass{
			POCRunID: "a6-campaign-poc-" + member.ID, ArtifactID: "a6-campaign-art-" + member.ID,
			FindingID: member.ID, Passed: true, Mode: domain.POCRunModeLabReplica,
		})
	}
	return verify.ChainVerificationInput{
		FindingIDs:              memberIDs,
		ReplayPasses:            passes,
		Mode:                    domain.POCRunModeLabReplica,
		EvidenceIDs:             evidenceIDs,
		ReproductionArtifactIDs: []string{"a6-campaign-repro"},
		DemonstratedImpact:      "low and medium findings combined into demonstrated impact",
		DemonstratedSeverity:    demonstrated,
		VerifiedBy:              "verifier",
	}
}

func TestImpactChainCandidateAndPartialNeverCount(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-a6-chain-candidate", []string{ImpactAccountTakeoverAdmin})
	_, _, chains := a6CampaignChainServices(t, st)

	low, lowEv := a6CampaignFinding(t, st, eng.ID, "a6-cand-low", "A6 low entry", domain.SeverityLow, domain.FindingStatusVerified, domain.VerificationPolicyStandard)
	med, medEv := a6CampaignFinding(t, st, eng.ID, "a6-cand-med", "A6 medium impact", domain.SeverityMedium, domain.FindingStatusVerified, domain.VerificationPolicyStandard)
	cand, _ := a6CampaignFinding(t, st, eng.ID, "a6-cand-unverified", "A6 unverified member", domain.SeverityCritical, domain.FindingStatusCandidate, domain.VerificationPolicyStandard)

	baseline, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, baseline)
	require.Greater(t, baseline.VerifiedImpact, 0.0)

	chain, err := chains.ProposeChain(ctx, "run-score", eng.ID, "node-score",
		a6CampaignProposal([]domain.Finding{low, med}, "Candidate chain with critical proposal", "critical"),
		[]string{low.ID, med.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity, "candidate chain severity is max member severity, not proposed critical")
	require.Equal(t, domain.SeverityCritical, chain.ProposedSeverity)

	partial, err := chains.ProposeChain(ctx, "run-score", eng.ID, "node-score",
		a6CampaignProposal([]domain.Finding{low, cand}, "Partial chain with unverified member", "critical"),
		[]string{low.ID, cand.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, partial.Status)

	score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	chainComp := scoreTestComponent(t, score, "chain", chain.ID)
	require.False(t, chainComp.Verified, "candidate chain must never count as verified impact")
	require.Greater(t, chainComp.Weight, 0.0)
	partialComp := scoreTestComponent(t, score, "chain", partial.ID)
	require.False(t, partialComp.Verified, "partial chain with an unverified member must never count")
	require.Equal(t, baseline.VerifiedImpact, score.VerifiedImpact, "candidate/partial chains must not change VerifiedImpact")
	require.Equal(t, len(baseline.Components)+2, len(score.Components))
	require.Greater(t, score.CandidateImpact, baseline.CandidateImpact)

	// The findings' evidence refs still describe only verified member
	// findings; no candidate chain leaked into verified components.
	verifiedRefs := map[string]bool{}
	for _, comp := range score.Components {
		if comp.Verified {
			verifiedRefs[comp.RefID] = true
		}
	}
	require.True(t, verifiedRefs[low.ID])
	require.True(t, verifiedRefs[med.ID])
	require.False(t, verifiedRefs[chain.ID])
	require.False(t, verifiedRefs[partial.ID])
	_ = lowEv
	_ = medEv

	// Rejecting a candidate chain removes it from scoring without escalation.
	require.NoError(t, chains.RejectChain(ctx, partial.ID, "no end-to-end replay evidence"))
	scoreAfterReject, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, scoreAfterReject)
	require.Equal(t, baseline.VerifiedImpact, scoreAfterReject.VerifiedImpact)
	_, hasRejected := scoreTestComponentIfPresent(scoreAfterReject, "chain", partial.ID)
	require.False(t, hasRejected)
}

func scoreTestComponentIfPresent(score ImpactScore, kind, refID string) (ImpactComponent, bool) {
	for _, comp := range score.Components {
		if comp.Kind == kind && comp.RefID == refID {
			return comp, true
		}
	}
	return ImpactComponent{}, false
}

func TestImpactChainVerifiedOnlyViaChainServiceGate(t *testing.T) {
	for _, demonstrated := range []string{"high", "critical"} {
		t.Run("demonstrated_"+demonstrated, func(t *testing.T) {
			cs, st := newCoverageService(t)
			ctx := context.Background()
			eng := scoreTestEngagement(t, st, "eng-a6-chain-gate-"+demonstrated, []string{ImpactAccountTakeoverAdmin})
			_, appr, chains := a6CampaignChainServices(t, st)

			low, lowEv := a6CampaignFinding(t, st, eng.ID, "a6-gate-low-"+demonstrated, "A6 low entry", domain.SeverityLow, domain.FindingStatusVerified, domain.VerificationPolicyStandard)
			med, medEv := a6CampaignFinding(t, st, eng.ID, "a6-gate-med-"+demonstrated, "A6 medium impact", domain.SeverityMedium, domain.FindingStatusVerified, domain.VerificationPolicyStandard)
			members := []domain.Finding{low, med}
			evidenceIDs := []string{lowEv.ID, medEv.ID}

			baseline, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
			require.NoError(t, err)
			assertImpactScoreInvariants(t, baseline)

			chain, err := chains.ProposeChain(ctx, "run-score", eng.ID, "node-score",
				a6CampaignProposal(members, "Gate chain "+demonstrated, "critical"),
				[]string{low.ID, med.ID})
			require.NoError(t, err)
			require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)

			input := a6CampaignInput(members, evidenceIDs, demonstrated)

			// Missing approval fails closed without verifying or scoring.
			_, err = chains.VerifyChain(ctx, chain.ID, input)
			require.ErrorIs(t, err, verify.ErrChainNotVerified)
			require.ErrorIs(t, err, verify.ErrChainApprovalRequired)

			// in_scope_target passes never verify; approval stays unconsumed.
			targetInput := input
			targetInput.ReplayPasses = []verify.ChainReplayPass{
				{POCRunID: "a6-target-1", ArtifactID: "a6-target-art-1", FindingID: low.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
				{POCRunID: "a6-target-2", ArtifactID: "a6-target-art-2", FindingID: med.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
			}
			aprTarget, hashTarget := a6CampaignApproval(t, st, appr, chains, *chain, []string{low.ID, med.ID}, domain.ApprovalKindPocReplay, targetInput)
			targetInput.ApprovalID, targetInput.ApprovalHash = aprTarget.ID, hashTarget
			_, err = chains.VerifyChain(ctx, chain.ID, targetInput)
			require.ErrorIs(t, err, verify.ErrChainNotVerified)
			require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
			aprRow, err := st.GetApproval(ctx, aprTarget.ID)
			require.NoError(t, err)
			require.True(t, aprRow.ConsumedAt.IsZero())
			stillCandidate, err := st.GetFindingChain(ctx, chain.ID)
			require.NoError(t, err)
			require.Equal(t, domain.FindingChainStatusCandidate, stillCandidate.Status)
			scoreBefore, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
			require.NoError(t, err)
			require.False(t, scoreTestComponent(t, scoreBefore, "chain", chain.ID).Verified)
			require.Equal(t, baseline.VerifiedImpact, scoreBefore.VerifiedImpact)

			// Evidence-backed replay + consumed shared approval verifies the
			// chain at the demonstrated high/critical severity.
			apr, hash := a6CampaignApproval(t, st, appr, chains, *chain, []string{low.ID, med.ID}, domain.ApprovalKindPocReplay, input)
			input.ApprovalID, input.ApprovalHash = apr.ID, hash
			verified, err := chains.VerifyChain(ctx, chain.ID, input)
			require.NoError(t, err)
			require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
			require.Equal(t, domain.Severity(demonstrated), verified.ChainSeverity)
			consumed, err := st.GetApproval(ctx, apr.ID)
			require.NoError(t, err)
			require.False(t, consumed.ConsumedAt.IsZero())
			require.Equal(t, "chain:"+chain.ID, consumed.ConsumedRef)

			score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
			require.NoError(t, err)
			assertImpactScoreInvariants(t, score)
			chainComp := scoreTestComponent(t, score, "chain", chain.ID)
			require.True(t, chainComp.Verified)
			require.ElementsMatch(t, evidenceIDs, chainComp.EvidenceRefs)
			require.Greater(t, score.VerifiedImpact, baseline.VerifiedImpact)
			chainCount := 0
			for _, comp := range score.Components {
				if comp.Kind == "chain" && comp.RefID == chain.ID {
					chainCount++
				}
			}
			require.Equal(t, 1, chainCount, "verified chain must count exactly once")
			require.InDelta(t, baseline.VerifiedImpact+chainComp.Weight, score.VerifiedImpact, 1e-9)

			// Deterministic repeated scoring does not re-verify or mutate state.
			scoreAgain, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
			require.NoError(t, err)
			require.Equal(t, score, scoreAgain)
			require.NoError(t, st.VerifyEventChain(ctx))
		})
	}
}

func TestImpactChainResearchReproAndInScopeTarget(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-a6-chain-research", []string{ImpactAccountTakeoverAdmin})
	_, appr, chains := a6CampaignChainServices(t, st)

	research, researchEv := a6CampaignFinding(t, st, eng.ID, "a6-research-test", "A6 research finding", domain.SeverityMedium, domain.FindingStatusVerified, domain.VerificationPolicyResearchRepro)
	members := []domain.Finding{research}
	baseline, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.Greater(t, baseline.VerifiedImpact, 0.0)
	chain, err := chains.ProposeChain(ctx, "run-score", eng.ID, "node-score",
		a6CampaignProposal(members, "A6 research chain", "high"), []string{research.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity)

	pass1 := verify.ChainReplayPass{POCRunID: "a6-res-1", ArtifactID: "a6-res-art-1", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	pass2 := verify.ChainReplayPass{POCRunID: "a6-res-2", ArtifactID: "a6-res-art-2", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	base := verify.ChainVerificationInput{
		FindingIDs: []string{research.ID}, Mode: domain.POCRunModeLabReplica,
		EvidenceIDs: []string{researchEv.ID}, ReproductionArtifactIDs: []string{"a6-research-repro"},
		DemonstratedImpact: "research chain demonstrated impact", DemonstratedSeverity: "high",
		VerifiedBy: "verifier", ResearchOrigin: true,
	}

	// Standard poc_replay approval is rejected for research_repro chains.
	twoPass := base
	twoPass.ReplayPasses = []verify.ChainReplayPass{pass1, pass2}
	aprPOC, hashPOC := a6CampaignApproval(t, st, appr, chains, *chain, []string{research.ID}, domain.ApprovalKindPocReplay, twoPass)
	pocInput := twoPass
	pocInput.ApprovalID, pocInput.ApprovalHash = aprPOC.ID, hashPOC
	_, err = chains.VerifyChain(ctx, chain.ID, pocInput)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)

	// One lab pass is insufficient; in_scope_target passes and top-level mode
	// never verify research.
	onePass := base
	onePass.ReplayPasses = []verify.ChainReplayPass{pass1}
	aprOne, hashOne := a6CampaignApproval(t, st, appr, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, onePass)
	onePass.ApprovalID, onePass.ApprovalHash = aprOne.ID, hashOne
	_, err = chains.VerifyChain(ctx, chain.ID, onePass)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	aprRow, err := st.GetApproval(ctx, aprOne.ID)
	require.NoError(t, err)
	require.True(t, aprRow.ConsumedAt.IsZero())

	targetPasses := base
	targetPasses.ReplayPasses = []verify.ChainReplayPass{
		{POCRunID: "a6-target-1", ArtifactID: "a6-target-art-1", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
		{POCRunID: "a6-target-2", ArtifactID: "a6-target-art-2", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
	}
	aprTarget, hashTarget := a6CampaignApproval(t, st, appr, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, targetPasses)
	targetPasses.ApprovalID, targetPasses.ApprovalHash = aprTarget.ID, hashTarget
	_, err = chains.VerifyChain(ctx, chain.ID, targetPasses)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)

	targetMode := base
	targetMode.Mode = domain.POCRunModeInScopeTarget
	targetMode.ReplayPasses = []verify.ChainReplayPass{pass1, pass2}
	aprMode, hashMode := a6CampaignApproval(t, st, appr, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, targetMode)
	targetMode.ApprovalID, targetMode.ApprovalHash = aprMode.ID, hashMode
	_, err = chains.VerifyChain(ctx, chain.ID, targetMode)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)

	scoreBefore, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.False(t, scoreTestComponent(t, scoreBefore, "chain", chain.ID).Verified)
	require.Equal(t, baseline.VerifiedImpact, scoreBefore.VerifiedImpact, "only finding baseline should count before chain verification")
	require.NoError(t, st.VerifyEventChain(ctx))

	// Two matching lab_replica passes with research_action approval verify.
	aprOK, hashOK := a6CampaignApproval(t, st, appr, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, twoPass)
	twoPass.ApprovalID, twoPass.ApprovalHash = aprOK.ID, hashOK
	verified, err := chains.VerifyChain(ctx, chain.ID, twoPass)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityHigh, verified.ChainSeverity)
	score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	comp := scoreTestComponent(t, score, "chain", chain.ID)
	require.True(t, comp.Verified)
	require.Equal(t, []string{researchEv.ID}, comp.EvidenceRefs)
	require.Greater(t, score.VerifiedImpact, scoreBefore.VerifiedImpact)
}

func TestImpactChainCrossEngagementRejectedGeneric(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	engA := scoreTestEngagement(t, st, "eng-a6-cross-a", []string{ImpactAccountTakeoverAdmin})
	engB := scoreTestEngagement(t, st, "eng-a6-cross-b", []string{ImpactRCECodeExecution})
	_, _, chains := a6CampaignChainServices(t, st)

	const foreignSecret = "FOREIGN_A6_CAMPAIGN_CHAIN_SECRET"
	local, localEv := a6CampaignFinding(t, st, engA.ID, "a6-cross-local", "Local finding", domain.SeverityLow, domain.FindingStatusVerified, domain.VerificationPolicyStandard)
	foreignFinding, _ := a6CampaignFinding(t, st, engB.ID, "a6-cross-foreign", foreignSecret, domain.SeverityCritical, domain.FindingStatusVerified, domain.VerificationPolicyStandard)
	require.NoError(t, st.CreateFindingChain(ctx, domain.FindingChain{
		ID: "a6-cross-foreign-chain", EngagementID: engB.ID, RunID: "run-score",
		Title: foreignSecret, Status: domain.FindingChainStatusCandidate,
		ChainSeverity: domain.SeverityCritical, Summary: foreignSecret,
		PrerequisitesJSON: "[]", StepsJSON: "[]", Impact: foreignSecret,
		Remediation: "fix", VerificationRecordJSON: "{}",
		ProvenanceAgent: "worker", ProvenanceNode: "node-score",
		CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}))

	// Cross-engagement member in chain proposal fails closed and creates no row.
	_, err := chains.ProposeChain(ctx, "run-score", engA.ID, "node-score",
		a6CampaignProposal([]domain.Finding{local, foreignFinding}, "Cross chain", "critical"),
		[]string{local.ID, foreignFinding.ID})
	require.ErrorIs(t, err, verify.ErrChainMemberNotFound)
	require.NotContains(t, err.Error(), foreignFinding.ID)
	require.NotContains(t, err.Error(), engB.ID)
	require.NotContains(t, err.Error(), foreignSecret)
	allA, err := st.ListFindingChainsByEngagement(ctx, engA.ID)
	require.NoError(t, err)
	require.Empty(t, allA)

	// Cross-engagement chain/evidence references in coverage rows fail closed
	// with generic errors and never emit foreign IDs/secrets.
	for _, foreignRef := range []string{"a6-cross-foreign-chain", foreignFinding.ID} {
		engFresh := scoreTestEngagement(t, st, "eng-a6-cross-fresh-"+foreignRef, []string{ImpactAccountTakeoverAdmin})
		item, err := cs.AddCandidate(ctx, CoverageCandidate{
			EngagementID: engFresh.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: ImpactAccountTakeoverAdmin, Title: "cross ref " + foreignRef,
			Source: "supervisor",
		})
		require.NoError(t, err)
		require.NoError(t, cs.UpdateStatus(ctx, engFresh.ID, item.ID, domain.CoverageVerified, "", "", "verifier", []string{localEv.ID, foreignRef}, nil))
		_, err = cs.ComputeImpactScore(ctx, engFresh.ID, ImpactValueModel{})
		require.ErrorIs(t, err, ErrImpactScoreCrossEngagement)
		require.NotContains(t, err.Error(), foreignRef)
		require.NotContains(t, err.Error(), engB.ID)
		require.NotContains(t, err.Error(), foreignSecret)
		_, err = cs.GoalGaps(ctx, engFresh.ID, ImpactValueModel{})
		require.ErrorIs(t, err, ErrImpactScoreCrossEngagement)
		require.NotContains(t, err.Error(), foreignRef)
		require.NotContains(t, err.Error(), engB.ID)
	}
}

func TestImpactChainV5VerifiedProofConsumedWithoutReverify(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := scoreTestEngagement(t, st, "eng-a6-v5-proof", []string{ImpactCryptoWalletCompromiseSweep})

	capture := captureCampaignBalanceEvidence(t, st, eng.ID)
	proof := scoreTestCryptoProofRun(t, st, eng.ID, "a6-v5-proof-verified",
		domain.ProofVerified, impactproof.VerificationModeIndependentRPC, []string{capture.ID})
	// Deliberately fake tx hash/receipt: the scoring read-model must consume
	// the stored V5 verified proof records as source of truth without any
	// re-verification/recomputation or RPC/chain call.
	fakeTxHash := "0xa6-not-a-broadcast-transaction"
	transfer := scoreTestConfirmedTransfer(t, st, eng.ID, proof.ID, "a6-v5-transfer", fakeTxHash, capture.ID)
	txEv := scoreTestTxEvidence(t, st, transfer.ID, proof.ID, fakeTxHash, capture.ID)

	eventsBefore, err := st.ListEventsFiltered(ctx, store.EventFilter{Limit: 10000})
	require.NoError(t, err)
	score, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	assertImpactScoreInvariants(t, score)
	require.True(t, scoreTestComponent(t, score, "crypto_proof_run", proof.ID).Verified)
	require.True(t, scoreTestComponent(t, score, "crypto_transfer", transfer.ID).Verified)
	require.True(t, scoreTestComponent(t, score, "crypto_tx_evidence", txEv.ID).Verified)
	require.Greater(t, score.VerifiedImpact, 0.0)

	scoreAgain, err := cs.ComputeImpactScore(ctx, eng.ID, ImpactValueModel{})
	require.NoError(t, err)
	require.Equal(t, score, scoreAgain)
	eventsAfter, err := st.ListEventsFiltered(ctx, store.EventFilter{Limit: 10000})
	require.NoError(t, err)
	require.Len(t, eventsAfter, len(eventsBefore), "scoring V5 stored proofs must not emit verifier events or re-verify")
	proofAfter, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, proof, *proofAfter)
	transferAfter, err := st.GetCryptoTransfer(ctx, transfer.ID)
	require.NoError(t, err)
	require.Equal(t, transfer, *transferAfter)
}
