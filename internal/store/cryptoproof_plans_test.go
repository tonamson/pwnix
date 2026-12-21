package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestListCryptoSweepPlansByEngagementAndImpactKindCompatibility(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	for _, eng := range []domain.Engagement{
		{ID: "eng-plans-a", Name: "a", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now},
		{ID: "eng-plans-b", Name: "b", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now},
	} {
		require.NoError(t, st.CreateEngagement(ctx, eng))
	}
	hashA := "sha256:" + strings.Repeat("a", 64)
	hashB := "sha256:" + strings.Repeat("b", 64)
	makeRun := func(id, engID string) domain.CryptoProofRun {
		run := domain.CryptoProofRun{
			ID: id, EngagementID: engID, Kind: domain.ProofLabSweep,
			Status: domain.ProofPlanned, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
			SourceKind: domain.SourceLab, SourceRef: "lab-1", CreatedBy: "operator",
			IntentHash: hashA, PlanHash: hashB, CreatedAt: now, UpdatedAt: now,
		}
		require.NoError(t, st.CreateCryptoProofRun(ctx, run))
		return run
	}
	makePlan := func(id, proofID, engID string) {
		require.NoError(t, st.CreateCryptoSweepPlan(ctx, domain.CryptoSweepPlan{
			ID: id, ProofRunID: proofID, EngagementID: engID,
			Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
			FromAddress: "0xfrom", DestinationAddress: "0xto",
			TokenScopeJSON: "{}", DiscoveredTokensJSON: "[]", FeePolicyJSON: "{}",
			GasPolicyJSON: "{}", PlanJSON: "{}", IntentHash: hashA, PlanHash: hashB,
			Status: domain.SweepDraft, CreatedAt: now, UpdatedAt: now,
		}))
	}
	makeRun("proof-a1", "eng-plans-a")
	makeRun("proof-a2", "eng-plans-a")
	makeRun("proof-b1", "eng-plans-b")
	makePlan("plan-a1", "proof-a1", "eng-plans-a")
	makePlan("plan-a2", "proof-a2", "eng-plans-a")
	makePlan("plan-b1", "proof-b1", "eng-plans-b")

	plansA, err := st.ListCryptoSweepPlansByEngagement(ctx, "eng-plans-a")
	require.NoError(t, err)
	require.Len(t, plansA, 2)
	require.Equal(t, "plan-a1", plansA[0].ID)
	require.Equal(t, "plan-a2", plansA[1].ID)
	plansB, err := st.ListCryptoSweepPlansByEngagement(ctx, "eng-plans-b")
	require.NoError(t, err)
	require.Len(t, plansB, 1)
	require.Equal(t, "plan-b1", plansB[0].ID)
	empty, err := st.ListCryptoSweepPlansByEngagement(ctx, "eng-plans-missing")
	require.NoError(t, err)
	require.Empty(t, empty)

	// impact_confirmation roundtrips through the legacy approval_kind CHECK
	// compatibility marker; spoofing the reserved marker as session_action is
	// rejected.
	require.NoError(t, st.RequestApproval(ctx, domain.Approval{
		ID: "apr-impact", EngagementID: "eng-plans-a",
		ApprovalKind: domain.ApprovalKindImpactConfirmation, InvocationHash: "hash-impact",
		Status: domain.ApprovalPending, RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	got, err := st.GetApproval(ctx, "apr-impact")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindImpactConfirmation, got.ApprovalKind)
	require.Empty(t, got.SessionActionID)
	err = st.RequestApproval(ctx, domain.Approval{
		ID: "apr-spoof", EngagementID: "eng-plans-a",
		ApprovalKind: domain.ApprovalKindSessionAction, SessionActionID: legacyImpactConfirmationMarker,
		Status: domain.ApprovalPending, RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	})
	require.ErrorIs(t, err, ErrApprovalInvalid)
}
