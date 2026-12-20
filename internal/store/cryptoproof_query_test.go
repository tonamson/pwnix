package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestCryptoQueryHelpersByProofRunAndIdempotencyKey(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	eng := seedEngagement(t, st)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	run := domain.CryptoProofRun{
		ID: "proof-q1", EngagementID: eng.ID, Kind: domain.ProofLabSweep,
		Status: domain.ProofRequested, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		SourceKind: domain.SourceLab, SourceRef: "lab", CreatedBy: "operator",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCryptoProofRun(ctx, run))
	plan := domain.CryptoSweepPlan{
		ID: "plan-q1", ProofRunID: run.ID, EngagementID: eng.ID,
		Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		FromAddress: "0xfrom", DestinationAddress: "0xto",
		TokenScopeJSON: "{}", DiscoveredTokensJSON: "[]", FeePolicyJSON: "{}", GasPolicyJSON: "{}", PlanJSON: "{}",
		IntentHash: "sha256:" + strings.Repeat("a", 64), PlanHash: "sha256:" + strings.Repeat("b", 64),
		Status: domain.SweepDraft, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCryptoSweepPlan(ctx, plan))
	plan2 := plan
	plan2.ID = "plan-q2"
	plan2.IntentHash = "sha256:" + strings.Repeat("c", 64)
	plan2.PlanHash = "sha256:" + strings.Repeat("d", 64)
	require.NoError(t, st.CreateCryptoSweepPlan(ctx, plan2))

	plans, err := st.ListCryptoSweepPlansByProofRun(ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, plans, 2)
	require.Equal(t, "plan-q1", plans[0].ID)
	require.Equal(t, "plan-q2", plans[1].ID)

	tr := domain.CryptoAssetTransfer{
		ID: "tr-q1", PlanID: plan.ID, ProofRunID: run.ID, EngagementID: eng.ID,
		Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		FromAddress: "0xfrom", ToAddress: "0xto", AssetKind: domain.AssetNative,
		AmountAtomic: "1000", IdempotencyKey: "idem-q1", Status: domain.TransferPlanned,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.ReserveCryptoTransfer(ctx, tr))
	tr2 := tr
	tr2.ID = "tr-q2"
	tr2.IdempotencyKey = "idem-q2"
	require.NoError(t, st.ReserveCryptoTransfer(ctx, tr2))

	transfers, err := st.ListCryptoTransfersByProofRun(ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 2)
	got, err := st.GetCryptoTransferByIdempotencyKey(ctx, "idem-q2")
	require.NoError(t, err)
	require.Equal(t, "tr-q2", got.ID)
	_, err = st.GetCryptoTransferByIdempotencyKey(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
	err = st.ReserveCryptoTransfer(ctx, tr)
	require.ErrorIs(t, err, ErrConflict)
}
