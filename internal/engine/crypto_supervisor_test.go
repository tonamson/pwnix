package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func TestSupervisorCryptoProposalAndStatusWiring(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	tools := &supervisorTools{engine: e, threadID: "thread-crypto-sup", engagementID: eng.ID}

	out, err := tools.RequestCryptoProof(ctx, agents.CryptoProofRequestArgs{
		EngagementID: eng.ID, Kind: "lab_sweep", Chain: "evm",
		SourceKind: "lab", SourceRef: "lab-1",
	})
	require.NoError(t, err)
	var created struct {
		ProofID   string `json:"proof_id"`
		Status    string `json:"status"`
		Proposed  bool   `json:"proposed"`
		Execution bool   `json:"execution"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &created))
	require.NotEmpty(t, created.ProofID)
	require.Equal(t, "requested", created.Status)
	require.True(t, created.Proposed)
	require.False(t, created.Execution)

	proof, err := st.GetCryptoProofRun(ctx, created.ProofID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofRequested, proof.Status)
	require.Equal(t, "supervisor", proof.CreatedBy)
	require.Equal(t, domain.NetworkLabLocal, proof.Network)
	require.Contains(t, proof.ResultJSON, `"execution":false`)
	require.Equal(t, 0, st.JobCountByKind(ctx, JobKindCryptoProof))
	approvals, err := st.ListApprovals(ctx, "", eng.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "crypto_proof_requested", Limit: 20})
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		if ev.PayloadJSON != "" && containsString(ev.PayloadJSON, created.ProofID) {
			found = true
			require.Equal(t, string(domain.EventActorSupervisor), ev.ActorType)
		}
	}
	require.True(t, found)

	// Mainnet cannot be proposed by the supervisor.
	_, err = tools.RequestCryptoProof(ctx, agents.CryptoProofRequestArgs{
		EngagementID: eng.ID, Chain: "evm", Network: "mainnet", SourceKind: "lab",
	})
	require.Error(t, err)

	statusOut, err := tools.CryptoProofStatus(ctx, eng.ID, created.ProofID)
	require.NoError(t, err)
	var summary struct {
		ProofID string `json:"proof_id"`
		Status  string `json:"status"`
	}
	require.NoError(t, json.Unmarshal([]byte(statusOut), &summary))
	require.Equal(t, created.ProofID, summary.ProofID)
	require.Equal(t, "requested", summary.Status)

	_, err = tools.CryptoProofStatus(ctx, "eng-other", created.ProofID)
	require.Error(t, err)
}

func containsString(haystack, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
