package campaign

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func TestCampaignServiceRedactsAllOperatorTextAndKeepsHashesConsistent(t *testing.T) {
	const secret = "CAMPAIGN_REDACT_SENTINEL_9876"
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "campaign-redact.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	red := vault.NewRedactor()
	red.AddSecret(secret)
	svc := NewService(st, red)
	svc.Now = func() time.Time { return campaignTestNow }
	seq := 0
	svc.NewID = func() string {
		seq++
		return "redact-id-" + strings.Repeat("x", 1) + string(rune('a'+seq))
	}
	svc.Executor = &fakePlanExecutor{runIDs: []string{"run-redact-1"}}

	eng, thread, err := svc.CreateDraft(ctx, "campaign "+secret, "notes "+secret)
	require.NoError(t, err)
	require.NotContains(t, eng.Name+eng.Notes+thread.Title, secret)
	storedEng, err := st.GetEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.NotContains(t, storedEng.Name+storedEng.Notes, secret)
	storedThread, err := st.GetSupervisorThread(ctx, thread.ID)
	require.NoError(t, err)
	require.NotContains(t, storedThread.Title, secret)

	brief, err := svc.ProposeBrief(ctx, eng.ID, BriefInput{
		Name: "brief " + secret, Objective: "objective " + secret,
		Targets: []TargetSpec{{Kind: "url", Value: "http://172.33.10.20:8080", Notes: "target note " + secret}},
		ScopeDelta: []ScopeRuleSpec{{
			Type: string(domain.ScopeURL), Value: "http://172.33.10.20:8080", Note: "owner rights " + secret,
		}},
		ImpactGoals: []string{"rce_code_execution"},
		LabSpec:     json.RawMessage(`{"notes":"lab notes ` + secret + `"}`),
		Constraints: json.RawMessage(`{"note":"constraint note ` + secret + `"}`),
	})
	require.NoError(t, err)
	require.NotContains(t, brief.BriefJSON+brief.ScopeJSON, secret)
	require.NoError(t, verifyStoredBrief(brief))
	storedBrief, err := st.GetCampaignBrief(ctx, brief.ID)
	require.NoError(t, err)
	require.NotContains(t, storedBrief.BriefJSON+storedBrief.ScopeJSON, secret)
	require.Equal(t, brief.ContentHash, storedBrief.ContentHash)

	confirmed, err := svc.ConfirmBrief(ctx, eng.ID, brief.Version, "I confirm "+secret, brief.TargetSnapshotHash, nil)
	require.NoError(t, err)
	require.NotContains(t, confirmed.ConfirmationText, secret)
	storedBrief, err = st.GetCampaignBrief(ctx, brief.ID)
	require.NoError(t, err)
	require.NotContains(t, storedBrief.ConfirmationText, secret)

	proposal, err := svc.ProposeScopeUpdate(ctx, eng.ID, ScopeDeltaInput{
		Add: []ScopeRuleSpec{{
			Type: string(domain.ScopeDomain), Value: "extra.example.com", Note: "scope note " + secret,
		}},
		Attestation: "I confirm scope " + secret,
	})
	require.NoError(t, err)
	require.NotContains(t, proposal.DeltaJSON+proposal.AttestationText, secret)
	// The operator types the original sentence with the secret; redaction
	// normalizes both sides to the stored redacted attestation.
	require.NoError(t, svc.ConfirmScopeProposal(ctx, eng.ID, proposal.ID, "I confirm scope "+secret))
	storedProposal, err := st.GetCampaignScopeProposal(ctx, proposal.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ScopeProposalApproved, storedProposal.Status)
	rules, err := st.ListScopeRules(ctx, eng.ID)
	require.NoError(t, err)
	for _, rule := range rules {
		require.NotContains(t, rule.Value+rule.Ports+rule.Note, secret)
	}

	plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "goal " + secret,
		PlanJSON:   json.RawMessage(`{"steps":["recon","` + secret + `"],"objective":"prove impact"}`),
		ReasonJSON: json.RawMessage(`{"why":"approved brief ` + secret + `"}`),
	})
	require.NoError(t, err)
	require.NotContains(t, plan.PlanJSON+plan.ReasonJSON, secret)
	require.NoError(t, verifyStoredPlan(plan))
	runID, err := svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
	require.NoError(t, err)
	require.Equal(t, "run-redact-1", runID)
	storedPlan, err := st.GetCampaignPlan(ctx, plan.ID)
	require.NoError(t, err)
	require.NotContains(t, storedPlan.PlanJSON+storedPlan.ReasonJSON, secret)
	require.Equal(t, plan.ContentHash, storedPlan.ContentHash)

	require.NoError(t, svc.WaiveReport(ctx, eng.ID, "owner accepts partial report "+secret))
	state, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.NotContains(t, state.WaiverJSON+state.ConvergenceJSON, secret)
	require.True(t, hasRecordedWaiver(state.WaiverJSON))

	events, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secret, "event %s leaked sentinel", ev.Kind)
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	var seqDB int
	var name, file string
	require.NoError(t, st.DB().QueryRow(`PRAGMA database_list`).Scan(&seqDB, &name, &file))
	require.NotEmpty(t, file)
	if data, err := os.ReadFile(file); err == nil {
		require.NotContains(t, string(data), secret)
	}
	if data, err := os.ReadFile(file + "-wal"); err == nil {
		require.NotContains(t, string(data), secret)
	}
	if data, err := os.ReadFile(file + "-shm"); err == nil {
		require.NotContains(t, string(data), secret)
	}
}
