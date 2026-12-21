package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

type replaceRedactor struct {
	secret string
}

func (r replaceRedactor) RedactString(s string) string {
	return strings.ReplaceAll(s, r.secret, "[REDACTED]")
}

func TestCampaignStoreDefensiveRedactionRowsEventsAndDB(t *testing.T) {
	const secret = "STORE_REDACT_SENTINEL_1234"
	ctx := context.Background()
	st := newTestStore(t)
	st.SetRedactor(replaceRedactor{secret: secret})
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

	eng := domain.Engagement{
		ID: "eng-redact", Name: "name " + secret, Notes: "notes " + secret,
		Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now,
	}
	thread := domain.SupervisorThread{
		ID: "thread-redact", EngagementID: eng.ID, Title: "title " + secret,
		CreatedAt: now, UpdatedAt: now,
	}
	state := domain.CampaignState{
		EngagementID: eng.ID, State: domain.CampaignDraft,
		ConvergenceJSON: `{"note":"` + secret + `"}`, WaiverJSON: `{"note":"` + secret + `"}`,
		UpdatedAt: now,
	}
	require.NoError(t, st.CreateCampaignDraft(ctx, eng, thread, state))

	brief := domain.CampaignBrief{
		ID: "brief-redact", EngagementID: eng.ID, Version: 1, Status: domain.CampaignBriefProposed,
		BriefJSON: `{"objective":"objective ` + secret + `","name":"brief"}`, ScopeJSON: `[{"type":"domain","value":"example.com","ports":"","note":"note ` + secret + `"}]`,
		ImpactGoalsJSON: `["rce_code_execution"]`, TargetSnapshotHash: campaignTestHashB,
		ConfirmationText: "confirm " + secret, ContentHash: campaignTestHashA,
		CreatedBy: "supervisor", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignBriefProposal(ctx, brief, "supervisor"))
	confirmedBrief, err := st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
		EngagementID: eng.ID, Version: 1, ConfirmationText: "operator confirms " + secret,
		TargetSnapshotHash: brief.TargetSnapshotHash, Now: now,
	})
	require.NoError(t, err)
	require.NotContains(t, confirmedBrief.ConfirmationText, secret)

	proposal := domain.CampaignScopeProposal{
		ID: "scope-redact", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"extra.example.com","ports":"","note":"scope ` + secret + `"}],"remove_rule_ids":[]}`,
		AttestationText: "I attest " + secret, CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposalRecord(ctx, proposal))
	require.NoError(t, st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
		EngagementID: eng.ID, ProposalID: proposal.ID, Attestation: "I attest " + secret,
		Now: now,
	}))

	plan := domain.CampaignPlan{
		ID: "plan-redact", EngagementID: eng.ID, BriefID: brief.ID, Iteration: 1,
		Kind: domain.CampaignPlanInitial, Status: domain.CampaignPlanProposed,
		PlanJSON: `{"steps":["recon ` + secret + `"]}`, ReasonJSON: `{"why":"` + secret + `"}`,
		ContentHash: campaignTestHashA, CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignPlanProposal(ctx, plan, "supervisor"))

	require.NoError(t, st.UpdateCampaignState(ctx, domain.CampaignState{
		EngagementID: eng.ID, State: domain.CampaignIterating,
		CurrentBriefID: confirmedBrief.ID, ConvergenceJSON: `{"gap":"` + secret + `"}`,
		WaiverJSON: `{}`, UpdatedAt: now,
	}))
	require.NoError(t, st.WaiveCampaignReport(ctx, eng.ID, "owner accepts partial report "+secret, now))

	require.NoError(t, st.CreateCampaignLab(ctx, domain.CampaignLab{
		ID: "lab-redact", EngagementID: eng.ID, Status: domain.LabPlanned,
		SpecJSON: `{"notes":"notes ` + secret + `"}`, CredentialsRefsJSON: `[]`,
		RuntimeRefsJSON: `{"note":"` + secret + `"}`, EvidenceRefsJSON: `[]`,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateCampaignTrigger(ctx, domain.CampaignTrigger{
		ID: "tr-redact", EngagementID: eng.ID, Phase: domain.TriggerPhaseLive,
		Kind: domain.TriggerVictimTrigger, DedupeKey: "dedupe " + secret,
		PayloadRedactedJSON: `{"detail":"payload ` + secret + `"}`, NotifyError: "notify " + secret,
		CreatedAt: now,
	}))
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, domain.CampaignCoverageItem{
		ID: "cov-redact", EngagementID: eng.ID, Kind: domain.CoverageEndpoint,
		DedupeKey: "dedupe " + secret, Title: "title " + secret, Status: domain.CoverageUntested,
		Source: "recon", Reason: "reason " + secret, MetadataJSON: `{"note":"` + secret + `"}`,
		CreatedAt: now, UpdatedAt: now,
	}))

	rawEv, err := st.AppendEvent(ctx, domain.Event{
		Ts: now, Kind: "campaign_custom", ActorType: domain.EventActorSystem,
		PayloadJSON: `{"engagement_id":"` + eng.ID + `","detail":"` + secret + `"}`,
	})
	require.NoError(t, err)
	require.NotContains(t, rawEv.PayloadJSON, secret)
	require.True(t, strings.Contains(rawEv.PayloadJSON, "[REDACTED]"))

	// Stored campaign rows and events never contain the secret.
	gotEng, err := st.GetEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.NotContains(t, gotEng.Name+gotEng.Notes, secret)
	gotThread, err := st.GetSupervisorThread(ctx, thread.ID)
	require.NoError(t, err)
	require.NotContains(t, gotThread.Title, secret)
	gotState, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.NotContains(t, gotState.ConvergenceJSON+gotState.WaiverJSON, secret)
	gotBriefs, err := st.ListCampaignBriefs(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, gotBriefs, 1)
	require.NotContains(t, gotBriefs[0].BriefJSON+gotBriefs[0].ScopeJSON+gotBriefs[0].ConfirmationText, secret)
	gotPlans, err := st.ListCampaignPlansByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, gotPlans, 1)
	require.NotContains(t, gotPlans[0].PlanJSON+gotPlans[0].ReasonJSON, secret)
	gotProposal, err := st.GetCampaignScopeProposal(ctx, proposal.ID)
	require.NoError(t, err)
	require.NotContains(t, gotProposal.DeltaJSON+gotProposal.AttestationText, secret)
	rules, err := st.ListScopeRules(ctx, eng.ID)
	require.NoError(t, err)
	for _, rule := range rules {
		require.NotContains(t, rule.Value+rule.Ports+rule.Note, secret)
	}
	gotLab, err := st.GetCampaignLab(ctx, "lab-redact")
	require.NoError(t, err)
	require.NotContains(t, gotLab.SpecJSON+gotLab.RuntimeRefsJSON, secret)
	gotTrig, err := st.GetCampaignTrigger(ctx, "tr-redact")
	require.NoError(t, err)
	require.NotContains(t, gotTrig.DedupeKey+gotTrig.PayloadRedactedJSON+gotTrig.NotifyError, secret)
	gotCov, err := st.GetCampaignCoverageItem(ctx, "cov-redact")
	require.NoError(t, err)
	require.NotContains(t, gotCov.DedupeKey+gotCov.Title+gotCov.Reason+gotCov.MetadataJSON, secret)
	events, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secret, "event kind %s leaked sentinel", ev.Kind)
		require.True(t, strings.HasPrefix(strings.TrimSpace(ev.PayloadJSON), "{"), "redacted event payload remains a JSON object")
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	// Raw SQLite database/WAL bytes contain no sentinel.
	var seq int
	var name, file string
	require.NoError(t, st.DB().QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file))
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
