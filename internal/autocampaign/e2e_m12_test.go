package autocampaign_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/autocampaign"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// TestM12AutocampaignE2EProfileDestructiveResumeAndAudit drives a multi-step
// campaign through confirmation, profile-contained auto-approval, destructive
// two-key approval, verification, completion report and audit chain.
func TestM12AutocampaignE2EProfileDestructiveResumeAndAudit(t *testing.T) {
	destructive := cand("step-destructive", domain.APTActionClassStealthEvasion, "target-1")
	destructive.Destructive = true
	source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
		cand("step-1", domain.APTActionClassStealthEvasion, "target-1"),
		destructive,
		cand("step-3", domain.APTActionClassPersistence, "target-1"),
	}}
	verify := &fakeVerifier{fn: func(req autocampaign.VerifyRequest) (autocampaign.VerifyResult, error) {
		return autocampaign.VerifyResult{
			Verified: true, ProgressMade: true, GoalComplete: req.Candidate.ID == "step-3",
			OutputHash: "verified-" + req.Candidate.ID,
		}, nil
	}}
	env := newAutoEnv(t, source, nil, verify)
	approver := &fakeTwoKey{}
	env.engine.TwoKey = approver
	profile := validProfile(domain.APTActionClassStealthEvasion, domain.APTActionClassPersistence)
	profile.Destructive = true
	profile.TwoKeyRequired = true
	state := env.createCampaign("camp-e2e-m12", profile)
	final, err := env.engine.Run(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, final.Status)
	require.Len(t, final.Steps, 3)
	require.Len(t, approver.calls, 1)
	require.Contains(t, approver.calls[0], "camp-e2e-m12:step-destructive")
	calls := env.exec.snapshot()
	require.Len(t, calls, 3)
	modes := map[string]string{}
	for _, c := range calls {
		modes[c.Candidate.ID] = c.ApprovalMode
	}
	require.Equal(t, "auto_profile", modes["step-1"])
	require.Equal(t, "two_key", modes["step-destructive"])
	require.Equal(t, "auto_profile", modes["step-3"])
	reports := env.reps.snapshot()
	require.Len(t, reports, 1)
	require.Equal(t, "completed", reports[0].Status)
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Limit: 200})
	require.NoError(t, err)
	seen := map[string]int{}
	for _, ev := range events {
		seen[ev.Kind]++
	}
	require.Equal(t, 1, seen["m12_campaign_created"])
	require.Equal(t, 3, seen["m12_campaign_step"])
	require.Equal(t, 1, seen["m12_campaign_completed"])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
	// Completed campaign rerun is idempotent.
	again, err := env.engine.Run(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, again.Status)
	require.Len(t, env.exec.snapshot(), 3)
}

func TestM12LiveSmokeAutocampaignEnvGated(t *testing.T) {
	if strings.TrimSpace(os.Getenv("PWNIX_M12_LIVE")) != "1" {
		t.Skip("SKIP: PWNIX_M12_LIVE is not 1; live assigned-target autonomous campaign smoke not executed in this environment")
	}
	if strings.TrimSpace(os.Getenv("PWNIX_M12_TARGET_ID")) == "" {
		t.Fatal("PWNIX_M12_LIVE=1 requires PWNIX_M12_TARGET_ID and an assigned target")
	}
	t.Skip("SKIP: live autonomous campaign smoke requires operator-authorized assigned target and C2 relay")
}
