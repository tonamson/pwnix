package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func confirmStoreNow() time.Time {
	return time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
}

func seedConfirmEngagement(t *testing.T, st *Store, id string, status domain.EngagementStatus, now time.Time) domain.Engagement {
	t.Helper()
	eng := domain.Engagement{
		ID: id, Name: "confirm-" + id, Status: status,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), eng))
	return eng
}

func seedConfirmState(t *testing.T, st *Store, engID string, status domain.CampaignStatus, briefID, planID string, now time.Time) domain.CampaignState {
	t.Helper()
	state := domain.CampaignState{
		EngagementID: engID, State: status, CurrentBriefID: briefID,
		CurrentPlanID: planID, ConvergenceJSON: "{}", WaiverJSON: "{}",
		UpdatedAt: now,
	}
	require.NoError(t, st.CreateCampaignState(context.Background(), state))
	return state
}

func confirmStoreBrief(engID, id string, version int, status domain.CampaignBriefStatus, now time.Time) domain.CampaignBrief {
	approvedBy, approvedAt := "", time.Time{}
	if status == domain.CampaignBriefApproved {
		approvedBy = "operator"
		approvedAt = now.Add(time.Minute)
	}
	return domain.CampaignBrief{
		ID: id, EngagementID: engID, Version: version, Status: status,
		BriefJSON:          `{"constraints":{},"impact_goals":["account_takeover_admin"],"lab_spec":{},"name":"xenforo","objective":"prove maximum impact","scope":[{"note":"owner confirmed testing rights","ports":"","type":"url","value":"http://172.33.10.20:8080"}],"targets":[{"kind":"url","notes":"","ports":"","value":"http://172.33.10.20:8080"}]}`,
		ScopeJSON:          `[{"note":"owner confirmed testing rights","ports":"","type":"url","value":"http://172.33.10.20:8080"}]`,
		ImpactGoalsJSON:    `["account_takeover_admin"]`,
		TargetSnapshotHash: campaignTestHashB, ContentHash: campaignTestHashA,
		CreatedBy: "supervisor", ApprovedBy: approvedBy, ApprovedAt: approvedAt,
		CreatedAt: now,
	}
}

func confirmStorePlan(engID, briefID, id string, iteration int, kind domain.CampaignPlanKind, status domain.CampaignPlanStatus, runID, planJSON string, now time.Time) domain.CampaignPlan {
	approvedBy, approvedAt := "", time.Time{}
	if status == domain.CampaignPlanApproved {
		approvedBy = "operator"
		approvedAt = now.Add(time.Minute)
	}
	reason := `{}`
	if kind == domain.CampaignPlanUpdate {
		reason = `{"add_nodes":[{"title":"Verify","agent_role":"analyst"}],"cancel_node_ids":["n-pending"]}`
		planJSON = `{"add_nodes":[{"title":"Verify","agent_role":"analyst"}],"cancel_node_ids":["n-pending"]}`
	} else if planJSON == "" {
		planJSON = `{"steps":["recon"]}`
	}
	return domain.CampaignPlan{
		ID: id, EngagementID: engID, BriefID: briefID, Iteration: iteration,
		RunID: runID, Kind: kind, Status: status, PlanJSON: planJSON,
		ReasonJSON: reason, ContentHash: campaignTestHashA,
		ApprovedBy: approvedBy, ApprovedAt: approvedAt, CreatedAt: now,
	}
}

func seedConfirmRunNodes(t *testing.T, st *Store, engID, runID string, now time.Time, nodes ...domain.Node) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "campaign run",
		Origin: domain.OriginSupervisor, Status: domain.RunQueued, CreatedAt: now,
	}))
	for _, node := range nodes {
		node.RunID = runID
		if node.Type == "" {
			node.Type = domain.NodeAgent
		}
		if node.CreatedAt.IsZero() {
			node.CreatedAt = now
		}
		if node.UpdatedAt.IsZero() {
			node.UpdatedAt = now
		}
		if node.InputJSON == "" {
			node.InputJSON = "{}"
		}
		if node.OutputJSON == "" {
			node.OutputJSON = "{}"
		}
		require.NoError(t, st.CreateNode(ctx, node))
	}
}

func confirmStoreEvents(t *testing.T, st *Store) []domain.Event {
	t.Helper()
	evs, err := st.ListEvents(context.Background(), nil, 0, 10000)
	require.NoError(t, err)
	return evs
}

func confirmStoreEventCount(evs []domain.Event, kind string) int {
	n := 0
	for _, ev := range evs {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

func TestCampaignConfirmBriefTransactionalAuthScopeEvents(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := confirmStoreNow()
	eng := seedConfirmEngagement(t, st, "eng-confirm-brief", domain.EngagementDraft, now)
	seedConfirmState(t, st, eng.ID, domain.CampaignDraft, "", "", now)
	brief := confirmStoreBrief(eng.ID, "brief-confirm-1", 1, domain.CampaignBriefProposed, now)
	require.NoError(t, st.CreateCampaignBrief(ctx, brief))
	proposal := domain.CampaignScopeProposal{
		ID: "scope-prop-1", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"extra.example.com","ports":"","note":"owner approved"}],"remove_rule_ids":[]}`,
		AttestationText: "I confirm the owner authorized the extra target", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, proposal))

	seq := 0
	newID := func() string {
		seq++
		return "rule-confirm-" + string(rune('a'+seq-1))
	}
	confirmAt := now.Add(5 * time.Minute)
	verified := 0
	got, err := st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
		EngagementID: eng.ID, Version: 1,
		ConfirmationText:   "I confirm I am authorized to test these targets",
		TargetSnapshotHash: brief.TargetSnapshotHash,
		ScopeProposalIDs:   []string{proposal.ID},
		Now:                confirmAt, NewID: newID,
		VerifyStored: func(b domain.CampaignBrief) error {
			verified++
			require.Equal(t, brief.ID, b.ID)
			return nil
		},
	})
	require.NoError(t, err)
	require.Equal(t, 1, verified)
	require.Equal(t, domain.CampaignBriefApproved, got.Status)
	require.Equal(t, "operator", got.ApprovedBy)
	require.True(t, got.ApprovedAt.Equal(confirmAt))
	require.Equal(t, "I confirm I am authorized to test these targets", got.ConfirmationText)

	engagement, err := st.GetEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, engagement.Status)
	require.Equal(t, "campaign:"+eng.ID, engagement.ContractRef)
	require.Equal(t, "operator", engagement.AuthorizedBy)
	require.True(t, engagement.ValidFrom.Equal(confirmAt))
	require.True(t, engagement.ValidTo.IsZero())
	require.True(t, engagement.Authorized(confirmAt))

	rules, err := st.ListScopeRules(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, rules, 2)
	byValue := map[string]domain.ScopeRule{}
	for _, rule := range rules {
		byValue[rule.Value] = rule
		require.True(t, strings.HasPrefix(rule.ID, "rule-confirm-"))
	}
	require.Equal(t, domain.ScopeDomain, byValue["extra.example.com"].Type)
	require.Equal(t, domain.ScopeURL, byValue["http://172.33.10.20:8080"].Type)

	approvedProposal, err := st.GetCampaignScopeProposal(ctx, proposal.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ScopeProposalApproved, approvedProposal.Status)
	require.Equal(t, "operator", approvedProposal.ApprovedBy)
	require.True(t, approvedProposal.ApprovedAt.Equal(confirmAt))

	state, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanned, state.State)
	require.Equal(t, brief.ID, state.CurrentBriefID)
	require.True(t, state.UpdatedAt.Equal(confirmAt))

	evs := confirmStoreEvents(t, st)
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_brief_approved"))
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_scope_approved"))
	require.Equal(t, 2, confirmStoreEventCount(evs, "campaign_scope_rule_added"))
	for _, ev := range evs {
		require.Equal(t, domain.EventActorOperator, ev.ActorType)
		require.Equal(t, "operator", ev.ActorID)
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	// Replay is rejected with no extra rule, event, or state mutation.
	eventsBefore := len(confirmStoreEvents(t, st))
	rulesBefore, _ := st.ListScopeRules(ctx, eng.ID)
	_, err = st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
		EngagementID: eng.ID, Version: 1,
		ConfirmationText:   "replay confirmation",
		TargetSnapshotHash: brief.TargetSnapshotHash,
		Now:                confirmAt.Add(time.Minute), NewID: newID,
	})
	require.ErrorIs(t, err, ErrConflict)
	rulesAfter, _ := st.ListScopeRules(ctx, eng.ID)
	require.Len(t, rulesAfter, len(rulesBefore))
	require.Equal(t, eventsBefore, len(confirmStoreEvents(t, st)))
	gotAfter, _ := st.GetCampaignBrief(ctx, brief.ID)
	require.Equal(t, "I confirm I am authorized to test these targets", gotAfter.ConfirmationText)

	// Wrong snapshot hash conflicts without side effects.
	_, err = st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
		EngagementID: eng.ID, Version: 1, ConfirmationText: "wrong hash",
		TargetSnapshotHash: campaignTestHashA, Now: confirmAt, NewID: newID,
	})
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
		EngagementID: eng.ID, Version: 1, ConfirmationText: "   ",
		TargetSnapshotHash: brief.TargetSnapshotHash, Now: confirmAt, NewID: newID,
	})
	require.Error(t, err)
}

func TestCampaignConfirmBriefVersionStaleOwnershipRollbackAndValidTo(t *testing.T) {
	ctx := context.Background()
	now := confirmStoreNow()
	confirmAt := now.Add(5 * time.Minute)

	t.Run("older version superseded on latest confirm and stale rejected", func(t *testing.T) {
		st := newTestStore(t)
		eng := seedConfirmEngagement(t, st, "eng-version", domain.EngagementDraft, now)
		seedConfirmState(t, st, eng.ID, domain.CampaignDraft, "", "", now)
		b1 := confirmStoreBrief(eng.ID, "brief-v1", 1, domain.CampaignBriefProposed, now)
		b2 := confirmStoreBrief(eng.ID, "brief-v2", 2, domain.CampaignBriefProposed, now.Add(time.Minute))
		require.NoError(t, st.CreateCampaignBrief(ctx, b1))
		require.NoError(t, st.CreateCampaignBrief(ctx, b2))
		_, err := st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
			EngagementID: eng.ID, Version: 1, ConfirmationText: "confirm old",
			TargetSnapshotHash: b1.TargetSnapshotHash, Now: confirmAt,
		})
		require.ErrorIs(t, err, ErrConflict)
		_, err = st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
			EngagementID: eng.ID, Version: 2, ConfirmationText: "confirm latest",
			TargetSnapshotHash: b2.TargetSnapshotHash, Now: confirmAt,
		})
		require.NoError(t, err)
		old, _ := st.GetCampaignBrief(ctx, b1.ID)
		require.Equal(t, domain.CampaignBriefSuperseded, old.Status)
	})

	t.Run("foreign scope proposal conflicts atomically and rollback on verifier error", func(t *testing.T) {
		st := newTestStore(t)
		eng := seedConfirmEngagement(t, st, "eng-own", domain.EngagementDraft, now)
		seedConfirmState(t, st, eng.ID, domain.CampaignDraft, "", "", now)
		other := seedConfirmEngagement(t, st, "eng-other", domain.EngagementDraft, now)
		seedConfirmState(t, st, other.ID, domain.CampaignDraft, "", "", now)
		brief := confirmStoreBrief(eng.ID, "brief-own", 1, domain.CampaignBriefProposed, now)
		require.NoError(t, st.CreateCampaignBrief(ctx, brief))
		foreign := domain.CampaignScopeProposal{
			ID: "prop-foreign", EngagementID: other.ID, Status: domain.ScopeProposalProposed,
			DeltaJSON:       `{"add":[{"type":"domain","value":"foreign.example.com","ports":"","note":""}],"remove_rule_ids":[]}`,
			AttestationText: "foreign owner attestation", CreatedAt: now,
		}
		require.NoError(t, st.CreateCampaignScopeProposal(ctx, foreign))

		_, err := st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
			EngagementID: eng.ID, Version: 1, ConfirmationText: "confirm with foreign proposal",
			TargetSnapshotHash: brief.TargetSnapshotHash,
			ScopeProposalIDs:   []string{foreign.ID}, Now: confirmAt,
		})
		require.ErrorIs(t, err, ErrConflict)
		state, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, state.State)
		e, _ := st.GetEngagement(ctx, eng.ID)
		require.Equal(t, domain.EngagementDraft, e.Status)
		rules, _ := st.ListScopeRules(ctx, eng.ID)
		require.Empty(t, rules)
		require.Empty(t, confirmStoreEvents(t, st))
		prop, _ := st.GetCampaignScopeProposal(ctx, foreign.ID)
		require.Equal(t, domain.ScopeProposalProposed, prop.Status)

		_, err = st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
			EngagementID: eng.ID, Version: 1, ConfirmationText: "confirm verifier error",
			TargetSnapshotHash: brief.TargetSnapshotHash, Now: confirmAt,
			VerifyStored: func(domain.CampaignBrief) error { return errors.New("stored hash mismatch") },
		})
		require.Error(t, err)
		state, _ = st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, state.State)
		rules, _ = st.ListScopeRules(ctx, eng.ID)
		require.Empty(t, rules)
		require.Empty(t, confirmStoreEvents(t, st))
		gotBrief, _ := st.GetCampaignBrief(ctx, brief.ID)
		require.Equal(t, domain.CampaignBriefProposed, gotBrief.Status)
	})

	t.Run("optional valid_to from constraints and invalid dates", func(t *testing.T) {
		st := newTestStore(t)
		eng := seedConfirmEngagement(t, st, "eng-validto", domain.EngagementDraft, now)
		seedConfirmState(t, st, eng.ID, domain.CampaignDraft, "", "", now)
		brief := confirmStoreBrief(eng.ID, "brief-validto", 1, domain.CampaignBriefProposed, now)
		brief.BriefJSON = strings.Replace(brief.BriefJSON, `"constraints":{}`, `"constraints":{"valid_to":"2027-01-01T00:00:00Z"}`, 1)
		require.NoError(t, st.CreateCampaignBrief(ctx, brief))
		_, err := st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
			EngagementID: eng.ID, Version: 1, ConfirmationText: "confirm valid to",
			TargetSnapshotHash: brief.TargetSnapshotHash, Now: confirmAt,
		})
		require.NoError(t, err)
		e, _ := st.GetEngagement(ctx, eng.ID)
		require.True(t, e.ValidTo.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)))

		// Expired valid_to rejected.
		eng2 := seedConfirmEngagement(t, st, "eng-expired", domain.EngagementDraft, now)
		seedConfirmState(t, st, eng2.ID, domain.CampaignDraft, "", "", now)
		expired := confirmStoreBrief(eng2.ID, "brief-expired", 1, domain.CampaignBriefProposed, now)
		expired.BriefJSON = strings.Replace(expired.BriefJSON, `"constraints":{}`, `"constraints":{"valid_to":"2020-01-01T00:00:00Z"}`, 1)
		require.NoError(t, st.CreateCampaignBrief(ctx, expired))
		_, err = st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
			EngagementID: eng2.ID, Version: 1, ConfirmationText: "confirm expired",
			TargetSnapshotHash: expired.TargetSnapshotHash, Now: confirmAt,
		})
		require.Error(t, err)
		state2, _ := st.GetCampaignState(ctx, eng2.ID)
		require.Equal(t, domain.CampaignDraft, state2.State)

		// Malformed valid_to fails closed.
		eng3 := seedConfirmEngagement(t, st, "eng-baddate", domain.EngagementDraft, now)
		seedConfirmState(t, st, eng3.ID, domain.CampaignDraft, "", "", now)
		bad := confirmStoreBrief(eng3.ID, "brief-baddate", 1, domain.CampaignBriefProposed, now)
		bad.BriefJSON = strings.Replace(bad.BriefJSON, `"constraints":{}`, `"constraints":{"valid_to":"not-a-date"}`, 1)
		require.NoError(t, st.CreateCampaignBrief(ctx, bad))
		_, err = st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
			EngagementID: eng3.ID, Version: 1, ConfirmationText: "confirm bad date",
			TargetSnapshotHash: bad.TargetSnapshotHash, Now: confirmAt,
		})
		require.Error(t, err)
	})
}

func TestCampaignConfirmScopeProposalTransactional(t *testing.T) {
	ctx := context.Background()
	now := confirmStoreNow()
	st := newTestStore(t)
	eng := seedConfirmEngagement(t, st, "eng-scope-confirm", domain.EngagementActive, now)
	seedConfirmState(t, st, eng.ID, domain.CampaignIterating, "", "", now)
	keep := domain.ScopeRule{ID: "rule-keep", EngagementID: eng.ID, Type: domain.ScopeDomain, Value: "keep.example.com", CreatedAt: now}
	remove := domain.ScopeRule{ID: "rule-remove", EngagementID: eng.ID, Type: domain.ScopeDomain, Value: "remove.example.com", CreatedAt: now}
	require.NoError(t, st.AddScopeRule(ctx, keep))
	require.NoError(t, st.AddScopeRule(ctx, remove))
	proposal := domain.CampaignScopeProposal{
		ID: "scope-confirm-1", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"new.example.com","ports":"","note":"owner approved"}],"remove_rule_ids":["rule-remove"]}`,
		AttestationText: "I confirm the owner authorized adding new and removing old", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, proposal))

	confirmedAt := now.Add(3 * time.Minute)
	require.NoError(t, st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
		EngagementID: eng.ID, ProposalID: proposal.ID, Attestation: proposal.AttestationText,
		Now: confirmedAt, NewID: func() string { return "rule-new-added" },
	}))
	// Missing, blank and mismatched operator attestation fail closed without side effects.
	for name, att := range map[string]string{"missing": "", "blank": "   ", "wrong": "different attestation"} {
		t.Run("attestation "+name, func(t *testing.T) {
			mut := domain.CampaignScopeProposal{
				ID: "scope-att-" + name, EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
				DeltaJSON:       `{"add":[{"type":"domain","value":"att-` + name + `.example.com","ports":"","note":""}],"remove_rule_ids":[]}`,
				AttestationText: "operator must type this exact attestation", CreatedAt: now,
			}
			require.NoError(t, st.CreateCampaignScopeProposal(ctx, mut))
			err := st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
				EngagementID: eng.ID, ProposalID: mut.ID, Attestation: att, Now: confirmedAt,
				NewID: func() string { return "att-rule-" + name },
			})
			require.ErrorIs(t, err, ErrConflict)
			got, gerr := st.GetCampaignScopeProposal(ctx, mut.ID)
			require.NoError(t, gerr)
			require.Equal(t, domain.ScopeProposalProposed, got.Status)
		})
	}
	rules, err := st.ListScopeRules(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, rules, 2)
	values := []string{rules[0].Value, rules[1].Value}
	require.ElementsMatch(t, []string{"keep.example.com", "new.example.com"}, values)
	byValue := map[string]domain.ScopeRule{}
	for _, rule := range rules {
		byValue[rule.Value] = rule
	}
	require.Equal(t, "rule-new-added", byValue["new.example.com"].ID)

	got, err := st.GetCampaignScopeProposal(ctx, proposal.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ScopeProposalApproved, got.Status)
	require.Equal(t, "operator", got.ApprovedBy)
	require.True(t, got.ApprovedAt.Equal(confirmedAt))

	evs := confirmStoreEvents(t, st)
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_scope_approved"))
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_scope_rule_added"))
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_scope_rule_removed"))
	for _, ev := range evs {
		require.Equal(t, domain.EventActorOperator, ev.ActorType)
		require.Equal(t, "operator", ev.ActorID)
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	// Replay fails closed with no side effects.
	eventsBefore := len(confirmStoreEvents(t, st))
	rulesBefore, _ := st.ListScopeRules(ctx, eng.ID)
	err = st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
		EngagementID: eng.ID, ProposalID: proposal.ID, Attestation: proposal.AttestationText,
		Now: confirmedAt.Add(time.Minute),
	})
	require.ErrorIs(t, err, ErrConflict)
	rulesAfter, _ := st.ListScopeRules(ctx, eng.ID)
	require.Len(t, rulesAfter, len(rulesBefore))
	require.Equal(t, eventsBefore, len(confirmStoreEvents(t, st)))

	// Foreign engagement ownership conflicts.
	other := seedConfirmEngagement(t, st, "eng-scope-other", domain.EngagementActive, now)
	seedConfirmState(t, st, other.ID, domain.CampaignIterating, "", "", now)
	foreign := domain.CampaignScopeProposal{
		ID: "scope-foreign", EngagementID: other.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"foreign2.example.com","ports":"","note":""}],"remove_rule_ids":[]}`,
		AttestationText: "foreign attestation", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, foreign))
	beforeEvents := len(confirmStoreEvents(t, st))
	err = st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
		EngagementID: eng.ID, ProposalID: foreign.ID, Attestation: foreign.AttestationText, Now: confirmedAt,
	})
	require.ErrorIs(t, err, ErrConflict)
	require.Equal(t, beforeEvents, len(confirmStoreEvents(t, st)))
	foreignGot, _ := st.GetCampaignScopeProposal(ctx, foreign.ID)
	require.Equal(t, domain.ScopeProposalProposed, foreignGot.Status)

	// Invalid delta (missing rule) rolls back all changes and events.
	bad := domain.CampaignScopeProposal{
		ID: "scope-bad", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"partial.example.com","ports":"","note":""}],"remove_rule_ids":["missing-rule"]}`,
		AttestationText: "owner attestation", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, bad))
	rulesBefore, _ = st.ListScopeRules(ctx, eng.ID)
	eventsBefore = len(confirmStoreEvents(t, st))
	err = st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
		EngagementID: eng.ID, ProposalID: bad.ID, Attestation: bad.AttestationText, Now: confirmedAt,
		NewID: func() string { return "should-not-exist" },
	})
	require.Error(t, err)
	rulesAfter, _ = st.ListScopeRules(ctx, eng.ID)
	require.Len(t, rulesAfter, len(rulesBefore))
	require.Equal(t, eventsBefore, len(confirmStoreEvents(t, st)))
	badGot, _ := st.GetCampaignScopeProposal(ctx, bad.ID)
	require.Equal(t, domain.ScopeProposalProposed, badGot.Status)

	// Verify callback error rolls back and empty attestation is rejected.
	verify := domain.CampaignScopeProposal{
		ID: "scope-verify", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"verify.example.com","ports":"","note":""}],"remove_rule_ids":[]}`,
		AttestationText: "owner attestation", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, verify))
	err = st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
		EngagementID: eng.ID, ProposalID: verify.ID, Attestation: verify.AttestationText, Now: confirmedAt,
		VerifyStored: func(domain.CampaignScopeProposal) error { return errors.New("delta hash mismatch") },
	})
	require.Error(t, err)
	verifyGot, _ := st.GetCampaignScopeProposal(ctx, verify.ID)
	require.Equal(t, domain.ScopeProposalProposed, verifyGot.Status)

	noAttestation := domain.CampaignScopeProposal{
		ID: "scope-no-attestation", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"noattest.example.com","ports":"","note":""}],"remove_rule_ids":[]}`,
		AttestationText: "", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, noAttestation))
	err = st.ConfirmCampaignScopeProposal(ctx, CampaignScopeConfirmInput{
		EngagementID: eng.ID, ProposalID: noAttestation.ID, Attestation: "", Now: confirmedAt,
	})
	require.Error(t, err)
	noAttestGot, _ := st.GetCampaignScopeProposal(ctx, noAttestation.ID)
	require.Equal(t, domain.ScopeProposalProposed, noAttestGot.Status)
}

func TestCampaignConfirmPlanTransactionalAndExecuteRollback(t *testing.T) {
	ctx := context.Background()
	now := confirmStoreNow()
	confirmAt := now.Add(5 * time.Minute)

	setupApprovedBrief := func(t *testing.T, st *Store, engID string, stateStatus domain.CampaignStatus, stateBriefID, statePlanID string) domain.CampaignBrief {
		t.Helper()
		brief := confirmStoreBrief(engID, engID+"-brief-approved", 1, domain.CampaignBriefApproved, now)
		require.NoError(t, st.CreateCampaignBrief(ctx, brief))
		seedConfirmState(t, st, engID, stateStatus, stateBriefIDOr(brief.ID, stateBriefID), statePlanID, now)
		return brief
	}

	type execStub struct {
		calls int
		plans []domain.CampaignPlan
		runID string
		err   error
	}
	newExec := func(runID string) (*execStub, func(domain.CampaignPlan) (string, error)) {
		stub := &execStub{runID: runID}
		return stub, func(plan domain.CampaignPlan) (string, error) {
			stub.calls++
			stub.plans = append(stub.plans, plan)
			if stub.err != nil {
				return "", stub.err
			}
			if plan.Kind == domain.CampaignPlanUpdate {
				return "", nil
			}
			return stub.runID, nil
		}
	}

	t.Run("initial confirm approves enqueues once and rejects replay", func(t *testing.T) {
		st := newTestStore(t)
		eng := seedConfirmEngagement(t, st, "eng-plan-initial", domain.EngagementActive, now)
		brief := setupApprovedBrief(t, st, eng.ID, domain.CampaignPlanned, "", "")
		plan := confirmStorePlan(eng.ID, brief.ID, "plan-initial-1", 1, domain.CampaignPlanInitial, domain.CampaignPlanProposed, "", `{"steps":["recon"]}`, now)
		require.NoError(t, st.CreateCampaignPlan(ctx, plan))
		stub, execute := newExec("run-1")

		_, err := st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: plan.ID, ContentHash: plan.ContentHash,
			Now: confirmAt, Execute: execute,
			VerifyStored: func(p domain.CampaignPlan) error {
				require.Equal(t, plan.ID, p.ID)
				return nil
			},
		})
		require.NoError(t, err)
		require.Equal(t, 1, stub.calls)
		require.Equal(t, plan.ID, stub.plans[0].ID)
		require.Equal(t, domain.CampaignPlanApproved, stub.plans[0].Status)
		require.Equal(t, "operator", stub.plans[0].ApprovedBy)
		require.Empty(t, stub.plans[0].RunID)

		got, err := st.GetCampaignPlan(ctx, plan.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignPlanApproved, got.Status)
		require.Equal(t, "operator", got.ApprovedBy)
		require.True(t, got.ApprovedAt.Equal(confirmAt))
		require.Equal(t, "run-1", got.RunID)
		state, err := st.GetCampaignState(ctx, eng.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignIterating, state.State)
		require.Equal(t, plan.ID, state.CurrentPlanID)
		require.Equal(t, brief.ID, state.CurrentBriefID)
		require.True(t, state.UpdatedAt.Equal(confirmAt))

		evs := confirmStoreEvents(t, st)
		require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_plan_approved"))
		require.Equal(t, domain.EventActorOperator, evs[0].ActorType)
		require.Equal(t, "operator", evs[0].ActorID)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(evs[0].PayloadJSON), &payload))
		require.Equal(t, plan.ID, payload["plan_id"])
		require.Equal(t, "run-1", payload["run_id"])
		require.NoError(t, st.VerifyEventChain(ctx))

		// Replay conflicts with no second executor invocation.
		eventsBefore := len(confirmStoreEvents(t, st))
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: plan.ID, ContentHash: plan.ContentHash,
			Now: confirmAt.Add(time.Minute), Execute: execute,
		})
		require.ErrorIs(t, err, ErrConflict)
		require.Equal(t, 1, stub.calls)
		require.Equal(t, eventsBefore, len(confirmStoreEvents(t, st)))

		// Wrong content hash conflicts without invoking executor.
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: plan.ID, ContentHash: campaignTestHashB,
			Now: confirmAt, Execute: execute,
		})
		require.ErrorIs(t, err, ErrConflict)
		require.Equal(t, 1, stub.calls)
	})

	t.Run("executor and verifier failures roll back all state changes", func(t *testing.T) {
		st := newTestStore(t)
		eng := seedConfirmEngagement(t, st, "eng-plan-rollback", domain.EngagementActive, now)
		brief := setupApprovedBrief(t, st, eng.ID, domain.CampaignPlanned, "", "")
		plan := confirmStorePlan(eng.ID, brief.ID, "plan-rollback-1", 1, domain.CampaignPlanInitial, domain.CampaignPlanProposed, "", `{"steps":["recon"]}`, now)
		require.NoError(t, st.CreateCampaignPlan(ctx, plan))
		stub, execute := newExec("run-1")
		stub.err = errors.New("queue unavailable")

		_, err := st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: plan.ID, ContentHash: plan.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.Error(t, err)
		require.Equal(t, 1, stub.calls)
		require.Empty(t, confirmStoreEvents(t, st))
		got, _ := st.GetCampaignPlan(ctx, plan.ID)
		require.Equal(t, domain.CampaignPlanProposed, got.Status)
		require.Empty(t, got.RunID)
		state, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignPlanned, state.State)
		require.Empty(t, state.CurrentPlanID)

		// VerifyStored failure never invokes executor and leaves no side effect.
		stub.err = nil
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: plan.ID, ContentHash: plan.ContentHash,
			Now: confirmAt, Execute: execute,
			VerifyStored: func(domain.CampaignPlan) error { return errors.New("stored content hash mismatch") },
		})
		require.Error(t, err)
		require.Equal(t, 1, stub.calls)
		require.Empty(t, confirmStoreEvents(t, st))

		// Once failures clear, the same plan can be confirmed.
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: plan.ID, ContentHash: plan.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.NoError(t, err)
		require.Equal(t, 2, stub.calls)
		got, _ = st.GetCampaignPlan(ctx, plan.ID)
		require.Equal(t, domain.CampaignPlanApproved, got.Status)
		require.Equal(t, "run-1", got.RunID)
	})

	t.Run("requires approved brief active engagement and plan ownership", func(t *testing.T) {
		st := newTestStore(t)
		eng := seedConfirmEngagement(t, st, "eng-plan-gates", domain.EngagementDraft, now)
		proposedBrief := confirmStoreBrief(eng.ID, "brief-gates-proposed", 1, domain.CampaignBriefProposed, now)
		require.NoError(t, st.CreateCampaignBrief(ctx, proposedBrief))
		seedConfirmState(t, st, eng.ID, domain.CampaignDraft, "", "", now)
		plan := confirmStorePlan(eng.ID, proposedBrief.ID, "plan-gates-1", 1, domain.CampaignPlanInitial, domain.CampaignPlanProposed, "", `{"steps":["recon"]}`, now)
		require.NoError(t, st.CreateCampaignPlan(ctx, plan))
		stub, execute := newExec("run-1")
		_, err := st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: plan.ID, ContentHash: plan.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.ErrorIs(t, err, ErrConflict)
		require.Equal(t, 0, stub.calls)
		state, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, state.State)

		other := seedConfirmEngagement(t, st, "eng-plan-other", domain.EngagementActive, now)
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: other.ID, PlanID: plan.ID, ContentHash: plan.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.Error(t, err)
		require.Equal(t, 0, stub.calls)
	})

	t.Run("update applies to active run pending-only and supersedes old plan", func(t *testing.T) {
		st := newTestStore(t)
		eng := seedConfirmEngagement(t, st, "eng-plan-update", domain.EngagementActive, now)
		brief := setupApprovedBrief(t, st, eng.ID, domain.CampaignIterating, "", "plan-initial-existing")
		initial := confirmStorePlan(eng.ID, brief.ID, "plan-initial-existing", 1, domain.CampaignPlanInitial, domain.CampaignPlanApproved, "run-1", `{"steps":["recon"]}`, now)
		require.NoError(t, st.CreateCampaignPlan(ctx, initial))
		seedConfirmRunNodes(t, st, eng.ID, "run-1", now,
			domain.Node{ID: "n-pending", AgentRole: "analyst", Status: domain.NodePending, Title: "Pending"},
			domain.Node{ID: "n-done", AgentRole: "analyst", Status: domain.NodeDone, Title: "Done"},
		)
		update := confirmStorePlan(eng.ID, brief.ID, "plan-update-1", 2, domain.CampaignPlanUpdate, domain.CampaignPlanProposed, "run-1", "", now)
		require.NoError(t, st.CreateCampaignPlan(ctx, update))
		stub, execute := newExec("")

		_, err := st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: update.ID, ContentHash: update.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.NoError(t, err)
		require.Equal(t, 1, stub.calls)
		require.Equal(t, domain.CampaignPlanUpdate, stub.plans[0].Kind)
		require.Equal(t, "run-1", stub.plans[0].RunID)
		got, _ := st.GetCampaignPlan(ctx, update.ID)
		require.Equal(t, domain.CampaignPlanApproved, got.Status)
		require.Equal(t, "run-1", got.RunID)
		oldInitial, _ := st.GetCampaignPlan(ctx, initial.ID)
		require.Equal(t, domain.CampaignPlanSuperseded, oldInitial.Status)
		state, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignIterating, state.State)
		require.Equal(t, update.ID, state.CurrentPlanID)
		require.Equal(t, 1, confirmStoreEventCount(confirmStoreEvents(t, st), "campaign_plan_approved"))

		// Replay conflict.
		eventsBefore := len(confirmStoreEvents(t, st))
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: update.ID, ContentHash: update.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.ErrorIs(t, err, ErrConflict)
		require.Equal(t, 1, stub.calls)
		require.Equal(t, eventsBefore, len(confirmStoreEvents(t, st)))

		// Pending-only validation rejects cancelling a completed node at confirm.
		bad := confirmStorePlan(eng.ID, brief.ID, "plan-update-bad", 3, domain.CampaignPlanUpdate, domain.CampaignPlanProposed, "run-1", "", now)
		bad.PlanJSON = `{"add_nodes":[],"cancel_node_ids":["n-done"]}`
		require.NoError(t, st.CreateCampaignPlan(ctx, bad))
		eventsBefore = len(confirmStoreEvents(t, st))
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: bad.ID, ContentHash: bad.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.Error(t, err)
		require.Equal(t, 1, stub.calls)
		badGot, _ := st.GetCampaignPlan(ctx, bad.ID)
		require.Equal(t, domain.CampaignPlanProposed, badGot.Status)
		require.Equal(t, eventsBefore, len(confirmStoreEvents(t, st)))

		// Update requires a run_id and state iterating.
		noRun := confirmStorePlan(eng.ID, brief.ID, "plan-update-norun", 4, domain.CampaignPlanUpdate, domain.CampaignPlanProposed, "", "", now)
		require.NoError(t, st.CreateCampaignPlan(ctx, noRun))
		_, err = st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
			EngagementID: eng.ID, PlanID: noRun.ID, ContentHash: noRun.ContentHash,
			Now: confirmAt, Execute: execute,
		})
		require.ErrorIs(t, err, ErrConflict)
		require.Equal(t, 1, stub.calls)
	})

	t.Run("followup allowed from converged and blocked", func(t *testing.T) {
		for _, status := range []domain.CampaignStatus{domain.CampaignConverged, domain.CampaignBlocked} {
			t.Run(string(status), func(t *testing.T) {
				st := newTestStore(t)
				eng := seedConfirmEngagement(t, st, "eng-followup-"+string(status), domain.EngagementActive, now)
				brief := setupApprovedBrief(t, st, eng.ID, status, "", "")
				initial := confirmStorePlan(eng.ID, brief.ID, "plan-followup-initial-"+string(status), 1, domain.CampaignPlanInitial, domain.CampaignPlanApproved, "run-1", `{"steps":["recon"]}`, now)
				require.NoError(t, st.CreateCampaignPlan(ctx, initial))
				followup := confirmStorePlan(eng.ID, brief.ID, "plan-followup-"+string(status), 2, domain.CampaignPlanFollowup, domain.CampaignPlanProposed, "", `{"steps":["next"]}`, now)
				require.NoError(t, st.CreateCampaignPlan(ctx, followup))
				stub, execute := newExec("run-2")
				_, err := st.ConfirmCampaignPlan(ctx, CampaignPlanConfirmInput{
					EngagementID: eng.ID, PlanID: followup.ID, ContentHash: followup.ContentHash,
					Now: confirmAt, Execute: execute,
				})
				require.NoError(t, err)
				require.Equal(t, 1, stub.calls)
				got, _ := st.GetCampaignPlan(ctx, followup.ID)
				require.Equal(t, domain.CampaignPlanApproved, got.Status)
				require.Equal(t, "run-2", got.RunID)
				oldInitial, _ := st.GetCampaignPlan(ctx, initial.ID)
				require.Equal(t, domain.CampaignPlanSuperseded, oldInitial.Status)
				state, _ := st.GetCampaignState(ctx, eng.ID)
				require.Equal(t, domain.CampaignIterating, state.State)
				require.Equal(t, followup.ID, state.CurrentPlanID)
				require.NoError(t, st.VerifyEventChain(ctx))
			})
		}
	})
}

func stateBriefIDOr(briefID, stateBriefID string) string {
	if stateBriefID != "" {
		return stateBriefID
	}
	return briefID
}

func TestCampaignConfirmWaiverTransactional(t *testing.T) {
	ctx := context.Background()
	now := confirmStoreNow()
	st := newTestStore(t)
	eng := seedConfirmEngagement(t, st, "eng-waiver", domain.EngagementActive, now)
	seedConfirmState(t, st, eng.ID, domain.CampaignIterating, "", "", now)

	for _, reason := range []string{"", "too short", "123456789", "  123456789  ", "bad\x00reason with enough length"} {
		require.Error(t, st.WaiveCampaignReport(ctx, eng.ID, reason, now.Add(time.Minute)))
	}
	state, _ := st.GetCampaignState(ctx, eng.ID)
	require.Equal(t, "{}", state.WaiverJSON)
	require.Empty(t, confirmStoreEvents(t, st))

	reason := "partial report accepted with explicit remaining gaps"
	require.NoError(t, st.WaiveCampaignReport(ctx, eng.ID, reason, now.Add(time.Minute)))
	state, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, state.State)
	var waiver map[string]any
	require.NoError(t, json.Unmarshal([]byte(state.WaiverJSON), &waiver))
	require.Equal(t, reason, waiver["reason"])
	require.Equal(t, "operator", waiver["waived_by"])
	require.Equal(t, true, waiver["incomplete"])
	require.NotEmpty(t, waiver["waived_at"])

	evs := confirmStoreEvents(t, st)
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_waiver"))
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_report_waived"))
	for _, ev := range evs {
		require.Equal(t, domain.EventActorOperator, ev.ActorType)
		require.Equal(t, "operator", ev.ActorID)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, reason, payload["reason"])
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	// Replay fails closed and does not overwrite waiver or append events.
	eventsBefore := len(confirmStoreEvents(t, st))
	err = st.WaiveCampaignReport(ctx, eng.ID, "another valid waiver reason", now.Add(2*time.Minute))
	require.ErrorIs(t, err, ErrConflict)
	stateAfter, _ := st.GetCampaignState(ctx, eng.ID)
	require.Equal(t, state.WaiverJSON, stateAfter.WaiverJSON)
	require.Equal(t, eventsBefore, len(confirmStoreEvents(t, st)))

	// Disallowed states fail closed.
	for _, status := range []domain.CampaignStatus{
		domain.CampaignDraft, domain.CampaignPlanned, domain.CampaignReporting,
		domain.CampaignCompleted, domain.CampaignStopped, domain.CampaignPaused,
	} {
		t.Run("reject state "+string(status), func(t *testing.T) {
			st2 := newTestStore(t)
			eng2 := seedConfirmEngagement(t, st2, "eng-waiver-state-"+string(status), domain.EngagementActive, now)
			seedConfirmState(t, st2, eng2.ID, status, "", "", now)
			err := st2.WaiveCampaignReport(ctx, eng2.ID, "valid reason with enough characters", now)
			require.ErrorIs(t, err, ErrConflict)
			state2, _ := st2.GetCampaignState(ctx, eng2.ID)
			require.Equal(t, "{}", state2.WaiverJSON)
			require.Empty(t, confirmStoreEvents(t, st2))
		})
	}
	for _, status := range []domain.CampaignStatus{domain.CampaignBlocked, domain.CampaignConverged} {
		t.Run("allow state "+string(status), func(t *testing.T) {
			st2 := newTestStore(t)
			eng2 := seedConfirmEngagement(t, st2, "eng-waiver-state-"+string(status), domain.EngagementActive, now)
			seedConfirmState(t, st2, eng2.ID, status, "", "", now)
			require.NoError(t, st2.WaiveCampaignReport(ctx, eng2.ID, "valid reason with enough characters", now))
		})
	}
}

func TestCampaignConfirmCreateDraftAndProposals(t *testing.T) {
	ctx := context.Background()
	now := confirmStoreNow()
	st := newTestStore(t)

	eng := domain.Engagement{
		ID: "eng-draft-create", Name: "new campaign", Notes: "operator notes",
		Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now,
	}
	thread := domain.SupervisorThread{
		ID: "thread-1", EngagementID: eng.ID, Title: eng.Name, CreatedAt: now, UpdatedAt: now,
	}
	state := domain.CampaignState{
		EngagementID: eng.ID, State: domain.CampaignDraft, ConvergenceJSON: "{}", WaiverJSON: "{}", UpdatedAt: now,
	}
	require.NoError(t, st.CreateCampaignDraft(ctx, eng, thread, state))
	gotEng, err := st.GetEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementDraft, gotEng.Status)
	gotThread, err := st.GetSupervisorThread(ctx, thread.ID)
	require.NoError(t, err)
	require.Equal(t, eng.ID, gotThread.EngagementID)
	gotState, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignDraft, gotState.State)
	evs := confirmStoreEvents(t, st)
	require.Equal(t, 1, confirmStoreEventCount(evs, "campaign_created"))
	require.Equal(t, domain.EventActorOperator, evs[0].ActorType)
	require.NoError(t, st.VerifyEventChain(ctx))

	brief := confirmStoreBrief(eng.ID, "brief-prop-1", 1, domain.CampaignBriefProposed, now)
	require.NoError(t, st.CreateCampaignBriefProposal(ctx, brief, "supervisor"))
	gotBrief, err := st.GetCampaignBrief(ctx, brief.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignBriefProposed, gotBrief.Status)
	require.Equal(t, 1, confirmStoreEventCount(confirmStoreEvents(t, st), "campaign_brief_proposed"))
	// Duplicate proposal conflicts and appends no event.
	beforeEvents := len(confirmStoreEvents(t, st))
	require.ErrorIs(t, st.CreateCampaignBriefProposal(ctx, brief, "supervisor"), ErrConflict)
	require.Equal(t, beforeEvents, len(confirmStoreEvents(t, st)))

	proposal := domain.CampaignScopeProposal{
		ID: "scope-prop-create-1", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"domain","value":"extra.example.com","ports":"","note":"owner"}],"remove_rule_ids":[]}`,
		AttestationText: "owner authorized extra.example.com", CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignScopeProposalRecord(ctx, proposal))
	require.Equal(t, 1, confirmStoreEventCount(confirmStoreEvents(t, st), "campaign_scope_proposed"))

	plan := confirmStorePlan(eng.ID, brief.ID, "plan-prop-1", 1, domain.CampaignPlanInitial, domain.CampaignPlanProposed, "", `{"steps":["recon"]}`, now)
	require.NoError(t, st.CreateCampaignPlanProposal(ctx, plan, "supervisor"))
	require.Equal(t, 1, confirmStoreEventCount(confirmStoreEvents(t, st), "campaign_plan_proposed"))
	require.NoError(t, st.VerifyEventChain(ctx))
	for _, ev := range confirmStoreEvents(t, st) {
		if ev.Kind == "campaign_brief_proposed" || ev.Kind == "campaign_scope_proposed" || ev.Kind == "campaign_plan_proposed" {
			require.Equal(t, domain.EventActorSupervisor, ev.ActorType)
			require.Equal(t, "supervisor", ev.ActorID)
		}
	}

	// ValidateCampaignPlanUpdateJSON validates shape and pending-only status.
	require.Error(t, ValidateCampaignPlanUpdateJSON(`{"add_nodes":[],"cancel_node_ids":[]}`, nil))
	require.NoError(t, ValidateCampaignPlanUpdateJSON(`{"add_nodes":[{"title":"New","agent_role":"analyst"}],"cancel_node_ids":[]}`, nil))
	for _, role := range []string{"code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier"} {
		require.NoError(t, ValidateCampaignPlanUpdateJSON(`{"add_nodes":[{"title":"Research `+role+`","agent_role":"`+role+`"}],"cancel_node_ids":[]}`, nil), role)
	}
	require.Error(t, ValidateCampaignPlanUpdateJSON(`{"add_nodes":[{"title":"Bad","agent_role":"unknown_role"}],"cancel_node_ids":[]}`, nil))
	nodePending := []domain.Node{{ID: "n-pending", Title: "Pending", Status: domain.NodePending}}
	nodeDone := []domain.Node{{ID: "n-done", Title: "Done", Status: domain.NodeDone}}
	require.NoError(t, ValidateCampaignPlanUpdateJSON(`{"add_nodes":[],"cancel_node_ids":["n-pending"]}`, nodePending))
	require.Error(t, ValidateCampaignPlanUpdateJSON(`{"add_nodes":[],"cancel_node_ids":["n-done"]}`, nodeDone))
	require.Error(t, ValidateCampaignPlanUpdateJSON(`{"modify_nodes":[]}`, nil))
}

func TestCampaignPlanUpdateAcceptsResearchRolesAndRejectsUnknown(t *testing.T) {
	for _, role := range []string{"code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier"} {
		raw := `{"add_nodes":[{"title":"Research ` + role + `","agent_role":"` + role + `"}],"cancel_node_ids":[]}`
		require.NoError(t, ValidateCampaignPlanUpdateJSON(raw, nil), role)
	}
	for _, role := range []string{"unknown_role", "supervisor", "planner", "reporter", "curator", "CODE_ANALYST"} {
		raw := `{"add_nodes":[{"title":"Bad","agent_role":"` + role + `"}],"cancel_node_ids":[]}`
		require.Error(t, ValidateCampaignPlanUpdateJSON(raw, nil), role)
	}
}

// TestConfirmBriefSupersedesPlansBoundToOlderBrief guards the dead end an
// operator hit on a lab project: the Supervisor proposed plans against brief
// v1, then proposed brief v2 and the operator approved it. The plans bound to
// v1 stayed `proposed`, so the workflow card kept offering an Approve button
// that ConfirmCampaignPlan rejects forever ("campaign plan brief <v1> is not
// the latest approved brief <v2>"). Confirming a brief must retire those
// unreachable proposals instead of leaving a confirm button that always 409s.
func TestConfirmBriefSupersedesPlansBoundToOlderBrief(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := confirmStoreNow()
	eng := seedConfirmEngagement(t, st, "eng-stale-plan", domain.EngagementDraft, now)
	seedConfirmState(t, st, eng.ID, domain.CampaignDraft, "", "", now)

	briefV1 := confirmStoreBrief(eng.ID, "brief-stale-1", 1, domain.CampaignBriefProposed, now)
	require.NoError(t, st.CreateCampaignBrief(ctx, briefV1))
	require.NoError(t, st.CreateCampaignPlanProposal(ctx,
		confirmStorePlan(eng.ID, briefV1.ID, "plan-stale-1", 1, domain.CampaignPlanInitial, domain.CampaignPlanProposed, "", `{"steps":["recon"]}`, now),
		"supervisor"))

	briefV2 := confirmStoreBrief(eng.ID, "brief-stale-2", 2, domain.CampaignBriefProposed, now.Add(time.Minute))
	require.NoError(t, st.CreateCampaignBrief(ctx, briefV2))
	require.NoError(t, st.CreateCampaignPlanProposal(ctx,
		confirmStorePlan(eng.ID, briefV2.ID, "plan-fresh-1", 2, domain.CampaignPlanInitial, domain.CampaignPlanProposed, "", `{"steps":["recon","exploit"]}`, now.Add(time.Minute)),
		"supervisor"))

	_, err := st.ConfirmCampaignBrief(ctx, CampaignBriefConfirmInput{
		EngagementID:       eng.ID,
		Version:            2,
		ConfirmationText:   "Confirmed lab test",
		TargetSnapshotHash: campaignTestHashB,
		Now:                now.Add(5 * time.Minute),
		NewID:              func() string { return "rule-stale-1" },
	})
	require.NoError(t, err)

	stale, err := st.GetCampaignPlan(ctx, "plan-stale-1")
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanSuperseded, stale.Status, "plan bound to the superseded brief must be retired")

	fresh, err := st.GetCampaignPlan(ctx, "plan-fresh-1")
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanProposed, fresh.Status, "plan bound to the approved brief must stay confirmable")

	// The campaign's latest plan must be the confirmable one, so the UI does
	// not render an Approve button for a retired proposal.
	latest, err := st.GetLatestCampaignPlan(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, "plan-fresh-1", latest.ID)
}
