package campaign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	campaignTestHashA = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	campaignTestHashB = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var campaignTestNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type fakePlanExecutor struct {
	starts    []domain.CampaignPlan
	updates   []domain.CampaignPlan
	runIDs    []string
	startErr  error
	updateErr error
}

func (f *fakePlanExecutor) StartCampaignPlan(_ context.Context, plan domain.CampaignPlan) (string, error) {
	f.starts = append(f.starts, plan)
	if f.startErr != nil {
		return "", f.startErr
	}
	if len(f.runIDs) > 0 {
		id := f.runIDs[0]
		f.runIDs = f.runIDs[1:]
		return id, nil
	}
	return fmt.Sprintf("run-%d", len(f.starts)), nil
}

func (f *fakePlanExecutor) ApplyCampaignPlanUpdate(_ context.Context, plan domain.CampaignPlan) error {
	f.updates = append(f.updates, plan)
	return f.updateErr
}

func newCampaignService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "campaign.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	svc := NewService(st)
	svc.Now = func() time.Time { return campaignTestNow }
	seq := 0
	svc.NewID = func() string {
		seq++
		return fmt.Sprintf("camp-id-%03d", seq)
	}
	svc.Executor = &fakePlanExecutor{runIDs: []string{"run-1", "run-2", "run-3"}}
	return svc, st
}

func validBriefInput() BriefInput {
	return BriefInput{
		Name:      "xenforo",
		Objective: "prove maximum impact against the approved target",
		Targets: []TargetSpec{{
			Kind:  "url",
			Value: "http://172.33.10.20:8080",
		}},
		ScopeDelta: []ScopeRuleSpec{{
			Type:  string(domain.ScopeURL),
			Value: "http://172.33.10.20:8080",
			Note:  "owner confirmed testing rights",
		}},
		ImpactGoals: []string{"account_takeover_admin", "rce_code_execution"},
	}
}

func campaignTestEvents(t *testing.T, st *store.Store) []domain.Event {
	t.Helper()
	evs, err := st.ListEvents(context.Background(), nil, 0, 10000)
	require.NoError(t, err)
	return evs
}

func campaignTestHasEventKind(evs []domain.Event, kind string) bool {
	for _, ev := range evs {
		if ev.Kind == kind {
			return true
		}
	}
	return false
}

func campaignTestCountEventKind(evs []domain.Event, kind string) int {
	n := 0
	for _, ev := range evs {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

func campaignTestEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func campaignTestEventsByKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	evs := campaignTestEvents(t, st)
	out := []domain.Event{}
	for _, ev := range evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func newPlannedCampaign(t *testing.T, svc *Service, input BriefInput) (domain.Engagement, domain.CampaignBrief) {
	t.Helper()
	ctx := context.Background()
	eng, thread, err := svc.CreateDraft(ctx, "xenforo audit", "operator notes")
	require.NoError(t, err)
	require.NotEmpty(t, thread.ID)
	b, err := svc.ProposeBrief(ctx, eng.ID, input)
	require.NoError(t, err)
	confirmed, err := svc.ConfirmBrief(ctx, eng.ID, b.Version, "I confirm I am authorized to test these targets", b.TargetSnapshotHash, nil)
	require.NoError(t, err)
	return eng, confirmed
}

func startInitialCampaignPlan(t *testing.T, svc *Service, engID, briefID string) domain.CampaignPlan {
	t.Helper()
	ctx := context.Background()
	plan, err := svc.ProposePlan(ctx, engID, PlanInput{
		Kind:        domain.CampaignPlanInitial,
		BriefID:     briefID,
		GoalSummary: "initial campaign plan",
		PlanJSON:    json.RawMessage(`{"steps":["recon","verify"],"objective":"prove impact"}`),
		ReasonJSON:  json.RawMessage(`{"why":"approved brief"}`),
	})
	require.NoError(t, err)
	runID, err := svc.ConfirmPlan(ctx, engID, plan.ID, plan.ContentHash)
	require.NoError(t, err)
	require.Equal(t, "run-1", runID)
	got, err := svc.Store.GetCampaignPlan(ctx, plan.ID)
	require.NoError(t, err)
	return *got
}

func seedCampaignRunAndNodes(t *testing.T, st *store.Store, engID, runID string, nodes ...domain.Node) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "campaign run",
		Origin: domain.OriginSupervisor, Status: domain.RunQueued,
		CreatedAt: campaignTestNow,
	}))
	for _, node := range nodes {
		node.RunID = runID
		if node.Type == "" {
			node.Type = domain.NodeAgent
		}
		if node.Title == "" {
			node.Title = node.ID
		}
		if node.CreatedAt.IsZero() {
			node.CreatedAt = campaignTestNow
		}
		if node.UpdatedAt.IsZero() {
			node.UpdatedAt = campaignTestNow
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

func setCampaignStateForTest(t *testing.T, st *store.Store, engID string, status domain.CampaignStatus) {
	t.Helper()
	ctx := context.Background()
	state, err := st.GetCampaignState(ctx, engID)
	require.NoError(t, err)
	state.State = status
	state.UpdatedAt = campaignTestNow.Add(time.Minute)
	require.NoError(t, st.UpdateCampaignState(ctx, *state))
}

func TestCanonicalCampaignHashDeterministicAndDomainSeparated(t *testing.T) {
	a, err := CanonicalCampaignHash("target_snapshot", map[string]any{"b": 2, "a": 1})
	require.NoError(t, err)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, a)

	reordered, err := CanonicalCampaignHash("target_snapshot", map[string]any{"a": 1, "b": 2})
	require.NoError(t, err)
	require.Equal(t, a, reordered)

	raw, err := CanonicalCampaignHash("target_snapshot", json.RawMessage(`{ "b": 2, "a": 1 }`))
	require.NoError(t, err)
	require.Equal(t, a, raw)

	otherDomain, err := CanonicalCampaignHash("brief", map[string]any{"a": 1, "b": 2})
	require.NoError(t, err)
	require.NotEqual(t, a, otherDomain)

	otherPayload, err := CanonicalCampaignHash("target_snapshot", map[string]any{"a": 1, "b": 3})
	require.NoError(t, err)
	require.NotEqual(t, a, otherPayload)

	// Verify the exact documented preimage domain separator with
	// policy.CanonicalApprovalJSON's canonical encoding.
	sum := sha256.Sum256([]byte("rt-campaign-v1\x00target_snapshot\x00" + `{"a":1,"b":2}`))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), a)

	for _, tc := range []struct {
		name   string
		domain string
		value  any
	}{
		{"empty domain", "", map[string]any{"a": 1}},
		{"blank domain", "   ", map[string]any{"a": 1}},
		{"padded domain", " brief", map[string]any{"a": 1}},
		{"nul domain", "bad\x00name", map[string]any{"a": 1}},
		{"nil payload", "brief", nil},
		{"typed nil map", "brief", map[string]any(nil)},
		{"invalid raw json", "brief", json.RawMessage(`{`)},
		{"unmarshalable", "brief", func() {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CanonicalCampaignHash(tc.domain, tc.value)
			require.Error(t, err)
		})
	}
}

func TestTargetSnapshotHashNormalizesSortsAndValidates(t *testing.T) {
	targetsA := []TargetSpec{
		{Kind: "url", Value: "http://172.33.10.20:8080", Ports: "443,80", Notes: " primary "},
		{Kind: "domain", Value: "Example.COM."},
	}
	rulesA := []ScopeRuleSpec{
		{Type: string(domain.ScopeURL), Value: " http://172.33.10.20:8080 ", Ports: "443,80", Note: " owner "},
		{Type: string(domain.ScopeDomain), Value: "example.com", Note: "scope"},
	}
	hashA, err := TargetSnapshotHash(targetsA, rulesA)
	require.NoError(t, err)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, hashA)

	targetsReordered := []TargetSpec{
		{Kind: "DOMAIN", Value: " example.com "},
		{Kind: "URL", Value: "HTTP://172.33.10.20:8080", Ports: "80,443", Notes: "primary"},
	}
	rulesReordered := []ScopeRuleSpec{
		{Type: "domain", Value: " example.com ", Note: " scope "},
		{Type: "url", Value: "http://172.33.10.20:8080", Ports: "80, 443", Note: "owner"},
	}
	hashB, err := TargetSnapshotHash(targetsReordered, rulesReordered)
	require.NoError(t, err)
	require.Equal(t, hashA, hashB, "order, whitespace, URL case and port ordering normalize")

	hashDifferentTarget, err := TargetSnapshotHash([]TargetSpec{{Kind: "url", Value: "http://172.33.10.21:8080"}, {Kind: "domain", Value: "example.com"}}, rulesA)
	require.NoError(t, err)
	require.NotEqual(t, hashA, hashDifferentTarget)

	hashDifferentRule, err := TargetSnapshotHash(targetsA, []ScopeRuleSpec{
		{Type: string(domain.ScopeURL), Value: "http://172.33.10.20:8080", Ports: "443,80", Note: "owner"},
		{Type: string(domain.ScopeDomain), Value: "other.example.com", Note: "scope"},
	})
	require.NoError(t, err)
	require.NotEqual(t, hashA, hashDifferentRule)

	invalid := []struct {
		name    string
		targets []TargetSpec
		rules   []ScopeRuleSpec
	}{
		{"unknown target kind", []TargetSpec{{Kind: "bogus", Value: "x"}}, nil},
		{"empty target value", []TargetSpec{{Kind: "url", Value: " "}}, nil},
		{"invalid url scheme", []TargetSpec{{Kind: "url", Value: "ftp://example.com"}}, nil},
		{"invalid target ports", []TargetSpec{{Kind: "url", Value: "http://example.com", Ports: "99999"}}, nil},
		{"unknown rule type", nil, []ScopeRuleSpec{{Type: "bogus", Value: "example.com"}}},
		{"invalid rule value", nil, []ScopeRuleSpec{{Type: string(domain.ScopeCIDR), Value: "not-a-cidr"}}},
		{"invalid rule ports", nil, []ScopeRuleSpec{{Type: string(domain.ScopeDomain), Value: "example.com", Ports: "abc"}}},
		{"url rule not url", nil, []ScopeRuleSpec{{Type: string(domain.ScopeURL), Value: "example.com"}}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := TargetSnapshotHash(tc.targets, tc.rules)
			require.Error(t, err)
		})
	}
}

func TestBriefAndPlanContentHashesCanonicalAndSensitive(t *testing.T) {
	briefA, err := BriefContentHash(json.RawMessage(`{ "objective": "x", "name": "y" }`))
	require.NoError(t, err)
	briefB, err := BriefContentHash(json.RawMessage(`{"name":"y","objective":"x"}`))
	require.NoError(t, err)
	require.Equal(t, briefA, briefB)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, briefA)

	briefChanged, err := BriefContentHash(json.RawMessage(`{"name":"y","objective":"z"}`))
	require.NoError(t, err)
	require.NotEqual(t, briefA, briefChanged)

	planA, err := PlanContentHash(json.RawMessage(`{"steps": ["a", "b"]}`))
	require.NoError(t, err)
	planB, err := PlanContentHash(json.RawMessage(`{ "steps" : [ "a", "b" ] }`))
	require.NoError(t, err)
	require.Equal(t, planA, planB)
	planChanged, err := PlanContentHash(json.RawMessage(`{"steps":["a"]}`))
	require.NoError(t, err)
	require.NotEqual(t, planA, planChanged)

	for _, raw := range []string{"", " ", "[]", `"string"`, "{"} {
		_, err := BriefContentHash(json.RawMessage(raw))
		require.Error(t, err, "brief %q", raw)
		_, err = PlanContentHash(json.RawMessage(raw))
		require.Error(t, err, "plan %q", raw)
	}
}

func TestConfirmBriefActivatesEngagementAndWritesInternalAuth(t *testing.T) {
	svc, st := newCampaignService(t)
	ctx := context.Background()
	eng, thread, err := svc.CreateDraft(ctx, "xenforo audit", "operator notes")
	require.NoError(t, err)
	require.Equal(t, domain.EngagementDraft, eng.Status)
	require.NotEmpty(t, thread.ID)
	require.Equal(t, eng.ID, thread.EngagementID)
	stt, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignDraft, stt.State)
	require.True(t, campaignTestHasEventKind(campaignTestEvents(t, st), "campaign_created"))

	b, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
	require.NoError(t, err)
	require.Equal(t, 1, b.Version)
	require.Equal(t, domain.CampaignBriefProposed, b.Status)
	require.Equal(t, "supervisor", b.CreatedBy)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, b.TargetSnapshotHash)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, b.ContentHash)
	require.True(t, campaignTestHasEventKind(campaignTestEvents(t, st), "campaign_brief_proposed"))

	got, err := svc.ConfirmBrief(ctx, eng.ID, b.Version, "I confirm I am authorized to test these targets", b.TargetSnapshotHash, nil)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignBriefApproved, got.Status)
	require.Equal(t, "operator", got.ApprovedBy)
	require.True(t, got.ApprovedAt.Equal(campaignTestNow))
	require.Equal(t, "I confirm I am authorized to test these targets", got.ConfirmationText)

	e2, err := st.GetEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, e2.Status)
	require.Equal(t, "campaign:"+eng.ID, e2.ContractRef)
	require.Equal(t, "operator", e2.AuthorizedBy)
	require.True(t, e2.ValidFrom.Equal(campaignTestNow))
	require.True(t, e2.ValidTo.IsZero())
	require.True(t, e2.Authorized(campaignTestNow))

	rules, err := st.ListScopeRules(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Equal(t, domain.ScopeURL, rules[0].Type)
	require.Equal(t, "http://172.33.10.20:8080", rules[0].Value)
	require.Equal(t, eng.ID, rules[0].EngagementID)

	stt, err = st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanned, stt.State)
	require.Equal(t, b.ID, stt.CurrentBriefID)

	evs := campaignTestEvents(t, st)
	require.True(t, campaignTestHasEventKind(evs, "campaign_brief_approved"))
	require.True(t, campaignTestHasEventKind(evs, "campaign_scope_approved"))
	approved := campaignTestEventsByKind(t, st, "campaign_brief_approved")
	require.Len(t, approved, 1)
	require.Equal(t, domain.EventActorOperator, approved[0].ActorType)
	require.Equal(t, "operator", approved[0].ActorID)
	payload := campaignTestEventPayload(t, approved[0])
	require.Equal(t, eng.ID, payload["engagement_id"])
	require.Equal(t, b.ID, payload["brief_id"])
	require.Equal(t, b.TargetSnapshotHash, payload["target_snapshot_hash"])
	require.Equal(t, "operator", payload["approved_by"])
	require.Equal(t, "campaign:"+eng.ID, payload["contract_ref"])
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestConfirmBriefOptionalValidFromValidToFromConstraints(t *testing.T) {
	svc, st := newCampaignService(t)
	ctx := context.Background()
	eng, _, err := svc.CreateDraft(ctx, "constrained", "")
	require.NoError(t, err)
	in := validBriefInput()
	in.Constraints = json.RawMessage(`{"valid_to":"2027-01-01T00:00:00Z","max_noise":"low"}`)
	b, err := svc.ProposeBrief(ctx, eng.ID, in)
	require.NoError(t, err)
	_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "authorized operator confirmation", b.TargetSnapshotHash, nil)
	require.NoError(t, err)
	e, err := st.GetEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, e.ValidFrom.Equal(campaignTestNow))
	wantTo := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	require.True(t, e.ValidTo.Equal(wantTo))

	// Invalid valid_to syntax fails at proposal time.
	eng2, _, err := svc.CreateDraft(ctx, "bad constraint", "")
	require.NoError(t, err)
	bad := validBriefInput()
	bad.Constraints = json.RawMessage(`{"valid_to":"not-a-time"}`)
	_, err = svc.ProposeBrief(ctx, eng2.ID, bad)
	require.Error(t, err)

	// Expired valid_to fails closed at confirmation.
	eng3, _, err := svc.CreateDraft(ctx, "expired", "")
	require.NoError(t, err)
	expired := validBriefInput()
	expired.Constraints = json.RawMessage(`{"valid_to":"2020-01-01T00:00:00Z"}`)
	b3, err := svc.ProposeBrief(ctx, eng3.ID, expired)
	require.NoError(t, err)
	_, err = svc.ConfirmBrief(ctx, eng3.ID, b3.Version, "authorized operator confirmation", b3.TargetSnapshotHash, nil)
	require.Error(t, err)
	stt3, _ := st.GetCampaignState(ctx, eng3.ID)
	require.Equal(t, domain.CampaignDraft, stt3.State)
}

func TestConfirmBriefRejectsTamperReplayAndScopeNotApproved(t *testing.T) {
	ctx := context.Background()

	t.Run("wrong target snapshot hash and empty confirmation have no side effects", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, _, err := svc.CreateDraft(ctx, "eng", "")
		require.NoError(t, err)
		b, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
		require.NoError(t, err)
		beforeEvents := len(campaignTestEvents(t, st))

		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "confirm", "sha256:"+strings.Repeat("0", 64), nil)
		require.ErrorIs(t, err, store.ErrConflict)
		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "   ", b.TargetSnapshotHash, nil)
		require.Error(t, err)
		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version+1, "confirm", b.TargetSnapshotHash, nil)
		require.Error(t, err)
		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "confirm", b.TargetSnapshotHash, []string{"missing-proposal"})
		require.Error(t, err)

		got, err := st.GetCampaignBrief(ctx, b.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignBriefProposed, got.Status)
		e, _ := st.GetEngagement(ctx, eng.ID)
		require.Equal(t, domain.EngagementDraft, e.Status)
		rules, _ := st.ListScopeRules(ctx, eng.ID)
		require.Empty(t, rules)
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, stt.State)
		require.Equal(t, beforeEvents, len(campaignTestEvents(t, st)))
	})

	t.Run("replay fails closed", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, _, err := svc.CreateDraft(ctx, "eng", "")
		require.NoError(t, err)
		b, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
		require.NoError(t, err)
		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "confirm", b.TargetSnapshotHash, nil)
		require.NoError(t, err)
		eventsAfter := len(campaignTestEvents(t, st))
		rulesAfter, _ := st.ListScopeRules(ctx, eng.ID)

		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "confirm", b.TargetSnapshotHash, nil)
		require.ErrorIs(t, err, store.ErrConflict)
		require.Equal(t, eventsAfter, len(campaignTestEvents(t, st)))
		rulesNow, _ := st.ListScopeRules(ctx, eng.ID)
		require.Len(t, rulesNow, len(rulesAfter))
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignPlanned, stt.State)
	})

	t.Run("stale brief version rejected and latest supersedes older", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, _, err := svc.CreateDraft(ctx, "eng", "")
		require.NoError(t, err)
		b1, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
		require.NoError(t, err)
		in2 := validBriefInput()
		in2.Objective = "updated objective"
		b2, err := svc.ProposeBrief(ctx, eng.ID, in2)
		require.NoError(t, err)
		require.Equal(t, 2, b2.Version)

		_, err = svc.ConfirmBrief(ctx, eng.ID, b1.Version, "confirm", b1.TargetSnapshotHash, nil)
		require.ErrorIs(t, err, store.ErrConflict)

		got, err := svc.ConfirmBrief(ctx, eng.ID, b2.Version, "confirm latest", b2.TargetSnapshotHash, nil)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignBriefApproved, got.Status)
		old, err := st.GetCampaignBrief(ctx, b1.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignBriefSuperseded, old.Status)
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, b2.ID, stt.CurrentBriefID)
	})

	t.Run("foreign scope proposal rejected atomically", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng1, _, err := svc.CreateDraft(ctx, "eng1", "")
		require.NoError(t, err)
		eng2, _, err := svc.CreateDraft(ctx, "eng2", "")
		require.NoError(t, err)
		foreign, err := svc.ProposeScopeUpdate(ctx, eng2.ID, ScopeDeltaInput{
			Add:         []ScopeRuleSpec{{Type: string(domain.ScopeDomain), Value: "other.example.com"}},
			Attestation: "owner authorized other target",
		})
		require.NoError(t, err)
		b, err := svc.ProposeBrief(ctx, eng1.ID, validBriefInput())
		require.NoError(t, err)
		beforeEvents := len(campaignTestEvents(t, st))

		_, err = svc.ConfirmBrief(ctx, eng1.ID, b.Version, "confirm", b.TargetSnapshotHash, []string{foreign.ID})
		require.ErrorIs(t, err, store.ErrConflict)
		rules, _ := st.ListScopeRules(ctx, eng1.ID)
		require.Empty(t, rules)
		e, _ := st.GetEngagement(ctx, eng1.ID)
		require.Equal(t, domain.EngagementDraft, e.Status)
		stt, _ := st.GetCampaignState(ctx, eng1.ID)
		require.Equal(t, domain.CampaignDraft, stt.State)
		require.Equal(t, beforeEvents, len(campaignTestEvents(t, st)))
		gotProposal, _ := st.GetCampaignScopeProposal(ctx, foreign.ID)
		require.Equal(t, domain.ScopeProposalProposed, gotProposal.Status)
	})

	t.Run("referenced scope proposal must be proposed and belongs to engagement", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, _, err := svc.CreateDraft(ctx, "eng", "")
		require.NoError(t, err)
		b, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
		require.NoError(t, err)
		proposal, err := svc.ProposeScopeUpdate(ctx, eng.ID, ScopeDeltaInput{
			Add:         []ScopeRuleSpec{{Type: string(domain.ScopeDomain), Value: "extra.example.com"}},
			Attestation: "owner authorized extra target",
		})
		require.NoError(t, err)
		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "confirm", b.TargetSnapshotHash, []string{proposal.ID, proposal.ID})
		require.Error(t, err)
		// Duplicate IDs fail closed; no side effect.
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, stt.State)

		_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "confirm", b.TargetSnapshotHash, []string{proposal.ID})
		require.NoError(t, err)
		gotProposal, err := st.GetCampaignScopeProposal(ctx, proposal.ID)
		require.NoError(t, err)
		require.Equal(t, domain.ScopeProposalApproved, gotProposal.Status)
		require.Equal(t, "operator", gotProposal.ApprovedBy)
		rules, _ := st.ListScopeRules(ctx, eng.ID)
		require.Len(t, rules, 2)
	})
}

func TestConfirmBriefRejectsStoredTamper(t *testing.T) {
	ctx := context.Background()

	mutations := map[string]func(t *testing.T, st *store.Store, b domain.CampaignBrief) (string, string){
		"brief json tamper": func(t *testing.T, st *store.Store, b domain.CampaignBrief) (string, string) {
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_briefs SET brief_json=? WHERE id=?`, `{"name":"tampered","objective":"x"}`, b.ID)
			require.NoError(t, err)
			return b.TargetSnapshotHash, b.TargetSnapshotHash
		},
		"content hash tamper": func(t *testing.T, st *store.Store, b domain.CampaignBrief) (string, string) {
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_briefs SET content_hash=? WHERE id=?`, campaignTestHashA, b.ID)
			require.NoError(t, err)
			return b.TargetSnapshotHash, b.TargetSnapshotHash
		},
		"target hash stored tamper with original input": func(t *testing.T, st *store.Store, b domain.CampaignBrief) (string, string) {
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_briefs SET target_snapshot_hash=? WHERE id=?`, campaignTestHashB, b.ID)
			require.NoError(t, err)
			return b.TargetSnapshotHash, b.TargetSnapshotHash
		},
		"target hash stored and input tamper": func(t *testing.T, st *store.Store, b domain.CampaignBrief) (string, string) {
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_briefs SET target_snapshot_hash=? WHERE id=?`, campaignTestHashB, b.ID)
			require.NoError(t, err)
			return campaignTestHashB, campaignTestHashB
		},
		"scope json tamper": func(t *testing.T, st *store.Store, b domain.CampaignBrief) (string, string) {
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_briefs SET scope_json=? WHERE id=?`, `[{"type":"domain","value":"evil.example.com","ports":"","note":""}]`, b.ID)
			require.NoError(t, err)
			return b.TargetSnapshotHash, b.TargetSnapshotHash
		},
		"impact goals tamper": func(t *testing.T, st *store.Store, b domain.CampaignBrief) (string, string) {
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_briefs SET impact_goals_json=? WHERE id=?`, `["persistence_control"]`, b.ID)
			require.NoError(t, err)
			return b.TargetSnapshotHash, b.TargetSnapshotHash
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			svc, st := newCampaignService(t)
			eng, _, err := svc.CreateDraft(ctx, "tamper", "")
			require.NoError(t, err)
			b, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
			require.NoError(t, err)
			inputHash, _ := mutate(t, st, b)
			beforeEvents := len(campaignTestEvents(t, st))
			_, err = svc.ConfirmBrief(ctx, eng.ID, b.Version, "confirm", inputHash, nil)
			require.ErrorIs(t, err, store.ErrConflict)
			e, _ := st.GetEngagement(ctx, eng.ID)
			require.Equal(t, domain.EngagementDraft, e.Status)
			stt, _ := st.GetCampaignState(ctx, eng.ID)
			require.Equal(t, domain.CampaignDraft, stt.State)
			rules, _ := st.ListScopeRules(ctx, eng.ID)
			require.Empty(t, rules)
			require.Equal(t, beforeEvents, len(campaignTestEvents(t, st)))
		})
	}
}

func TestConfirmBriefValidatesBriefInput(t *testing.T) {
	svc, _ := newCampaignService(t)
	ctx := context.Background()
	eng, _, err := svc.CreateDraft(ctx, "validate", "")
	require.NoError(t, err)

	cases := map[string]func(*BriefInput){
		"missing name":          func(in *BriefInput) { in.Name = " " },
		"missing objective":     func(in *BriefInput) { in.Objective = "" },
		"invalid target":        func(in *BriefInput) { in.Targets = []TargetSpec{{Kind: "url", Value: "not a url"}} },
		"unknown target kind":   func(in *BriefInput) { in.Targets = []TargetSpec{{Kind: "mobile", Value: "x"}} },
		"invalid scope rule":    func(in *BriefInput) { in.ScopeDelta = []ScopeRuleSpec{{Type: "bogus", Value: "x"}} },
		"unknown impact goal":   func(in *BriefInput) { in.ImpactGoals = []string{"become_admin"} },
		"empty impact goals":    func(in *BriefInput) { in.ImpactGoals = nil },
		"invalid lab json":      func(in *BriefInput) { in.LabSpec = json.RawMessage(`[`) },
		"array lab json":        func(in *BriefInput) { in.LabSpec = json.RawMessage(`[]`) },
		"array constraints":     func(in *BriefInput) { in.Constraints = json.RawMessage(`[]`) },
		"empty targets + scope": func(in *BriefInput) { in.Targets = nil; in.ScopeDelta = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := validBriefInput()
			mutate(&in)
			_, err := svc.ProposeBrief(ctx, eng.ID, in)
			require.Error(t, err)
		})
	}
	// All ten canonical impact goals are accepted.
	in := validBriefInput()
	in.ImpactGoals = []string{
		"info_exposure", "auth_or_session_abuse", "account_takeover_user",
		"account_takeover_admin", "privilege_escalation", "rce_code_execution",
		"data_exfil_db_source_env", "secret_private_key_flag_exfil",
		"crypto_wallet_compromise_sweep", "persistence_control",
	}
	_, err = svc.ProposeBrief(ctx, eng.ID, in)
	require.NoError(t, err)
}

func TestConfirmPlanRequiresApprovedBriefAndEnqueuesOnce(t *testing.T) {
	ctx := context.Background()

	t.Run("requires approved brief active engagement and matching hash", func(t *testing.T) {
		svc, st := newCampaignService(t)
		exec := svc.Executor.(*fakePlanExecutor)
		eng, _, err := svc.CreateDraft(ctx, "eng", "")
		require.NoError(t, err)
		brief, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
		require.NoError(t, err)
		plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
			Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial",
			PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
		})
		require.NoError(t, err)
		require.Equal(t, 1, plan.Iteration)
		require.Equal(t, domain.CampaignPlanProposed, plan.Status)

		// Brief not yet approved -> confirm fails without calling executor.
		_, err = svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.ErrorIs(t, err, store.ErrConflict)
		require.Empty(t, exec.starts)
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, stt.State)

		_, err = svc.ConfirmBrief(ctx, eng.ID, brief.Version, "authorize", brief.TargetSnapshotHash, nil)
		require.NoError(t, err)

		// Tampered hash fails without enqueue.
		_, err = svc.ConfirmPlan(ctx, eng.ID, plan.ID, "sha256:"+strings.Repeat("0", 64))
		require.ErrorIs(t, err, store.ErrConflict)
		require.Empty(t, exec.starts)

		runID, err := svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.NoError(t, err)
		require.Equal(t, "run-1", runID)
		require.Len(t, exec.starts, 1)
		require.Equal(t, plan.ID, exec.starts[0].ID)
		require.Equal(t, domain.CampaignPlanInitial, exec.starts[0].Kind)
		require.True(t, exec.starts[0].RunID == "", "executor receives plan before run ID assignment")

		got, err := st.GetCampaignPlan(ctx, plan.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignPlanApproved, got.Status)
		require.Equal(t, "operator", got.ApprovedBy)
		require.True(t, got.ApprovedAt.Equal(campaignTestNow))
		require.Equal(t, "run-1", got.RunID)
		stt, _ = st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignIterating, stt.State)
		require.Equal(t, plan.ID, stt.CurrentPlanID)

		evs := campaignTestEventsByKind(t, st, "campaign_plan_approved")
		require.Len(t, evs, 1)
		require.Equal(t, domain.EventActorOperator, evs[0].ActorType)
		require.Equal(t, "operator", evs[0].ActorID)
		payload := campaignTestEventPayload(t, evs[0])
		require.Equal(t, plan.ID, payload["plan_id"])
		require.Equal(t, "run-1", payload["run_id"])
		require.Equal(t, eng.ID, payload["engagement_id"])

		// Replay fails closed and never invokes executor twice.
		_, err = svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.ErrorIs(t, err, store.ErrConflict)
		require.Len(t, exec.starts, 1)
		require.Equal(t, 1, campaignTestCountEventKind(campaignTestEvents(t, st), "campaign_plan_approved"))
		require.NoError(t, st.VerifyEventChain(ctx))
	})

	t.Run("nil executor and executor failure roll back", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, brief := newPlannedCampaign(t, svc, validBriefInput())
		plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
			Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial",
			PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
		})
		require.NoError(t, err)

		fake := svc.Executor.(*fakePlanExecutor)
		svc.Executor = nil
		_, err = svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "executor")
		svc.Executor = fake
		require.Empty(t, fake.starts)

		fake.startErr = errors.New("queue unavailable")
		beforeEvents := len(campaignTestEvents(t, st))
		_, err = svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.Error(t, err)
		require.False(t, campaignTestHasEventKind(campaignTestEvents(t, st), "campaign_plan_approved"))
		require.Equal(t, beforeEvents, len(campaignTestEvents(t, st)))
		got, _ := st.GetCampaignPlan(ctx, plan.ID)
		require.Equal(t, domain.CampaignPlanProposed, got.Status)
		require.Empty(t, got.RunID)
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignPlanned, stt.State)
		require.Empty(t, stt.CurrentPlanID)

		fake.startErr = nil
		runID, err := svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.NoError(t, err)
		require.Equal(t, "run-1", runID)
		stt, _ = st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignIterating, stt.State)
	})

	t.Run("stored plan tamper fails", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, brief := newPlannedCampaign(t, svc, validBriefInput())
		plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
			Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial",
			PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
		})
		require.NoError(t, err)
		_, err = st.DB().ExecContext(ctx, `UPDATE campaign_plans SET plan_json=? WHERE id=?`, `{"steps":["tampered"]}`, plan.ID)
		require.NoError(t, err)
		exec := svc.Executor.(*fakePlanExecutor)
		_, err = svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.ErrorIs(t, err, store.ErrConflict)
		require.Empty(t, exec.starts)
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignPlanned, stt.State)
	})

	t.Run("foreign plan and missing brief rejected", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng1, brief1 := newPlannedCampaign(t, svc, validBriefInput())
		plan1, err := svc.ProposePlan(ctx, eng1.ID, PlanInput{
			Kind: domain.CampaignPlanInitial, BriefID: brief1.ID, GoalSummary: "initial",
			PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
		})
		require.NoError(t, err)
		eng2, _, err := svc.CreateDraft(ctx, "other", "")
		require.NoError(t, err)
		_, err = svc.ConfirmPlan(ctx, eng2.ID, plan1.ID, plan1.ContentHash)
		require.ErrorIs(t, err, store.ErrConflict)
		stt, _ := st.GetCampaignState(ctx, eng1.ID)
		require.Equal(t, domain.CampaignPlanned, stt.State)

		_, err = svc.ProposePlan(ctx, eng1.ID, PlanInput{
			Kind: domain.CampaignPlanInitial, BriefID: "missing-brief", GoalSummary: "initial",
			PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
		})
		require.Error(t, err)
	})
}

func TestScopeProposalConfirmUpdatesScopeAudit(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng, _, err := svc.CreateDraft(ctx, "scope", "")
	require.NoError(t, err)

	proposal, err := svc.ProposeScopeUpdate(ctx, eng.ID, ScopeDeltaInput{
		Add: []ScopeRuleSpec{{
			Type: string(domain.ScopeDomain), Value: "extra.example.com", Note: "owner approved",
		}},
		Attestation: "I confirm the owner authorized extra.example.com",
	})
	require.NoError(t, err)
	require.Equal(t, domain.ScopeProposalProposed, proposal.Status)
	require.NotEmpty(t, proposal.ID)
	require.Equal(t, "I confirm the owner authorized extra.example.com", proposal.AttestationText)
	proposedEvents := campaignTestEventsByKind(t, st, "campaign_scope_proposed")
	require.Len(t, proposedEvents, 1)
	require.Equal(t, domain.EventActorSupervisor, proposedEvents[0].ActorType)
	require.Equal(t, proposal.ID, campaignTestEventPayload(t, proposedEvents[0])["proposal_id"])

	require.NoError(t, svc.ConfirmScopeProposal(ctx, eng.ID, proposal.ID, proposal.AttestationText))
	rules, _ := st.ListScopeRules(ctx, eng.ID)
	require.Len(t, rules, 1)
	require.Equal(t, domain.ScopeDomain, rules[0].Type)
	require.Equal(t, "extra.example.com", rules[0].Value)
	got, err := st.GetCampaignScopeProposal(ctx, proposal.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ScopeProposalApproved, got.Status)
	require.Equal(t, "operator", got.ApprovedBy)
	require.True(t, got.ApprovedAt.Equal(campaignTestNow))

	approvedEvents := campaignTestEventsByKind(t, st, "campaign_scope_approved")
	require.Len(t, approvedEvents, 1)
	require.Equal(t, domain.EventActorOperator, approvedEvents[0].ActorType)
	require.Equal(t, "operator", approvedEvents[0].ActorID)
	payload := campaignTestEventPayload(t, approvedEvents[0])
	require.Equal(t, proposal.ID, payload["proposal_id"])
	require.Equal(t, "operator", payload["approved_by"])
	require.True(t, campaignTestHasEventKind(campaignTestEvents(t, st), "campaign_scope_rule_added"))

	// Missing, blank and mismatched operator attestation fail closed without side effects.
	for name, att := range map[string][]string{
		"missing": nil,
		"blank":   {"   "},
		"wrong":   {"I confirm adding something else"},
	} {
		t.Run("confirm scope attestation "+name, func(t *testing.T) {
			proposal, err := svc.ProposeScopeUpdate(ctx, eng.ID, ScopeDeltaInput{
				Add:         []ScopeRuleSpec{{Type: string(domain.ScopeDomain), Value: name + "-att.example.com"}},
				Attestation: "I confirm the owner authorized " + name + "-att.example.com",
			})
			require.NoError(t, err)
			beforeRules, _ := st.ListScopeRules(ctx, eng.ID)
			beforeEvs := len(campaignTestEvents(t, st))
			err = svc.ConfirmScopeProposal(ctx, eng.ID, proposal.ID, att...)
			require.Error(t, err)
			afterRules, _ := st.ListScopeRules(ctx, eng.ID)
			require.Len(t, afterRules, len(beforeRules))
			require.Equal(t, beforeEvs, len(campaignTestEvents(t, st)))
			got, _ := st.GetCampaignScopeProposal(ctx, proposal.ID)
			require.Equal(t, domain.ScopeProposalProposed, got.Status)
		})
	}
	// Replay conflicts without adding another rule or event.
	eventsAfter := len(campaignTestEvents(t, st))
	err = svc.ConfirmScopeProposal(ctx, eng.ID, proposal.ID, proposal.AttestationText)
	require.ErrorIs(t, err, store.ErrConflict)
	rulesAgain, _ := st.ListScopeRules(ctx, eng.ID)
	require.Len(t, rulesAgain, 1)
	require.Equal(t, eventsAfter, len(campaignTestEvents(t, st)))
	require.NoError(t, st.VerifyEventChain(ctx))

	// Removal delta deletes an existing rule and audits it.
	existing := domain.ScopeRule{
		ID: "existing-rule-1", EngagementID: eng.ID, Type: domain.ScopeDomain,
		Value: "remove.example.com", Note: "to remove", CreatedAt: campaignTestNow,
	}
	require.NoError(t, st.AddScopeRule(ctx, existing))
	removeProposal, err := svc.ProposeScopeUpdate(ctx, eng.ID, ScopeDeltaInput{
		RemoveRuleIDs: []string{existing.ID},
		Attestation:   "I confirm removing remove.example.com from scope",
	})
	require.NoError(t, err)
	require.NoError(t, svc.ConfirmScopeProposal(ctx, eng.ID, removeProposal.ID, removeProposal.AttestationText))
	rules, _ = st.ListScopeRules(ctx, eng.ID)
	require.Len(t, rules, 1)
	require.Equal(t, "extra.example.com", rules[0].Value)
	removedEvents := campaignTestEventsByKind(t, st, "campaign_scope_rule_removed")
	require.Len(t, removedEvents, 1)
	require.Equal(t, existing.ID, campaignTestEventPayload(t, removedEvents[0])["rule_id"])
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestScopeProposalValidationOwnershipAndRollback(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng1, _, err := svc.CreateDraft(ctx, "scope1", "")
	require.NoError(t, err)
	eng2, _, err := svc.CreateDraft(ctx, "scope2", "")
	require.NoError(t, err)

	for name, in := range map[string]ScopeDeltaInput{
		"missing attestation": {
			Add: []ScopeRuleSpec{{Type: string(domain.ScopeDomain), Value: "a.example.com"}},
		},
		"blank attestation": {
			Add: []ScopeRuleSpec{{Type: string(domain.ScopeDomain), Value: "a.example.com"}}, Attestation: "   ",
		},
		"empty delta": {Attestation: "owner approving empty delta"},
		"invalid add rule": {
			Add: []ScopeRuleSpec{{Type: "bogus", Value: "a.example.com"}}, Attestation: "owner authorized target",
		},
		"invalid remove id": {
			RemoveRuleIDs: []string{"missing-rule"}, Attestation: "owner authorized removal",
		},
		"duplicate remove id": {
			RemoveRuleIDs: []string{"rule-a", "rule-a"}, Attestation: "owner authorized removal",
		},
		"blank remove id": {
			RemoveRuleIDs: []string{"  "}, Attestation: "owner authorized removal",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.ProposeScopeUpdate(ctx, eng1.ID, in)
			require.Error(t, err)
		})
	}

	ruleOther := domain.ScopeRule{
		ID: "rule-other", EngagementID: eng2.ID, Type: domain.ScopeDomain,
		Value: "other.example.com", CreatedAt: campaignTestNow,
	}
	require.NoError(t, st.AddScopeRule(ctx, ruleOther))
	_, err = svc.ProposeScopeUpdate(ctx, eng1.ID, ScopeDeltaInput{
		RemoveRuleIDs: []string{ruleOther.ID},
		Attestation:   "owner authorized removal from wrong engagement",
	})
	require.Error(t, err)

	proposalOther, err := svc.ProposeScopeUpdate(ctx, eng2.ID, ScopeDeltaInput{
		Add:         []ScopeRuleSpec{{Type: string(domain.ScopeDomain), Value: "more.example.com"}},
		Attestation: "owner authorized more.example.com",
	})
	require.NoError(t, err)
	beforeEvents := len(campaignTestEvents(t, st))
	err = svc.ConfirmScopeProposal(ctx, eng1.ID, proposalOther.ID, proposalOther.AttestationText)
	require.ErrorIs(t, err, store.ErrConflict)
	rules1, _ := st.ListScopeRules(ctx, eng1.ID)
	require.Empty(t, rules1)
	require.Equal(t, beforeEvents, len(campaignTestEvents(t, st)))
	got, _ := st.GetCampaignScopeProposal(ctx, proposalOther.ID)
	require.Equal(t, domain.ScopeProposalProposed, got.Status)

	err = svc.ConfirmScopeProposal(ctx, eng1.ID, "missing-proposal", "irrelevant attestation")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestPlanUpdateAndFollowup(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng, brief := newPlannedCampaign(t, svc, validBriefInput())
	initial := startInitialCampaignPlan(t, svc, eng.ID, brief.ID)
	require.Equal(t, "run-1", initial.RunID)
	seedCampaignRunAndNodes(t, st, eng.ID, "run-1",
		domain.Node{ID: "n-pending", AgentRole: "analyst", Status: domain.NodePending, Title: "Pending check"},
		domain.Node{ID: "n-done", AgentRole: "analyst", Status: domain.NodeDone, Title: "Done check"},
	)
	exec := svc.Executor.(*fakePlanExecutor)

	update, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
		Kind: domain.CampaignPlanUpdate, BriefID: brief.ID, GoalSummary: "add verification node",
		PlanJSON:   json.RawMessage(`{"add_nodes":[{"title":"Verify admin flow","agent_role":"analyst"}],"cancel_node_ids":["n-pending"]}`),
		ReasonJSON: json.RawMessage(`{"why":"new coverage gap"}`),
	})
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanUpdate, update.Kind)
	require.Equal(t, "run-1", update.RunID)
	require.Equal(t, 2, update.Iteration)
	require.Equal(t, domain.CampaignPlanProposed, update.Status)

	runID, err := svc.ConfirmPlan(ctx, eng.ID, update.ID, update.ContentHash)
	require.NoError(t, err)
	require.Equal(t, "run-1", runID)
	require.Len(t, exec.updates, 1)
	require.Equal(t, update.ID, exec.updates[0].ID)
	require.Equal(t, domain.CampaignPlanApproved, exec.updates[0].Status)
	require.Equal(t, "run-1", exec.updates[0].RunID)
	require.Empty(t, exec.starts[1:], "update must not create a new run")

	gotUpdate, err := st.GetCampaignPlan(ctx, update.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanApproved, gotUpdate.Status)
	require.Equal(t, "run-1", gotUpdate.RunID)
	require.Equal(t, "operator", gotUpdate.ApprovedBy)
	stt, _ := st.GetCampaignState(ctx, eng.ID)
	require.Equal(t, domain.CampaignIterating, stt.State)
	require.Equal(t, update.ID, stt.CurrentPlanID)
	oldInitial, _ := st.GetCampaignPlan(ctx, initial.ID)
	require.Equal(t, domain.CampaignPlanSuperseded, oldInitial.Status)

	// Replay update conflicts and does not call executor again.
	_, err = svc.ConfirmPlan(ctx, eng.ID, update.ID, update.ContentHash)
	require.ErrorIs(t, err, store.ErrConflict)
	require.Len(t, exec.updates, 1)

	// Pending-only update validation rejects completed/unknown nodes and
	// unsupported mutations; no plan row is inserted.
	plansBefore, _ := st.ListCampaignPlansByEngagement(ctx, eng.ID)
	for name, raw := range map[string]string{
		"cancel completed node": `{"add_nodes":[],"cancel_node_ids":["n-done"]}`,
		"cancel unknown node":   `{"add_nodes":[],"cancel_node_ids":["missing-node"]}`,
		"modify nodes key":      `{"modify_nodes":[{"id":"n-done","status":"pending"}]}`,
		"reopen status key":     `{"add_nodes":[],"cancel_node_ids":[],"status":"verified"}`,
		"empty add and cancel":  `{"add_nodes":[],"cancel_node_ids":[]}`,
		"missing title":         `{"add_nodes":[{"agent_role":"analyst"}],"cancel_node_ids":[]}`,
		"missing role":          `{"add_nodes":[{"title":"No role"}],"cancel_node_ids":[]}`,
	} {
		t.Run("pending-only "+name, func(t *testing.T) {
			_, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
				Kind: domain.CampaignPlanUpdate, BriefID: brief.ID, GoalSummary: "bad update",
				PlanJSON: json.RawMessage(raw), ReasonJSON: json.RawMessage(`{"why":"bad"}`),
			})
			require.Error(t, err)
		})
	}
	plansAfter, _ := st.ListCampaignPlansByEngagement(ctx, eng.ID)
	require.Len(t, plansAfter, len(plansBefore))

	// Converged -> iterating is allowed for a new follow-up plan; old plan is
	// superseded and the follow-up creates a new run.
	setCampaignStateForTest(t, st, eng.ID, domain.CampaignConverged)
	followup, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
		Kind: domain.CampaignPlanFollowup, BriefID: brief.ID, GoalSummary: "next iteration",
		PlanJSON:   json.RawMessage(`{"steps":["new target chain","verify proof"]}`),
		ReasonJSON: json.RawMessage(`{"why":"new impact gap"}`),
	})
	require.NoError(t, err)
	require.Equal(t, 3, followup.Iteration)
	require.Equal(t, domain.CampaignPlanFollowup, followup.Kind)
	require.Empty(t, followup.RunID)

	runID, err = svc.ConfirmPlan(ctx, eng.ID, followup.ID, followup.ContentHash)
	require.NoError(t, err)
	require.Equal(t, "run-2", runID)
	require.Len(t, exec.starts, 2)
	require.Equal(t, followup.ID, exec.starts[1].ID)
	require.True(t, exec.starts[1].RunID == "")
	gotFollowup, err := st.GetCampaignPlan(ctx, followup.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanApproved, gotFollowup.Status)
	require.Equal(t, "run-2", gotFollowup.RunID)
	stt, _ = st.GetCampaignState(ctx, eng.ID)
	require.Equal(t, domain.CampaignIterating, stt.State)
	require.Equal(t, followup.ID, stt.CurrentPlanID)
	oldUpdate, _ := st.GetCampaignPlan(ctx, update.ID)
	require.Equal(t, domain.CampaignPlanSuperseded, oldUpdate.Status)

	_, err = svc.ConfirmPlan(ctx, eng.ID, followup.ID, followup.ContentHash)
	require.ErrorIs(t, err, store.ErrConflict)
	require.Len(t, exec.starts, 2)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestPlanUpdateRequiresActiveRunAndFollowupStateRules(t *testing.T) {
	ctx := context.Background()

	t.Run("update requires active approved run", func(t *testing.T) {
		svc, _ := newCampaignService(t)
		eng, brief := newPlannedCampaign(t, svc, validBriefInput())
		// State planned, no approved plan/run yet.
		_, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
			Kind: domain.CampaignPlanUpdate, BriefID: brief.ID, GoalSummary: "update",
			PlanJSON:   json.RawMessage(`{"add_nodes":[{"title":"Verify","agent_role":"analyst"}],"cancel_node_ids":[]}`),
			ReasonJSON: json.RawMessage(`{"why":"gap"}`),
		})
		require.Error(t, err)

		// Draft follow-up rejected.
		eng2, _, err := svc.CreateDraft(ctx, "draft", "")
		require.NoError(t, err)
		b2, err := svc.ProposeBrief(ctx, eng2.ID, validBriefInput())
		require.NoError(t, err)
		_, err = svc.ConfirmBrief(ctx, eng2.ID, b2.Version, "confirm", b2.TargetSnapshotHash, nil)
		require.NoError(t, err)
		_, err = svc.ProposePlan(ctx, eng2.ID, PlanInput{
			Kind: domain.CampaignPlanFollowup, BriefID: b2.ID, GoalSummary: "followup",
			PlanJSON: json.RawMessage(`{"steps":["next"]}`), ReasonJSON: json.RawMessage(`{"why":"gap"}`),
		})
		require.Error(t, err)
	})

	t.Run("followup allowed from blocked", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, brief := newPlannedCampaign(t, svc, validBriefInput())
		setCampaignStateForTest(t, st, eng.ID, domain.CampaignBlocked)
		plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
			Kind: domain.CampaignPlanFollowup, BriefID: brief.ID, GoalSummary: "unblock",
			PlanJSON: json.RawMessage(`{"steps":["raise caps and continue"]}`), ReasonJSON: json.RawMessage(`{"why":"owner raised cap"}`),
		})
		require.NoError(t, err)
		runID, err := svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
		require.NoError(t, err)
		require.Equal(t, "run-1", runID)
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, domain.CampaignIterating, stt.State)
	})

	t.Run("update validation rechecks stored plan and pending nodes at confirm", func(t *testing.T) {
		svc, st := newCampaignService(t)
		eng, brief := newPlannedCampaign(t, svc, validBriefInput())
		initial := startInitialCampaignPlan(t, svc, eng.ID, brief.ID)
		seedCampaignRunAndNodes(t, st, eng.ID, "run-1",
			domain.Node{ID: "n-pending", AgentRole: "analyst", Status: domain.NodePending, Title: "Pending"},
			domain.Node{ID: "n-done", AgentRole: "analyst", Status: domain.NodeDone, Title: "Done"},
		)
		update, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
			Kind: domain.CampaignPlanUpdate, BriefID: brief.ID, GoalSummary: "update",
			PlanJSON:   json.RawMessage(`{"add_nodes":[{"title":"New node","agent_role":"analyst"}],"cancel_node_ids":["n-pending"]}`),
			ReasonJSON: json.RawMessage(`{"why":"gap"}`),
		})
		require.NoError(t, err)
		// Simulate stored-plan tamper that keeps a valid content hash but now
		// cancels a completed node.
		tamperedJSON := `{"add_nodes":[],"cancel_node_ids":["n-done"]}`
		hash, err := PlanContentHash(json.RawMessage(tamperedJSON))
		require.NoError(t, err)
		update.PlanJSON = tamperedJSON
		update.ContentHash = hash
		require.NoError(t, st.UpdateCampaignPlan(ctx, update))
		exec := svc.Executor.(*fakePlanExecutor)
		beforeEvents := len(campaignTestEvents(t, st))

		_, err = svc.ConfirmPlan(ctx, eng.ID, update.ID, update.ContentHash)
		require.Error(t, err)
		require.Empty(t, exec.updates)
		got, _ := st.GetCampaignPlan(ctx, update.ID)
		require.Equal(t, domain.CampaignPlanProposed, got.Status)
		require.Equal(t, beforeEvents, len(campaignTestEvents(t, st)))
		stt, _ := st.GetCampaignState(ctx, eng.ID)
		require.Equal(t, initial.ID, stt.CurrentPlanID, "state still points at initial approved plan")
	})
}

func TestPlanValidationErrors(t *testing.T) {
	svc, _ := newCampaignService(t)
	ctx := context.Background()
	eng, brief := newPlannedCampaign(t, svc, validBriefInput())
	valid := PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial",
		PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
	}
	for name, mutate := range map[string]func(*PlanInput){
		"invalid kind":        func(in *PlanInput) { in.Kind = "bogus" },
		"empty kind":          func(in *PlanInput) { in.Kind = "" },
		"missing brief id":    func(in *PlanInput) { in.BriefID = "" },
		"empty plan json":     func(in *PlanInput) { in.PlanJSON = nil },
		"blank plan json":     func(in *PlanInput) { in.PlanJSON = json.RawMessage("   ") },
		"invalid plan json":   func(in *PlanInput) { in.PlanJSON = json.RawMessage("{") },
		"array plan json":     func(in *PlanInput) { in.PlanJSON = json.RawMessage("[]") },
		"empty plan object":   func(in *PlanInput) { in.PlanJSON = json.RawMessage("{}") },
		"empty reason json":   func(in *PlanInput) { in.ReasonJSON = nil },
		"invalid reason json": func(in *PlanInput) { in.ReasonJSON = json.RawMessage("{") },
		"array reason json":   func(in *PlanInput) { in.ReasonJSON = json.RawMessage("[]") },
		"empty reason object": func(in *PlanInput) { in.ReasonJSON = json.RawMessage("{}") },
	} {
		t.Run(name, func(t *testing.T) {
			in := valid
			mutate(&in)
			_, err := svc.ProposePlan(ctx, eng.ID, in)
			require.Error(t, err)
		})
	}
	// Missing engagement rejected.
	_, err := svc.ProposePlan(ctx, "missing", valid)
	require.ErrorIs(t, err, store.ErrNotFound)
}

type storeWritingPlanExecutor struct {
	st *store.Store
}

func (e storeWritingPlanExecutor) StartCampaignPlan(ctx context.Context, plan domain.CampaignPlan) (string, error) {
	runID := "run-store-" + plan.ID
	err := e.st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: plan.EngagementID, Goal: "from executor",
		Origin: domain.OriginSupervisor, Status: domain.RunQueued, CreatedAt: campaignTestNow,
	})
	return runID, err
}

func (e storeWritingPlanExecutor) ApplyCampaignPlanUpdate(context.Context, domain.CampaignPlan) error {
	return nil
}

func TestConfirmPlanExecutorCanUseStoreWithoutHoldingWriteLock(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng, brief := newPlannedCampaign(t, svc, validBriefInput())
	svc.Executor = storeWritingPlanExecutor{st: st}
	plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial",
		PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
	})
	require.NoError(t, err)
	runID, err := svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
	require.NoError(t, err)
	require.Equal(t, "run-store-"+plan.ID, runID)
	got, err := st.GetRun(ctx, runID)
	require.NoError(t, err)
	require.Equal(t, eng.ID, got.EngagementID)
	saved, err := st.GetCampaignPlan(ctx, plan.ID)
	require.NoError(t, err)
	require.Equal(t, runID, saved.RunID)
	require.Equal(t, domain.CampaignPlanApproved, saved.Status)
	state, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, state.State)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestWaiverRequiresReasonAndAudits(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng, brief := newPlannedCampaign(t, svc, validBriefInput())
	startInitialCampaignPlan(t, svc, eng.ID, brief.ID)

	for name, reason := range map[string]string{
		"empty":        "",
		"short":        "too short",
		"nine chars":   "123456789",
		"padded short": "   123456789   ",
		"control char": "valid reason with \x00 nul byte",
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, svc.WaiveReport(ctx, eng.ID, reason))
		})
	}
	beforeEvents := len(campaignTestEvents(t, st))
	stt, _ := st.GetCampaignState(ctx, eng.ID)
	require.Equal(t, "{}", stt.WaiverJSON)
	require.Equal(t, beforeEvents, len(campaignTestEvents(t, st)))

	reason := "partial report accepted because target scope is exhausted"
	require.NoError(t, svc.WaiveReport(ctx, eng.ID, reason))
	stt, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.NotEqual(t, "{}", stt.WaiverJSON)
	require.Equal(t, domain.CampaignIterating, stt.State)
	var waiver map[string]any
	require.NoError(t, json.Unmarshal([]byte(stt.WaiverJSON), &waiver))
	require.Equal(t, reason, waiver["reason"])
	require.Equal(t, "operator", waiver["waived_by"])
	require.Equal(t, true, waiver["incomplete"])
	require.NotEmpty(t, waiver["waived_at"])

	wvEvents := campaignTestEventsByKind(t, st, "campaign_waiver")
	require.Len(t, wvEvents, 1)
	require.Equal(t, domain.EventActorOperator, wvEvents[0].ActorType)
	require.Equal(t, "operator", wvEvents[0].ActorID)
	require.Equal(t, reason, campaignTestEventPayload(t, wvEvents[0])["reason"])
	require.True(t, campaignTestHasEventKind(campaignTestEvents(t, st), "campaign_report_waived"))

	// Replay fails closed and leaves waiver/events unchanged.
	eventsAfter := len(campaignTestEvents(t, st))
	err = svc.WaiveReport(ctx, eng.ID, "another sufficiently long waiver reason")
	require.ErrorIs(t, err, store.ErrConflict)
	stt2, _ := st.GetCampaignState(ctx, eng.ID)
	require.Equal(t, stt.WaiverJSON, stt2.WaiverJSON)
	require.Equal(t, eventsAfter, len(campaignTestEvents(t, st)))
	require.NoError(t, st.VerifyEventChain(ctx))

	t.Run("allowed states converged and blocked", func(t *testing.T) {
		for _, status := range []domain.CampaignStatus{domain.CampaignConverged, domain.CampaignBlocked} {
			t.Run(string(status), func(t *testing.T) {
				svc2, st2 := newCampaignService(t)
				eng2, brief2 := newPlannedCampaign(t, svc2, validBriefInput())
				startInitialCampaignPlan(t, svc2, eng2.ID, brief2.ID)
				setCampaignStateForTest(t, st2, eng2.ID, status)
				require.NoError(t, svc2.WaiveReport(ctx, eng2.ID, "partial report with gaps for "+string(status)))
			})
		}
	})

	t.Run("disallowed states rejected", func(t *testing.T) {
		for _, status := range []domain.CampaignStatus{
			domain.CampaignDraft, domain.CampaignPlanned, domain.CampaignReporting,
			domain.CampaignCompleted, domain.CampaignStopped, domain.CampaignPaused,
		} {
			t.Run(string(status), func(t *testing.T) {
				svc2, st2 := newCampaignService(t)
				eng2, _, err := svc2.CreateDraft(ctx, "state-"+string(status), "")
				require.NoError(t, err)
				setCampaignStateForTest(t, st2, eng2.ID, status)
				err = svc2.WaiveReport(ctx, eng2.ID, "valid waiver reason with enough characters")
				require.ErrorIs(t, err, store.ErrConflict)
			})
		}
	})
}

func TestFollowupAllowedFromIterating(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng, brief := newPlannedCampaign(t, svc, validBriefInput())
	startInitialCampaignPlan(t, svc, eng.ID, brief.ID)
	seedCampaignRunAndNodes(t, st, eng.ID, "run-1")
	plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
		Kind: domain.CampaignPlanFollowup, BriefID: brief.ID, GoalSummary: "another iteration",
		PlanJSON: json.RawMessage(`{"steps":["follow-up"]}`), ReasonJSON: json.RawMessage(`{"why":"operator requested"}`),
	})
	require.NoError(t, err)
	runID, err := svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
	require.NoError(t, err)
	require.Equal(t, "run-2", runID)
	stt, _ := st.GetCampaignState(ctx, eng.ID)
	require.Equal(t, domain.CampaignIterating, stt.State)
	require.Equal(t, plan.ID, stt.CurrentPlanID)
}

func TestCreateDraftAppliesDefaultTraceCaptureMode(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	// Default (setting unset) is full: capture is always-on.
	eng, _, err := svc.CreateDraft(ctx, "default full", "")
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureFull, eng.TraceCaptureMode)
	stored, err := st.GetEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureFull, stored.TraceCaptureMode)

	// An explicit operator "off" default override still lowers it.
	require.NoError(t, st.PutSetting(ctx, domain.DefaultTraceCaptureModeSetting, "off", time.Now()))
	eng, _, err = svc.CreateDraft(ctx, "default off", "")
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureOff, eng.TraceCaptureMode)
}
