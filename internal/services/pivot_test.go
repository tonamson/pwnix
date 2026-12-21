package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/policy"
	"pwnix/internal/rtnet"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
)

type fakePolicyServer struct {
	mu        sync.Mutex
	snapshots []rtnet.PolicySnapshot
	version   int64
	failNext  bool
	failAll   bool
	audit     []rtnet.AuditEntry
	nextSeq   int64
	failAudit bool
}

func (f *fakePolicyServer) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/admin/policy":
			if f.failAll || f.failNext {
				f.failNext = false
				http.Error(w, `{"error":"push rejected"}`, http.StatusInternalServerError)
				return
			}
			var snap rtnet.PolicySnapshot
			if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
				http.Error(w, "bad snapshot", http.StatusBadRequest)
				return
			}
			if err := rtnet.ValidateSnapshot(snap); err != nil {
				http.Error(w, "invalid snapshot: "+err.Error(), http.StatusBadRequest)
				return
			}
			if snap.Version <= f.version {
				http.Error(w, "version conflict", http.StatusConflict)
				return
			}
			f.version = snap.Version
			f.snapshots = append(f.snapshots, snap)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int64{"version": f.version})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/audit":
			if f.failAudit {
				http.Error(w, "audit read failed", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": f.audit, "next_seq": f.nextSeq})
		default:
			http.NotFound(w, r)
		}
	})
}

func newPivotFixture(t *testing.T) (*svcFixture, *fakePolicyServer, *httptest.Server) {
	t.Helper()
	f := newSvcFixture(t)
	require.NoError(t, f.st.CreateSegment(f.ctx, domain.Segment{
		ID: "seg-eng-lab-2", EngagementID: "eng-lab", Name: "rt-lab-two", Zone: domain.ZoneInternal,
		CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
	}))
	fakeAdmin := &fakePolicyServer{version: 0, nextSeq: 0}
	srv := httptest.NewServer(fakeAdmin.handler(t))
	t.Cleanup(srv.Close)
	f.manager.Gateway = &gateway.Controller{Store: f.st, Admin: rtnet.NewAdminClient(srv.URL, "tok", srv.Client()), Redactor: f.manager.Redactor, Now: func() time.Time { return f.now }}
	return f, fakeAdmin, srv
}

func approveRoute(t *testing.T, f *svcFixture, sessionID, actionID, input string) error {
	t.Helper()
	err := f.manager.Action(f.ctx, ActionRequest{SessionID: sessionID, ActionID: actionID, Action: "route", InputJSON: input})
	var step *StepUpRequiredError
	if errors.As(err, &step) {
		require.Equal(t, "pivot_tunnel", step.Class)
		_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, derr)
		return f.manager.Action(f.ctx, ActionRequest{SessionID: sessionID, ActionID: actionID, Action: "route", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	}
	return err
}

func TestPivotChiselRouteAddUpdateSnapshotAndAudit(t *testing.T) {
	f, admin, _ := newPivotFixture(t)
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "route-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
		Value: "10.20.0.0/24", Ports: "445,3389", CreatedAt: f.now,
	}))
	// Seed an existing exclusion in the target segment policy to verify it is
	// preserved on route update.
	require.NoError(t, f.st.UpsertRTNetSegmentPolicy(f.ctx, domain.RTNetSegmentPolicy{
		EngagementID: "eng-lab", SegmentID: "seg-eng-lab-2", PolicyKey: "eng-lab:seg-eng-lab-2",
		PolicyJSON: `{"engagement_id":"eng-lab","segment_id":"seg-eng-lab-2","segment_name":"rt-lab-two","segment_cidr":"10.20.0.0/24","allow":[],"exclude":["10.20.0.99/32"],"dns_allow":[],"rate":{}}`,
		Version:    1, UpdatedAt: f.now,
	}))
	admin.version = 1
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-piv", NodeID: "n-piv", Profile: "chisel", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))

	// Out-of-scope CIDR rejected before approval/snapshot.
	badInputs := []string{
		`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"0.0.0.0/0","port":445,"protocol":"tcp"}`,
		`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.21.0.0/24","port":445,"protocol":"tcp"}`,
		`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.30.0.0/24","port":445,"protocol":"tcp"}`,
		`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"icmp"}`,
		`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-missing","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`,
		`{"op":"add","from_segment_id":"seg-eng-lab-2","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`,
		`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","protocol":"tcp"}`,
	}
	for _, input := range badInputs {
		before := len(admin.snapshots)
		err := f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "bad-route", Action: "route", InputJSON: input})
		require.Error(t, err, input)
		require.Len(t, admin.snapshots, before, "invalid route must not push snapshot: %s", input)
	}

	// Segment CIDR not covered by any scope allow rule is rejected.
	require.NoError(t, f.st.CreateSegment(f.ctx, domain.Segment{
		ID: "seg-eng-lab-3", EngagementID: "eng-lab", Name: "rt-lab-three", Zone: domain.ZoneInternal,
		CIDR: "10.21.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
	}))
	err := f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "route-out", Action: "route", InputJSON: `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-3","cidr":"10.21.0.0/24","port":445,"protocol":"tcp"}`})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "scope")

	// In-scope add requires pivot_tunnel approval and pushes exact allow rule.
	input := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-route", Action: "route", InputJSON: input})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "pivot_tunnel", step.Class)
	rows, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	require.Len(t, rows, 1)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	// Tampered hash rejected without consuming.
	tampered := input
	_ = tampered
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-route", Action: "route", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: strings.Repeat("0", 64)})
	require.Error(t, err)
	still, _ := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.Equal(t, domain.ApprovalApproved, still.Status)
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-route", Action: "route", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	// Replay rejected.
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-route-replay", Action: "route", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.True(t, errors.Is(err, approval.ErrApprovalConsumed), "replay error: %v", err)
	require.NotEmpty(t, admin.snapshots)
	last := admin.snapshots[len(admin.snapshots)-1]
	engPol, ok := last.Engagements["eng-lab"]
	require.True(t, ok)
	segPol := engPol.Segments["seg-eng-lab-2"]
	require.Equal(t, "rt-lab-two", segPol.SegmentName)
	require.Equal(t, []rtnet.AllowRule{{CIDR: "10.20.0.0/24", Port: "445", Protocol: "tcp"}}, segPol.Allow)
	require.Equal(t, []string{"10.20.0.99/32"}, segPol.Exclude)

	// Route metadata + events recorded.
	row, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Contains(t, row.MetadataJSON, `"10.20.0.0/24"`)
	require.Contains(t, row.MetadataJSON, `"port":445`)
	evs, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "pivot_route_added"})
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	require.Contains(t, evs[0].PayloadJSON, `"cidr":"10.20.0.0/24"`)

	// "any" protocol lowers to explicit tcp + udp allow rules (never Port:"any").
	anyInput := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":3389,"protocol":"any"}`
	require.NoError(t, approveRoute(t, f, sess.ID, "act-route-any", anyInput))
	last = admin.snapshots[len(admin.snapshots)-1]
	rules := last.Engagements["eng-lab"].Segments["seg-eng-lab-2"].Allow
	require.Contains(t, rules, rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "3389", Protocol: "tcp"})
	require.Contains(t, rules, rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "3389", Protocol: "udp"})
	for _, r := range rules {
		require.NotEqual(t, "any", r.Protocol)
	}

	// Push failure fails closed and leaves route metadata/snapshot state intact
	// (no route appended on failed add).
	failInput := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"udp"}`
	admin.failNext = true
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-route-fail", Action: "route", InputJSON: failInput})
	require.ErrorAs(t, err, &step)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-route-fail", Action: "route", InputJSON: failInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.Error(t, err)
	row, _ = f.st.GetSession(f.ctx, sess.ID)
	require.NotContains(t, row.MetadataJSON, `"protocol":"udp"`)

	// Teardown removes remaining routes and pushes snapshot without allow rules.
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test_stop"))
	last = admin.snapshots[len(admin.snapshots)-1]
	for _, rule := range last.Engagements["eng-lab"].Segments["seg-eng-lab-2"].Allow {
		require.NotEqual(t, "10.20.0.0/24", rule.CIDR)
	}
	row, _ = f.st.GetSession(f.ctx, sess.ID)
	require.Equal(t, domain.SessionStatusCleaned, row.Status)
	require.NotContains(t, row.MetadataJSON, `"routes"`)
	att, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
	require.NoError(t, err)
	require.NotEmpty(t, att)
	require.Contains(t, att[len(att)-1].PayloadJSON, `"routes_removed":2`)
	// Idempotent stop does not push another snapshot.
	count := len(admin.snapshots)
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test_stop"))
	require.Len(t, admin.snapshots, count)
}

func TestPivotApprovalExpiryTamperAndProductionRules(t *testing.T) {
	// Expired approval rejected for pivot route.
	f, _, _ := newPivotFixture(t)
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
		Value: "10.20.0.0/24", Ports: "445", CreatedAt: f.now,
	}))
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-exp", Profile: "chisel", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	input := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
	err := f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-exp", Action: "route", InputJSON: input})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	f.now = f.now.Add(16 * time.Minute)
	f.manager.Now = func() time.Time { return f.now }
	f.approvals.Now = func() time.Time { return f.now }
	f.adapter.Now = func() time.Time { return f.now }
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-exp", Action: "route", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "expired")

	// Production chisel denied without explicit campaign rule; allowed with
	// explicit rule + step-up approval.
	fp, _, _ := newPivotFixture(t)
	prodSeg := domain.Segment{ID: "seg-eng-prod-2", EngagementID: "eng-prod", Name: "rt-lab-prod-two", Zone: domain.ZoneInternal, CIDR: "10.40.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: fp.now, UpdatedAt: fp.now}
	require.NoError(t, fp.st.CreateSegment(fp.ctx, prodSeg))
	_, err = fp.manager.Create(fp.ctx, CreateInput{EngagementID: "eng-prod", RunID: "run-p", Profile: "chisel", SegmentID: "seg-eng-prod"})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "explicit production campaign rule")
	pol, err := fp.st.GetEngagementPolicy(fp.ctx, "eng-prod")
	require.NoError(t, err)
	pol.CampaignRulesJSON = `[{"id":"prod-chisel","tool":"chisel","action_class":"pivot_tunnel","environment":"production","decision":"step_up"}]`
	require.NoError(t, fp.st.UpsertEngagementPolicy(fp.ctx, *pol))
	prodSess := fp.createWithApproval(t, CreateInput{EngagementID: "eng-prod", RunID: "run-p", Profile: "chisel", SegmentID: "seg-eng-prod"})
	require.NotNil(t, prodSess)
}

func TestPivotLigoloCapabilitiesLabOnlyAndCaps(t *testing.T) {
	profile, ok := BuiltinRegistry().Get("ligolo-ng")
	require.True(t, ok)
	require.Equal(t, domain.ServiceKindPivot, profile.Kind)
	require.Equal(t, "pwnix-lab-pivot:local", profile.ImageRef)
	require.True(t, profile.LabOnly)
	require.True(t, profile.RequiresLabDefault)
	require.Equal(t, []string{"NET_ADMIN"}, profile.RequiresCapabilities)
	require.Equal(t, "pivot_tunnel", profile.StepUpClass)

	f := newSvcFixture(t)
	// Production hard denied even with campaign rule.
	pol, _ := f.st.GetEngagementPolicy(f.ctx, "eng-prod")
	pol.CampaignRulesJSON = `[{"id":"prod-ligolo","tool":"ligolo-ng","action_class":"pivot_tunnel","environment":"production","decision":"step_up"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	_, err := f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-prod", RunID: "run-l", Profile: "ligolo-ng", SegmentID: "seg-eng-prod"})
	require.ErrorIs(t, err, ErrLabOnlyDenied)

	// Missing NET_ADMIN capability allowlist fails closed before row creation.
	polLab, _ := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	polLab.AllowedCapabilitiesJSON = `[]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *polLab))
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-lab", RunID: "run-l2", Profile: "ligolo-ng", SegmentID: "seg-eng-lab"})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, strings.ToLower(err.Error()), "capability")
	polLab.AllowedCapabilitiesJSON = `["NET_ADMIN"]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *polLab))
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-l", Profile: "ligolo-ng", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	var spec runtime.WorkloadSpec
	for _, s := range f.rt.created {
		if s.SessionID == sess.ID {
			spec = s
		}
	}
	require.Equal(t, []string{"NET_ADMIN"}, spec.Capabilities)
	require.Equal(t, []string{"NET_ADMIN"}, spec.AllowedCapabilities)
	require.Equal(t, domain.EnvironmentLab, spec.Environment)

	// actions cap exceeded emits cap_reached and denies before side effect.
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "lig-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
		Value: "10.10.0.0/24", Ports: "80", CreatedAt: f.now,
	}))
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-status-1", Action: "status", InputJSON: `{}`}))
	usage, err := f.st.GetCapCounter(f.ctx, "eng-lab", "run-l", domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 1, usage)
	polLab, _ = f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	polLab.CapsJSON = `{"max_actions":` + fmt.Sprint(usage) + `}`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *polLab))
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-cap-lig", Action: "status", InputJSON: `{}`})
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	evs, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cap_reached"})
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	require.Contains(t, evs[len(evs)-1].PayloadJSON, `"metric":"actions"`)
	_ = json.Valid
}

func TestPivotRouteRemovalEventAndTeardownErrors(t *testing.T) {
	t.Run("remove action emits network_flow removal event and pushes", func(t *testing.T) {
		f, admin, _ := newPivotFixture(t)
		require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
			ID: "route-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
			Value: "10.20.0.0/24", Ports: "445", CreatedAt: f.now,
		}))
		sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-rem", Profile: "chisel", SegmentID: "seg-eng-lab"})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		// Seed existing unrelated allow rule to prove removal preserves it.
		require.NoError(t, f.st.UpsertRTNetSegmentPolicy(f.ctx, domain.RTNetSegmentPolicy{
			EngagementID: "eng-lab", SegmentID: "seg-eng-lab-2", PolicyKey: "eng-lab:seg-eng-lab-2",
			PolicyJSON: `{"engagement_id":"eng-lab","segment_id":"seg-eng-lab-2","segment_name":"rt-lab-two","segment_cidr":"10.20.0.0/24","allow":[{"cidr":"10.20.0.0/26","port":"80","protocol":"tcp"}],"exclude":["10.20.0.99/32"],"dns_allow":[],"rate":{}}`,
			Version:    1, UpdatedAt: f.now,
		}))
		admin.version = 1
		add := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
		require.NoError(t, approveRoute(t, f, sess.ID, "act-add", add))
		last := admin.snapshots[len(admin.snapshots)-1]
		rules := last.Engagements["eng-lab"].Segments["seg-eng-lab-2"].Allow
		require.Contains(t, rules, rtnet.AllowRule{CIDR: "10.20.0.0/26", Port: "80", Protocol: "tcp"}, "existing allow rule preserved")
		require.Contains(t, rules, rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "445", Protocol: "tcp"})
		remove := `{"op":"remove","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
		require.NoError(t, approveRoute(t, f, sess.ID, "act-rm", remove))
		evs, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "network_flow"})
		require.NoError(t, err)
		found := false
		for _, ev := range evs {
			if strings.Contains(ev.PayloadJSON, `"reason":"pivot_route_removed"`) && strings.Contains(ev.PayloadJSON, `"action":"remove"`) {
				found = true
			}
		}
		require.True(t, found, "route removal must emit network_flow event")
		last = admin.snapshots[len(admin.snapshots)-1]
		rules = last.Engagements["eng-lab"].Segments["seg-eng-lab-2"].Allow
		require.Contains(t, rules, rtnet.AllowRule{CIDR: "10.20.0.0/26", Port: "80", Protocol: "tcp"})
		require.NotContains(t, rules, rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "445", Protocol: "tcp"})
	})

	t.Run("missing policy row fails teardown closed as unverified", func(t *testing.T) {
		f, _, _ := newPivotFixture(t)
		require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
			ID: "route-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
			Value: "10.20.0.0/24", Ports: "445", CreatedAt: f.now,
		}))
		sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-missing", Profile: "chisel", SegmentID: "seg-eng-lab"})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		add := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
		require.NoError(t, approveRoute(t, f, sess.ID, "act-add", add))
		require.NoError(t, f.st.DeleteRTNetSegmentPolicy(f.ctx, "eng-lab", "seg-eng-lab-2"))
		err := f.manager.Stop(f.ctx, sess.ID, "teardown_missing")
		require.Error(t, err)
		require.Contains(t, err.Error(), "segment policy for route cleanup is missing")
		row, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, row.Status)
		verified, verr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
		require.NoError(t, verr)
		require.Empty(t, verified, "missing policy must not emit verified cleanup attestation")
		failed, ferr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_failed"})
		require.NoError(t, ferr)
		require.NotEmpty(t, failed)
		require.Contains(t, failed[len(failed)-1].PayloadJSON, `"escalation":true`)
	})

	t.Run("store read error fails teardown closed without verified attestation", func(t *testing.T) {
		f, _, _ := newPivotFixture(t)
		require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
			ID: "route-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
			Value: "10.20.0.0/24", Ports: "445", CreatedAt: f.now,
		}))
		sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-dberr", Profile: "chisel", SegmentID: "seg-eng-lab"})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		add := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
		require.NoError(t, approveRoute(t, f, sess.ID, "act-add", add))
		_, err := f.st.DB().ExecContext(f.ctx, `DROP TABLE rtnet_segment_policies`)
		require.NoError(t, err)
		err = f.manager.Stop(f.ctx, sess.ID, "teardown_dberr")
		require.Error(t, err)
		require.Contains(t, err.Error(), "load segment policy for route cleanup")
		row, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, row.Status)
		failed, ferr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_failed"})
		require.NoError(t, ferr)
		require.NotEmpty(t, failed)
		require.Contains(t, failed[len(failed)-1].PayloadJSON, `"escalation":true`)
		verified, verr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
		require.NoError(t, verr)
		require.Empty(t, verified, "failed cleanup must not emit verified cleanup attestation")
	})

	t.Run("shared route ownership preserves rule until last owner stops", func(t *testing.T) {
		f, admin, _ := newPivotFixture(t)
		require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
			ID: "route-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
			Value: "10.20.0.0/24", Ports: "445", CreatedAt: f.now,
		}))
		s1 := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-share-1", Profile: "chisel", SegmentID: "seg-eng-lab"})
		s2 := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-share-2", Profile: "chisel", SegmentID: "seg-eng-lab"})
		require.NoError(t, f.manager.Start(f.ctx, s1.ID))
		require.NoError(t, f.manager.Start(f.ctx, s2.ID))
		add := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
		require.NoError(t, approveRoute(t, f, s1.ID, "act-add-1", add))
		require.NoError(t, approveRoute(t, f, s2.ID, "act-add-2", add))
		rule := rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "445", Protocol: "tcp"}
		last := admin.snapshots[len(admin.snapshots)-1]
		require.Contains(t, last.Engagements["eng-lab"].Segments["seg-eng-lab-2"].Allow, rule)
		require.NoError(t, f.manager.Stop(f.ctx, s1.ID, "share_stop_1"))
		last = admin.snapshots[len(admin.snapshots)-1]
		require.Contains(t, last.Engagements["eng-lab"].Segments["seg-eng-lab-2"].Allow, rule, "shared rule must remain while another session owns it")
		att, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
		require.NoError(t, err)
		require.NotEmpty(t, att)
		require.Contains(t, att[len(att)-1].PayloadJSON, `"routes_removed":1`)
		require.NoError(t, f.manager.Stop(f.ctx, s2.ID, "share_stop_2"))
		last = admin.snapshots[len(admin.snapshots)-1]
		require.NotContains(t, last.Engagements["eng-lab"].Segments["seg-eng-lab-2"].Allow, rule, "last owner stop must remove shared rule")
	})
}
