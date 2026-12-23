package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/ratelimit"
	"pwnix/internal/store"
)

type fakeDifferentialClient struct {
	mu        sync.Mutex
	calls     []HTTPRequest
	responses []HTTPResponse
	errs      []error
	fn        func(ctx context.Context, req HTTPRequest) (HTTPResponse, error)
}

func (f *fakeDifferentialClient) Do(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, req)
	var resp HTTPResponse
	var err error
	if f.fn != nil {
		f.mu.Unlock()
		return f.fn(ctx, req)
	}
	if idx < len(f.responses) {
		resp = f.responses[idx]
	}
	if idx < len(f.errs) {
		err = f.errs[idx]
	}
	f.mu.Unlock()
	return resp, err
}

func (f *fakeDifferentialClient) set(responses []HTTPResponse, errs []error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
	f.responses = responses
	f.errs = errs
}

func (f *fakeDifferentialClient) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeDifferentialClient) recorded() []HTTPRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]HTTPRequest(nil), f.calls...)
}

func addDifferentialScopeRules(t *testing.T, base *task9Base) {
	t.Helper()
	for _, r := range []domain.ScopeRule{
		{ID: "scope-allow", EngagementID: base.engID, Type: domain.ScopeDomain, Value: "allowed.example", Ports: "8080"},
		{ID: "scope-other", EngagementID: base.engID, Type: domain.ScopeDomain, Value: "other.example", Ports: "8080"},
	} {
		require.NoError(t, base.st.AddScopeRule(base.ctx, r))
	}
}

func seedExperimentForCompare(t *testing.T, base *task9Base, production bool) (hypID, expID string) {
	t.Helper()
	svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Now: base.clock.Now, MaxIterations: 10}
	hyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{
		EngagementID: base.engID, RunID: base.runID, Title: "differential hypothesis",
	})
	require.NoError(t, err)
	eng, err := base.st.GetEngagement(base.ctx, base.engID)
	require.NoError(t, err)
	req := ExperimentRequest{
		EngagementID: base.engID, RunID: base.runID, HypothesisID: hyp.ID,
		SetupJSON: `{"kind":"differential"}`, Environment: string(eng.Environment.Effective()),
	}
	exp, err := svc.StartExperiment(base.ctx, req)
	if err != nil {
		var step *StepUpRequiredError
		if errors.As(err, &step) {
			creds := make([]DifferentialApproval, 0, len(step.RequiredApprovals))
			for _, need := range step.RequiredApprovals {
				base.approve(need.ApprovalID, need.ApprovalHash)
				creds = append(creds, DifferentialApproval{
					ActionClass: need.ActionClass, ApprovalID: need.ApprovalID, ApprovalHash: need.ApprovalHash,
				})
			}
			if len(creds) == 0 && step.ApprovalID != "" {
				base.approve(step.ApprovalID, step.ApprovalHash)
				creds = append(creds, DifferentialApproval{ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
			}
			req.Approvals = creds
			exp, err = svc.StartExperiment(base.ctx, req)
		}
	}
	require.NoError(t, err)
	_ = production
	return hyp.ID, exp.ID
}

func newDifferentialService(base *task9Base, client DifferentialClient) *DifferentialService {
	return &DifferentialService{
		Store: base.st, Artifacts: base.arts, Redactor: base.redactor,
		Client: client, Approvals: base.approvals, Caps: base.caps, Now: base.clock.Now,
	}
}

func TestDifferentialServiceCompareEvidenceAndApproval(t *testing.T) {
	t.Run("diff_summary_artifacts_evidence_links_and_caps", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		base.redactor.AddSecret("TOPSECRET")
		hypID, expID := seedExperimentForCompare(t, base, false)
		// StartExperiment consumed one action; reset counter expectation by reading current value.
		actionsBefore, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)

		client := &fakeDifferentialClient{responses: []HTTPResponse{
			{Status: 200, Headers: map[string]string{"Content-Type": "application/json", "Set-Cookie": "s=1"}, Body: []byte(`{"a":1,"password":"TOPSECRET"}`)},
			{Status: 500, Headers: map[string]string{"Content-Type": "application/json"}, Body: []byte(`{"a":1,"b":2,"password":"TOPSECRET"}`)},
		}}
		svc := newDifferentialService(base, client)
		res, err := svc.Compare(base.ctx, DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, NodeID: "node-diff", ExperimentID: expID,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a", Headers: map[string]string{"Accept": "application/json"}, AccountLabel: "alice"},
			Test:        RequestSpec{Method: "POST", URL: "http://allowed.example:8080/b", Body: []byte(`{"x":1}`), AccountLabel: "bob"},
			Compare:     CompareSpec{Status: true, Headers: []string{"Content-Type"}, BodyNormalize: "json", Hash: true},
			Environment: "lab", NonDestructive: true,
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		require.False(t, res.Same)
		require.True(t, res.StatusDiff)
		require.True(t, res.LengthDiff)
		require.True(t, res.StructureDiff)
		require.False(t, res.HashEqual)
		require.NotEmpty(t, res.Findings)
		require.Equal(t, []string{"status_diff", "length_diff", "structure_diff", "hash_diff"}, res.Findings)
		require.NotEmpty(t, res.EvidenceArtifactID)
		require.NotEmpty(t, res.EvidenceID)
		require.NotEmpty(t, res.BaselineArtifactID)
		require.NotEmpty(t, res.TestArtifactID)
		require.Equal(t, 2, client.callCount())
		reqs := client.recorded()
		require.Equal(t, "GET", reqs[0].Method)
		require.Equal(t, "POST", reqs[1].Method)
		require.Equal(t, base.runID, reqs[0].RunID)
		require.Equal(t, `{"x":1}`, string(reqs[1].Body))

		// Artifacts: response bodies untrusted + redacted; summary artifact evidence exists.
		var provs []string
		rows, err := base.st.DB().QueryContext(base.ctx, `SELECT provenance, trust, id FROM artifacts ORDER BY created_at, id`)
		require.NoError(t, err)
		for rows.Next() {
			var prov, trust, id string
			require.NoError(t, rows.Scan(&prov, &trust, &id))
			provs = append(provs, prov)
			if strings.Contains(prov, "differential") && strings.Contains(prov, "baseline") || strings.Contains(prov, "differential") && strings.Contains(prov, "test") {
				require.Equal(t, string(domain.ArtifactUntrusted), trust)
				data, _, rerr := base.arts.Read(base.ctx, id, 1<<20)
				require.NoError(t, rerr)
				require.NotContains(t, string(data), "TOPSECRET")
			}
		}
		require.NoError(t, rows.Err())
		require.NotEmpty(t, provs)
		summaryData, _, err := base.arts.Read(base.ctx, res.EvidenceArtifactID, 1<<20)
		require.NoError(t, err)
		require.Contains(t, string(summaryData), `"same":false`)
		require.Contains(t, string(summaryData), `"statusDiff":true`)
		require.Contains(t, string(summaryData), `"findings"`)
		require.NotContains(t, string(summaryData), "TOPSECRET")

		evs, err := base.st.ListEvidenceByRun(base.ctx, base.runID)
		require.NoError(t, err)
		foundEv := false
		for _, ev := range evs {
			if ev.ID == res.EvidenceID {
				foundEv = true
				require.Equal(t, domain.EvidenceKindArtifact, ev.Kind)
				require.Equal(t, res.EvidenceArtifactID, ev.ArtifactID)
				require.Equal(t, domain.EvidenceTrustDerived, ev.Trust)
			}
		}
		require.True(t, foundEv)

		// evidence_for links to hypothesis and experiment.
		links, err := base.st.ListCaseLinks(base.ctx, res.EvidenceID)
		require.NoError(t, err)
		linkedHyp, linkedExp := false, false
		for _, l := range links {
			if l.Kind == domain.CaseLinkEvidenceFor && l.FromCaseID == res.EvidenceID {
				if l.ToCaseID == hypID {
					linkedHyp = true
				}
				if l.ToCaseID == expID {
					linkedExp = true
				}
			}
		}
		require.True(t, linkedHyp)
		require.True(t, linkedExp)

		// Caps: actions +1, unique hosts 1, distinct non-empty accounts 2.
		actionsAfter, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, actionsBefore+1, actionsAfter)
		hosts, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricHosts)
		require.NoError(t, err)
		require.Equal(t, 1, hosts)
		accounts, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricAccounts)
		require.NoError(t, err)
		require.Equal(t, 2, accounts)

		// Events are sanitized: no bodies, headers or secrets.
		evPayloads := base.eventPayloadsAnyActor("research_differential_compared")
		require.Len(t, evPayloads, 1)
		raw, _ := json.Marshal(evPayloads[0])
		require.NotContains(t, string(raw), "TOPSECRET")
		require.NotContains(t, string(raw), "password")
		require.Equal(t, expID, evPayloads[0]["experiment_id"])
		require.Equal(t, hypID, evPayloads[0]["hypothesis_id"])
		require.Equal(t, false, evPayloads[0]["same"])

		// Deterministic second run with identical responses.
		client.set([]HTTPResponse{
			{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: []byte(`{"a":1,"password":"TOPSECRET"}`)},
			{Status: 500, Headers: map[string]string{"Content-Type": "application/json"}, Body: []byte(`{"a":1,"b":2,"password":"TOPSECRET"}`)},
		}, nil)
		res2, err := svc.Compare(base.ctx, DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, NodeID: "node-diff", ExperimentID: expID,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a", Headers: map[string]string{"Accept": "application/json"}, AccountLabel: "alice"},
			Test:        RequestSpec{Method: "POST", URL: "http://allowed.example:8080/b", Body: []byte(`{"x":1}`), AccountLabel: "bob"},
			Compare:     CompareSpec{Status: true, Headers: []string{"Content-Type"}, BodyNormalize: "json", Hash: true},
			Environment: "lab", NonDestructive: true,
		})
		require.NoError(t, err)
		require.Equal(t, res.Findings, res2.Findings)
		require.Equal(t, res.Same, res2.Same)
		require.Equal(t, res.StatusDiff, res2.StatusDiff)
		require.Equal(t, res.LengthDiff, res2.LengthDiff)
		require.Equal(t, res.StructureDiff, res2.StructureDiff)
		require.Equal(t, res.HashEqual, res2.HashEqual)
	})

	t.Run("same_response_summary", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, false)
		sameBody := `{"a":1,"b":[1,2]}`
		client := &fakeDifferentialClient{responses: []HTTPResponse{
			{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: []byte(sameBody)},
			{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: []byte(sameBody)},
		}}
		svc := newDifferentialService(base, client)
		res, err := svc.Compare(base.ctx, DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, ExperimentID: expID,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Compare:     CompareSpec{Status: true, Headers: []string{"Content-Type"}, BodyNormalize: "json", Hash: true},
			Environment: "lab", NonDestructive: true,
		})
		require.NoError(t, err)
		require.True(t, res.Same)
		require.False(t, res.StatusDiff)
		require.False(t, res.LengthDiff)
		require.False(t, res.StructureDiff)
		require.True(t, res.HashEqual)
		require.Empty(t, res.Findings)
	})

	t.Run("out_of_scope_before_client_and_no_caps", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, false)
		actionsBefore, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		client := &fakeDifferentialClient{responses: []HTTPResponse{{Status: 200, Body: []byte("ok")}, {Status: 200, Body: []byte("ok")}}}
		svc := newDifferentialService(base, client)
		_, err = svc.Compare(base.ctx, DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, ExperimentID: expID,
			Baseline:    RequestSpec{Method: "GET", URL: "http://evil.example:8080/a"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab", NonDestructive: true,
		})
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Zero(t, client.callCount())
		actionsAfter, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, actionsBefore, actionsAfter)
	})

	t.Run("rate_limit_error_propagates_and_events", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, false)
		rateErr := &ratelimit.LimitError{Reason: ratelimit.ReasonRateLimited, RetryAfter: time.Second}
		client := &fakeDifferentialClient{errs: []error{rateErr}}
		svc := newDifferentialService(base, client)
		_, err := svc.Compare(base.ctx, DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, ExperimentID: expID,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab", NonDestructive: true,
		})
		require.Error(t, err)
		var limitErr *ratelimit.LimitError
		require.ErrorAs(t, err, &limitErr)
		require.Equal(t, ratelimit.ReasonRateLimited, limitErr.Reason)
		require.NotEmpty(t, base.eventPayloadsAnyActor("research_rate_limited"))
	})

	t.Run("production_step_up_approval_consume_replay_and_tamper", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentProduction, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, true)
		actionsBefore, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		client := &fakeDifferentialClient{responses: []HTTPResponse{
			{Status: 200, Body: []byte(`{"a":1}`)}, {Status: 200, Body: []byte(`{"a":1}`)},
		}}
		svc := newDifferentialService(base, client)
		req := DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, NodeID: "node-prod", ExperimentID: expID,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "production", NonDestructive: true,
		}
		_, err = svc.Compare(base.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.ElementsMatch(t, []string{"experiment_run", "live_verification"}, step.RequiredClasses)
		require.Len(t, step.RequiredApprovals, 2)
		require.Zero(t, client.callCount())
		actionsAfter, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, actionsBefore, actionsAfter)

		for _, need := range step.RequiredApprovals {
			base.approve(need.ApprovalID, need.ApprovalHash)
		}
		creds := make([]DifferentialApproval, 0, len(step.RequiredApprovals))
		for _, need := range step.RequiredApprovals {
			creds = append(creds, DifferentialApproval{ActionClass: need.ActionClass, ApprovalID: need.ApprovalID, ApprovalHash: need.ApprovalHash})
		}

		// Supplying only one of two required approvals must not consume it and
		// must report the remaining class.
		partial := req
		partial.Approvals = []DifferentialApproval{creds[0]}
		_, err = svc.Compare(base.ctx, partial)
		var partialStep *StepUpRequiredError
		require.ErrorAs(t, err, &partialStep)
		require.Equal(t, []string{creds[1].ActionClass}, partialStep.RequiredClasses)
		require.Zero(t, client.callCount())
		storedFirst, err := base.st.GetApproval(base.ctx, creds[0].ApprovalID)
		require.NoError(t, err)
		require.True(t, storedFirst.ConsumedAt.IsZero(), "partial approval set must not burn supplied approvals")

		tampered := req
		tampered.Test.Body = []byte(`{"tampered":true}`)
		tampered.Approvals = creds
		_, err = svc.Compare(base.ctx, tampered)
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		require.Zero(t, client.callCount())
		for _, cred := range creds {
			stored, gerr := base.st.GetApproval(base.ctx, cred.ApprovalID)
			require.NoError(t, gerr)
			require.True(t, stored.ConsumedAt.IsZero(), "hash mismatch must not consume any approval")
		}

		req.Approvals = creds
		res, err := svc.Compare(base.ctx, req)
		require.NoError(t, err)
		require.True(t, res.Same)
		require.Equal(t, 2, client.callCount())
		for _, cred := range creds {
			stored, gerr := base.st.GetApproval(base.ctx, cred.ApprovalID)
			require.NoError(t, gerr)
			require.False(t, stored.ConsumedAt.IsZero())
		}

		// Replay rejected without new client calls.
		_, err = svc.Compare(base.ctx, req)
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
		require.Equal(t, 2, client.callCount())
	})

	t.Run("production_destructive_requires_destructive_and_live_verification", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentProduction, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, true)
		client := &fakeDifferentialClient{responses: []HTTPResponse{
			{Status: 200, Body: []byte("ok")}, {Status: 200, Body: []byte("ok")},
		}}
		svc := newDifferentialService(base, client)
		req := DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, ExperimentID: expID,
			Baseline:    RequestSpec{Method: "PUT", URL: "http://allowed.example:8080/item", Body: []byte("x")},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/item"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "production",
		}
		_, err := svc.Compare(base.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.Contains(t, step.RequiredClasses, "destructive")
		require.Contains(t, step.RequiredClasses, "live_verification")
		require.Contains(t, step.RequiredClasses, "experiment_run")
		require.Len(t, step.RequiredApprovals, 3)
		require.Zero(t, client.callCount())

		for _, need := range step.RequiredApprovals {
			base.approve(need.ApprovalID, need.ApprovalHash)
		}
		creds := make([]DifferentialApproval, 0, len(step.RequiredApprovals))
		for _, need := range step.RequiredApprovals {
			creds = append(creds, DifferentialApproval{ActionClass: need.ActionClass, ApprovalID: need.ApprovalID, ApprovalHash: need.ApprovalHash})
		}
		req.Approvals = creds
		_, err = svc.Compare(base.ctx, req)
		require.NoError(t, err)
		reqs := client.recorded()
		require.Len(t, reqs, 2)
		require.True(t, reqs[0].DestructiveApproved)
		require.False(t, reqs[1].DestructiveApproved)
		for _, cred := range creds {
			stored, gerr := base.st.GetApproval(base.ctx, cred.ApprovalID)
			require.NoError(t, gerr)
			require.False(t, stored.ConsumedAt.IsZero())
		}
		_, err = svc.Compare(base.ctx, req)
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
	})

	t.Run("lab_strict_destructive_requires_experiment_run_and_destructive", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeStrict,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, false)
		client := &fakeDifferentialClient{responses: []HTTPResponse{
			{Status: 200, Body: []byte("ok")}, {Status: 200, Body: []byte("ok")},
		}}
		svc := newDifferentialService(base, client)
		req := DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, ExperimentID: expID,
			Baseline:    RequestSpec{Method: "DELETE", URL: "http://allowed.example:8080/item"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/item"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab",
		}
		_, err := svc.Compare(base.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.ElementsMatch(t, []string{"experiment_run", "destructive"}, step.RequiredClasses)
		require.Zero(t, client.callCount())
		for _, need := range step.RequiredApprovals {
			base.approve(need.ApprovalID, need.ApprovalHash)
		}
		creds := make([]DifferentialApproval, 0, len(step.RequiredApprovals))
		for _, need := range step.RequiredApprovals {
			creds = append(creds, DifferentialApproval{ActionClass: need.ActionClass, ApprovalID: need.ApprovalID, ApprovalHash: need.ApprovalHash})
		}
		req.Approvals = creds
		_, err = svc.Compare(base.ctx, req)
		require.NoError(t, err)
		require.Equal(t, 2, client.callCount())
		for _, cred := range creds {
			stored, gerr := base.st.GetApproval(base.ctx, cred.ApprovalID)
			require.NoError(t, gerr)
			require.False(t, stored.ConsumedAt.IsZero())
		}
	})

	t.Run("cross_engagement_client_is_denied_before_calls", func(t *testing.T) {
		baseA := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		baseB := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, baseB)
		_, expIDB := seedExperimentForCompare(t, baseB, false)
		matcher := compileTestMatcher(t, []domain.ScopeRule{
			{ID: "allow-b", EngagementID: baseA.engID, Type: domain.ScopeDomain, Value: "allowed.example", Ports: "8080"},
		})
		egress := &fakeEgress{ep: ProxyEndpoint{ProxyURL: "http://proxy.invalid:8080", NetworkMode: "proxy"}}
		clientA, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: "eng-u5-t9-foreign-a", Matcher: matcher, Limiter: testLimiter(0),
			Egress: egress, Redactor: baseB.redactor, Store: baseB.st, Timeout: time.Second, Now: baseB.clock.Now,
		})
		require.NoError(t, err)
		svc := newDifferentialService(baseB, clientA)
		_, err = svc.Compare(baseB.ctx, DifferentialRequest{
			EngagementID: baseB.engID, RunID: baseB.runID, ExperimentID: expIDB,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab", NonDestructive: true,
		})
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Zero(t, egress.count(), "foreign client must not resolve egress/credentials")
	})

	t.Run("destructive_requires_approval_and_flag", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, false)
		client := &fakeDifferentialClient{responses: []HTTPResponse{
			{Status: 200, Body: []byte("ok")}, {Status: 200, Body: []byte("ok")},
		}}
		svc := newDifferentialService(base, client)
		req := DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, ExperimentID: expID,
			Baseline:    RequestSpec{Method: "PUT", URL: "http://allowed.example:8080/item", Body: []byte("x")},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/item"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab",
		}
		_, err := svc.Compare(base.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.Contains(t, step.RequiredClasses, "destructive")
		require.Zero(t, client.callCount())

		// NonDestructive assertion with a destructive method is rejected.
		contradiction := req
		contradiction.NonDestructive = true
		_, err = svc.Compare(base.ctx, contradiction)
		require.Error(t, err)
		require.Zero(t, client.callCount())

		base.approve(step.ApprovalID, step.ApprovalHash)
		req.ApprovalID, req.ApprovalHash = step.ApprovalID, step.ApprovalHash
		_, err = svc.Compare(base.ctx, req)
		require.NoError(t, err)
		reqs := client.recorded()
		require.Len(t, reqs, 2)
		require.True(t, reqs[0].DestructiveApproved)
		require.False(t, reqs[1].DestructiveApproved)

		_, err = svc.Compare(base.ctx, req)
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
	})

	t.Run("hosts_accounts_actions_caps_fail_closed_before_client", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":1,"max_accounts":1}`, "", "", `[]`)
		addDifferentialScopeRules(t, base)
		_, expID := seedExperimentForCompare(t, base, false)
		client := &fakeDifferentialClient{responses: []HTTPResponse{{Status: 200}, {Status: 200}}}
		svc := newDifferentialService(base, client)
		_, err := svc.Compare(base.ctx, DifferentialRequest{
			EngagementID: base.engID, RunID: base.runID, ExperimentID: expID,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Test:        RequestSpec{Method: "GET", URL: "http://other.example:8080/b"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab", NonDestructive: true,
		})
		require.ErrorIs(t, err, ErrCapReached)
		require.Zero(t, client.callCount())
		foundHosts := false
		for _, p := range base.eventPayloads("cap_reached") {
			if p["metric"] == "hosts" {
				foundHosts = true
			}
		}
		require.True(t, foundHosts)

		base2 := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_hosts":5,"max_accounts":1}`, "", "", `[]`)
		addDifferentialScopeRules(t, base2)
		_, expID2 := seedExperimentForCompare(t, base2, false)
		client2 := &fakeDifferentialClient{responses: []HTTPResponse{{Status: 200}, {Status: 200}}}
		svc2 := newDifferentialService(base2, client2)
		_, err = svc2.Compare(base2.ctx, DifferentialRequest{
			EngagementID: base2.engID, RunID: base2.runID, ExperimentID: expID2,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a", AccountLabel: "alice"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/b", AccountLabel: "bob"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab", NonDestructive: true,
		})
		require.ErrorIs(t, err, ErrCapReached)
		require.Zero(t, client2.callCount())
		foundAccounts := false
		for _, p := range base2.eventPayloads("cap_reached") {
			if p["metric"] == "accounts" {
				foundAccounts = true
			}
		}
		require.True(t, foundAccounts)

		base3 := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":1,"max_hosts":5,"max_accounts":5}`, "", "", `[]`)
		addDifferentialScopeRules(t, base3)
		_, expID3 := seedExperimentForCompare(t, base3, false)
		// SeedExperimentForCompare consumed the single action already.
		client3 := &fakeDifferentialClient{responses: []HTTPResponse{{Status: 200}, {Status: 200}}}
		svc3 := newDifferentialService(base3, client3)
		_, err = svc3.Compare(base3.ctx, DifferentialRequest{
			EngagementID: base3.engID, RunID: base3.runID, ExperimentID: expID3,
			Baseline:    RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Test:        RequestSpec{Method: "GET", URL: "http://allowed.example:8080/a"},
			Compare:     CompareSpec{Status: true, BodyNormalize: "text"},
			Environment: "lab", NonDestructive: true,
		})
		require.ErrorIs(t, err, ErrCapReached)
		require.Zero(t, client3.callCount())
		foundActions := false
		for _, p := range base3.eventPayloads("cap_reached") {
			if p["metric"] == "actions" {
				foundActions = true
			}
		}
		require.True(t, foundActions)
	})

	t.Run("build_variant_specs_deterministic", func(t *testing.T) {
		baseReq := RequestSpec{
			Method: "POST", URL: "http://allowed.example:8080/api",
			Headers: map[string]string{"X-Test": "1"}, Body: []byte(`{"a":1}`), AccountLabel: "base",
		}
		axes := VariantAxes{
			Roles:    []string{"user", "admin", "user"},
			Tenants:  []string{"tenant-b", "tenant-a"},
			Versions: []string{"v2", "v1"},
			States:   []string{"active"},
		}
		v1 := BuildVariantSpecs(baseReq, axes)
		v2 := BuildVariantSpecs(baseReq, axes)
		require.Equal(t, v1, v2)
		require.Len(t, v1, 2*2*2*1)
		require.Equal(t, "role=admin;tenant=tenant-a;version=v1;state=active", v1[0].Label)
		require.Equal(t, "admin", v1[0].Role)
		require.Equal(t, "tenant-a", v1[0].Tenant)
		require.Equal(t, "v1", v1[0].Version)
		require.Equal(t, "active", v1[0].State)
		require.Equal(t, "admin@tenant-a", v1[0].Request.AccountLabel)
		require.Equal(t, "POST", v1[0].Request.Method)
		// Deep copy: mutating one variant does not affect base or another variant.
		v1[0].Request.Headers["X-Test"] = "mutated"
		v1[0].Request.Body[0] = 'X'
		require.Equal(t, "1", baseReq.Headers["X-Test"])
		require.Equal(t, `{"a":1}`, string(baseReq.Body))
		require.Equal(t, "1", v1[1].Request.Headers["X-Test"])
		require.Equal(t, `{"a":1}`, string(v1[1].Request.Body))

		empty := BuildVariantSpecs(baseReq, VariantAxes{})
		require.Len(t, empty, 1)
		require.Equal(t, "base", empty[0].Label)
		require.Equal(t, baseReq.URL, empty[0].Request.URL)
		_ = fmt.Sprintf
	})
}
