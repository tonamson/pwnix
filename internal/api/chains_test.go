package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func createNotifyChainViaAPI(t *testing.T, env *notifyChainTestEnv, findingID string, body map[string]any) map[string]any {
	t.Helper()
	resp, data := env.do(http.MethodPost, "/api/v1/findings/"+findingID+"/chains", body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	return decodeObject(t, data)
}

func TestChainsAPICreateListRejectValidationAndIsolation(t *testing.T) {
	env := newNotifyChainTestEnv(t)
	const secret = "CHAIN_SECRET_SENTINEL_9f2a"
	env.redactor.AddSecret(secret)

	eng1 := seedNotifyChainEngagement(t, env.st, *env.now, "Chain engagement one")
	run1 := seedNotifyChainRun(t, env.st, *env.now, eng1, "run one")
	f1 := seedNotifyChainFinding(t, env, eng1, run1.ID, "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedNotifyChainFinding(t, env, eng1, run1.ID, "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	f3 := seedNotifyChainFinding(t, env, eng1, run1.ID, "Unrelated finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)

	eng2 := seedNotifyChainEngagement(t, env.st, *env.now, "Chain engagement two")
	run2 := seedNotifyChainRun(t, env.st, *env.now, eng2, "run two")
	fOther := seedNotifyChainFinding(t, env, eng2, run2.ID, "Foreign finding", domain.SeverityHigh, domain.VerificationPolicyStandard, true)

	run1b := seedNotifyChainRun(t, env.st, *env.now, eng1, "run one b")
	fRun1b := seedNotifyChainFinding(t, env, eng1, run1b.ID, "Other run finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)

	authCases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/runs/" + run1.ID + "/chains"},
		{http.MethodGet, "/api/v1/findings/" + f1.ID + "/chains"},
		{http.MethodPost, "/api/v1/findings/" + f1.ID + "/chains"},
		{http.MethodPost, "/api/v1/chains/ch-1/verify"},
		{http.MethodPost, "/api/v1/chains/ch-1/reject"},
	}
	for _, tc := range authCases {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}

	steps := []map[string]any{
		{"order": 1, "finding_id": f1.ID, "action": "first step", "evidence": "ev1"},
		{"order": 2, "finding_id": f2.ID, "action": "second step", "evidence": "ev2"},
	}
	created := createNotifyChainViaAPI(t, env, f1.ID, map[string]any{
		"title":              "Gadget chain " + secret,
		"member_finding_ids": []string{f1.ID, f2.ID},
		"steps":              steps,
		"prerequisites":      []string{"prereq one"},
		"proposed_severity":  "critical",
		"summary":            "summary " + secret,
		"impact":             "impact " + secret,
		"remediation":        "fix the chain",
	})
	chainID := created["id"].(string)
	require.NotEmpty(t, chainID)
	require.Equal(t, domain.FindingChainStatusCandidate, created["status"])
	require.Equal(t, "medium", created["chain_severity"], "candidate chain severity must be the max member severity")
	require.Equal(t, "critical", created["proposed_severity"])
	require.Equal(t, eng1, created["engagement_id"])
	require.Equal(t, run1.ID, created["run_id"])
	require.Equal(t, "api", created["provenance_node"])
	require.NotContains(t, string(mustChainJSONBytes(created)), secret)
	require.Contains(t, created["title"].(string), "[REDACTED]")
	createdSteps, ok := created["steps"].([]any)
	require.True(t, ok)
	require.Len(t, createdSteps, 2)
	firstStep := createdSteps[0].(map[string]any)
	require.Equal(t, float64(1), firstStep["seq"])
	require.Equal(t, f1.ID, firstStep["finding_id"])
	require.Equal(t, float64(2), createdSteps[1].(map[string]any)["seq"])
	require.Equal(t, f2.ID, createdSteps[1].(map[string]any)["finding_id"])

	// Events are redacted and the chain hash is valid.
	createEvents := eventsOfKind(t, env.st, "finding_chain_created")
	require.Len(t, createEvents, 1)
	require.NotContains(t, createEvents[0].PayloadJSON, secret)
	require.Contains(t, createEvents[0].PayloadJSON, chainID)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Duplicate member set is deduped by ChainService and returns the existing chain.
	dup := createNotifyChainViaAPI(t, env, f2.ID, map[string]any{
		"title":              "Duplicate chain",
		"member_finding_ids": []string{f2.ID, f1.ID},
		"steps": []map[string]any{
			{"order": 1, "finding_id": f2.ID, "action": "second first", "evidence": "ev2"},
			{"order": 2, "finding_id": f1.ID, "action": "first second", "evidence": "ev1"},
		},
		"proposed_severity": "high",
		"summary":           "duplicate",
		"impact":            "duplicate",
		"remediation":       "duplicate",
	})
	require.Equal(t, chainID, dup["id"])
	require.Len(t, eventsOfKind(t, env.st, "finding_chain_deduped"), 1)

	// A chain in another engagement is visible only in that engagement's routes.
	otherChain := createNotifyChainViaAPI(t, env, fOther.ID, map[string]any{
		"title":              "Other engagement chain",
		"member_finding_ids": []string{fOther.ID},
		"steps":              []map[string]any{{"order": 1, "finding_id": fOther.ID, "action": "foreign", "evidence": "ev"}},
		"proposed_severity":  "high",
		"summary":            "other",
		"impact":             "other",
		"remediation":        "other",
	})
	require.NotEqual(t, chainID, otherChain["id"])

	var chainList struct {
		Data []map[string]any `json:"data"`
	}
	resp, data := env.do(http.MethodGet, "/api/v1/runs/"+run1.ID+"/chains", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secret)
	require.NoError(t, json.Unmarshal(data, &chainList))
	require.Len(t, chainList.Data, 1)
	require.Equal(t, chainID, chainList.Data[0]["id"])
	require.Len(t, chainList.Data[0]["steps"].([]any), 2)

	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run2.ID+"/chains", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &chainList))
	require.Len(t, chainList.Data, 1)
	require.Equal(t, otherChain["id"], chainList.Data[0]["id"])

	resp, data = env.do(http.MethodGet, "/api/v1/findings/"+f1.ID+"/chains", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &chainList))
	require.Len(t, chainList.Data, 1)
	require.Equal(t, chainID, chainList.Data[0]["id"])

	resp, data = env.do(http.MethodGet, "/api/v1/findings/"+f2.ID+"/chains", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &chainList))
	require.Len(t, chainList.Data, 1)

	resp, data = env.do(http.MethodGet, "/api/v1/findings/"+f3.ID+"/chains", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &chainList))
	require.Empty(t, chainList.Data)
	require.Contains(t, string(data), `"data":[]`)

	resp, data = env.do(http.MethodGet, "/api/v1/findings/missing/chains", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/runs/missing/chains", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Cross-engagement, cross-run, missing members and invalid fields are rejected.
	crossBodies := []struct {
		name string
		body map[string]any
	}{
		{"cross engagement member", map[string]any{
			"title": "Cross", "member_finding_ids": []string{f1.ID, fOther.ID},
			"steps":             []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}, {"order": 2, "finding_id": fOther.ID, "action": "b", "evidence": "e"}},
			"proposed_severity": "high", "summary": "s", "impact": "i", "remediation": "r",
		}},
		{"cross run member", map[string]any{
			"title": "Cross run", "member_finding_ids": []string{f1.ID, fRun1b.ID},
			"steps":             []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}, {"order": 2, "finding_id": fRun1b.ID, "action": "b", "evidence": "e"}},
			"proposed_severity": "high", "summary": "s", "impact": "i", "remediation": "r",
		}},
		{"missing member", map[string]any{
			"title": "Missing", "member_finding_ids": []string{f1.ID, "missing-finding"},
			"steps":             []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}},
			"proposed_severity": "high", "summary": "s", "impact": "i", "remediation": "r",
		}},
		{"missing title", map[string]any{
			"member_finding_ids": []string{f1.ID}, "steps": []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}},
			"proposed_severity": "high", "summary": "s", "impact": "i", "remediation": "r",
		}},
		{"invalid proposed severity", map[string]any{
			"title": "Bad severity", "member_finding_ids": []string{f1.ID},
			"steps":             []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}},
			"proposed_severity": "urgent", "summary": "s", "impact": "i", "remediation": "r",
		}},
		{"steps missing member coverage", map[string]any{
			"title": "Partial steps", "member_finding_ids": []string{f1.ID, f2.ID},
			"steps":             []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}},
			"proposed_severity": "high", "summary": "s", "impact": "i", "remediation": "r",
		}},
		{"unknown field", map[string]any{
			"title": "Unknown", "member_finding_ids": []string{f1.ID}, "bogus": true,
			"steps": []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}},
		}},
	}
	for _, tc := range crossBodies {
		resp, data = env.do(http.MethodPost, "/api/v1/findings/"+f1.ID+"/chains", tc.body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.name+": "+string(data))
	}
	resp, data = env.do(http.MethodPost, "/api/v1/findings/"+fOther.ID+"/chains", map[string]any{
		"title": "Reverse cross", "member_finding_ids": []string{f1.ID},
		"steps":             []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}},
		"proposed_severity": "high", "summary": "s", "impact": "i", "remediation": "r",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/findings/missing/chains", map[string]any{"title": "Missing anchor"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// No extra chain rows were created by rejected proposals.
	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run1.ID+"/chains", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &chainList))
	require.Len(t, chainList.Data, 1)

	// Reject requires a reason, works only on candidates, and redacts events.
	candidate := createNotifyChainViaAPI(t, env, f1.ID, map[string]any{
		"title": "Reject candidate", "member_finding_ids": []string{f1.ID, f3.ID},
		"steps": []map[string]any{
			{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"},
			{"order": 2, "finding_id": f3.ID, "action": "b", "evidence": "e"},
		},
		"proposed_severity": "medium", "summary": "s", "impact": "i", "remediation": "r",
	})
	candidateID := candidate["id"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+candidateID+"/reject", map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+candidateID+"/reject", map[string]any{"reason": "x", "bogus": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+candidateID+"/reject", map[string]any{"reason": "duplicate " + secret})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rejected := decodeObject(t, data)
	require.Equal(t, domain.FindingChainStatusRejected, rejected["status"])
	require.Equal(t, candidateID, rejected["id"])
	rejectedEvents := eventsOfKind(t, env.st, "finding_chain_rejected")
	require.Len(t, rejectedEvents, 1)
	require.NotContains(t, rejectedEvents[0].PayloadJSON, secret)
	require.Contains(t, rejectedEvents[0].PayloadJSON, "[REDACTED]")
	require.Contains(t, rejectedEvents[0].PayloadJSON, candidateID)

	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+candidateID+"/reject", map[string]any{"reason": "again"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/chains/missing/reject", map[string]any{"reason": "x"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+candidateID+"/verify", map[string]any{})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Existing shared approval and M7 settings routes remain reachable.
	resp, data = env.do(http.MethodGet, "/api/v1/approvals", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/settings/rate-limits", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestChainsAPIVerifyStepUpApprovalConsumeAndErrors(t *testing.T) {
	env := newNotifyChainTestEnv(t)
	const secret = "VERIFY_SECRET_SENTINEL_44b1"
	env.redactor.AddSecret(secret)

	eng1 := seedNotifyChainEngagement(t, env.st, *env.now, "Verify engagement")
	run1 := seedNotifyChainRun(t, env.st, *env.now, eng1, "verify run")
	f1 := seedNotifyChainFinding(t, env, eng1, run1.ID, "Entry low", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedNotifyChainFinding(t, env, eng1, run1.ID, "Impact medium", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	f3 := seedNotifyChainFinding(t, env, eng1, run1.ID, "Tamper medium", domain.SeverityMedium, domain.VerificationPolicyStandard, true)

	chain := createNotifyChainViaAPI(t, env, f1.ID, map[string]any{
		"title": "Verify gadget chain", "member_finding_ids": []string{f1.ID, f2.ID},
		"steps": []map[string]any{
			{"order": 1, "finding_id": f1.ID, "action": "step one", "evidence": "ev1"},
			{"order": 2, "finding_id": f2.ID, "action": "step two", "evidence": "ev2"},
		},
		"prerequisites": []string{"prereq"}, "proposed_severity": "critical",
		"summary": "summary", "impact": "impact", "remediation": "remediation",
	})
	chainID := chain["id"].(string)

	passes := []map[string]any{
		{"poc_run_id": "pr-1", "artifact_id": "art-1", "finding_id": f1.ID, "passed": true, "mode": "lab_replica"},
		{"poc_run_id": "pr-2", "artifact_id": "art-2", "finding_id": f2.ID, "passed": true, "mode": "lab_replica"},
	}
	verifyBody := func(approvalID, approvalHash string, passes []map[string]any, impact, severity string) map[string]any {
		body := map[string]any{
			"member_finding_ids":        []string{f1.ID, f2.ID},
			"replay_passes":             passes,
			"mode":                      "lab_replica",
			"evidence_ids":              []string{"ev-1"},
			"reproduction_artifact_ids": []string{"repro-1"},
			"demonstrated_impact":       impact,
			"demonstrated_severity":     severity,
			"verified_by":               "verifier",
		}
		if approvalID != "" {
			body["approval_id"] = approvalID
		}
		if approvalHash != "" {
			body["approval_hash"] = approvalHash
		}
		return body
	}

	// Missing approval returns 409 step_up_required with a pending poc_replay approval.
	resp, data := env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody("", "", passes, "demonstrated impact "+secret, "critical"))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secret)
	stepUp := decodeObject(t, data)
	require.Equal(t, "step_up_required", stepUp["error"])
	approvalID := stepUp["approval_id"].(string)
	approvalHash := stepUp["approval_hash"].(string)
	require.NotEmpty(t, approvalID)
	require.NotEmpty(t, approvalHash)
	require.Equal(t, "poc_replay", stepUp["approval_kind"])
	require.Equal(t, []any{"poc_replay"}, stepUp["required_classes"])
	require.NotEmpty(t, stepUp["reason"])
	storedChain, err := env.st.GetFindingChain(env.ctx, chainID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, storedChain.Status, "step-up must not change chain status")
	pending, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, eng1)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.Equal(t, approvalID, pending[0].ID)
	require.Equal(t, domain.ApprovalKindPocReplay, pending[0].ApprovalKind)
	require.Equal(t, eng1, pending[0].EngagementID)
	require.Equal(t, run1.ID, pending[0].RunID)

	// Re-requesting before approval reuses the same pending approval.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody("", "", passes, "demonstrated impact "+secret, "critical"))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	again := decodeObject(t, data)
	require.Equal(t, "step_up_required", again["error"])
	require.Equal(t, approvalID, again["approval_id"])
	pending, err = env.st.ListApprovals(env.ctx, domain.ApprovalPending, eng1)
	require.NoError(t, err)
	require.Len(t, pending, 1)

	// Presenting the still-pending approval keeps returning 409 step_up_required.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody(approvalID, approvalHash, passes, "demonstrated impact", "critical"))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "step_up_required", decodeObject(t, data)["error"])

	// Approve via the shared U1 approvals API.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "approved"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "approved", decodeObject(t, data)["status"])

	// Failed replay leaves the chain candidate and does not consume the approval.
	failedPasses := []map[string]any{
		{"poc_run_id": "pr-1", "artifact_id": "art-1", "finding_id": f1.ID, "passed": false, "mode": "lab_replica"},
		{"poc_run_id": "pr-2", "artifact_id": "art-2", "finding_id": f2.ID, "passed": true, "mode": "lab_replica"},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody(approvalID, approvalHash, failedPasses, "demonstrated impact "+secret, "critical"))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "chain_replay_failed", errorCode(t, data))
	storedChain, err = env.st.GetFindingChain(env.ctx, chainID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, storedChain.Status)
	approvalRow, err := env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.True(t, approvalRow.ConsumedAt.IsZero(), "failed replay must not consume the approval")

	// in_scope_target passes never verify a chain.
	inScopePasses := []map[string]any{
		{"poc_run_id": "pr-in-1", "artifact_id": "art-in-1", "finding_id": f1.ID, "passed": true, "mode": "in_scope_target"},
		{"poc_run_id": "pr-in-2", "artifact_id": "art-in-2", "finding_id": f2.ID, "passed": true, "mode": "in_scope_target"},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody(approvalID, approvalHash, inScopePasses, "demonstrated impact "+secret, "critical"))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "chain_replay_insufficient", errorCode(t, data))
	storedChain, err = env.st.GetFindingChain(env.ctx, chainID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, storedChain.Status)
	approvalRow, err = env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.True(t, approvalRow.ConsumedAt.IsZero())

	// Successful retry consumes the shared approval atomically and verifies.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody(approvalID, approvalHash, passes, "demonstrated impact "+secret, "critical"))
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secret)
	verified := decodeObject(t, data)
	require.Equal(t, domain.FindingChainStatusVerified, verified["status"])
	require.Equal(t, "critical", verified["chain_severity"])
	require.Equal(t, approvalID, verified["approval_id"])
	require.Equal(t, "repro-1", verified["verification_artifact_id"])
	recordJSON, _ := verified["verification_record_json"].(string)
	require.Contains(t, recordJSON, approvalID)
	require.Contains(t, recordJSON, approvalHash)
	require.Contains(t, recordJSON, "lab_replica")
	require.Contains(t, recordJSON, f1.ID)
	require.Contains(t, recordJSON, f2.ID)
	approvalRow, err = env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.False(t, approvalRow.ConsumedAt.IsZero())
	require.Equal(t, "chain:"+chainID, approvalRow.ConsumedRef)
	verifiedEvents := eventsOfKind(t, env.st, "finding_chain_verified")
	require.Len(t, verifiedEvents, 1)
	require.NotContains(t, verifiedEvents[0].PayloadJSON, secret)
	require.Contains(t, verifiedEvents[0].PayloadJSON, chainID)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Verified chains cannot be rejected or re-verified.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/reject", map[string]any{"reason": "downgrade"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody(approvalID, approvalHash, passes, "demonstrated impact", "critical"))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Double-consume: a second candidate chain reusing the consumed approval is rejected.
	chain2 := createNotifyChainViaAPI(t, env, f1.ID, map[string]any{
		"title": "Second candidate", "member_finding_ids": []string{f1.ID},
		"steps":             []map[string]any{{"order": 1, "finding_id": f1.ID, "action": "a", "evidence": "e"}},
		"proposed_severity": "low", "summary": "s", "impact": "i", "remediation": "r",
	})
	chain2ID := chain2["id"].(string)
	// Member mismatch is rejected before approval consumption.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain2ID+"/verify", map[string]any{
		"member_finding_ids": []string{f2.ID}, "mode": "lab_replica",
		"replay_passes": []map[string]any{
			{"poc_run_id": "pr-mm", "artifact_id": "art-mm", "finding_id": f2.ID, "passed": true, "mode": "lab_replica"},
		},
		"demonstrated_impact": "impact", "demonstrated_severity": "low",
		"approval_id": approvalID, "approval_hash": approvalHash,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain2ID+"/verify", map[string]any{
		"member_finding_ids": []string{f1.ID}, "mode": "lab_replica",
		"replay_passes": []map[string]any{
			{"poc_run_id": "pr-c2", "artifact_id": "art-c2", "finding_id": f1.ID, "passed": true, "mode": "lab_replica"},
		},
		"reproduction_artifact_ids": []string{"repro-c2"},
		"demonstrated_impact":       "impact", "demonstrated_severity": "low",
		"approval_id": approvalID, "approval_hash": approvalHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_consumed", errorCode(t, data))
	storedChain2, err := env.st.GetFindingChain(env.ctx, chain2ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, storedChain2.Status)

	// Expired approval is rejected with 409 and leaves the chain candidate.
	chain3 := createNotifyChainViaAPI(t, env, f2.ID, map[string]any{
		"title": "Expiring candidate", "member_finding_ids": []string{f2.ID},
		"steps":             []map[string]any{{"order": 1, "finding_id": f2.ID, "action": "a", "evidence": "e"}},
		"proposed_severity": "medium", "summary": "s", "impact": "i", "remediation": "r",
	})
	chain3ID := chain3["id"].(string)
	passes3 := []map[string]any{
		{"poc_run_id": "pr-3", "artifact_id": "art-3", "finding_id": f2.ID, "passed": true, "mode": "lab_replica"},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain3ID+"/verify", map[string]any{
		"member_finding_ids": []string{f2.ID}, "mode": "lab_replica", "replay_passes": passes3,
		"reproduction_artifact_ids": []string{"repro-3"},
		"demonstrated_impact":       "impact", "demonstrated_severity": "medium",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step3 := decodeObject(t, data)
	require.Equal(t, "step_up_required", step3["error"])
	appr3ID := step3["approval_id"].(string)
	appr3Hash := step3["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+appr3ID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	*env.now = env.now.Add(16 * time.Minute)
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain3ID+"/verify", map[string]any{
		"member_finding_ids": []string{f2.ID}, "mode": "lab_replica", "replay_passes": passes3,
		"reproduction_artifact_ids": []string{"repro-3"},
		"demonstrated_impact":       "impact", "demonstrated_severity": "medium",
		"approval_id": appr3ID, "approval_hash": appr3Hash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	storedChain3, err := env.st.GetFindingChain(env.ctx, chain3ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, storedChain3.Status)

	// Tampered approval hash is rejected with 400 and does not burn the approval.
	chain4 := createNotifyChainViaAPI(t, env, f3.ID, map[string]any{
		"title": "Tamper candidate", "member_finding_ids": []string{f3.ID},
		"steps":             []map[string]any{{"order": 1, "finding_id": f3.ID, "action": "a", "evidence": "e"}},
		"proposed_severity": "medium", "summary": "s", "impact": "i", "remediation": "r",
	})
	chain4ID := chain4["id"].(string)
	passes4 := []map[string]any{
		{"poc_run_id": "pr-4", "artifact_id": "art-4", "finding_id": f3.ID, "passed": true, "mode": "lab_replica"},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain4ID+"/verify", map[string]any{
		"member_finding_ids": []string{f3.ID}, "mode": "lab_replica", "replay_passes": passes4,
		"reproduction_artifact_ids": []string{"repro-4"},
		"demonstrated_impact":       "impact", "demonstrated_severity": "medium",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step4 := decodeObject(t, data)
	require.Equal(t, "step_up_required", step4["error"])
	appr4ID := step4["approval_id"].(string)
	appr4Hash := step4["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+appr4ID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	// Tampered body with the valid approval hash is rejected without consuming.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain4ID+"/verify", map[string]any{
		"member_finding_ids": []string{f3.ID}, "mode": "lab_replica", "replay_passes": passes4,
		"reproduction_artifact_ids": []string{"repro-4"},
		"demonstrated_impact":       "tampered impact", "demonstrated_severity": "medium",
		"approval_id": appr4ID, "approval_hash": appr4Hash,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	appr4Row, err := env.st.GetApproval(env.ctx, appr4ID)
	require.NoError(t, err)
	require.True(t, appr4Row.ConsumedAt.IsZero(), "tampered body must not consume the approval")
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain4ID+"/verify", map[string]any{
		"member_finding_ids": []string{f3.ID}, "mode": "lab_replica", "replay_passes": passes4,
		"reproduction_artifact_ids": []string{"repro-4"},
		"demonstrated_impact":       "impact", "demonstrated_severity": "medium",
		"approval_id": appr4ID, "approval_hash": strings.Repeat("0", 64),
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	storedChain4, err := env.st.GetFindingChain(env.ctx, chain4ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, storedChain4.Status)
	appr4Row, err = env.st.GetApproval(env.ctx, appr4ID)
	require.NoError(t, err)
	require.True(t, appr4Row.ConsumedAt.IsZero(), "hash mismatch must not consume the approval")
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chain4ID+"/verify", map[string]any{
		"member_finding_ids": []string{f3.ID}, "mode": "lab_replica", "replay_passes": passes4,
		"reproduction_artifact_ids": []string{"repro-4"},
		"demonstrated_impact":       "impact", "demonstrated_severity": "medium",
		"approval_id": appr4ID, "approval_hash": appr4Hash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, domain.FindingChainStatusVerified, decodeObject(t, data)["status"])

	// Unknown fields and missing chain errors.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", map[string]any{"bogus": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/chains/missing/verify", verifyBody("", "", passes, "impact", "critical"))
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestChainsAPIResearchOriginRequiresResearchActionAndTwoReplays(t *testing.T) {
	env := newNotifyChainTestEnv(t)
	eng1 := seedNotifyChainEngagement(t, env.st, *env.now, "Research engagement")
	run1 := seedNotifyChainRun(t, env.st, *env.now, eng1, "research run")
	fResearch := seedNotifyChainFinding(t, env, eng1, run1.ID, "Research finding", domain.SeverityHigh, domain.VerificationPolicyResearchRepro, true)

	chain := createNotifyChainViaAPI(t, env, fResearch.ID, map[string]any{
		"title": "Research chain", "member_finding_ids": []string{fResearch.ID},
		"steps":             []map[string]any{{"order": 1, "finding_id": fResearch.ID, "action": "replay", "evidence": "ev"}},
		"proposed_severity": "critical", "summary": "summary", "impact": "impact", "remediation": "remediation",
	})
	chainID := chain["id"].(string)
	onePass := []map[string]any{
		{"poc_run_id": "pr-r1", "artifact_id": "art-r1", "finding_id": fResearch.ID, "passed": true, "mode": "lab_replica"},
	}
	verifyBody := func(approvalID, approvalHash string, passes []map[string]any) map[string]any {
		body := map[string]any{
			"member_finding_ids":        []string{fResearch.ID},
			"replay_passes":             passes,
			"mode":                      "lab_replica",
			"evidence_ids":              []string{"ev-r"},
			"reproduction_artifact_ids": []string{"repro-r"},
			"demonstrated_impact":       "research chain demonstrated",
			"demonstrated_severity":     "critical",
			"verified_by":               "verifier",
		}
		if approvalID != "" {
			body["approval_id"] = approvalID
		}
		if approvalHash != "" {
			body["approval_hash"] = approvalHash
		}
		return body
	}

	resp, data := env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody("", "", onePass))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	stepUp := decodeObject(t, data)
	require.Equal(t, "step_up_required", stepUp["error"])
	require.Equal(t, "research_action", stepUp["approval_kind"])
	require.Equal(t, []any{"research_action"}, stepUp["required_classes"])
	approvalID := stepUp["approval_id"].(string)
	approvalHash := stepUp["approval_hash"].(string)
	pending, err := env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindResearchAction, pending.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, pending.Status)

	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// One matching lab_replica pass is insufficient for research_repro.
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody(approvalID, approvalHash, onePass))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "chain_replay_insufficient", errorCode(t, data))
	stored, err := env.st.GetFindingChain(env.ctx, chainID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, stored.Status)
	approvalRow, err := env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.True(t, approvalRow.ConsumedAt.IsZero())

	twoPasses := append(onePass, map[string]any{
		"poc_run_id": "pr-r2", "artifact_id": "art-r2", "finding_id": fResearch.ID, "passed": true, "mode": "lab_replica",
	})
	resp, data = env.do(http.MethodPost, "/api/v1/chains/"+chainID+"/verify", verifyBody(approvalID, approvalHash, twoPasses))
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	verified := decodeObject(t, data)
	require.Equal(t, domain.FindingChainStatusVerified, verified["status"])
	require.Equal(t, "critical", verified["chain_severity"])
	recordJSON, _ := verified["verification_record_json"].(string)
	require.Contains(t, recordJSON, "pr-r1")
	require.Contains(t, recordJSON, "pr-r2")
	approvalRow, err = env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.Equal(t, "chain:"+chainID, approvalRow.ConsumedRef)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func mustChainJSONBytes(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
