package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/store"
)

// Task 9 API security tests. They exercise the only mutation path (operator
// confirm/reject) and prove terminal states, cross-thread isolation,
// revalidation, caps and response/event redaction.

var assistantAPIEncryptedBlob = []byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0xff}

func assistantActionEvents(t *testing.T, st interface {
	ListEvents(context.Context, *string, int64, int) ([]domain.Event, error)
}, kind, actionID string) []domain.Event {
	t.Helper()
	events, err := st.ListEvents(context.Background(), nil, 0, 5000)
	require.NoError(t, err)
	out := []domain.Event{}
	for _, ev := range events {
		if ev.Kind != kind {
			continue
		}
		if actionID != "" && !strings.Contains(ev.PayloadJSON, actionID) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func assistantEngagementCount(t *testing.T, st interface {
	ListEngagements(context.Context) ([]domain.Engagement, error)
}) int {
	t.Helper()
	engagements, err := st.ListEngagements(context.Background())
	require.NoError(t, err)
	return len(engagements)
}

func TestAssistantSecurityActionTerminalStateMatrix(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	beforeEngagements := assistantEngagementCount(t, st)

	t.Run("expired", func(t *testing.T) {
		now := time.Now().UTC()
		threadID := assistantTestThread(t, st)
		action := seedTypedAssistantActionAt(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:security-expired", domain.AssistantEngagementCreatePayload{Name: "Expired Security"},
			now.Add(-20*time.Minute), now.Add(-10*time.Minute))
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_expired", errorCode(t, data))
		require.Equal(t, domain.AssistantActionExpired, storedAction(t, st, action.ID).Status)
	})

	t.Run("superseded", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		first := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:security-superseded", domain.AssistantEngagementCreatePayload{Name: "First Security"})
		second := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:security-superseded", domain.AssistantEngagementCreatePayload{Name: "Second Security"})
		resp, data := confirmActionAPI(t, ts, token, first.ID, threadID, first.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_superseded", errorCode(t, data))
		require.Equal(t, domain.AssistantActionSuperseded, storedAction(t, st, first.ID).Status)
		require.Equal(t, domain.AssistantActionPending, storedAction(t, st, second.ID).Status)
	})

	t.Run("cross-thread", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		action := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:security-cross", domain.AssistantEngagementCreatePayload{Name: "Cross Security"})
		otherThread := assistantTestThread(t, st)
		resp, data := confirmActionAPI(t, ts, token, action.ID, otherThread, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_cross_thread", errorCode(t, data))
		require.Equal(t, domain.AssistantActionPending, storedAction(t, st, action.ID).Status)
	})

	t.Run("unknown", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		resp, data := confirmActionAPI(t, ts, token, uuid.NewString(), threadID,
			strings.Repeat("a", 64))
		require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
		require.Equal(t, "not_found", errorCode(t, data))
	})

	t.Run("tampered payload", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		action := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:security-tamper", domain.AssistantEngagementCreatePayload{Name: "Tamper Original"})
		_, err := st.DB().Exec(`UPDATE assistant_actions SET payload_json=? WHERE id=?`,
			`{"name":"Tamper Rewritten"}`, action.ID)
		require.NoError(t, err)
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_stale", errorCode(t, data))
		require.Equal(t, domain.AssistantActionPending, storedAction(t, st, action.ID).Status)
	})

	t.Run("success replays without duplicate side effect", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		action := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:security-replay",
			domain.AssistantEngagementCreatePayload{Name: "Replay Security", Profile: domain.EngagementProfileWeb,
				Environment: domain.EnvironmentLab})
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		firstResult := decodeObject(t, data)["result"].(map[string]any)
		require.NotEmpty(t, firstResult["engagement_id"])

		resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		replayResult := decodeObject(t, data)["result"].(map[string]any)
		require.Equal(t, firstResult, replayResult)
		succeeded := assistantActionEvents(t, st, "assistant_action_succeeded", action.ID)
		require.Len(t, succeeded, 1, "replay must not emit a second success event")
		require.Equal(t, beforeEngagements+1, assistantEngagementCount(t, st))
	})

	t.Run("crash recovery expires executing", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		action := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:security-crash", domain.AssistantEngagementCreatePayload{Name: "Crash Security"})
		_, err := st.ClaimAssistantAction(context.Background(), action.ID, action.PayloadHash, time.Now().UTC())
		require.NoError(t, err)
		_, err = st.DB().Exec(`UPDATE assistant_actions SET updated_at=? WHERE id=?`,
			time.Now().UTC().Add(-10*time.Minute).Format(time.RFC3339Nano), action.ID)
		require.NoError(t, err)

		resp, data := doJSON(t, http.MethodGet,
			ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions?limit=20", token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		recovered := storedAction(t, st, action.ID)
		require.Equal(t, domain.AssistantActionFailed, recovered.Status)
		require.Equal(t, "interrupted", recovered.ErrorCode)
		resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_not_pending", errorCode(t, data))
	})

	require.Equal(t, beforeEngagements+1, assistantEngagementCount(t, st),
		"terminal failures and replays must not create extra engagements")
}

func TestAssistantSecurityNoScopePolicyOrAuthzBypass(t *testing.T) {
	ts, st, token, _ := newAssistantActionStatefulEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	createPayload := domain.AssistantEngagementCreatePayload{
		Name: "Security Lifecycle", Client: "Acme", AuthorizedBy: "Operator",
		ValidFrom: now.Add(-time.Hour).Format(time.RFC3339), ValidTo: now.Add(time.Hour).Format(time.RFC3339),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
	}
	threadID, action := newAssistantAction(t, st, domain.AssistantActionEngagementCreate, createPayload,
		"engagement:new:security-lifecycle")
	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	engagementID := decodeObject(t, data)["result"].(map[string]any)["engagement_id"].(string)
	engagement, err := st.GetEngagement(ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementDraft, engagement.Status)
	rules, err := st.ListScopeRules(ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, rules)
	_, err = st.GetEngagementPolicy(ctx, engagementID)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NotEmpty(t, assistantActionEvents(t, st, "assistant_action_succeeded", action.ID))

	// Confirm revalidates live authorization: a draft cannot start a run even
	// though a pending card was seeded directly.
	runThread, runAction := newAssistantAction(t, st, domain.AssistantActionRunStart,
		domain.AssistantRunStartPayload{EngagementID: engagementID, Goal: "draft must not run"},
		"run:new:"+engagementID)
	resp, data = confirmActionAPI(t, ts, token, runAction.ID, runThread, runAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	require.Equal(t, "engagement_not_authorized", storedAction(t, st, runAction.ID).ErrorCode)
	runs, err := st.ListRunsByEngagement(ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, runs)

	// Scope is explicit: add then delete through separate operator confirms.
	scopeThread, scopeAction := newAssistantAction(t, st, domain.AssistantActionScopeAdd,
		domain.AssistantScopeAddPayload{EngagementID: engagementID, Type: "domain", Value: "example.com", Ports: "443"},
		"scope:"+engagementID+":domain:example.com:443")
	resp, data = confirmActionAPI(t, ts, token, scopeAction.ID, scopeThread, scopeAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	ruleID := decodeObject(t, data)["result"].(map[string]any)["rule_id"].(string)
	rules, err = st.ListScopeRules(ctx, engagementID)
	require.NoError(t, err)
	require.Len(t, rules, 1)

	// A scope.delete card cannot delete another engagement's rule.
	other := seedActiveEngagement(t, st)
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "other-rule-security", EngagementID: other.ID, Type: domain.ScopeDomain,
		Value: "other.example", CreatedAt: now,
	}))
	crossThread, crossAction := newAssistantAction(t, st, domain.AssistantActionScopeDelete,
		domain.AssistantScopeDeletePayload{EngagementID: engagementID, RuleID: "other-rule-security"},
		"scope-rule:other-rule-security")
	resp, data = confirmActionAPI(t, ts, token, crossAction.ID, crossThread, crossAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	otherRules, err := st.ListScopeRules(ctx, other.ID)
	require.NoError(t, err)
	require.Len(t, otherRules, 1)

	// Invalid policy values fail validation without a partial write.
	negative := -1
	policyThread, policyAction := newAssistantAction(t, st, domain.AssistantActionPolicyUpdate,
		domain.AssistantPolicyUpdatePayload{EngagementID: engagementID, MaxRatePerMin: &negative},
		"engagement:"+engagementID)
	resp, data = confirmActionAPI(t, ts, token, policyAction.ID, policyThread, policyAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	require.Equal(t, "invalid_argument", storedAction(t, st, policyAction.ID).ErrorCode)
	_, err = st.GetEngagementPolicy(ctx, engagementID)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Delete is allowed only for the explicit rule; activation remains a
	// separate confirm and does not invent scope/policy.
	deleteThread, deleteAction := newAssistantAction(t, st, domain.AssistantActionScopeDelete,
		domain.AssistantScopeDeletePayload{EngagementID: engagementID, RuleID: ruleID},
		"scope-rule:"+ruleID)
	resp, data = confirmActionAPI(t, ts, token, deleteAction.ID, deleteThread, deleteAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rules, err = st.ListScopeRules(ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, rules)

	activateThread, activateAction := newAssistantAction(t, st, domain.AssistantActionEngagementActivate,
		domain.AssistantEngagementStatusPayload{EngagementID: engagementID}, "engagement:"+engagementID)
	resp, data = confirmActionAPI(t, ts, token, activateAction.ID, activateThread, activateAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	active, err := st.GetEngagement(ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, active.Status)
	rules, err = st.ListScopeRules(ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, rules)
	// Activation seeds a conservative non-zero worker-probe rate cap so the
	// engagement is runnable. That is a rate restriction, not an authz or scope
	// expansion: scope rules stay empty (asserted above) and no other policy
	// field is granted.
	pol, err := st.GetEngagementPolicy(ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, defaultActivationRatePerMin, pol.MaxRatePerMin)
}

func TestAssistantActionCapsAndApprovalsNoAutoApproval(t *testing.T) {
	ts, st, token, _ := newAssistantActionStatefulEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	engagement := seedActiveEngagement(t, st)
	engagement.Environment = domain.EnvironmentLab
	engagement.Profile = domain.EngagementProfileAPTInternal
	engagement.ValidFrom = now.Add(-time.Hour)
	engagement.ValidTo = now.Add(time.Hour)
	require.NoError(t, st.UpdateEngagement(ctx, engagement))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engagement.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		MaxRatePerMin: 60, DefaultBudgetTokens: 1000,
		CapsJSON: `{"max_actions":1}`, UpdatedAt: now,
	}))
	_, err := st.IncrementCapCounter(ctx, engagement.ID, "", domain.CapMetricActions, 2, 0, now)
	require.NoError(t, err)

	pb := playbooks.NewService(st, func() time.Time { return now })
	_, err = pb.SyncCatalog(ctx)
	require.NoError(t, err)

	require.NoError(t, st.CreateApproval(ctx, domain.Approval{
		ID: "approval-pending-cap", EngagementID: engagement.ID,
		ApprovalKind: domain.ApprovalKindToolInvocation,
		Description:  "pending tool approval", Risk: "medium",
		ProposedActionJSON: `{"tool":"nmap_scan"}`, Status: domain.ApprovalPending,
		RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	}))

	playbookThread, playbookAction := newAssistantAction(t, st, domain.AssistantActionPlaybookRun,
		domain.AssistantPlaybookRunPayload{
			EngagementID: engagement.ID, Playbook: "ad-enumeration", Version: "1",
			Params: map[string]string{"domain": "lab.local", "dc_ip": "10.10.10.10", "credential_ref": "cred-1"},
		}, "playbook:"+engagement.ID+":ad-enumeration:1")
	resp, data := confirmActionAPI(t, ts, token, playbookAction.ID, playbookThread, playbookAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, playbookAction.ID)
	require.Equal(t, domain.AssistantActionFailed, failed.Status)
	require.Equal(t, "cap_reached", failed.ErrorCode)
	playbookRuns, err := st.ListPlaybookRunsByEngagement(ctx, engagement.ID)
	require.NoError(t, err)
	require.Empty(t, playbookRuns)
	approvals, err := st.ListApprovals(ctx, "", engagement.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1, "assistant confirmation must not create approvals")
	require.Equal(t, domain.ApprovalPending, approvals[0].Status,
		"assistant confirmation must not approve an existing tool action")

	// A run start uses the live authorization/policy path and leaves approval
	// decisions to the worker/operator, not to the assistant.
	runThread, runAction := newAssistantAction(t, st, domain.AssistantActionRunStart,
		domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "security capped run"},
		"run:new:"+engagement.ID)
	resp, data = confirmActionAPI(t, ts, token, runAction.ID, runThread, runAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	runID := decodeObject(t, data)["result"].(map[string]any)["run_id"].(string)
	run, err := st.GetRun(ctx, runID)
	require.NoError(t, err)
	require.Equal(t, domain.OriginSupervisor, run.Origin)
	approvals, err = st.ListApprovals(ctx, "", engagement.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
	require.Equal(t, domain.ApprovalPending, approvals[0].Status)
}

func TestAssistantSecurityActionPayloadNeverReturnedByAPI(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	threadID := assistantTestThread(t, st)
	encryptedB64 := base64.StdEncoding.EncodeToString(assistantAPIEncryptedBlob)
	secretPayload := domain.AssistantEngagementCreatePayload{
		Name: "Payload Security",
		Notes: fmt.Sprintf("password=securitysweeppassword token=securitysweeptoken encrypted=%s",
			encryptedB64),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
	}
	action := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:payload-security", secretPayload)

	resp, data := doJSON(t, http.MethodGet,
		ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions?limit=20", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "securitysweeppassword")
	require.NotContains(t, string(data), "securitysweeptoken")
	require.NotContains(t, string(data), encryptedB64)
	require.NotContains(t, string(data), "payload_json")
	require.NotContains(t, string(data), "target_key")
	require.NotContains(t, string(data), "context_json")
	page := decodeObject(t, data)
	list, ok := page["data"].([]any)
	require.True(t, ok)
	require.Len(t, list, 1)

	// Rejecting the card returns only the sanitized action view; the stored
	// payload secret is never echoed back.
	resp, data = rejectActionAPI(t, ts, token, action.ID, threadID, "operator review")
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "securitysweeppassword")
	require.NotContains(t, string(data), "securitysweeptoken")
	require.NotContains(t, string(data), encryptedB64)
	require.NotContains(t, string(data), "payload_json")
	require.NotContains(t, string(data), "target_key")

	// A fresh pending action with a stale hash fails before execution and still
	// does not echo either the stored payload or the supplied hash.
	stale := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:payload-security-stale", secretPayload)
	resp, data = confirmActionAPI(t, ts, token, stale.ID, threadID, strings.Repeat("0", 64))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_stale", errorCode(t, data))
	require.NotContains(t, string(data), "securitysweeppassword")
	require.NotContains(t, string(data), "securitysweeptoken")
	require.NotContains(t, string(data), encryptedB64)
	require.NotContains(t, string(data), stale.PayloadHash)

	events, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		if !strings.HasPrefix(ev.Kind, "assistant_") {
			continue
		}
		require.NotContains(t, ev.PayloadJSON, "securitysweeppassword")
		require.NotContains(t, ev.PayloadJSON, "securitysweeptoken")
		require.NotContains(t, ev.PayloadJSON, encryptedB64)
	}
}

func TestAssistantActionPendingFirstTrayAndSSESafePayloads(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	threadID := assistantTestThread(t, st)
	now := time.Now().UTC()

	for i := 0; i < 25; i++ {
		createdAt := now.Add(-time.Duration(i+1) * time.Second)
		action := seedTypedAssistantActionAt(t, st, threadID, domain.AssistantActionEngagementCreate,
			fmt.Sprintf("engagement:new:tray-%d", i),
			domain.AssistantEngagementCreatePayload{Name: fmt.Sprintf("Tray %d", i)},
			createdAt, createdAt.Add(domain.AssistantActionTTL))
		_, err := st.ClaimAssistantAction(context.Background(), action.ID, action.PayloadHash, now)
		require.NoError(t, err)
		require.NoError(t, st.FinishAssistantAction(context.Background(), action.ID,
			domain.AssistantActionSucceeded, `{"engagement_id":"eng-tray"}`, "", "", now))
	}
	pendingCreated := now.Add(-30 * time.Second)
	pending := seedTypedAssistantActionAt(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:tray-pending", domain.AssistantEngagementCreatePayload{Name: "Tray Pending"},
		pendingCreated, pendingCreated.Add(domain.AssistantActionTTL))

	resp, data := doJSON(t, http.MethodGet,
		ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions?limit=50", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	page := decodeObject(t, data)
	list := page["data"].([]any)
	require.Len(t, list, 26)
	require.Equal(t, pending.ID, list[0].(map[string]any)["id"], "pending cards must sort first")
	for _, row := range list[1:] {
		require.Equal(t, domain.AssistantActionSucceeded, row.(map[string]any)["status"])
	}

	events, err := st.ListEvents(context.Background(), nil, 0, 1)
	require.NoError(t, err)
	after := int64(0)
	if len(events) > 0 {
		after = events[len(events)-1].Seq
	}
	stream, cancel := openSSE(t, ts,
		fmt.Sprintf("/api/v1/assistant/threads/%s/events?after_seq=%d", threadID, after), token, nil)
	defer cancel()
	defer stream.Body.Close()
	ch := startSSEReader(stream.Body)

	confirmResp, confirmData := confirmActionAPI(t, ts, token, pending.ID, threadID, pending.PayloadHash)
	require.Equal(t, http.StatusOK, confirmResp.StatusCode, string(confirmData))
	for i := 0; i < 4; i++ {
		frame := nextSSEFrame(t, ch, 2*time.Second)
		var event domain.Event
		require.NoError(t, json.Unmarshal([]byte(frame.Data), &event))
		if event.Kind != "assistant_action" {
			continue
		}
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(event.PayloadJSON), &payload))
		if payload["status"] != domain.AssistantActionSucceeded {
			continue
		}
		require.ElementsMatch(t,
			[]string{"thread_id", "action_id", "action_type", "status"},
			mapKeys(payload))
		require.Equal(t, threadID, payload["thread_id"])
		require.Equal(t, pending.ID, payload["action_id"])
		require.NotContains(t, frame.Data, pending.PayloadHash)
		require.NotContains(t, frame.Data, "Tray Pending")
		require.NotContains(t, event.PayloadJSON, "Tray Pending")
		return
	}
	t.Fatal("did not observe assistant_action succeeded SSE frame")
}
