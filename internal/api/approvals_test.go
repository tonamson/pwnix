package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func seedTestApproval(t *testing.T, st *store.Store, mutate func(*domain.Approval)) domain.Approval {
	t.Helper()
	now := time.Now().UTC()
	a := domain.Approval{
		ID:                 uuid.NewString(),
		RunID:              "run-1",
		NodeID:             "node-1",
		ToolInvocationID:   "inv-1",
		Description:        "Run http_fetch against https://example.com",
		Risk:               "medium",
		ProposedActionJSON: `{"tool":"http_fetch","url":"https://example.com"}`,
		InvocationHash:     "abc123",
		Status:             domain.ApprovalPending,
		RequestedAt:        now,
		ExpiresAt:          now.Add(15 * time.Minute),
	}
	if mutate != nil {
		mutate(&a)
	}
	require.NoError(t, st.CreateApproval(context.Background(), a))
	return a
}

func TestApprovalRoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/approvals"},
		{http.MethodPost, "/api/v1/approvals/some-id/approve"},
		{http.MethodPost, "/api/v1/approvals/some-id/deny"},
	} {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestListApprovals(t *testing.T) {
	ts, st, token, _ := newM2Env(t)

	pending1 := seedTestApproval(t, st, func(a *domain.Approval) { a.Description = "first pending" })
	pending2 := seedTestApproval(t, st, func(a *domain.Approval) { a.Description = "second pending" })
	approved := seedTestApproval(t, st, func(a *domain.Approval) {
		a.Status = domain.ApprovalApproved
		a.Reason = "ok"
		a.DecidedAt = time.Now().UTC()
	})
	denied := seedTestApproval(t, st, func(a *domain.Approval) {
		a.Status = domain.ApprovalDenied
		a.Reason = "no"
		a.DecidedAt = time.Now().UTC()
	})
	expired := seedTestApproval(t, st, func(a *domain.Approval) {
		a.Status = domain.ApprovalExpired
	})
	_ = denied
	_ = expired

	var list struct {
		Data []map[string]any `json:"data"`
	}

	// Default status is pending.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)
	ids := []string{list.Data[0]["id"].(string), list.Data[1]["id"].(string)}
	require.ElementsMatch(t, []string{pending1.ID, pending2.ID}, ids)

	first := list.Data[0]
	require.ElementsMatch(t, []string{
		"id", "approval_id", "approval_kind", "engagement_id", "run_id", "node_id",
		"tool_invocation_id", "session_id", "session_action_id",
		"plan_node_ids_json", "blast_radius_json", "cleanup_plan_json",
		"description", "risk", "proposed_action_json", "required_classes",
		"invocation_hash", "approval_hash", "status", "reason",
		"requested_at", "expires_at", "decided_at", "consumed_at", "consumed_ref",
	}, mapKeys(first))
	require.Equal(t, "pending", first["status"])
	require.Equal(t, "medium", first["risk"])
	require.NotEmpty(t, first["description"])
	require.Contains(t, first["proposed_action_json"], "http_fetch")
	require.Equal(t, "run-1", first["run_id"])
	require.Equal(t, "node-1", first["node_id"])
	require.Equal(t, "inv-1", first["tool_invocation_id"])
	require.Equal(t, "abc123", first["invocation_hash"])
	_, err := time.Parse(time.RFC3339, first["expires_at"].(string))
	require.NoError(t, err)

	// Explicit status filters.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals?status=approved", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	require.Equal(t, approved.ID, list.Data[0]["id"])
	require.Equal(t, "approved", list.Data[0]["status"])
	require.Equal(t, "ok", list.Data[0]["reason"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals?status=denied", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	require.Equal(t, denied.ID, list.Data[0]["id"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals?status=expired", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	require.Equal(t, expired.ID, list.Data[0]["id"])

	// Invalid status -> 400.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals?status=bogus", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	// Empty result still returns a JSON array.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals?status=approved", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"data":[`)
}

func TestApprovalDecisions(t *testing.T) {
	ts, st, token, _ := newM2Env(t)

	// Approve with reason.
	a := seedTestApproval(t, st, nil)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+a.ID+"/approve", token, map[string]any{"reason": "  looks good  "})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	approved := decodeObject(t, data)
	require.Equal(t, a.ID, approved["id"])
	require.Equal(t, "approved", approved["status"])
	require.Equal(t, "looks good", approved["reason"])
	decidedAt, err := time.Parse(time.RFC3339, approved["decided_at"].(string))
	require.NoError(t, err)
	require.False(t, decidedAt.IsZero())

	// Second decision on a non-pending approval -> 409.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+a.ID+"/approve", token, map[string]any{"reason": "again"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+a.ID+"/deny", token, map[string]any{"reason": "denied later"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))

	// Deny without a body (decision body is optional).
	b := seedTestApproval(t, st, nil)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+b.ID+"/deny", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	denied := decodeObject(t, data)
	require.Equal(t, "denied", denied["status"])
	require.Equal(t, "", denied["reason"])
	require.NotEqual(t, "0001-01-01T00:00:00Z", denied["decided_at"])

	// Deny with reason and empty body object.
	c := seedTestApproval(t, st, nil)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+c.ID+"/deny", token, listReasonBody("not authorised"))
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "not authorised", decodeObject(t, data)["reason"])

	d := seedTestApproval(t, st, nil)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+d.ID+"/approve", token, map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "approved", decodeObject(t, data)["status"])

	// Expired pending approval is swept to expired and rejected with 409.
	// Once swept it cannot be approved or denied.
	expired := seedTestApproval(t, st, func(a *domain.Approval) {
		a.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	})
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+expired.ID+"/approve", token, map[string]any{"reason": "late"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	stored, err := st.GetApproval(context.Background(), expired.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalExpired, stored.Status)
	require.False(t, stored.DecidedAt.IsZero())
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+expired.ID+"/deny", token, map[string]any{"reason": "late"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	stored, err = st.GetApproval(context.Background(), expired.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalExpired, stored.Status)

	// Zero expires_at means no expiry check.
	noExpiry := seedTestApproval(t, st, func(a *domain.Approval) { a.ExpiresAt = time.Time{} })
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+noExpiry.ID+"/approve", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "approved", decodeObject(t, data)["status"])

	// Missing approval -> 404.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/missing/approve", token, map[string]any{"reason": "x"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/missing/deny", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Validation: unknown fields in the decision body -> 400.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+b.ID+"/approve", token, map[string]any{"bogus": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

func TestExpiredApprovalsSweep(t *testing.T) {
	fixedNow := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ts, st, token, _ := newM2EnvWithClock(t, func() time.Time { return fixedNow })

	past := seedTestApproval(t, st, func(a *domain.Approval) { a.ExpiresAt = fixedNow.Add(-time.Minute) })
	boundary := seedTestApproval(t, st, func(a *domain.Approval) { a.ExpiresAt = fixedNow })
	future := seedTestApproval(t, st, func(a *domain.Approval) { a.ExpiresAt = fixedNow.Add(15 * time.Minute) })
	noExpiry := seedTestApproval(t, st, func(a *domain.Approval) { a.ExpiresAt = time.Time{} })

	var list struct {
		Data []map[string]any `json:"data"`
	}

	// Pending list sweeps expired rows and no longer returns them.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	ids := make([]string, 0, len(list.Data))
	for _, row := range list.Data {
		ids = append(ids, row["id"].(string))
	}
	require.ElementsMatch(t, []string{future.ID, noExpiry.ID}, ids)

	for _, id := range []string{past.ID, boundary.ID} {
		stored, err := st.GetApproval(context.Background(), id)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalExpired, stored.Status, id)
		require.True(t, stored.DecidedAt.Equal(fixedNow), id)
	}

	// Swept rows show up under the expired filter.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals?status=expired", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	ids = ids[:0]
	for _, row := range list.Data {
		require.Equal(t, "expired", row["status"])
		require.NotEqual(t, "0001-01-01T00:00:00Z", row["decided_at"])
		ids = append(ids, row["id"].(string))
	}
	require.ElementsMatch(t, []string{past.ID, boundary.ID}, ids)

	// Deciding a swept approval fails with 409 and leaves it expired.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+past.ID+"/approve", token, map[string]any{"reason": "late"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+past.ID+"/deny", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	stored, err := st.GetApproval(context.Background(), past.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalExpired, stored.Status)

	// A future expiry is unaffected by the sweep and can still be approved.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+future.ID+"/approve", token, map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "approved", decodeObject(t, data)["status"])
}

func listReasonBody(reason string) map[string]any {
	return map[string]any{"reason": reason}
}

func TestClearApprovalsDecidedOnly(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	ctx := context.Background()

	pending := seedTestApproval(t, st, func(a *domain.Approval) { a.Description = "keep me" })
	seedTestApproval(t, st, func(a *domain.Approval) {
		a.Status = domain.ApprovalApproved
		a.DecidedAt = time.Now().UTC()
	})
	seedTestApproval(t, st, func(a *domain.Approval) {
		a.Status = domain.ApprovalApproved
		a.DecidedAt = time.Now().UTC()
	})

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/clear", token, map[string]any{"status": "approved"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var out struct {
		Deleted int64 `json:"deleted"`
	}
	require.NoError(t, json.Unmarshal(data, &out))
	require.EqualValues(t, 2, out.Deleted)

	approved, err := st.ListApprovalsByStatus(ctx, domain.ApprovalApproved)
	require.NoError(t, err)
	require.Empty(t, approved)

	got, err := st.GetApproval(ctx, pending.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, got.Status)

	// Pending is never clearable.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/clear", token, map[string]any{"status": "pending"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Missing status is rejected, never a silent wipe-all.
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/clear", token, map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestClearApprovalsRequiresAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	resp, _ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/clear", "", map[string]any{"status": "approved"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
