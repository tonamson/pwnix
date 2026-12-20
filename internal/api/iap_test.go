package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

func seedIAPAPIFixture(t *testing.T, env *v4TestEnv, eng, fixtureID string) {
	t.Helper()
	require.NoError(t, env.st.CreateIAPFixture(env.ctx, domain.IAPFixture{
		ID: fixtureID, EngagementID: eng, Name: "game-iap-lab",
		Status:   domain.IAPFixtureReady,
		SeedJSON: `{"note":"` + v4TestOperatorSecret + `"}`, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateIAPSKU(env.ctx, domain.IAPSKU{
		ID: "sku-" + fixtureID, FixtureID: fixtureID, SKU: "coins-100",
		Kind: domain.IAPSKUConsumable, PriceCents: 99, Currency: "USD",
		MetadataJSON: `{"label":"` + v4TestOperatorSecret + `"}`, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateIAPOrder(env.ctx, domain.IAPOrder{
		ID: "order-" + fixtureID, FixtureID: fixtureID, AccountID: "acct-1",
		SKU: "coins-100", Quantity: 1, TotalCents: 99, Status: domain.IAPOrderCompleted,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateIAPReceipt(env.ctx, domain.IAPReceipt{
		ID: "receipt-" + fixtureID, FixtureID: fixtureID, AccountID: "acct-1",
		SKU: "coins-100", ReceiptHash: "hash-receipt-" + fixtureID,
		Status: domain.IAPReceiptConsumed, IssuedAt: env.now, ConsumedAt: env.now,
	}))
	require.NoError(t, env.st.CreateIAPLedgerEntry(env.ctx, domain.IAPLedgerEntry{
		ID: "ledger-" + fixtureID, FixtureID: fixtureID, AccountID: "acct-1",
		Currency: "GEM", Delta: 100, BalanceAfter: 100,
		Reason: "grant:" + v4TestOperatorSecret, CreatedAt: env.now,
	}))
}

func TestIAPLedgerAndReset(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("iap-lab")
	const fixtureID = "fix-1"
	seedIAPAPIFixture(t, env, eng, fixtureID)

	// Fixture list is metadata-only and never returns seed_json.
	resp, data := env.do(http.MethodGet, "/api/v1/iap/fixtures?engagement_id="+eng, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	require.NotContains(t, string(data), "seed_json")
	fixtures := mustJSONBody(t, data)["data"].([]any)
	require.Len(t, fixtures, 1)
	require.Equal(t, fixtureID, fixtures[0].(map[string]any)["id"])
	require.Equal(t, "ready", fixtures[0].(map[string]any)["status"])

	resp, data = env.do(http.MethodGet, "/api/v1/iap/fixtures", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, mustJSONBody(t, data)["data"].([]any), 1)
	resp, _ = env.do(http.MethodGet, "/api/v1/iap/fixtures?engagement_id=missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Ledger route returns catalog/ledger/orders/receipts with redacted text.
	resp, data = env.do(http.MethodGet, "/api/v1/iap/fixtures/"+fixtureID+"/ledger?account_id=acct-1", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	require.NotContains(t, string(data), "seed_json")
	ledgerResp := mustJSONBody(t, data)
	require.Equal(t, fixtureID, ledgerResp["fixture"].(map[string]any)["id"])
	require.Equal(t, "acct-1", ledgerResp["account_id"])
	ledger := ledgerResp["ledger"].([]any)
	require.Len(t, ledger, 1)
	require.Equal(t, "GEM", ledger[0].(map[string]any)["currency"])
	require.EqualValues(t, 100, ledger[0].(map[string]any)["balance_after"])
	require.Len(t, ledgerResp["catalog"].([]any), 1)
	require.Len(t, ledgerResp["orders"].([]any), 1)
	require.Len(t, ledgerResp["receipts"].([]any), 1)
	require.Equal(t, "consumed", ledgerResp["receipts"].([]any)[0].(map[string]any)["status"])

	resp, _ = env.do(http.MethodGet, "/api/v1/iap/fixtures/missing/ledger", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Approvals: valid bound proposal, pending, wrong-class, loose OR,
	// fixture mismatch, wrong kind and expired.
	validProposal := `{"tool":"iap_server_replay","approval_class":"iap_replay","artifact_id":"app-1","scope_ref":"scope-1","fixture_id":"fix-1"}`
	env.seedApproval("apr-valid", eng, domain.ApprovalApproved, validProposal, env.now.Add(time.Hour))
	env.seedApproval("apr-pending", eng, domain.ApprovalPending, validProposal, env.now.Add(time.Hour))
	env.seedApproval("apr-wrong-class", eng, domain.ApprovalApproved,
		`{"tool":"adb_action","approval_class":"mobile_dynamic","fixture_id":"fix-1"}`, env.now.Add(time.Hour))
	env.seedApproval("apr-class-only", eng, domain.ApprovalApproved,
		`{"approval_class":"iap_replay","fixture_id":"fix-1"}`, env.now.Add(time.Hour))
	env.seedApproval("apr-tool-only", eng, domain.ApprovalApproved,
		`{"tool":"iap_server_replay","fixture_id":"fix-1"}`, env.now.Add(time.Hour))
	env.seedApproval("apr-wrong-tool", eng, domain.ApprovalApproved,
		`{"tool":"adb_action","approval_class":"iap_replay","fixture_id":"fix-1"}`, env.now.Add(time.Hour))
	env.seedApproval("apr-wrong-fixture", eng, domain.ApprovalApproved,
		`{"tool":"iap_server_replay","approval_class":"iap_replay","fixture_id":"fix-other"}`, env.now.Add(time.Hour))
	env.seedApproval("apr-expired", eng, domain.ApprovalApproved, validProposal, env.now.Add(-time.Hour))
	require.NoError(t, env.st.CreateApproval(env.ctx, domain.Approval{
		ID: "apr-wrong-kind", EngagementID: eng, ApprovalKind: domain.ApprovalKindSessionAction,
		Risk: "high", Description: "wrong kind", ProposedActionJSON: validProposal,
		Status: domain.ApprovalApproved, RequestedAt: env.now,
		ExpiresAt: env.now.Add(time.Hour), DecidedAt: env.now,
	}))

	// Missing capability fails closed before any mutation.
	resp, data = env.do(http.MethodPost, "/api/v1/iap/fixtures/"+fixtureID+"/reset", map[string]any{"approval_id": "apr-valid"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "iap_fixture_unavailable", errorCode(t, data))
	entries, err := env.st.ListIAPLedgerEntries(env.ctx, fixtureID, "acct-1")
	require.NoError(t, err)
	require.Len(t, entries, 1)

	env.seedCapability(platform.CapIAPFixture, platform.CapabilityAvailable, "")

	// Reset requires an approved iap_replay approval.
	for _, tc := range []struct {
		body any
		code string
	}{
		{map[string]any{}, "approval_required"},
		{map[string]any{"approval_id": "missing"}, "approval_required"},
		{map[string]any{"approval_id": "apr-pending"}, "approval_required"},
		{map[string]any{"approval_id": "apr-wrong-class"}, "approval_required"},
		{map[string]any{"approval_id": "apr-class-only"}, "approval_required"},
		{map[string]any{"approval_id": "apr-tool-only"}, "approval_required"},
		{map[string]any{"approval_id": "apr-wrong-tool"}, "approval_required"},
		{map[string]any{"approval_id": "apr-wrong-fixture"}, "approval_required"},
		{map[string]any{"approval_id": "apr-wrong-kind"}, "approval_required"},
		{map[string]any{"approval_id": "apr-expired"}, "approval_required"},
	} {
		resp, data = env.do(http.MethodPost, "/api/v1/iap/fixtures/"+fixtureID+"/reset", tc.body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, tc.code, errorCode(t, data))
	}
	resp, data = env.do(http.MethodPost, "/api/v1/iap/fixtures/"+fixtureID+"/reset", map[string]any{
		"approval_id": "apr-valid", "unknown": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Valid approval resets ledger/orders/receipts deterministically.
	resp, data = env.do(http.MethodPost, "/api/v1/iap/fixtures/"+fixtureID+"/reset", map[string]any{"approval_id": "apr-valid"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	reset := mustJSONBody(t, data)
	require.Equal(t, true, reset["reset"])
	require.Equal(t, "ready", reset["status"])
	require.Equal(t, fixtureID, reset["fixture"].(map[string]any)["id"])
	entries, err = env.st.ListIAPLedgerEntries(env.ctx, fixtureID, "")
	require.NoError(t, err)
	require.Empty(t, entries)
	orders, err := env.st.ListIAPOrders(env.ctx, fixtureID, "")
	require.NoError(t, err)
	require.Empty(t, orders)
	receipts, err := env.st.ListIAPReceipts(env.ctx, fixtureID)
	require.NoError(t, err)
	require.Len(t, receipts, 1)
	require.Equal(t, domain.IAPReceiptIssued, receipts[0].Status)
	require.True(t, receipts[0].ConsumedAt.IsZero())
	require.True(t, env.auditHas("iap_fixture_reset", fixtureID))
	require.NotContains(t, string(data), "seed_json")
	consumed, err := env.st.GetApproval(env.ctx, "apr-valid")
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "iap_fixture_reset:"+fixtureID, consumed.ConsumedRef)

	// Approval is single-use: replay with the same approval is denied.
	resp, data = env.do(http.MethodPost, "/api/v1/iap/fixtures/"+fixtureID+"/reset", map[string]any{"approval_id": "apr-valid"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_required", errorCode(t, data))

	resp, _ = env.do(http.MethodPost, "/api/v1/iap/fixtures/missing/reset", map[string]any{"approval_id": "apr-valid"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}
