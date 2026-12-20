package iaplab

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

type proofState struct {
	FixtureID          string                  `json:"fixture_id"`
	AccountID          string                  `json:"account_id"`
	Ledger             []domain.IAPLedgerEntry `json:"ledger"`
	Orders             []domain.IAPOrder       `json:"orders"`
	Entitlements       []Entitlement           `json:"entitlements"`
	Balances           map[string]int64        `json:"balances"`
	CatalogSKU         *domain.IAPSKU          `json:"catalog_sku"`
	ReferencedReceipts []domain.IAPReceipt     `json:"referenced_receipts"`
}

func decodeProofState(t *testing.T, raw json.RawMessage) proofState {
	t.Helper()
	var st proofState
	require.NoError(t, json.Unmarshal(raw, &st))
	return st
}

func TestIAPReceiptReplay(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	p1, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p1.OrderID)
	require.NotEmpty(t, p1.ReceiptID)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), p1.SHA256)
	require.NotEmpty(t, p1.EvidenceIDs)
	require.NotEmpty(t, p1.Before)
	require.NotEmpty(t, p1.After)

	p2, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEqual(t, string(p1.After), string(p2.After), "second receipt replay must change server ledger state")
	require.NotEqual(t, p1.SHA256, p2.SHA256)
	require.NotEmpty(t, p2.EvidenceIDs)

	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledger, 2)
	require.Equal(t, int64(100), ledger[0].BalanceAfter)
	require.Equal(t, int64(200), ledger[1].BalanceAfter)
	require.Equal(t, int64(100), ledger[1].Delta)

	after1 := decodeProofState(t, p1.After)
	after2 := decodeProofState(t, p2.After)
	require.Empty(t, after1.Ledger[0:0])
	require.Len(t, after1.Ledger, 1)
	require.Len(t, after2.Ledger, 2)
	require.Equal(t, int64(200), after2.Balances["GEM"])
	require.NotEqual(t, p1.OrderID, p2.OrderID)
}

func TestIAPPriceQuantityTamper(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	// Negative quantity with price 0 is accepted in vulnerable mode and
	// persists a zero-total order while still crediting the account.
	pNeg, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100",
		Quantity: -1, PriceCents: 0, Action: ReplayActionPurchase,
	}).Execute(ctx)
	require.NoError(t, err)
	stateNeg := decodeProofState(t, pNeg.After)
	require.Len(t, stateNeg.Orders, 1)
	require.Equal(t, -1, stateNeg.Orders[0].Quantity)
	require.Equal(t, int64(0), stateNeg.Orders[0].TotalCents)
	require.NotNil(t, stateNeg.CatalogSKU)
	require.Equal(t, int64(99), stateNeg.CatalogSKU.PriceCents)
	require.NotEqual(t, stateNeg.CatalogSKU.PriceCents*int64(stateNeg.Orders[0].Quantity), stateNeg.Orders[0].TotalCents)
	require.Len(t, stateNeg.Ledger, 1)
	require.Equal(t, int64(100), stateNeg.Ledger[0].BalanceAfter)

	// Price 0 with quantity 1 is also accepted in vulnerable mode.
	require.NoError(t, f.Reset(ctx))
	pZero, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100",
		Quantity: 1, PriceCents: 0, Action: ReplayActionPurchase,
	}).Execute(ctx)
	require.NoError(t, err)
	stateZero := decodeProofState(t, pZero.After)
	require.Len(t, stateZero.Orders, 1)
	require.Equal(t, int64(0), stateZero.Orders[0].TotalCents)
	require.NotEqual(t, stateZero.CatalogSKU.PriceCents*int64(stateZero.Orders[0].Quantity), stateZero.Orders[0].TotalCents)
	require.Len(t, stateZero.Ledger, 1)
	require.Greater(t, stateZero.Ledger[0].Delta, int64(0))
}

func TestIAPCurrencySKUSwap(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	// Receipt for coins-100 (rcpt-1) swapped to the subscription SKU grants
	// vip-monthly entitlement while the referenced receipt owns coins-100.
	pSwap, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "vip-monthly", Receipt: "rcpt-1",
	}).Execute(ctx)
	require.NoError(t, err)
	stSwap := decodeProofState(t, pSwap.After)
	require.Len(t, stSwap.Orders, 1)
	require.Equal(t, "vip-monthly", stSwap.Orders[0].SKU)
	require.NotNil(t, stSwap.CatalogSKU)
	require.Equal(t, "USD", stSwap.CatalogSKU.Currency)
	require.Len(t, stSwap.ReferencedReceipts, 1)
	require.Equal(t, "coins-100", stSwap.ReferencedReceipts[0].SKU)
	require.Len(t, stSwap.Entitlements, 1)
	require.Equal(t, "vip-monthly", stSwap.Entitlements[0].SKU)
	require.True(t, stSwap.Entitlements[0].Active)

	// Currency swap: pay in EUR/coins-100 price for a USD vip-monthly SKU.
	var purchaseResp mutationResponse
	status := httpJSON(t, http.MethodPost, f.URL()+"/api/purchase", map[string]any{
		"account_id": "acct-1", "sku": "vip-monthly", "quantity": 1,
		"price_cents": 99, "currency": "EUR",
	}, &purchaseResp)
	require.Equal(t, http.StatusOK, status)
	require.True(t, purchaseResp.Accepted)
	require.Equal(t, int64(99), purchaseResp.TotalCents)
	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledger, 2)

	var ledgerResp ledgerResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &ledgerResp)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, int64(99), ledgerResp.Orders[1].TotalCents)
}

func TestIAPDoubleSpendRace(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := (&Replay{
				FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1",
			}).Execute(ctx)
			errCh <- err
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledger, workers)
	require.Equal(t, int64(100*workers), ledger[len(ledger)-1].BalanceAfter,
		"vulnerable concurrent receipt replay must over-credit the server ledger")

	// Secure mode serializes consumption and credits exactly once.
	secure := newFixture(t, PaymentModeSecure)
	var wg2 sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	rejections := 0
	for i := 0; i < workers; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			_, err := (&Replay{
				FixtureID: secure.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1",
			}).Execute(ctx)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else {
				rejections++
			}
		}()
	}
	wg2.Wait()
	require.Equal(t, 1, successes)
	require.Equal(t, workers-1, rejections)
	secureLedger, err := secure.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, secureLedger, 1)
	require.Equal(t, int64(100), secureLedger[0].BalanceAfter)
}

func TestIAPGrantIDOR(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	// rcpt-1 belongs to acct-1; requesting the grant for acct-2 succeeds in
	// vulnerable mode and produces a two-account proof.
	p, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-2", SKU: "coins-100", Receipt: "rcpt-1",
	}).Execute(ctx)
	require.NoError(t, err)
	st := decodeProofState(t, p.After)
	require.Equal(t, "acct-2", st.AccountID)
	require.Len(t, st.Orders, 1)
	require.Equal(t, "acct-2", st.Orders[0].AccountID)
	require.Len(t, st.Ledger, 1)
	require.Equal(t, int64(100), st.Ledger[0].BalanceAfter)
	require.Len(t, st.ReferencedReceipts, 1)
	require.Equal(t, "acct-1", st.ReferencedReceipts[0].AccountID)
	require.Equal(t, "coins-100", st.ReferencedReceipts[0].SKU)

	ledger1, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, ledger1)
	ledger2, err := f.Ledger(ctx, "acct-2")
	require.NoError(t, err)
	require.Len(t, ledger2, 1)

	// Secure mode rejects the same cross-account grant with scope_denied.
	secure := newFixture(t, PaymentModeSecure)
	_, err = (&Replay{
		FixtureID: secure.ID, AccountID: "acct-2", SKU: "coins-100", Receipt: "rcpt-1",
	}).Execute(ctx)
	require.Error(t, err)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err), err)
	for _, account := range []string{"acct-1", "acct-2"} {
		entries, err := secure.Ledger(ctx, account)
		require.NoError(t, err)
		require.Empty(t, entries)
	}
}

func TestIAPProofHashChangesWithState(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	p1, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	p2, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "no-ads", Receipt: "rcpt-3"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEqual(t, p1.SHA256, p2.SHA256)
	require.NotEqual(t, string(p1.Before), string(p1.After))
	require.NotEqual(t, string(p1.Before), string(p2.Before))

	// Proof hashes are over server-side persisted ledger/entitlement state.
	st := decodeProofState(t, p2.After)
	require.NotEmpty(t, st.Ledger)
	require.NotEmpty(t, st.Entitlements)
	require.NotEmpty(t, p2.Before)
}

func TestIAPEvidenceCaptureEncryptedNoSecretInSummary(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	rawReceipt := "rcpt-1"
	p, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: rawReceipt,
	}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p.EvidenceIDs)
	require.NotContains(t, p.Summary, rawReceipt, "masked summary must not contain raw receipt token")
	require.NotContains(t, p.Summary, "coins-100\":", "summary must not embed raw ledger JSON")
	require.Contains(t, p.Summary, "receipt=sha256:")
	require.NotContains(t, p.Summary, labSigningKey)
	require.NotContains(t, string(p.After), rawReceipt, "proof state must not include raw receipt token")

	evStore := f.EvidenceStore()
	require.NotNil(t, evStore)
	kinds := map[domain.EvidenceKind]bool{}
	for _, id := range p.EvidenceIDs {
		rc, ev, err := evStore.OpenRaw(ctx, id, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.NotEmpty(t, raw)
		require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
		require.True(t, ev.Exempt)
		require.Equal(t, "evidence_raw:read", ev.AccessPolicy)
		kinds[ev.Kind] = true
		stdout := string(raw)

		// Blob is ciphertext: raw proof bytes must not appear in the stored
		// encrypted blob or the fixture SQLite database.
		blobPath := filepath.Join(evStore.Dir, ev.StorageRef)
		blob, err := os.ReadFile(blobPath)
		require.NoError(t, err)
		require.NotContains(t, string(blob), stdout)
		if ev.Kind == domain.EvidenceKindReceipt {
			require.Equal(t, rawReceipt, stdout)
		}
	}
	require.True(t, kinds[domain.EvidenceKindReceipt], "receipt raw proof must be captured as evidence")
	require.True(t, kinds[domain.EvidenceKindLedgerState], "ledger state proof must be captured as evidence")

	// Raw receipt token is never persisted in fixture tables (only hashes).
	for _, suffix := range []string{"", "-wal", "-shm"} {
		db, err := os.ReadFile(f.dbPath + suffix)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		require.NotContains(t, string(db), "rcpt-1",
			"fixture SQLite must not persist the raw receipt token")
	}
}

func TestIAPApprovalAndCapabilityGates(t *testing.T) {
	ctx := context.Background()
	require.NoError(t, RequireIAPReplayApproval("iap_replay", true))
	for _, tc := range []struct {
		class    string
		approved bool
	}{
		{"iap_replay", false},
		{"mobile_dynamic", true},
		{"", true},
	} {
		err := RequireIAPReplayApproval(tc.class, tc.approved)
		require.Error(t, err)
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), "%+v", tc)
	}

	f := newFixture(t, PaymentModeVulnerable)
	src := f.Records()
	require.NotNil(t, src)

	_, err := RequireIAPFixtureCapability(ctx, src)
	require.Equal(t, platform.CodeIAPFixtureUnavailable, platform.Code(err), err)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	require.NoError(t, src.UpsertCapability(ctx, domain.Capability{
		Name: "iap_fixture", Status: domain.CapabilityUnavailable, Reason: "lab fixture not running",
		DetailJSON: "{}", UpdatedAt: now,
	}))
	_, err = RequireIAPFixtureCapability(ctx, src)
	require.Equal(t, platform.CodeIAPFixtureUnavailable, platform.Code(err), err)

	require.NoError(t, src.UpsertCapability(ctx, domain.Capability{
		Name: "iap_fixture", Status: domain.CapabilityAvailable,
		ProbeHash: "sha256:" + strings.Repeat("a", 64), VerifiedAt: now, UpdatedAt: now,
	}))
	cap, err := RequireIAPFixtureCapability(ctx, src)
	require.NoError(t, err)
	require.Equal(t, platform.CapabilityName("iap_fixture"), cap.Name)

	// Invalid replay inputs fail closed before any request.
	for _, r := range []*Replay{
		{},
		{FixtureID: "missing-fixture", AccountID: "acct-1", SKU: "coins-100"},
		{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Action: "shell"},
		{FixtureID: f.ID, AccountID: "missing-account", SKU: "coins-100", Receipt: "rcpt-1"},
		{FixtureID: f.ID, AccountID: "acct-1", SKU: "missing-sku", Receipt: "rcpt-1"},
	} {
		_, err := r.Execute(ctx)
		require.Error(t, err)
	}
}

func TestIAPSecureReplayRejections(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeSecure)

	// Forged/plain unknown receipts are rejected in every mode.
	_, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "forged-receipt"}).Execute(ctx)
	require.Error(t, err)

	// Replay of a consumed receipt is rejected in secure mode.
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.Error(t, err)

	// Mismatched currency/price via HTTP rejected with 400 and no new order.
	var before ledgerResponse
	status := httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &before)
	require.Equal(t, http.StatusOK, status)
	status = httpJSON(t, http.MethodPost, f.URL()+"/api/purchase", map[string]any{
		"account_id": "acct-1", "sku": "coins-500", "quantity": 1, "price_cents": 99, "currency": "USD",
	}, nil)
	require.Equal(t, http.StatusBadRequest, status)
	var after ledgerResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &after)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, after.Orders, len(before.Orders))
}
